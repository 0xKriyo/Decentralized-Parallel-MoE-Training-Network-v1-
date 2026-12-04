# Decentralized Parallel MoE Training Network (v1)

A polyglot, Byzantine-resilient, hardware-aware decentralized Mixture-of-Experts (MoE) training network designed to train fine-grained MoE Transformers across heterogeneous volunteer and residential nodes without routing any model weights, activations, or gradients through a central server.

> For the authoritative architecture specification and acceptance criteria, see [`PLAN.md`](PLAN.md).

---

## Architecture Overview

The network separates **lightweight consensus & metadata**, **direct P2P QUIC tensor transport**, and **isolated PyTorch compute & verification** across three distinct planes:

```mermaid
flowchart TB
    subgraph CP["Control Plane (Go)"]
        RAFT["3-Node HashiCorp Raft + BoltDB (mTLS 1.3)"]
        LOG["RFC 6962 Merkle Transparency Log + RFC 3161 TSA"]
        SCHED["Commit-Reveal drand Quicknet BLS12-381 VRF Scheduler"]
        LEASE["Monotonic-Fencing Micro-Shard Lease Broker"]
        AUDIT["Authorized Replay Audit & TOPLOC Service"]
        RAFT --- LOG
        RAFT --- SCHED
        RAFT --- LEASE
        RAFT --- AUDIT
    end

    subgraph DP["P2P Data Plane (Rust / Iroh QUIC)"]
        MESH["mesh-daemon (0600 UDS gRPC, 32 MiB Frames, Path-Confined Checkpoints)"]
        DAG["dag-swarm (BLAKE3 Merkle DAG Checkpoint Swarming)"]
        PIPE["pipeline-bus (Tier 2 Bidirectional QUIC + Fail-Fast Abort)"]
        GOSSIP["gossip-sth (BLAKE3 LRU Dedup, Expert-Group Delta Scoping, STH-Only Tier 3)"]
        MESH --- DAG
        MESH --- PIPE
        MESH --- GOSSIP
    end

    subgraph WP["Compute & Verification Plane (Python / PyTorch, Rootless Sandbox)"]
        DAEMON["Standalone Worker Daemon (agent.entrypoint + runtime.py)"]
        MOE["FineGrainedMoEModel + Aux Load-Balancing Loss + Router Entropy"]
        DYLU["DyLUWorker + StagedZeROOffloadAdamW + SparseLoCo (2-bit Top-k + BF16 Router/Norm + Group EF)"]
        T2["Tier 2 4-Stage 1F1B Pipeline (Subspace / Shared-PRF >95% Compression)"]
        T3["Tier 3 Stateless Rollouts + TOPLOC Proofs + Survivor Spillover"]
        VER["Multi-Krum + Norm Clipping + 2% Replay Auditor (IEEE-754 ULP Bisection)"]
        WD["Thermal / VRAM / Cgroup RAM Watchdog + Instant Equivocation Halt (exit 86)"]
        DAEMON --- MOE
        DAEMON --- DYLU
        DAEMON --- T2
        DAEMON --- T3
        DAEMON --- VER
        DAEMON --- WD
    end

    WP -- "Local 0600 Unix Socket (gRPC)" --> MESH
    WP -- "mTLS 1.3 + Ed25519 + Replay-Nonce gRPC (Metadata Only)" --> CP
    DP <-- "Direct P2P QUIC (100% Tensor & Checkpoint Traffic)" --> DP
```

### Key Architectural Guarantees
- **Zero Tensor Traffic on Coordinator:** 100% of checkpoint shards, Tier 2 activations/gradients, and SparseLoCo outer deltas travel peer-to-peer over Iroh QUIC.
- **Scoped, Amplification-Free Gossip:** Strict raw-wire BLAKE3 bounded LRU deduplication prevents re-broadcast storms; lightweight `STH-only` gossip (`WIRE_TAG_STH`) propagates across all tiers while heavy `SparseLoCoEnvelope` deltas (`WIRE_TAG_ENVELOPE`) are scoped strictly to active peers in the same `expert_group_id` (Tier 3 workers receive `0` delta bytes).
- **Equivocation-Resistant Control Plane:** Every roster commitment, lease fence commit, fault penalty, audit eviction, and RFC 3161 TSA anchor is recorded in an RFC 6962 append-only Merkle Transparency Log. Workers subscribe to `OnEquivocationAlert` on a background thread; a verified split-view `EquivocationProof` immediately halts training, saves an atomic emergency safetensors checkpoint, and exits with status code `86`.
- **Production drand Quicknet BLS12-381 VRF:** Commit-Reveal VRF round scheduling verifies real drand Quicknet BLS12-381 beacons (`52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`), with `--mock-drand` gated strictly for offline/simulation tests.
- **Heterogeneous Asynchronous Throughput (DyLU) & ML Stability:** Fast GPUs and slower CPU/residential peers train concurrently within shared wall-clock round windows using pull-based fenced micro-shard leases and isolated staged optimizer buffers (`COMMIT_STATUS_REJECT_STALE` discards staged gradients with zero AdamW mutation). Router/gating and RMSNorm/LayerNorm parameters are exempted from 2-bit Top-k quantization (synced densely in BF16), error-feedback residuals are isolated per `(expert_group_id, param_name)`, router utilization entropy is tracked with auxiliary load-balancing loss, and outer pseudo-gradients are global-L2 norm clipped for Nesterov stability under heterogeneous step skew.
- **Defense-in-Depth Against Byzantine & Sybil Attacks:** Mandatory Tier 3 probation for fresh Ed25519 keys, asymmetric `+0.02 / -0.25` reliability scoring, regional ASN/subnet/latency diversity caps, Multi-Krum + Trimmed Mean outer merging, TOPLOC spot-checking, and 2% deterministic Replay Auditing with single-step bisection.

---

## Hardware Tier Classification

Peers are continuously classified via EWMA telemetry and reliability status:

| Tier | VRAM | Host RAM | Upload Bandwidth | RTT / Jitter | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | $\ge 24\text{ GB}$ | — | $\ge 150\text{ Mbps}$ | $< 40\text{ ms}$ RTT, $< 10\text{ ms}$ p95 jitter | Full-model global VRF expert groups, unmasked Tier 1 anchors, Tier 2 replay auditors |
| **Tier 2** | $\ge 8\text{ GB}$ | $\ge 32\text{ GB}$ | $\ge 50\text{ Mbps}$ | $< 30\text{ ms}$ cluster RTT, $< 20\text{ ms}$ p95 jitter | Regional 4-stage 1F1B compressed pipelines (4 distinct ASNs & `/24` or `/48` subnets, $\le 20\%$ step latency spread) + Host-RAM ZeRO-Offload |
| **Tier 3** | $\ge 4\text{ GB}$ | $\ge 16\text{ GB}$ | $\ge 15\text{ Mbps}$ | $< 100\text{ ms}$ RTT | Stateless synthetic rollouts with TOPLOC polynomial activation proofs + immediate Tier 2 crash spillover (`STH-only` gossip) |
| **Probation** | Any Tier 1–3 | Any | Any | Any | All fresh Ed25519 keys and demoted peers are locked to Tier 3 probation until completing $K$ consecutive clean rounds |

---

## Repository Structure

```text
.
├── PLAN.md                             # Authoritative architecture & phase specification
├── Makefile                            # Unified codegen, phase tests, Docker chaos, and GPU benchmark targets
├── mise.toml                           # Pinned Go, Rust, and Buf toolchains
├── proto/                              # Canonical Protobuf schemas & Buf config
│   ├── transparency.proto              # RFC 6962 STH, proofs, TSA anchors, equivocation alerts
│   ├── control.proto                   # Telemetry, VRF roster/assignments, fenced leases, faults
│   ├── dataplane.proto                 # SparseLoCo, PipelineFrame, TOPLOC, AuditService, MeshDaemonService
│   ├── buf.yaml / buf.gen.yaml         # Buf lint & Go/Rust codegen config
│   └── fix_python_imports.py           # Python gRPC package import normalizer
├── testdata/
│   └── crypto_golden_vectors.json      # Cross-language RFC 8032 & domain-separated Ed25519 vectors
├── tests/
│   └── cross_lang_crypto_test.py       # 9-direction Go/Rust/Python Ed25519 + Protobuf matrix test
├── control-plane/                      # Go control plane (Raft + Transparency Log + gRPC)
│   ├── Dockerfile                      # Non-root coordinator container (UID 10002)
│   ├── cmd/
│   │   ├── coordinator/                # Production coordinator binary + sim admin hooks
│   │   ├── pki-init/                   # Cluster mTLS PKI & Ed25519 worker identity provisioner
│   │   ├── crypto-tool/                # Cross-language Ed25519 CLI helper
│   │   └── sim-control/                # 3-node Raft + mock drand + mock TSA harness
│   └── internal/
│       ├── admission/                  # EWMA telemetry, ASN & /24-/48 prefix normalization
│       ├── anchor/                     # RFC 3161 TSA client, strict cert verification, mock TSA
│       ├── crypto/                     # Deterministic RFC 8032 Ed25519 + canonical encoders
│       ├── leases/                     # Monotonic-fencing micro-shard lease broker
│       ├── merklelog/                  # RFC 6962 append-only Merkle tree, inclusion & consistency proofs
│       ├── raftfsm/                    # Deterministic HashiCorp Raft FSM, BoltDB, mTLS transport
│       ├── reliability/                # Probation, +0.02/-0.25 scoring, neighbor FaultReports
│       ├── scheduler/                  # Commit-Reveal drand Quicknet BLS12-381 VRF scheduler & verifier
│       └── server/                     # mTLS 1.3 + Ed25519 + NonceCache gRPC server & AuditService
├── data-plane/                         # Rust 2024 workspace on Iroh 1.5.0 QUIC
│   ├── Dockerfile                      # Non-root mesh-daemon container (UID 10001)
│   └── crates/
│       ├── dmoe-common/                # Shared Protobuf stubs & Ed25519 crypto
│       ├── dag-swarm/                  # 256 KiB BLAKE3 Merkle DAG chunking & multi-peer swarming
│       ├── pipeline-bus/               # Authorized Tier 2 bidirectional QUIC bus + abort cancellation
│       ├── gossip-sth/                 # BLAKE3 LRU dedup, STH-only vs expert-group delta gossip, equivocation halt
│       └── mesh-daemon/                # Local 0600 UDS tonic gRPC bridge (32 MiB) + path confinement
├── worker/                             # Python 3.12 + PyTorch compute & verification plane
│   ├── Dockerfile.rootless             # Hardened non-root OCI image (UID 10001, read-only /app, cached deps)
│   ├── docker-compose.sandbox.yml      # Tier 1/2/3 & smoke profiles (--cap-drop=ALL, internal net)
│   ├── sandbox/run_security_smoke.sh
│   ├── src/
│   │   ├── agent/                      # Standalone worker daemon, mTLS/UDS clients, watchdog, security smoke
│   │   ├── crypto/                     # Python Ed25519 + canonical protocol encoders
│   │   ├── model/                      # FineGrainedMoEModel (tiny_ci + rtx3060_50m), router entropy, safetensors
│   │   ├── pipeline/                   # Mode A Subspace / Mode B Shared-PRF, 4-stage 1F1B, Tier 3 spillover
│   │   ├── training/                   # StagedZeROOffloadAdamW, SparseLoCo (2-bit + BF16 exempt + group EF), DyLU
│   │   └── verification/               # Multi-Krum + outer norm clipping, TOPLOC verifier, ReplayAuditor
│   └── tests/                          # Phase 4–7, Phase 9 live 3-plane, ML stability, & security suites
├── sim/                                # Phase 8 & 9 end-to-end chaos & live tc/netem simulation suites
│   ├── docker-compose.yml              # 3 Raft coords + 12 paired Rust/Python containers + pki-init + netem-init
│   ├── netem/                          # Privileged netem-init container & validated apply_tc.sh
│   ├── tests/
│   │   ├── test_e2e_chaos.py           # Phase 8 in-process 5-round chaos suite (Scenarios A–F)
│   │   └── test_e2e_chaos_docker.py    # Phase 9 live 27-container Docker Compose + tc/netem chaos suite (A–F)
│   └── reports/
│       ├── chaos_benchmark_report.json # Phase 8 measured benchmark report
│       └── chaos_docker_report.json    # Phase 9 live-container Docker benchmark report
└── bench/                              # Real-hardware RTX 3060 TinyStories benchmark harness
    ├── dataset.py                      # Deterministic TinyStories BPE-4096 uint16 memmap shard builder
    ├── run_real_benchmark.py           # Token-matched centralized vs. hybrid decentralized GPU+CPU benchmark
    └── results/
        └── rtx3060_benchmark_report.json
```

---

## Prerequisites

Toolchains are pinned in [`mise.toml`](mise.toml) and [`worker/pyproject.toml`](worker/pyproject.toml):

- **[`mise`](https://mise.jdx.dev/)** managing **Go** `1.27.4`, **Rust** `1.100.1`, and **Buf** `1.75.0`
- **[`uv`](https://docs.astral.sh/uv/)** + **Python 3.12** (PyTorch, NumPy, Safetensors, Cryptography, gRPC)
- **Optional:** Docker / Docker Compose (for `make test-chaos-docker` and `make test-phase7-docker`), NVIDIA CUDA GPU (for `make bench-gpu`), `bwrap` (rootless Linux namespace smoke)

Clone, install pinned toolchains, sync Python dependencies, and generate Protobuf stubs:

```bash
git clone https://github.com/0xKriyo/Decentralized-Parallel-MoE-Training-Network-v1-.git
cd Decentralized-Parallel-MoE-Training-Network-v1-
mise install
uv sync --project worker
make proto
```

---

## Running Components

### 1. Control Plane Coordinator (Go)

Build and run a coordinator node (defaults to real drand Quicknet BLS12-381 verification; pass `--mock-drand` only for offline dev/sim):

```bash
cd control-plane
mise exec -- go build -o ./bin/dmoe-coordinator ./cmd/coordinator

./bin/dmoe-coordinator \
  --id=coord-1 \
  --cluster-id=dmoe-v1 \
  --raft-addr=127.0.0.1:7001 \
  --grpc-addr=127.0.0.1:8001 \
  --data-dir=/var/lib/dmoe-coord/coord-1 \
  --coord-seed-file=/etc/dmoe/coord-seed.hex \
  --tls-cert=/etc/dmoe/server.pem \
  --tls-key=/etc/dmoe/server-key.pem \
  --tls-ca=/etc/dmoe/ca.pem \
  --raft-tls-cert=/etc/dmoe/raft-peer.pem \
  --raft-tls-key=/etc/dmoe/raft-peer-key.pem \
  --raft-tls-ca=/etc/dmoe/raft-ca.pem \
  --tsa-url=https://tsa.example.org/ \
  --tsa-cert-file=/etc/dmoe/tsa-cert.pem \
  --require-asn-lookup
```

### 2. P2P Data Plane Daemon (`mesh-daemon`, Rust)

`mesh-daemon` exposes a `0600` Unix-domain socket (32 MiB gRPC frame limit) to the local Python worker and confines all checkpoint I/O inside `DMOE_CHECKPOINT_DIR`. Set `DMOE_STH_ONLY=1` on Tier 3 nodes to receive lightweight STH/equivocation gossip only:

```bash
cd data-plane
mise exec -- cargo build --release -p mesh-daemon

DMOE_COORD_PUBKEY_HEX=<64-hex-coordinator-pubkey> \
DMOE_MESH_UDS=/run/user/$(id -u)/dmoe-mesh/mesh.sock \
DMOE_MESH_STORAGE=/var/lib/dmoe-mesh/dag \
DMOE_CHECKPOINT_DIR=/var/lib/dmoe-mesh/checkpoints \
./target/release/mesh-daemon
```

> By default, `mesh-daemon` refuses to start without a pinned `DMOE_COORD_PUBKEY_HEX`. Set `DMOE_ALLOW_UNPINNED_DEV=1` only for offline local testing without STH verification.

### 3. Standalone Python Worker Daemon & Hardened Rootless Container

Run the standalone worker daemon wired across both planes (`CoordinatorGRPCClient` over mTLS 1.3 + `MeshDaemonUDSClient` over UDS):

```bash
uv run --offline --project worker python -m agent.entrypoint --mode daemon
```

Or run the full hardened rootless container smoke & sandbox profiles (`UID 10001:10001`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `pids_limit: 128`, `--internal` bridge network):

```bash
make test-phase7-docker
docker compose -f worker/docker-compose.sandbox.yml --profile tier2 up --build
```

### 4. Real-Hardware RTX 3060 TinyStories Benchmark

Run the token-matched centralized vs. hybrid decentralized (1 CUDA GPU + 2 CPU workers over live 3-node Go Raft + 3 Rust Iroh QUIC `mesh-daemon`s) 50M-parameter MoE benchmark:

```bash
# Optional: pre-build custom token count shards (default 5M tokens)
uv run --offline --project worker python bench/dataset.py --target-tokens 5000000

# Run full benchmark -> bench/results/rtx3060_benchmark_report.json
make bench-gpu
```

---

## Testing & Verification

### Makefile Targets

| Command | Scope |
| :--- | :--- |
| `make proto` | Buf lint + Go, Rust, and Python Protobuf/gRPC code generation |
| `make test-crypto` | Phase 0: Go, Rust, Python Ed25519 golden vectors + 9/9 cross-language matrix |
| `make test-phase1` | Phase 1: 3-node Raft failover, 1,000-append RFC 6962 log, RFC 3161 TSA, mTLS/Ed25519 gRPC (`-race`) |
| `make test-phase2` | Phase 2: EWMA admission, probation/reliability, zombie lease fencing, Commit-Reveal VRF (`-race`) |
| `make test-phase3` | Phase 3: 4-peer 50 MiB BLAKE3 DAG swarm, QUIC pipeline bus, BLAKE3 LRU dedup & Tier 3 STH-only scoping, STH equivocation halt |
| `make test-phase4` | Phase 4: MoE safetensors sharding, Host-RAM ZeRO-Offload, SparseLoCo 2-bit+EF, 3-worker 5x DyLU |
| `make test-phase5` | Phase 5: 4-stage Tier 2 Subspace & Shared-PRF ($\ge 90\%$ reduction), neighbor FaultReports, Tier 3 spillover |
| `make test-phase6` | Phase 6: Multi-Krum 2/6 Byzantine clip, stealth replay bisection, ULP drift zero-FP, TOPLOC, VRF eviction |
| `make test-phase7` | Phase 7: Thermal/VRAM/RAM watchdog, rootless container config, Linux `bwrap` namespace security smoke |
| `make test-phase9` | Phase 9: Live 3-plane standalone daemon integration, Quicknet BLS12-381 golden verification, security regressions |
| `make test-chaos` | Phase 8: 5-round in-process end-to-end chaos suite across Go Raft + Rust Iroh QUIC + Python PyTorch (Scenarios A–F) |
| `make test-chaos-docker` | Phase 9: Live 27-container Docker Compose cluster with real `tc/netem` (150/50/15 Mbps) verifying all 6 chaos scenarios |
| `make bench-gpu` | Real-hardware RTX 3060 51.15M MoE TinyStories benchmark (centralized vs. hybrid decentralized over Raft + Iroh QUIC) |
| `make test-all` | Runs Phases 0–6 and Phase 8 end-to-end |

### Additional Targeted Suites

```bash
# ML stability suite (rtx3060_50m preset, router entropy, BF16 exemption, group EF isolation, outer norm clipping)
uv run --offline --project worker pytest -v worker/tests/test_ml_stability.py

# Go control-plane full suite with race detector
(cd control-plane && mise exec -- go test -race -count=1 ./...)

# Rust data-plane full workspace (incl. security regressions & BLAKE3 LRU dedup)
(cd data-plane && mise exec -- cargo test --offline --workspace)

# Python security regression suite
uv run --offline --project worker pytest -v worker/tests/test_security_regressions.py
```

---

## Measured Benchmark Results

### 1. Live-Container Docker Compose Chaos Suite (`make test-chaos-docker`)

Recorded in [`sim/reports/chaos_docker_report.json`](sim/reports/chaos_docker_report.json) across **27 live Docker containers** (3 Raft coordinators, 12 rootless Python workers paired with 12 Rust `mesh-daemon` sidecars, `pki-init`, and privileged `netem-init` applying real `tc tbf`/`netem` qdiscs):

| Metric / Scenario | Measured Result |
| :--- | :--- |
| **Live `tc/netem` Verified** | Tier 1: `150Mbit, 10ms±5ms` · Tier 2: `50Mbit, 10ms±8ms` · Tier 3: `15Mbit, 35ms±15ms` |
| **Rootless Worker Hardening** | Verified via `docker inspect`: `User=10001:10001`, `ReadonlyRootfs=true`, `CapDrop=[ALL]` |
| **Scenario A — Heterogeneous DyLU (3 live rounds)** | **PASS** — monotonic validation loss `3.8928 → 3.1794 → 2.1115 → 1.4338`, `144` Raft-verified `CommitAck`s (`9,216` tokens) |
| **Scenario B — Zombie Lease (`SIGSTOP`/`SIGCONT`)** | **PASS** — `tier1-pc-2` frozen mid-shard, `tier1-pc-1` reclaimed `token=2`, `tier1-pc-2` logged `REJECT_STALE` for `token=1` and excluded it from signed manifest |
| **Scenario C — Mid-Round Tier 2 Kill & Spillover** | **PASS** — killed `tier2-pc-3` (stage 2), corroborated by adjacent stages `[1, 3]` in `3.857s`, reliability dropped `0.08 → -0.17 (-0.25)`, all 3 survivors executed `6` Tier 3 spillover tasks each |
| **Scenario D — Regional ASN Sybil** | **PASS** — 4 peers sharing `AS64999` formed `0` Tier 2 pipelines (clean fallback to Tier 3) |
| **Scenario E — Byzantine Multi-Krum & Replay Eviction** | **PASS** — loud outlier clipped by all 3 Tier 1 workers (`val_loss=0.2623`); stealth tampered step `7` bisected in `632.78 ms`, evicted at Transparency Log leaf `372`, banned from Round 8 VRF roster |
| **Scenario F — Live Split-View STH Halt** | **PASS** — conflicting STH gossiped over live Iroh QUIC halted both `tier1-pc-1` and `tier1-pc-3` in `1985.82 ms` with 2 verified emergency checkpoints and exit code `86` |
| **Scoped Gossip Wire Efficiency** | **Cluster total: `15.34 MB`** (down **98.3%** from `907.2 MB` pre-dedup) — Tier 1: `15.19 MB`, Tier 2: `81.9 KB` (STHs only), Tier 3: **`63.6 KB` (`0` delta bytes)** |

### 2. Real-Hardware RTX 3060 TinyStories 50M MoE Benchmark (`make bench-gpu`)

Recorded in [`bench/results/rtx3060_benchmark_report.json`](bench/results/rtx3060_benchmark_report.json) on an **NVIDIA GeForce RTX 3060 Laptop GPU (5,857 MB VRAM, BF16)** using `MoEConfig.rtx3060_50m()` (**51,153,024 params**, 9 layers, 8 experts/layer, Top-2 routing, `seq_len=512`, `vocab=4096`) on real HuggingFace `roneneldan/TinyStories` BPE-4096 shards (`4.75M` train / `250K` val tokens), comparing single-GPU AdamW against a hybrid decentralized cluster (**1 RTX 3060 + 2 CPU workers** over live 3-node Go Raft + 3 Rust Iroh QUIC `mesh-daemon`s across 16 outer DyLU rounds) on the **exact same `212,992`-token budget**:

| Metric | Centralized Single-GPU (AdamW) | Hybrid Decentralized (1 RTX 3060 + 2 CPU, Raft + Iroh QUIC) |
| :--- | :---: | :---: |
| **Matched Token Budget** | `212,992` | `212,992` |
| **Initial Validation Perplexity** | `4,514.04` | `4,514.43` |
| **Final Validation Perplexity** | **`91.39`** | **`261.91`** (16 outer rounds, 2.3×–3.0× step skew) |
| **Router Utilization Entropy (Start → End)** | `0.6733 → 0.9416` | `0.6733 → 0.8757` (zero router collapse) |
| **Peak GPU VRAM Reserved (< 5.0 GB target)** | `1,384 MB` | **`446 MB`** (BF16 + pinned DDR4 ZeRO-Offload) |
| **SparseLoCo Envelope Size vs. Dense FP32** | — | **`10.95 MB`** vs. `204.61 MB` (**`18.69×` compression**) |
| **Iroh QUIC Wire Breakdown (16 rounds)** | — | `131.39 MB/round` deltas · `21.6 KB` total STHs · `0` dedup drops |
| **Wall-Clock Breakdown (Decentralized `160.36s`)** | `29.09s` total | `19.32s` compute · `65.54s` ZeRO-Offload · `26.36s` SparseLoCo · `16.31s` QUIC gossip · `7.90s` outer merge · `7.12s` val eval |

### 3. In-Process End-to-End Chaos Suite (`make test-chaos`, Phase 8)

Recorded in [`sim/reports/chaos_benchmark_report.json`](sim/reports/chaos_benchmark_report.json):
- 5 consecutive DyLU rounds: monotonic validation loss `3.8825 → 3.3141 → 2.1783 → 1.3015 → 0.9075 → 0.5520` (`2,585.21` effective tokens/sec), Tier 2 activation compression **`95.77%`** (`147,456 B → 6,240 B`), fail-fast recovery `0.276s`, replay audit bisection `818.79 ms`, split-view detection `187.93 ms` (4/4 peers halted in 1 gossip cycle).

---

## Security Model

- **Authentication & Replay Protection:** Every control-plane RPC requires TLS 1.3 mTLS bound to the worker's Ed25519 public key, a per-RPC domain-separated Ed25519 signature over `(method, timestamp, nonce, request)`, and bounded TTL `(peer_id, nonce)` deduplication across unary and streaming interceptors. Inter-node Raft replication uses mutual TLS 1.3 (`tlsStreamLayer`).
- **Equivocation & Timestamp Anchoring:** STH verification fails closed on unpinned keys and checks empty-tree roots. Ordered-size third-party equivocation alerts are never trusted from unsigned consistency proofs — receivers independently verify consistency against the coordinator log before halting. RFC 3161 TSA verification requires a pinned TSA certificate or trusted X.509 CA pool with `ExtKeyUsageTimeStamping` and valid time bounds.
- **Byzantine & Sybil Hardening:** Lease commits strictly enforce `shard.TokenCount` (blocking DyLU token-weight inflation). Audit verdicts require a Raft-registered, single-use challenge assigned to an active auditor. `NaN`/`Inf` values are rejected across telemetry, optimizer clipping, SparseLoCo decompression, Multi-Krum, Replay Audit, TOPLOC, and Tier 2 compressors.
- **Host & Sandbox Isolation:** Sandboxed workers run rootless (`UID 10001`) on read-only filesystems with `--cap-drop=ALL`, `no-new-privileges`, cgroup limits, and `--internal` networks. `mesh-daemon` restricts its UDS socket to `0600` and canonicalizes all checkpoint paths strictly inside `checkpoint_dir`. `dag-swarm` enforces 64-character lowercase hex BLAKE3 keys and atomic writes; `pipeline-bus` enforces per-pipeline peer allowlists and 32-byte BLAKE3 checksums.
