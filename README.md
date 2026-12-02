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
        SCHED["Commit-Reveal drand VRF Scheduler (ASN / Subnet / Latency Gates)"]
        LEASE["Monotonic-Fencing Micro-Shard Lease Broker"]
        AUDIT["Authorized Replay Audit & TOPLOC Service"]
        RAFT --- LOG
        RAFT --- SCHED
        RAFT --- LEASE
        RAFT --- AUDIT
    end

    subgraph DP["P2P Data Plane (Rust / Iroh QUIC)"]
        MESH["mesh-daemon (0600 UDS gRPC, Path-Confined Checkpoints)"]
        DAG["dag-swarm (BLAKE3 Merkle DAG Checkpoint Swarming)"]
        PIPE["pipeline-bus (Tier 2 Bidirectional QUIC + Fail-Fast Abort)"]
        GOSSIP["gossip-sth (Factored Gossip + STH Equivocation Halt)"]
        MESH --- DAG
        MESH --- PIPE
        MESH --- GOSSIP
    end

    subgraph WP["Compute & Verification Plane (Python / PyTorch, Rootless Sandbox)"]
        MOE["FineGrainedMoEModel + Atomic Safetensors Sharding"]
        DYLU["DyLUWorker + StagedZeROOffloadAdamW + SparseLoCo (2-bit Top-k + EF)"]
        T2["Tier 2 4-Stage 1F1B Pipeline (Subspace / Shared-PRF >94% Compression)"]
        T3["Tier 3 Stateless Rollouts + TOPLOC Proofs + Survivor Spillover"]
        VER["Multi-Krum + Trimmed Mean + 2% Replay Auditor (IEEE-754 ULP Bisection)"]
        WD["Thermal / VRAM / Cgroup RAM Watchdog"]
    end

    WP -- "Local 0600 Unix Socket (gRPC)" --> MESH
    WP -- "mTLS 1.3 + Ed25519 + Replay-Nonce gRPC (Metadata Only)" --> CP
    DP <-- "Direct P2P QUIC (100% Tensor & Checkpoint Traffic)" --> DP
```

### Key Architectural Guarantees
- **Zero Tensor Traffic on Coordinator:** 100% of checkpoint shards, Tier 2 activations/gradients, and SparseLoCo outer deltas travel peer-to-peer over Iroh QUIC.
- **Equivocation-Resistant Control Plane:** Every roster commitment, lease fence commit, fault penalty, audit eviction, and RFC 3161 TSA anchor is recorded in an RFC 6962 append-only Merkle Transparency Log. Peers piggyback coordinator Signed Tree Heads (STHs) on gossip and independently detect split-view attacks.
- **Heterogeneous Asynchronous Throughput (DyLU):** Fast and slow nodes train concurrently within shared wall-clock round windows using pull-based micro-shard leases with strictly monotonic fencing tokens and isolated staged optimizer buffers (`COMMIT_STATUS_REJECT_STALE` discards staged gradients with zero AdamW mutation).
- **Defense-in-Depth Against Byzantine & Sybil Attacks:** Mandatory Tier 3 probation for fresh Ed25519 keys, asymmetric `+0.02 / -0.25` reliability scoring, Commit-Reveal `drand` VRF scheduling with regional ASN/subnet/latency diversity caps, Multi-Krum + Trimmed Mean outer merging, TOPLOC spot-checking, and 2% deterministic Replay Auditing with single-step bisection.

---

## Hardware Tier Classification

Peers are continuously classified via EWMA telemetry and reliability status:

| Tier | VRAM | Host RAM | Upload Bandwidth | RTT / Jitter | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | $\ge 24\text{ GB}$ | — | $\ge 150\text{ Mbps}$ | $< 40\text{ ms}$ RTT, $< 10\text{ ms}$ p95 jitter | Full-model global VRF expert groups, unmasked Tier 1 anchors, Tier 2 replay auditors |
| **Tier 2** | $\ge 8\text{ GB}$ | $\ge 32\text{ GB}$ | $\ge 50\text{ Mbps}$ | $< 30\text{ ms}$ cluster RTT, $< 20\text{ ms}$ p95 jitter | Regional 4-stage 1F1B compressed pipelines (4 distinct ASNs & `/24` or `/48` subnets, $\le 20\%$ step latency spread) + Host-RAM ZeRO-Offload |
| **Tier 3** | $\ge 4\text{ GB}$ | $\ge 16\text{ GB}$ | $\ge 15\text{ Mbps}$ | $< 100\text{ ms}$ RTT | Stateless synthetic rollouts with TOPLOC polynomial activation proofs + immediate Tier 2 crash spillover |
| **Probation** | Any Tier 1–3 | Any | Any | Any | All fresh Ed25519 keys and demoted peers are locked to Tier 3 probation until completing $K$ consecutive clean rounds |

---

## Repository Structure

```text
.
├── PLAN.md                         # Authoritative architecture & phase specification
├── Makefile                        # Unified codegen, phase tests, and chaos test targets
├── mise.toml                       # Pinned Go, Rust, and Buf toolchains
├── proto/                          # Canonical Protobuf schemas & Buf config
│   ├── transparency.proto          # RFC 6962 STH, proofs, TSA anchors, equivocation alerts
│   ├── control.proto               # Telemetry, VRF roster/assignments, fenced leases, faults
│   ├── dataplane.proto             # SparseLoCo, PipelineFrame, TOPLOC, AuditService, MeshDaemonService
│   ├── buf.yaml / buf.gen.yaml     # Buf lint & Go/Rust codegen config
│   └── fix_python_imports.py       # Python gRPC package import normalizer
├── testdata/
│   └── crypto_golden_vectors.json  # Cross-language RFC 8032 & domain-separated Ed25519 vectors
├── tests/
│   └── cross_lang_crypto_test.py   # 9-direction Go/Rust/Python Ed25519 + Protobuf matrix test
├── control-plane/                  # Go control plane (Raft + Transparency Log + gRPC)
│   ├── Dockerfile                  # Non-root coordinator container (UID 10002)
│   ├── cmd/
│   │   ├── coordinator/            # Production coordinator binary
│   │   ├── crypto-tool/            # Cross-language Ed25519 CLI helper
│   │   └── sim-control/            # 3-node Raft + mock drand + mock TSA chaos harness
│   └── internal/
│       ├── admission/              # EWMA telemetry, ASN & /24-/48 prefix normalization
│       ├── anchor/                 # RFC 3161 TSA client, strict cert verification, mock TSA
│       ├── crypto/                 # Deterministic RFC 8032 Ed25519 + canonical encoders
│       ├── leases/                 # Monotonic-fencing micro-shard lease broker
│       ├── merklelog/              # RFC 6962 append-only Merkle tree, inclusion & consistency proofs
│       ├── raftfsm/                # Deterministic HashiCorp Raft FSM, BoltDB, mTLS transport
│       ├── reliability/            # Probation, +0.02/-0.25 scoring, neighbor FaultReports
│       ├── scheduler/              # Commit-Reveal drand VRF scheduler & pure verifier
│       └── server/                 # mTLS 1.3 + Ed25519 + NonceCache gRPC server & AuditService
├── data-plane/                     # Rust 2024 workspace on Iroh 1.5.0 QUIC
│   └── crates/
│       ├── dmoe-common/            # Shared Protobuf stubs & Ed25519 crypto
│       ├── dag-swarm/              # 256 KiB BLAKE3 Merkle DAG chunking & multi-peer swarming
│       ├── pipeline-bus/           # Authorized Tier 2 bidirectional QUIC bus + abort cancellation
│       ├── gossip-sth/             # Factored Gossip + RFC 6962 STH consistency/equivocation engine
│       └── mesh-daemon/            # Local 0600 UDS tonic gRPC bridge + path confinement
├── worker/                         # Python 3.12 + PyTorch compute & verification plane
│   ├── Dockerfile.rootless         # Hardened non-root OCI image (UID 10001, read-only /app)
│   ├── docker-compose.sandbox.yml  # Tier 1/2/3 & smoke profiles (--cap-drop=ALL, internal net)
│   ├── sandbox/run_security_smoke.sh
│   ├── src/
│   │   ├── agent/                  # Thermal/VRAM/RAM watchdog, entrypoint, security smoke
│   │   ├── crypto/                 # Python Ed25519 + canonical protocol encoders
│   │   ├── model/                  # FineGrainedMoEModel (SwiGLU) & atomic safetensors sharding
│   │   ├── pipeline/               # Mode A Subspace / Mode B Shared-PRF, 4-stage 1F1B, Tier 3 spillover
│   │   ├── training/               # StagedZeROOffloadAdamW, SparseLoCo 2-bit+EF, DyLUWorker
│   │   └── verification/           # Multi-Krum + Trimmed Mean, TOPLOC verifier, ReplayAuditor
│   └── tests/                      # Phase 4–7 & security regression pytest suites
└── sim/                            # Phase 8 end-to-end chaos & tc/netem simulation suite
    ├── docker-compose.yml          # 3 coordinators + 12 heterogeneous Tier 1/2/3 nodes
    ├── netem/apply_tc.sh           # Validated tc/netem asymmetric bandwidth/RTT/jitter shaping
    ├── tests/test_e2e_chaos.py     # 5-round end-to-end chaos test covering Scenarios A–F
    └── reports/chaos_benchmark_report.json
```

---

## Prerequisites

Toolchains are pinned in [`mise.toml`](mise.toml) and [`worker/pyproject.toml`](worker/pyproject.toml):

- **[`mise`](https://mise.jdx.dev/)** managing:
  - **Go** `1.27.4`
  - **Rust** `1.100.1`
  - **Buf** `1.75.0`
- **[`uv`](https://docs.astral.sh/uv/)** + **Python 3.12** (PyTorch, NumPy, Safetensors, Cryptography, gRPC)
- **Optional (for container/netem runs):** Docker / Docker Compose, `bwrap` (rootless Linux namespace smoke), `iproute2` (`tc`)

Install pinned toolchains and sync Python dependencies:

```bash
mise install
uv sync --project worker
```

Regenerate Protobuf bindings for Go, Rust, and Python:

```bash
make proto
```

---

## Running Components

### 1. Control Plane Coordinator (Go)

Build and run a coordinator node (use `--coord-seed-file` with `0600` permissions in production so the Ed25519 signing seed is never exposed in `/proc/<pid>/cmdline`):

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
  --drand-pubkey-hex=<64-hex-drand-pubkey> \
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

For local single-node development, `--mock-tsa` starts an embedded mock RFC 3161 TSA server and omits external PKI requirements.

### 2. P2P Data Plane Daemon (`mesh-daemon`, Rust)

`mesh-daemon` runs outside the worker container, exposes a `0600` Unix-domain socket to the Python worker, and strictly confines `PutCheckpoint`/`SwarmCheckpoint` paths inside `DMOE_CHECKPOINT_DIR`:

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

### 3. Hardened Rootless Worker Sandbox (Python / Docker)

Build and launch tier-specific hardened worker containers (`UID 10001`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, cgroup RAM/CPU/PID ceilings, `--internal` bridge network):

```bash
# Run the in-container security smoke test (read-only rootfs, no priv-esc, memory ceiling, network isolation)
make test-phase7-docker

# Or run a specific tier profile via Docker Compose
docker compose -f worker/docker-compose.sandbox.yml --profile tier2 up --build
```

### 4. End-to-End Simulation & `tc/netem` Shaping

```bash
# Inspect asymmetric residential tc/netem profiles without modifying network namespaces
./sim/netem/apply_tc.sh --dry-run

# Apply live shaping to a running sim/docker-compose.yml topology (requires root / CAP_NET_ADMIN)
./sim/netem/apply_tc.sh --project sim --drop-pct 0.5
```

---

## Testing & Verification

### Phase-by-Phase Makefile Targets

| Command | Scope |
| :--- | :--- |
| `make proto` | Buf lint + Go, Rust, and Python Protobuf/gRPC code generation |
| `make test-crypto` | Phase 0: Go, Rust, Python Ed25519 golden vectors + 9/9 cross-language matrix |
| `make test-phase1` | Phase 1: 3-node Raft failover, 1,000-append RFC 6962 log, RFC 3161 TSA, mTLS/Ed25519 gRPC (`-race`) |
| `make test-phase2` | Phase 2: EWMA admission, probation/reliability, zombie lease fencing, Commit-Reveal VRF (`-race`) |
| `make test-phase3` | Phase 3: 4-peer 50 MiB BLAKE3 DAG swarm, QUIC pipeline bus, STH equivocation detection |
| `make test-phase4` | Phase 4: MoE safetensors sharding, Host-RAM ZeRO-Offload, SparseLoCo 2-bit+EF, 3-worker 5x DyLU |
| `make test-phase5` | Phase 5: 4-stage Tier 2 Subspace & Shared-PRF ($\ge 90\%$ reduction), neighbor FaultReports, Tier 3 spillover |
| `make test-phase6` | Phase 6: Multi-Krum 2/6 Byzantine clip, stealth replay bisection, ULP drift zero-FP, TOPLOC, VRF eviction |
| `make test-phase7` | Phase 7: Thermal/VRAM/RAM watchdog, rootless container config, Linux namespace security smoke |
| `make test-chaos` | Phase 8: 5-round end-to-end chaos suite across Go Raft + Rust Iroh QUIC + Python PyTorch (Scenarios A–F) |
| `make test-all` | Runs Phases 0–6 and Phase 8 end-to-end |

### Security Regression Suites

Dedicated regression suites verify all hardened security invariants across all three languages:

```bash
# Go control-plane security & Raft mTLS tests (with race detector)
(cd control-plane && mise exec -- go test -race -v ./internal/server/...)

# Rust data-plane security tests (path confinement, 0600 UDS, forged STH halt, unauthorized abort)
(cd data-plane && mise exec -- cargo test --offline -p mesh-daemon --test security_regression)

# Python compute & verification security tests (NaN bypasses, ULP math, OOM chunks, TOPLOC, tc/netem validation)
uv run --offline --project worker pytest -v worker/tests/test_security_regressions.py
```

---

## Latest Chaos Benchmark Results (Phase 8)

Recorded in [`sim/reports/chaos_benchmark_report.json`](sim/reports/chaos_benchmark_report.json) across 5 consecutive DyLU rounds with a live 3-node Go Raft cluster, 4-peer Rust Iroh QUIC mesh, and heterogeneous PyTorch MoE workers:

| Metric / Scenario | Result |
| :--- | :--- |
| **Scenario A — Heterogeneous DyLU (5 rounds)** | **PASS** — monotonic validation loss decrease `3.8825 → 2.8397 → 1.5905 → 0.9481 → 0.4855 → 0.2367` (`3600.37` effective tokens/sec) |
| **Scenario B — Zombie Lease (`SIGSTOP`/`SIGCONT`)** | **PASS** — stale token `1` rejected (`REJECT_STALE`), token `2` committed cleanly |
| **Scenario C — Mid-Round Tier 2 Crash & Griefing** | **PASS** — `0.277s` fail-fast recovery, `-0.25` penalty applied to Stage 2, 3 surviving stages completed `6` Tier 3 spillover tasks each |
| **Scenario D — Regional ASN Sybil** | **PASS** — 4 Tier 2 peers sharing ASN `64999` formed `0` Tier 2 pipelines (clean Tier 3 fallback) |
| **Scenario E — Byzantine Poisoning** | **PASS** — `2` loud attackers clipped by Multi-Krum; stealth poisoner bisected to exact step `27/50`, evicted at Transparency Log leaf `270`, and banned from next VRF roster |
| **Scenario F — Coordinator Split-View** | **PASS** — 4/4 Rust Iroh peers detected split-view STHs in `1` gossip cycle (`176.05 ms`), verified `EquivocationProof`, and halted |
| **Tier 2 Activation Compression** | `95.77%` reduction (`147,456 B` raw FP16 → `6,240 B` compressed) |

---

## Security Model

- **Authentication & Replay Protection:** Every control-plane RPC requires TLS 1.3 mTLS bound to the worker's Ed25519 public key, a per-RPC domain-separated Ed25519 signature over `(method, timestamp, nonce, request)`, and bounded TTL `(peer_id, nonce)` deduplication across unary and streaming interceptors. Inter-node Raft replication supports mutual TLS 1.3 (`tlsStreamLayer`).
- **Equivocation & Timestamp Anchoring:** STH verification fails closed on unpinned keys and checks empty-tree roots. Ordered-size third-party equivocation alerts are never trusted from unsigned consistency proofs — receivers independently verify consistency against the coordinator log before halting. RFC 3161 TSA verification requires a pinned TSA certificate or trusted X.509 CA pool with `ExtKeyUsageTimeStamping` and valid time bounds.
- **Byzantine & Sybil Hardening:** Lease commits strictly enforce `shard.TokenCount` (blocking DyLU token-weight inflation). Audit verdicts require a Raft-registered, single-use challenge assigned to an active auditor. `NaN`/`Inf` values are rejected across telemetry, optimizer clipping, SparseLoCo decompression, Multi-Krum, Replay Audit, TOPLOC, and Tier 2 compressors.
- **Host & Sandbox Isolation:** Sandboxed workers run rootless (`UID 10001`) on read-only filesystems with `--cap-drop=ALL`, `no-new-privileges`, cgroup limits, and `--internal` networks. `mesh-daemon` restricts its UDS socket to `0600` and canonicalizes all checkpoint paths strictly inside `checkpoint_dir`. `dag-swarm` enforces 64-character lowercase hex BLAKE3 keys and atomic writes; `pipeline-bus` enforces per-pipeline peer allowlists and 32-byte BLAKE3 checksums.
