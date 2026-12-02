# Master Engineering Plan: Pure PC Decentralized Parallel MoE Training Network (v1)

## 0. Agent Operating Rules & Hard Constraints

* **Execution Mode:** Build strictly phase by phase (Phase 0 through Phase 8). After each phase, run its automated verification suite and fix all failures before starting Phase $N + 1$.
* **No Silent Simplifications:** Do not replace P2P QUIC tensor transfers with HTTP through the coordinator, do not drop fencing tokens, do not skip Merkle consistency proofs, and do not remove Multi-Krum or replay auditing.
* **Strict Three-Plane Isolation:**
  1. **Control Plane (Go):** 3-node Raft cluster + RFC 6962 Merkle Transparency Log. Carries metadata only; zero model weights or gradients may ever touch this plane.
  2. **Data Plane (Rust):** Iroh QUIC mesh for BLAKE3 Merkle DAG checkpoint swarming, compressed Tier 2 pipeline streams, and Factored Gossip with Signed Tree Head (STH) piggybacking.
  3. **Compute & Verification Plane (Python / PyTorch inside Rootless OCI):** Fine-grained MoE training, host-RAM ZeRO-Offload, SparseLoCo compression, TOPLOC verification, and sparse-commitment replay auditing.
* **Local-First Hardware Target:** Every integration and chaos test must run cleanly in Docker Compose on a single Linux workstation (supporting both CPU-only CI mode and single consumer GPU mode with simulated Tier 1/2/3 compute, VRAM, and bandwidth budgets via cgroups and Linux `tc/netem`).

---

## 1. Repository Structure

~~~text
decentralized-moe/
├── PLAN.md
├── Makefile
├── proto/
│   ├── control.proto          # Heartbeats, admission, VRF roster, lease fencing, fault reports
│   ├── transparency.proto     # Merkle log entries, STH, inclusion & consistency proofs
│   ├── dataplane.proto        # SparseLoCo gossip envelopes, pipeline frames, audit challenges
│   └── buf.yaml / buf.gen.yaml
├── control-plane/             # Go (1.23+)
│   ├── cmd/coordinator/       # Raft node entrypoint
│   ├── internal/raftfsm/      # Deterministic Raft FSM & snapshotting
│   ├── internal/admission/    # EWMA bandwidth/jitter/RTT scoring, ASN & subnet diversity gates
│   ├── internal/scheduler/    # Commit-reveal drand VRF shuffling, regional Tier 2 bucketing
│   ├── internal/leases/       # Pull-based micro-shard broker with monotonic fencing tokens
│   ├── internal/reliability/  # Probation, +0.02 / -0.25 asymmetric scoring, neighbor fault verification
│   ├── internal/merklelog/    # RFC 6962 append-only transparency log + Ed25519 STH signing
│   └── internal/anchor/       # Hourly RFC 3161 TSA (plus local mock TSA for tests)
├── data-plane/                # Rust (2024 edition)
│   ├── Cargo.toml
│   ├── crates/mesh-daemon/    # Local gRPC/Unix-socket bridge exposed to Python worker
│   ├── crates/dag-swarm/      # Iroh BLAKE3 Merkle DAG weight chunk swarming
│   ├── crates/pipeline-bus/   # Direct QUIC streams for Subspace/PRF-masked Tier 2 activations
│   └── crates/gossip-sth/     # Factored Gossip for SparseLoCo deltas + STH consistency checker
├── worker/                    # Python (3.11+) + PyTorch
│   ├── src/agent/             # Worker daemon: telemetry, drand verification, round state machine
│   ├── src/model/             # Fine-grained MoE model, router, shard partitioner
│   ├── src/training/          # Time-boxed DyLU loop, staged commit buffer, ZeRO-Offload, SparseLoCo
│   ├── src/pipeline/          # Tier 2 4-stage pipeline, Subspace/shared-PRF compression, fail-fast spillover
│   ├── src/verification/      # Multi-Krum/Trimmed Mean, TOPLOC fingerprints, 2% replay + bisection auditor
│   └── Dockerfile.rootless    # Hardened rootless OCI worker image
└── sim/                       # End-to-end simulation & chaos harness
    ├── docker-compose.yml     # 3 Raft coordinators + mock drand/TSA + 12 simulated Tier 1/2/3 PCs
    ├── netem/apply_tc.sh      # Asymmetric upload limits, regional RTT, jitter, packet drop injection
    └── tests/                 # Automated adversarial & fault-injection pytest suite
~~~

---

## 2. Core Protocol & System Invariants (Reference Contract)

Enforce these exact numerical parameters as configurable defaults (with fast-clock overrides such as `round_duration_sec=20` in integration tests):

| Parameter / Subsystem | Production Default | Simulation Override | Hard Invariant |
| :--- | :--- | :--- | :--- |
| **Tier 1 Floor** | At least 24 GB VRAM, at least 150 Mbps up, under 40 ms RTT, under 10 ms jitter | Emulated profile + `tc/netem` | Global VRF expert groups; full shard in VRAM; acts as Tier 2 replay auditor |
| **Tier 2 Floor** | 8--16 GB VRAM + at least 32 GB RAM, at least 50 Mbps up, under 30 ms cluster RTT | Emulated profile + `tc/netem` | Min regional pool size + ASN diversity floor; 4 stages across 4 distinct ASNs & `/24` or `/48` subnets; step latency matched within 20% |
| **Tier 3 Floor** | 4--6 GB VRAM + at least 16 GB RAM, at least 15 Mbps up, under 100 ms RTT | Emulated profile + `tc/netem` | Mandatory probation pool for all new Ed25519 keys; stateless rollouts, spillover, TOPLOC checks |
| **Outer DyLU Round** | 300s compute + 25s bounded grace barrier | 20s compute + 5s grace barrier | Sync on wall-clock time; token-weighted outer merge $w_i = H_i / \sum_k H_k$; zero staleness |
| **Micro-Shard Lease** | 15--30s compute slice, 35s TTL | 2s compute slice, 3s TTL | Monotonic `fencing_token` per shard; worker stages gradients and commits only on coordinator ACK |
| **Reliability Score** | Starts at `0.0` in Tier 3 probation; `+0.02` clean round; `-0.25` mid-round abort | Same math | Requires $K$ consecutive clean rounds to graduate to Tier 2; neighbor-signed fault reports isolate true dropper |
| **Commit-Reveal VRF** | Freeze roster Merkle root at drand round $a$; shuffle with drand round $a + 2$ | Local deterministic mock drand | Any peer independently verifies its assignment from committed roster root + drand signature |
| **SparseLoCo Outer Sync** | Top-$k$ sparsification + 2-bit quantization + local error feedback | Same math | Inner steps run native FP8/BF16/FP16; outer master weights accumulate in standardized BF16/FP32 |
| **Byzantine Defense** | Multi-Krum / Trimmed Mean every barrier + 1% TOPLOC (Tier 3) + 2% replay audit (Tier 1/2) | Audit rate boosted to 20% in CI | Sparse state hash every 50 inner steps; single-step bisection; controlled mantissa tolerance for cross-GPU drift |
| **Equivocation Defense** | RFC 6962 Transparency Log + P2P STH gossip + hourly RFC 3161 anchor | 60s mock TSA anchor | Every gossip envelope carries latest STH; inconsistent STHs trigger signed fork alert across mesh |

---

## 3. Phased Build Plan

### Phase 0: Workspace, Contracts, and Cryptographic Primitives
**Goal:** Establish reproducible builds, Protobuf codegen for Go/Rust/Python, and Ed25519 identity tooling.

1. Initialize Go workspace (`control-plane`), Rust Cargo workspace (`data-plane`), and Python project (`worker` via `uv` or `poetry`).
2. Author `proto/control.proto`, `proto/transparency.proto`, and `proto/dataplane.proto` covering:
   * `PeerIdentity`, `TelemetryReport`, `TierAssignment`, `VRFCommitment`, `RosterLeaf`
   * `LeaseRequest`, `LeaseGrant`, `CommitRequest`, `CommitAck` (carrying `shard_id`, `fencing_token`, `coordinator_sig`)
   * `FaultReport` (signed by adjacent Tier 2 pipeline stages)
   * `SignedTreeHead`, `InclusionProof`, `ConsistencyProof`, `EquivocationProof`
   * `SparseLoCoEnvelope` (compressed delta, signed `(shard_id, fencing_token)` manifest, sparse step hashes, sender's latest `SignedTreeHead`)
   * `TOPLOCProof`, `ReplayAuditChallenge`, `ReplayAuditVerdict`
3. Configure `buf` in `Makefile` to generate Go, Rust (`tonic`/`prost`), and Python stubs cleanly.
4. Implement deterministic Ed25519 signing/verification helpers shared across all three languages with golden cross-language test vectors.

* **Phase 0 Acceptance Criteria:** `make proto && make test-crypto` passes; a signature generated in Python verifies in Go and Rust and vice versa.

---

### Phase 1: Control Plane Core -- 3-Node Raft + Merkle Transparency Log
**Goal:** Build the crash-fault-tolerant coordinator cluster and tamper-evident append-only log.

1. Implement the 3-node Raft cluster in `control-plane/internal/raftfsm` using `hashicorp/raft` with BoltDB/Pebble log storage and snapshotting.
2. Implement `control-plane/internal/merklelog`:
   * RFC 6962 binary Merkle tree supporting `Append(entry)`, `GetSTH()`, `GetInclusionProof(index, treeSize)`, and `GetConsistencyProof(oldSize, newSize)`.
   * Coordinator signs every new `SignedTreeHead` (`tree_size`, `root_hash`, `timestamp`, `raft_term`).
3. Implement `control-plane/internal/anchor`:
   * Periodic RFC 3161 TSA client + a local mock TSA server for offline testing.
4. Expose authenticated gRPC endpoints over mTLS where every worker RPC is verified against its Ed25519 public key.

* **Phase 1 Acceptance Criteria:**
  * Spinning up 3 Raft nodes elects a leader; killing the leader triggers failover in under 3 seconds with zero lost log entries.
  * Consistency proofs verify cleanly across 1,000 sequential appends; tampering with any historical leaf fails verification.

---

### Phase 2: Admission Gates, Reliability Scoring, Lease Fencing, and Commit-Reveal VRF
**Goal:** Complete all control-plane scheduling, anti-griefing, and anti-Sybil logic inside the deterministic Raft FSM.

1. **Admission & EWMA Telemetry (`internal/admission`):**
   * Track EWMA of sustained upload Mbps, 95th-percentile jitter, inter-peer RTT matrix, VRAM, system RAM, IP prefix (`/24` IPv4 or `/48` IPv6), and ASN (via pluggable GeoIP/ASN DB or test fixture map).
   * Enforce Tier 1/2/3 floors and automatic between-round demotion when links degrade.
2. **Reliability & Probation (`internal/reliability`):**
   * Place every new Ed25519 key into Tier 3 probation until it completes `probation_rounds` consecutive clean rounds.
   * Implement asymmetric scoring: `+0.02` per clean round, `-0.25` per verified mid-round abort; auto-demote to Tier 3 probation below threshold.
   * Verify neighbor-signed `FaultReport` pairs from both adjacent pipeline stages before penalizing a dropped stage (protecting innocent partners).
3. **Micro-Shard Lease Broker (`internal/leases`):**
   * Maintain a pull-based queue of content-addressed dataset micro-shards.
   * Increment a strictly monotonic `fencing_token` per shard on initial grant and every TTL expiration re-lease.
   * On `COMMIT(shard_id, fencing_token)`, reject with `REJECT_STALE` if `fencing_token` does not match the current highest issued token; otherwise return a coordinator-signed `CommitAck` and append the fence record to the Merkle log.
4. **Commit-Reveal VRF Scheduler (`internal/scheduler`):**
   * At $T - 30$ seconds, freeze eligible peers, compute deterministic sorted roster Merkle root, commit to Transparency Log tagged with `drand_round = current + 2`.
   * On receiving verified `drand` quicknet beacon output for $a + 2$, deterministically assign:
     * Tier 1 global MoE expert groups.
     * Tier 2 regional pipelines ONLY if regional pool meets `min_regional_pool_size` and `min_regional_asns`, selecting 4 stages across 4 distinct ASNs and distinct subnets whose benchmarked step latencies fall within 20% of each other. Fallback ineligible regional Tier 2 PCs cleanly into global Tier 1 (if VRAM allows) or Tier 3.
     * Tier 3 global stateless rollout/audit pool.
   * Export pure-function verifier library so workers can independently re-derive and validate assignments.

* **Phase 2 Acceptance Criteria:**
  * Unit tests prove zombie lease rejection (`token=1` rejected after `token=2` issued).
  * Sybil simulation: 50 peers from 1 ASN fail Tier 2 pipeline activation and fall back cleanly.
  * Whitewashing simulation: fresh keys are locked in Tier 3 probation; 2 neighbor-signed aborts bounce a Tier 2 peer back to probation.
  * Independent verifier confirms coordinator cannot alter assignments after committing roster at round $a$.

---

### Phase 3: Pure P2P Data Plane Daemon (Rust + Iroh QUIC)
**Goal:** Build the high-throughput peer-to-peer transport daemon with zero coordinator tensor traffic and built-in STH equivocation detection.

1. **`crates/dag-swarm`:** Integrate **Iroh** (`iroh-blobs` / QUIC) for content-addressed BLAKE3 Merkle DAG checkpoint chunking and multi-peer parallel swarming, with automatic UDP hole punching and relay fallback.
2. **`crates/pipeline-bus`:** Implement low-latency bidirectional QUIC streams for Tier 2 inter-stage forward activations and backward gradients with stream cancellation on fail-fast abort.
3. **`crates/gossip-sth`:**
   * Implement pairwise **Factored Gossip** over QUIC for exchanging `SparseLoCoEnvelope` payloads inside each expert group.
   * Piggyback the sender's latest coordinator `SignedTreeHead` on every gossip message.
   * Implement local RFC 6962 consistency verification: if a peer observes two conflicting STHs (same or ordered sizes failing consistency proof), automatically construct and broadcast a signed `EquivocationProof` alert that halts training across honest nodes.
4. **`crates/mesh-daemon`:** Expose a clean local Unix-domain socket / gRPC API (`PutCheckpoint`, `SwarmCheckpoint`, `SendPipelineTensor`, `RecvPipelineTensor`, `GossipDelta`, `OnEquivocationAlert`) for the Python worker.

* **Phase 3 Acceptance Criteria:**
  * 4 local mesh daemons swarm a 50 MB checkpoint DAG peer-to-peer with BLAKE3 integrity verification and zero bytes sent to the coordinator.
  * Injecting a simulated split-view coordinator serving two conflicting STHs triggers an `EquivocationProof` alert across all 4 peers within 1 gossip cycle.

---

### Phase 4: MoE Model, Time-Boxed DyLU, Staged Commits, and SparseLoCo Engine
**Goal:** Implement the core ML training runtime in Python/PyTorch for Tier 1 and Tier 2 workers.

1. **Fine-Grained MoE Architecture (`worker/src/model`):**
   * Build a clean, configurable PyTorch Transformer with shared attention/router backbone + $E$ modular feed-forward experts (use a tiny config like 10M--50M params for CI/local testing, cleanly scalable to billion-parameter configs).
   * Implement shard serialization into deterministic safetensors chunks compatible with `dag-swarm`.
   * Support host-RAM **ZeRO-Offload** mode (Tier 2): pin FP32 master weights and AdamW momentum states in pinned CPU RAM while streaming active layers/gradients to GPU.
2. **Time-Boxed DyLU Loop + Staged Commit Buffer (`worker/src/training`):**
   * Enforce fixed wall-clock compute window (`round_duration_sec`) + bounded grace barrier (`grace_sec`).
   * Pull fenced micro-shards from the lease broker on demand.
   * Compute micro-batch gradients into a **staging buffer** without mutating AdamW states; only step local AdamW after receiving `CommitAck` for `(shard_id, fencing_token)`. On `REJECT_STALE`, discard the staging buffer immediately and pull a fresh lease.
   * Emit a **sparse step commitment** (SHA-256 hash of local parameter shard + RNG state + step index) every 50 inner steps.
3. **SparseLoCo Compression & Token-Weighted Outer Merge:**
   * At the barrier, compute pseudo-gradient:
     $$\Delta \theta_i = \theta^{(0)} - \theta_i^{(H_i)}$$
   * Apply Top-$k$ sparsification + 2-bit quantization while retaining unsent residuals in local error-feedback buffers.
   * Run inner forward/backward in native device precision (FP8/BF16/FP16), but strictly accumulate outer Nesterov momentum and master weights in standardized BF16/FP32.
   * Weight incoming peer deltas proportionally to coordinator-acked tokens processed:
     $$w_i = \frac{H_i}{\sum_k H_k}$$

* **Phase 4 Acceptance Criteria:**
  * A 3-worker simulation with 5x speed disparity (1 fast worker doing ~100 steps, 2 slow offloaded workers doing ~20 steps in the same 20s window) converges smoothly with zero stale rejections and verifiable token-weighted outer loss reduction.
  * Forcing a simulated worker stall past lease TTL triggers `REJECT_STALE`, cleanly discards the staged buffer, and excludes the unacked shard from the signed batch manifest.

---

### Phase 5: Tier 2 Compressed Pipelines, Fail-Fast Abort, and Tier 3 Spillover
**Goal:** Enable 8--16 GB VRAM PCs to train sharded layers over 50 Mbps residential upload links without deadlocking on crashes.

1. **Inter-Stage Activation/Gradient Compression (`worker/src/pipeline`):**
   * Implement pluggable pipeline compressors over `pipeline-bus`:
     * **Mode A (Subspace Projection):** Project inter-stage forward activations and backward gradients onto a deterministic low-dimensional subspace shared via round seed.
     * **Mode B (Two-Circuit Shared-PRF Masking):** Deterministic shared-PRF activation masking (zero mask-index transmission overhead) paired with unmasked Tier 1 anchor syncs.
   * Implement 1F1B micro-batch scheduling across the 4 latency-matched stages.
2. **Fail-Fast Abort & Neighbor-Signed Fault Reports:**
   * Monitor peer keepalives on `pipeline-bus` with tight timeout (e.g., 3 seconds).
   * If Stage $k$ disconnects mid-round, Stages $k - 1$ and $k + 1$ immediately send signed `FaultReport` RPCs naming Stage $k$ to the Raft coordinator and abort the local pipeline shard.
3. **Tier 3 Stateless Worker & Survivor Spillover:**
   * Implement the Tier 3 stateless task runner (synthetic data / RL rollout generation + TOPLOC proof emission).
   * Immediately upon Tier 2 pipeline abort, route the 3 surviving PCs into the Tier 3 task queue for the remainder of the current 5-minute window so zero wall-clock time is wasted.

* **Phase 5 Acceptance Criteria:**
  * A 4-stage Tier 2 pipeline trains across `tc/netem`-throttled 50 Mbps / 25 ms RTT links with compressed payload size reduced by at least 90% versus raw FP16 activations.
  * Killing Stage 2 mid-round causes Stages 1 and 3 to submit signed fault reports within 5 seconds, drops only Stage 2's reliability score by `0.25`, and transitions Stages 1, 3, and 4 into Tier 3 spillover tasks until the next round boundary.

---

### Phase 6: Layered Verification Plane (Multi-Krum, TOPLOC, and 2% Replay Audits)
**Goal:** Harden all three tiers against Byzantine poisoning, lazy farming, and cross-GPU floating-point drift.

1. **Outer Byzantine Clipping (`worker/src/verification/krum.py`):**
   * Before applying outer Nesterov momentum, verify every incoming `SparseLoCoEnvelope`'s Ed25519 signature and coordinator-acked `(shard_id, fencing_token)` manifest.
   * Run coordinate-wise **Trimmed Mean** and **Multi-Krum** filtering across peer deltas so acute high-magnitude poisoning is mathematically clipped before touching shared weights.
2. **Tier 3 TOPLOC Spot-Checking (`worker/src/verification/toploc.py`):**
   * Generate compact polynomial activation fingerprints (TOPLOC-style) per token chunk during Tier 3 rollouts.
   * Implement ~1% random verifier re-execution checking fingerprints within configurable floating-point epsilon tolerance across hardware backends.
3. **Tier 1/2 2% Replay Audits + Single-Step Bisection (`worker/src/verification/replay.py`):**
   * At each outer round close, use the round's drand randomness to select 2% of submitted Tier 1 and Tier 2 deltas for asynchronous replay audit.
   * Route audits to same-architecture GPU peers when available, or to Tier 1 auditors for Tier 2 stage logs.
   * Implement **sparse-commitment bisection**: inspect the worker's 50-step commitment hashes, replay a randomly chosen 50-step segment (or bisect to the first divergent step), and evaluate within controlled lower-mantissa / IEEE-754 error bounds so honest cross-GPU rounding never triggers false bans.
   * Submit signed `ReplayAuditVerdict` to the Raft coordinator, which logs proven cheats to the Transparency Log and permanently evicts the keypair.

* **Phase 6 Acceptance Criteria:**
  * Injecting 2 malicious peers submitting inverted/random gradients into a 6-peer expert group is clipped by Multi-Krum with negligible loss degradation.
  * A stealthy low-magnitude poisoning peer is caught by the replay auditor, bisected to the tampered step, logged to the Transparency Log, and banned from the next round's VRF roster.
  * Injecting small simulated cross-GPU ULP rounding noise into an honest worker produces zero false positives.

---

### Phase 7: Hardened Rootless Container Sandbox
**Goal:** Isolate untrusted compute workloads from volunteer host operating systems.

1. Build `worker/Dockerfile.rootless` running as a non-root UID with:
   * Read-only root filesystem (`--read-only`), ephemeral bounded `/tmp` scratch volume, dropped Linux capabilities (`--cap-drop=ALL`), and `no-new-privileges`.
   * Strict cgroup memory, CPU, and GPU VRAM quotas enforced via Podman/Docker Compose runtime profiles.
   * Network namespace allowing only outbound QUIC/gRPC to the mesh daemon and coordinator -- blocking host LAN scanning and arbitrary sockets.
2. Add a local thermal/VRAM watchdog inside the worker entrypoint that gracefully checkpoints and exits before triggering host OOM kills or thermal shutdowns.

* **Phase 7 Acceptance Criteria:** Security smoke test inside the running worker container confirms writes to rootfs fail, privilege escalation fails, memory allocation past cgroup ceiling is contained cleanly, and unauthorized outbound sockets are blocked.

---

### Phase 8: Full End-to-End Chaos & `tc/netem` Simulation Harness
**Goal:** Prove the complete three-plane system works under realistic home-broadband physics and adversarial attacks.

1. Build `sim/docker-compose.yml` launching:
   * 3 Raft coordinator nodes + mock `drand` beacon + mock RFC 3161 TSA.
   * 3 simulated Tier 1 PCs (150 Mbps up, 20 ms RTT, 5 ms jitter).
   * 5 simulated Tier 2 PCs across 5 distinct mock ASNs (50 Mbps up, 20 ms regional RTT, 8 ms jitter, RAM-offload enabled).
   * 4 simulated Tier 3 PCs (15 Mbps up, 70 ms RTT).
2. Implement `sim/netem/apply_tc.sh` to enforce asymmetric bandwidth, latency, and jitter per container.
3. Implement `sim/tests/test_e2e_chaos.py` running 5 full consecutive DyLU rounds while injecting all six faults automatically:
   * **Scenario A (Heterogeneous DyLU):** Fast vs. slow workers sync on wall-clock time and decrease validation loss monotonically.
   * **Scenario B (Zombie Lease):** Freeze one worker container (`SIGSTOP`) past lease TTL, resume (`SIGCONT`), assert stale commit rejected and zero duplicate tokens enter manifests.
   * **Scenario C (Mid-Round Tier 2 Crash & Griefing):** Kill Stage 2 mid-round, assert neighbor fault reports, `-0.25` penalty, instant Tier 3 survivor spillover, and probation demotion after repeat drop.
   * **Scenario D (Regional ASN Sybil):** Attempt to join 4 Tier 2 nodes sharing 1 ASN, assert rejection from Tier 2 pipeline placement.
   * **Scenario E (Byzantine Poisoning):** Inject both loud and stealth poisoned deltas; assert Multi-Krum resilience and replay-audit eviction in Transparency Log.
   * **Scenario F (Coordinator Split-View):** Force a rogue coordinator node to emit a forked STH to 2 peers; assert P2P STH gossip detects equivocation and halts honest peers with a valid `EquivocationProof`.

* **Phase 8 Acceptance Criteria:** `make test-chaos` passes all 6 scenarios deterministically in a single run, emitting a structured JSON benchmark report (effective tokens/sec, bandwidth per tier, fail-fast recovery time, and audit latency).

---
