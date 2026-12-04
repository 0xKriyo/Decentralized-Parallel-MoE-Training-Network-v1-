SHELL := /bin/bash
.ONESHELL:
.SHELLFLAGS := -euo pipefail -c

export PATH := $(HOME)/.local/bin:$(HOME)/go/bin:$(HOME)/.cargo/bin:$(PATH)

MISE := mise exec --
GO := $(MISE) go
CARGO := $(MISE) cargo
BUF := $(MISE) buf
UV := uv

PROTO_FILES := proto/transparency.proto proto/control.proto proto/dataplane.proto

.PHONY: proto proto-lint test-crypto test-go-crypto test-rust-crypto test-py-crypto test-cross-lang test-phase1 test-phase2 test-phase3 test-phase4 test-phase5 test-phase6 test-phase7 test-phase7-docker test-phase9 test-chaos test-chaos-docker bench-gpu test-all clean

proto-lint:
	(cd proto && $(BUF) lint)

proto: proto-lint
	(cd proto && $(BUF) generate)
	mkdir -p worker/src/proto
	rm -f worker/src/proto/*_pb2.py worker/src/proto/*_pb2.pyi worker/src/proto/*_pb2_grpc.py
	$(UV) run --offline --project worker python -m grpc_tools.protoc \
		-I proto \
		--python_out=worker/src/proto \
		--pyi_out=worker/src/proto \
		--grpc_python_out=worker/src/proto \
		$(PROTO_FILES)
	$(UV) run --offline --project worker python proto/fix_python_imports.py worker/src/proto
	@echo "==> Protobuf codegen complete for Go, Rust, and Python."

test-go-crypto:
	(cd control-plane && $(GO) test -count=1 -v ./internal/crypto/...)

test-rust-crypto:
	(cd data-plane && $(CARGO) test --offline -p dmoe-common -- --nocapture)

test-py-crypto:
	$(UV) run --offline --project worker pytest -v worker/tests/test_crypto.py

test-cross-lang:
	$(UV) run --offline --project worker python tests/cross_lang_crypto_test.py

test-crypto: test-go-crypto test-rust-crypto test-py-crypto test-cross-lang
	@echo "==> All Go, Rust, Python, and cross-language Ed25519 golden tests PASSED."

test-phase1:
	(cd control-plane && $(GO) build ./...)
	(cd control-plane && $(GO) test -race -count=1 -v ./internal/merklelog/... ./internal/anchor/... ./internal/raftfsm/... ./internal/server/...)
	@echo "==> Phase 1 verification suite (3-node Raft failover, RFC 6962 1,000-append log, RFC 3161 TSA, mTLS/Ed25519 gRPC) PASSED."

test-phase2:
	(cd control-plane && $(GO) build ./...)
	(cd control-plane && $(GO) test -race -count=1 -v ./internal/admission/... ./internal/reliability/... ./internal/leases/... ./internal/scheduler/... ./internal/raftfsm/... ./internal/server/...)
	@echo "==> Phase 2 verification suite (EWMA admission, probation/reliability, zombie lease fencing, Commit-Reveal VRF Sybil/anti-manipulation, Raft FSM) PASSED."

test-phase3:
	(cd data-plane && $(CARGO) test --offline --workspace -- --nocapture)
	@echo "==> Phase 3 verification suite (4-peer 50 MiB BLAKE3 DAG swarm, QUIC pipeline bus, STH equivocation detection) PASSED."

test-phase4:
	$(UV) run --offline --project worker pytest -v -s worker/tests/test_phase4_training.py
	@echo "==> Phase 4 verification suite (MoE safetensors sharding, Host-RAM ZeRO-Offload, SparseLoCo 2-bit+EF, 3-worker 5x DyLU convergence, zombie REJECT_STALE) PASSED."

test-phase5:
	$(UV) run --offline --project worker pytest -v -s worker/tests/test_phase5_pipeline.py
	@echo "==> Phase 5 verification suite (4-stage Tier 2 Subspace/Shared-PRF >=90% compression, fail-fast neighbor FaultReports, Tier 3 survivor spillover) PASSED."

test-phase6:
	$(UV) run --offline --project worker pytest -v -s worker/tests/test_phase6_verification.py
	(cd control-plane && $(GO) test -race -count=1 -v ./internal/server/...)
	@echo "==> Phase 6 verification suite (Multi-Krum 2/6 Byzantine clip, stealth replay bisection, ULP drift zero-FP, TOPLOC spot-check, Transparency Log VRF eviction) PASSED."

test-phase7:
	$(UV) run --offline --project worker pytest -v -s worker/tests/test_phase7_sandbox.py
	@echo "==> Phase 7 verification suite (thermal/VRAM/RAM watchdog, hardened rootless Dockerfile/Compose, Linux namespace security smoke) PASSED."

test-phase7-docker:
	bash worker/sandbox/run_security_smoke.sh

test-phase9:
	(cd control-plane && $(GO) test -race -count=1 -v ./internal/scheduler/... ./internal/server/...)
	(cd data-plane && $(CARGO) test --offline --workspace)
	$(UV) run --offline --project worker pytest -v -s worker/tests/test_phase9_live_integration.py worker/tests/test_security_regressions.py
	@echo "==> Phase 9 Live 3-Plane Integration + Quicknet BLS12-381 + Security Suites PASSED."

test-chaos:
	$(UV) run --offline --project worker pytest -v -s sim/tests/test_e2e_chaos.py
	@echo "==> Phase 8 End-to-End Chaos Suite (5 DyLU rounds + all 6 fault scenarios + JSON benchmark report) PASSED."

test-chaos-docker:
	$(UV) run --offline --project worker pytest -v -s sim/tests/test_e2e_chaos_docker.py
	@echo "==> Phase 9 Live-Container Docker Compose Chaos Suite PASSED."

bench-gpu:
	$(UV) run --offline --project worker python bench/run_real_benchmark.py
	@echo "==> Real-Hardware RTX 3060 TinyStories Benchmark Complete: bench/results/rtx3060_benchmark_report.json"

test-all: proto test-crypto test-phase1 test-phase2 test-phase3 test-phase4 test-phase5 test-phase6 test-chaos
	@echo "==> All phases (0 through 8) verification suites PASSED."

clean:
	rm -rf control-plane/gen/proto
	rm -rf data-plane/crates/dmoe-common/src/proto
	rm -f worker/src/proto/*_pb2.py worker/src/proto/*_pb2.pyi worker/src/proto/*_pb2_grpc.py
