// Command sim-control boots a real 3-node HashiCorp Raft + BoltDB + RFC 6962 Transparency Log
// + Mock drand + Mock RFC 3161 TSA cluster for Phase 8 end-to-end chaos testing.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	"github.com/dmoe/control-plane/internal/anchor"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/leases"
	"github.com/dmoe/control-plane/internal/merklelog"
	"github.com/dmoe/control-plane/internal/raftfsm"
	"github.com/dmoe/control-plane/internal/reliability"
	"github.com/dmoe/control-plane/internal/scheduler"
	"github.com/dmoe/control-plane/internal/server"
)

func main() {
	leaseTTL := flag.Duration("lease-ttl", 3*time.Second, "micro-shard lease TTL")
	probationRounds := flag.Uint("probation-rounds", 2, "clean rounds to graduate from probation")
	flag.Parse()

	tmpDir, err := os.MkdirTemp("", "dmoe-sim-raft-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpDir)

	coordKey, err := crypto.GenerateKeyPair()
	if err != nil {
		panic(err)
	}
	beacon, err := scheduler.NewMockDrandBeacon([]byte("phase8-chaos-drand-seed-32-bytes"))
	if err != nil {
		panic(err)
	}
	mockTSA, err := anchor.StartMockTSA("127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer mockTSA.Close()
	tsaClient := anchor.NewClient(mockTSA.URL(), mockTSA.Certificate())

	relCfg := reliability.DefaultConfig()
	relCfg.ProbationRounds = uint32(*probationRounds)
	leaseCfg := leases.Config{LeaseTTL: *leaseTTL}
	schedCfg := scheduler.DefaultConfig()
	schedCfg.RoundDurationSec = 20
	schedCfg.GraceDurationSec = 5

	nodeIDs := []string{"coord-1", "coord-2", "coord-3"}
	nodes := make([]*raftfsm.Node, 3)
	for i, id := range nodeIDs {
		n, err := raftfsm.NewNode(raftfsm.NodeConfig{
			NodeID:            id,
			ClusterID:         "dmoe-phase8-chaos",
			BindAddr:          "127.0.0.1:0",
			DataDir:           filepath.Join(tmpDir, id),
			CoordinatorKey:    coordKey,
			ReliabilityConfig: &relCfg,
			LeaseConfig:       &leaseCfg,
			SchedulerConfig:   &schedCfg,
			BeaconVerifier:    beacon.Verifier(),
			HeartbeatTimeout:  200 * time.Millisecond,
			ElectionTimeout:   200 * time.Millisecond,
			LeaderLease:       150 * time.Millisecond,
		})
		if err != nil {
			panic(err)
		}
		nodes[i] = n
	}
	defer func() {
		for _, n := range nodes {
			_ = n.Shutdown()
		}
	}()

	peers := make([]raftfsm.PeerConfig, 3)
	for i, n := range nodes {
		peers[i] = raftfsm.PeerConfig{ID: n.ID(), Address: n.LocalAddr()}
	}
	if err := nodes[0].Bootstrap(peers); err != nil {
		panic(err)
	}

	getLeader := func() *raftfsm.Node {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			for _, n := range nodes {
				if n.IsLeader() {
					return n
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		return nil
	}

	leader := getLeader()
	if leader == nil {
		panic("failed to elect initial 3-node Raft leader")
	}

	// Start a real mTLS 1.3 + Ed25519 gRPC CoordinatorServer on the elected Raft leader so live
	// Python `agent.entrypoint` daemons can talk directly to the 3-node Raft cluster over mTLS!
	pki, err := server.NewDevClusterPKI("dmoe-phase8-chaos")
	if err != nil {
		panic(err)
	}
	srvTLS, err := pki.IssueServerTLSConfig([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		panic(err)
	}
	grpcSrv, err := server.NewCoordinatorServer(leader, srvTLS)
	if err != nil {
		panic(err)
	}
	grpcAddr, err := grpcSrv.Start("127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer grpcSrv.Stop()

	mux := http.NewServeMux()

	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("/telemetry", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ProtoB64 string `json:"proto_b64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(body.ProtoB64)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		var rep controlv1.TelemetryReport
		if err := proto.Unmarshal(raw, &rep); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		res, err := getLeader().SubmitTelemetry(&rep, 3*time.Second)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		ackBytes, _ := proto.Marshal(res.TelemetryAck)
		writeJSON(w, 200, map[string]any{
			"ack_b64": base64.StdEncoding.EncodeToString(ackBytes),
			"tier":    int(res.TelemetryAck.CurrentTier),
			"status":  int(res.TelemetryAck.Status),
			"score":   res.TelemetryAck.ReliabilityScore,
		})
	})

	mux.HandleFunc("/clean_round", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RoundID uint64   `json:"round_id"`
			PeerIDs []string `json:"peer_ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if _, err := getLeader().RecordCleanRound(body.RoundID, body.PeerIDs, 3*time.Second); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/commit_and_reveal", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RoundID          uint64 `json:"round_id"`
			CommitDrandRound uint64 `json:"commit_drand_round"`
			CheckpointBlake3 string `json:"checkpoint_blake3"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		ldr := getLeader()
		commRes, err := ldr.CommitRoster(body.RoundID, body.CommitDrandRound, time.Now().UnixMilli(), body.CheckpointBlake3, 3*time.Second)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		out := beacon.Emit(commRes.VRFCommitment.RevealDrandRound)
		if _, err := ldr.RevealRound(body.RoundID, out.Randomness, out.Signature, 3*time.Second); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		comm, roster, err := ldr.FSM().GetRoundRoster(body.RoundID)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		assignments := make(map[string]map[string]any)
		tier2Pipelines := make(map[uint32]bool)
		for _, leaf := range roster {
			asgn, err := ldr.FSM().GetTierAssignment(body.RoundID, leaf.Identity.PeerId)
			if err != nil {
				continue
			}
			// Verify every assignment independently with the pure-function VRF verifier!
			if err := scheduler.VerifyAssignment(schedCfg, coordKey.PublicKey(), comm, roster, asgn, beacon.Verifier()); err != nil {
				writeJSON(w, 500, map[string]any{"error": fmt.Sprintf("VRF verify failed: %v", err)})
				return
			}
			if asgn.AssignedTier == controlv1.Tier_TIER_2 && asgn.PipelineId > 0 {
				tier2Pipelines[asgn.PipelineId] = true
			}
			assignments[leaf.Identity.PeerId] = map[string]any{
				"assigned_tier":        int(asgn.AssignedTier),
				"pipeline_id":          asgn.PipelineId,
				"pipeline_stage_index": asgn.PipelineStageIndex,
				"expert_group_id":      asgn.ExpertGroupId,
				"asn":                  leaf.Identity.Asn,
				"region":               leaf.Identity.Region,
			}
		}
		writeJSON(w, 200, map[string]any{
			"round_id":          body.RoundID,
			"roster_size":       len(roster),
			"tier2_pipelines":   len(tier2Pipelines),
			"drand_randomness":  hex.EncodeToString(out.Randomness),
			"assignments":       assignments,
			"log_tree_size":     ldr.FSM().Log().Size(),
		})
	})

	mux.HandleFunc("/enqueue_shards", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RoundID        uint64 `json:"round_id"`
			Count          int    `json:"count"`
			BaseOffset     uint64 `json:"base_offset"`
			TokensPerShard uint32 `json:"tokens_per_shard"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		shards := leases.GenerateDeterministicShards(body.RoundID, body.BaseOffset, body.Count, body.TokensPerShard)
		if _, err := getLeader().EnqueueShards(body.RoundID, shards, 3*time.Second); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"enqueued": len(shards)})
	})

	mux.HandleFunc("/request_lease", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RoundID uint64 `json:"round_id"`
			PeerID  string `json:"peer_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		res, err := getLeader().RequestLease(body.RoundID, body.PeerID, 0, 3*time.Second)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		gb, _ := proto.Marshal(res.LeaseGrant)
		writeJSON(w, 200, map[string]any{"grant_b64": base64.StdEncoding.EncodeToString(gb)})
	})

	mux.HandleFunc("/commit_lease", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ReqB64 string `json:"req_b64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(body.ReqB64)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		var req controlv1.CommitRequest
		if err := proto.Unmarshal(raw, &req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		res, err := getLeader().CommitLease(&req, 0, 3*time.Second)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		ab, _ := proto.Marshal(res.CommitAck)
		writeJSON(w, 200, map[string]any{"ack_b64": base64.StdEncoding.EncodeToString(ab)})
	})

	mux.HandleFunc("/report_fault", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ProtoB64 string `json:"proto_b64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(body.ProtoB64)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		var rep controlv1.FaultReport
		if err := proto.Unmarshal(raw, &rep); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		res, err := getLeader().ReportFault(&rep, 3*time.Second)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		ab, _ := proto.Marshal(res.FaultAck)
		writeJSON(w, 200, map[string]any{
			"ack_b64":            base64.StdEncoding.EncodeToString(ab),
			"penalty_applied":    res.FaultAck.PenaltyApplied,
			"spillover_to_tier3": res.FaultAck.SpilloverToTier3,
		})
	})

	mux.HandleFunc("/submit_audit_verdict", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			VerdictB64 string `json:"verdict_b64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(body.VerdictB64)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		var verdict dataplanev1.ReplayAuditVerdict
		if err := proto.Unmarshal(raw, &verdict); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		// Verify Python auditor's Ed25519 signature in Go using identical canonical payload!
		payload := server.CanonicalAuditVerdictPayload(&verdict)
		if !crypto.VerifyDomain(verdict.AuditorPubKey, crypto.DomainAuditVerdict, payload, verdict.AuditorSig) {
			writeJSON(w, 401, map[string]any{"error": "invalid auditor Ed25519 signature"})
			return
		}
		ldr := getLeader()
		if verdict.Outcome == dataplanev1.AuditOutcome_AUDIT_OUTCOME_CHEAT_DETECTED {
			reason := fmt.Sprintf("replay_audit_cheat:challenge=%s:step=%d", verdict.ChallengeId, verdict.DivergentStepIndex)
			res, err := ldr.EvictPeer(verdict.RoundId, verdict.TargetPeerId, reason, 3*time.Second)
			if err != nil {
				writeJSON(w, 500, map[string]any{"error": err.Error()})
				return
			}
			ip, err := ldr.FSM().Log().GetInclusionProof(res.Entry.LeafIndex, 0)
			if err != nil || merklelog.VerifyInclusionProofProto(ip, coordKey.PublicKey()) != nil {
				writeJSON(w, 500, map[string]any{"error": "inclusion proof verification failed"})
				return
			}
			writeJSON(w, 200, map[string]any{
				"accepted":                 true,
				"target_evicted":           true,
				"log_leaf_index":           res.Entry.LeafIndex,
				"inclusion_proof_verified": true,
				"tree_size":                res.STH.TreeSize,
			})
			return
		}
		writeJSON(w, 200, map[string]any{"accepted": true, "target_evicted": false})
	})

	mux.HandleFunc("/peer_reliability", func(w http.ResponseWriter, r *http.Request) {
		pid := r.URL.Query().Get("peer_id")
		rec, ok := getLeader().FSM().GetPeerReliability(pid)
		if !ok {
			writeJSON(w, 404, map[string]any{"error": "peer not found"})
			return
		}
		writeJSON(w, 200, map[string]any{
			"peer_id":                  rec.PeerID,
			"status":                   int(rec.Status),
			"score":                    rec.Score,
			"consecutive_clean_rounds": rec.ConsecutiveCleanRounds,
			"verified_aborts":          rec.VerifiedAborts,
		})
	})

	mux.HandleFunc("/issue_worker_cert", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SeedHex string `json:"seed_hex"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		seed, err := hex.DecodeString(body.SeedHex)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		kp, err := crypto.KeyPairFromSeed(seed)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		certPEM, keyPEM, caPEM, err := pki.IssueWorkerCertPEM(kp)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{
			"peer_id":  kp.PeerID(),
			"cert_pem": string(certPEM),
			"key_pem":  string(keyPEM),
			"ca_pem":   string(caPEM),
		})
	})

	mux.HandleFunc("/register_audit_challenge", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChallengeID   string `json:"challenge_id"`
			RoundID       uint64 `json:"round_id"`
			TargetPeerID  string `json:"target_peer_id"`
			AuditorPeerID string `json:"auditor_peer_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		_, err := getLeader().RegisterAuditChallenge(&dataplanev1.ReplayAuditChallenge{
			ChallengeId:   body.ChallengeID,
			RoundId:       body.RoundID,
			TargetPeerId:  body.TargetPeerID,
			AuditorPeerId: body.AuditorPeerID,
		}, 3*time.Second)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/anchor_now", func(w http.ResponseWriter, r *http.Request) {
		ldr := getLeader()
		sth := ldr.FSM().Log().GetSTH()
		rec, err := tsaClient.AnchorSTH(context.Background(), sth)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		res, err := ldr.RecordAnchor(rec, 3*time.Second)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{
			"anchored_tree_size": sth.TreeSize,
			"log_leaf_index":     res.Entry.LeafIndex,
			"tsa_url":            rec.TsaUrl,
		})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	httpSrv := &http.Server{Handler: mux}
	go func() {
		_ = httpSrv.Serve(ln)
	}()

	ready := map[string]any{
		"addr":              ln.Addr().String(),
		"grpc_mtls_addr":    grpcAddr,
		"coord_pub_key_hex": hex.EncodeToString(coordKey.PublicKey()),
		"coord_seed_hex":    hex.EncodeToString(coordKey.Seed()),
		"drand_pub_key_hex": hex.EncodeToString(beacon.PublicKey()),
		"leader_id":         leader.ID(),
		"raft_nodes":        3,
	}
	b, _ := json.Marshal(ready)
	fmt.Println(string(b))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
