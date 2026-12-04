package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	"github.com/dmoe/control-plane/internal/leases"
	"github.com/dmoe/control-plane/internal/raftfsm"
	"github.com/dmoe/control-plane/internal/scheduler"
)

func startSimAdminHTTP(addr string, node *raftfsm.Node, mockBeacon *scheduler.MockDrandBeacon) *http.Server {
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		leaderAddr, _ := node.LeaderAddr()
		sth := node.FSM().Log().GetSTH()
		mockPubHex := ""
		if mockBeacon != nil {
			mockPubHex = hex.EncodeToString(mockBeacon.PublicKey())
		}
		writeJSON(w, 200, map[string]any{
			"id":                    node.ID(),
			"is_leader":             node.IsLeader(),
			"leader_addr":           leaderAddr,
			"active_round_id":       node.FSM().ActiveRoundID(),
			"tree_size":             sth.TreeSize,
			"peers_count":           len(node.FSM().GetAllPeers()),
			"mock_drand_pubkey_hex": mockPubHex,
		})
	})

	mux.HandleFunc("/peers", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{
			"peers": node.FSM().GetAllPeers(),
		})
	})

	mux.HandleFunc("/peer_reliability", func(w http.ResponseWriter, r *http.Request) {
		pid := r.URL.Query().Get("peer_id")
		rec, ok := node.FSM().GetPeerReliability(pid)
		if !ok {
			writeJSON(w, 404, map[string]any{"error": "peer not found"})
			return
		}
		writeJSON(w, 200, map[string]any{
			"peer_id":                  rec.PeerID,
			"status":                   int(rec.Status),
			"score":                    rec.Score,
			"consecutive_clean_rounds": rec.ConsecutiveCleanRounds,
			"total_clean_rounds":       rec.TotalCleanRounds,
			"verified_aborts":          rec.VerifiedAborts,
		})
	})

	mux.HandleFunc("/round_leases", func(w http.ResponseWriter, r *http.Request) {
		rid, err := strconv.ParseUint(r.URL.Query().Get("round_id"), 10, 64)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": "invalid round_id"})
			return
		}
		shards := node.FSM().GetRoundShards(rid)
		writeJSON(w, 200, map[string]any{
			"round_id": rid,
			"shards":   shards,
		})
	})

	mux.HandleFunc("/round_state", func(w http.ResponseWriter, r *http.Request) {
		rid, err := strconv.ParseUint(r.URL.Query().Get("round_id"), 10, 64)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": "invalid round_id"})
			return
		}
		faults := node.FSM().GetRoundFaults(rid)
		asgns, err := node.FSM().GetRoundAssignments(rid)
		if err != nil {
			writeJSON(w, 200, map[string]any{
				"round_id":    rid,
				"revealed":    false,
				"assignments": map[string]any{},
				"faults":      faults,
			})
			return
		}
		summary := make(map[string]any, len(asgns))
		for pid, a := range asgns {
			pipePeers := make([]map[string]any, 0, len(a.PipelinePeers))
			for _, pp := range a.PipelinePeers {
				pipePeers = append(pipePeers, map[string]any{
					"peer_id":      pp.PeerId,
					"stage_index":  pp.StageIndex,
					"iroh_node_id": pp.IrohNodeId,
				})
			}
			summary[pid] = map[string]any{
				"tier":                 int(a.AssignedTier),
				"expert_group_id":      a.ExpertGroupId,
				"pipeline_id":          a.PipelineId,
				"pipeline_stage_index": a.PipelineStageIndex,
				"pipeline_peers":       pipePeers,
			}
		}
		writeJSON(w, 200, map[string]any{
			"round_id":    rid,
			"revealed":    true,
			"assignments": summary,
			"faults":      faults,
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
		if _, err := node.RecordCleanRound(body.RoundID, body.PeerIDs, 5*time.Second); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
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
		if _, err := node.EnqueueShards(body.RoundID, shards, 5*time.Second); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "enqueued": len(shards)})
	})

	mux.HandleFunc("/commit_and_reveal", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RoundID          uint64 `json:"round_id"`
			CommitDrandRound uint64 `json:"commit_drand_round"`
			CheckpointBlake3 string `json:"checkpoint_blake3"`
			DrandRandHex     string `json:"drand_randomness_hex"`
			DrandSigHex      string `json:"drand_signature_hex"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		commRes, err := node.CommitRoster(body.RoundID, body.CommitDrandRound, time.Now().UnixMilli(), body.CheckpointBlake3, 5*time.Second)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": fmt.Sprintf("commit_roster: %v", err)})
			return
		}
		var randBytes, sigBytes []byte
		if body.DrandRandHex != "" && body.DrandSigHex != "" {
			randBytes, err = hex.DecodeString(body.DrandRandHex)
			if err != nil {
				writeJSON(w, 400, map[string]any{"error": "invalid drand_randomness_hex"})
				return
			}
			sigBytes, err = hex.DecodeString(body.DrandSigHex)
			if err != nil {
				writeJSON(w, 400, map[string]any{"error": "invalid drand_signature_hex"})
				return
			}
		} else if mockBeacon != nil {
			b := mockBeacon.Emit(commRes.VRFCommitment.RevealDrandRound)
			randBytes = b.Randomness
			sigBytes = b.Signature
		} else {
			writeJSON(w, 400, map[string]any{"error": "no mock beacon configured and no drand randomness/signature provided"})
			return
		}
		if _, err := node.RevealRound(body.RoundID, randBytes, sigBytes, 5*time.Second); err != nil {
			writeJSON(w, 500, map[string]any{"error": fmt.Sprintf("reveal_round: %v", err)})
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok":          true,
			"round_id":    body.RoundID,
			"roster_size": commRes.VRFCommitment.RosterSize,
		})
	})

	mux.HandleFunc("/register_audit_challenge", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChallengeProtoB64 string `json:"challenge_proto_b64"`
			ChallengeID       string `json:"challenge_id"`
			RoundID           uint64 `json:"round_id"`
			TargetPeerID      string `json:"target_peer_id"`
			AuditorPeerID     string `json:"auditor_peer_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		var ch dataplanev1.ReplayAuditChallenge
		if body.ChallengeProtoB64 != "" {
			raw, err := base64.StdEncoding.DecodeString(body.ChallengeProtoB64)
			if err != nil {
				writeJSON(w, 400, map[string]any{"error": fmt.Sprintf("decode challenge_proto_b64: %v", err)})
				return
			}
			if err := proto.Unmarshal(raw, &ch); err != nil {
				writeJSON(w, 400, map[string]any{"error": fmt.Sprintf("unmarshal ReplayAuditChallenge: %v", err)})
				return
			}
		} else {
			ch = dataplanev1.ReplayAuditChallenge{
				ChallengeId:    body.ChallengeID,
				RoundId:        body.RoundID,
				TargetPeerId:   body.TargetPeerID,
				AuditorPeerId:  body.AuditorPeerID,
				IssuedUnixMs:   time.Now().UnixMilli(),
			}
		}
		if _, err := node.RegisterAuditChallenge(&ch, 5*time.Second); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "challenge_id": ch.ChallengeId})
	})

	mux.HandleFunc("/audit_challenge_status", func(w http.ResponseWriter, r *http.Request) {
		cid := r.URL.Query().Get("challenge_id")
		rec, ok := node.FSM().GetAuditChallengeStatus(cid)
		if !ok {
			writeJSON(w, 404, map[string]any{"error": "challenge not found"})
			return
		}
		writeJSON(w, 200, map[string]any{
			"challenge_id":    rec.ChallengeID,
			"round_id":        rec.RoundID,
			"target_peer_id":  rec.TargetPeerID,
			"auditor_peer_id": rec.AuditorPeerID,
			"consumed":        rec.Consumed,
		})
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		log.Printf("sim-admin HTTP listening on %s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("sim-admin HTTP stopped: %v", err)
		}
	}()
	return srv
}
