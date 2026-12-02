package raftfsm_test

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/leases"
	"github.com/dmoe/control-plane/internal/merklelog"
	"github.com/dmoe/control-plane/internal/raftfsm"
	"github.com/dmoe/control-plane/internal/reliability"
	"github.com/dmoe/control-plane/internal/scheduler"
)

func TestPhase2_EndToEndDeterministicRaftFSM(t *testing.T) {
	coordKey, _ := crypto.GenerateKeyPair()
	beacon, err := scheduler.NewMockDrandBeacon([]byte("phase2-raft-beacon-seed-32-bytes"))
	if err != nil {
		t.Fatalf("NewMockDrandBeacon: %v", err)
	}

	leaseCfg := leases.Config{LeaseTTL: 3 * time.Second}
	relCfg := reliability.DefaultConfig()
	relCfg.ProbationRounds = 3 // fast graduation in integration test
	schedCfg := scheduler.DefaultConfig()
	schedCfg.RoundDurationSec = 20
	schedCfg.GraceDurationSec = 5

	tmpDir := t.TempDir()
	nodeIDs := []string{"coord-1", "coord-2", "coord-3"}
	nodes := make([]*raftfsm.Node, 3)
	for i, id := range nodeIDs {
		n, err := raftfsm.NewNode(raftfsm.NodeConfig{
			NodeID:            id,
			ClusterID:         "dmoe-phase2-e2e",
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
			t.Fatalf("NewNode(%s): %v", id, err)
		}
		nodes[i] = n
	}
	defer func() {
		for _, n := range nodes {
			if n != nil {
				_ = n.Shutdown()
			}
		}
	}()

	peers := make([]raftfsm.PeerConfig, 3)
	for i, n := range nodes {
		peers[i] = raftfsm.PeerConfig{ID: n.ID(), Address: n.LocalAddr()}
	}
	if err := nodes[0].Bootstrap(peers); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	leader, err := findLeader(nodes, "", 3*time.Second)
	if err != nil {
		t.Fatalf("findLeader: %v", err)
	}

	// Register 4 Tier 2 peers across 4 distinct ASNs & /24 subnets.
	workerKeys := make([]*crypto.KeyPair, 4)
	workerIDs := make([]string, 4)
	for i := 0; i < 4; i++ {
		kp, _ := crypto.GenerateKeyPair()
		workerKeys[i] = kp
		workerIDs[i] = kp.PeerID()
		res, err := leader.SubmitTelemetry(&controlv1.TelemetryReport{
			Identity: &controlv1.PeerIdentity{
				PeerId:        kp.PeerID(),
				Ed25519PubKey: kp.PublicKey(),
				IrohNodeId:    fmt.Sprintf("iroh-w%d", i),
				GpuArch:       "sm_89",
				Region:        "us-east",
				Asn:           uint32(64800 + i),
				IpPrefix:      fmt.Sprintf("203.0.%d.10", 10+i),
			},
			VramMb:                 12288,
			SystemRamMb:            32768,
			SustainedUploadMbps:    75.0,
			RttToCoordinatorMs:     18.0,
			JitterP95Ms:            5.0,
			BenchmarkStepLatencyMs: 100.0 + float64(i*4),
		}, 2*time.Second)
		if err != nil {
			t.Fatalf("SubmitTelemetry %d: %v", i, err)
		}
		// Fresh keys must start in TIER_PROBATION!
		if res.TelemetryAck.CurrentTier != controlv1.Tier_TIER_PROBATION {
			t.Fatalf("fresh key %d should be in TIER_PROBATION, got %v", i, res.TelemetryAck.CurrentTier)
		}
	}

	// Graduate all 4 peers after 3 clean rounds.
	for r := uint64(1); r <= 3; r++ {
		if _, err := leader.RecordCleanRound(r, workerIDs, 2*time.Second); err != nil {
			t.Fatalf("RecordCleanRound %d: %v", r, err)
		}
	}

	// Commit roster at drand round 100 -> reveal at drand round 102.
	commRes, err := leader.CommitRoster(4, 100, time.Now().UnixMilli(), "blake3:round4", 2*time.Second)
	if err != nil {
		t.Fatalf("CommitRoster: %v", err)
	}
	beaconOut := beacon.Emit(commRes.VRFCommitment.RevealDrandRound)
	if _, err := leader.RevealRound(4, beaconOut.Randomness, beaconOut.Signature, 2*time.Second); err != nil {
		t.Fatalf("RevealRound: %v", err)
	}

	// Verify all 4 graduated peers were placed into 1 Tier 2 pipeline and pass independent verification!
	comm, roster, err := leader.FSM().GetRoundRoster(4)
	if err != nil {
		t.Fatalf("GetRoundRoster: %v", err)
	}
	stagePeers := make([]*controlv1.PipelineStagePeer, 4)
	var pipeID uint32
	for _, pid := range workerIDs {
		asgn, err := leader.FSM().GetTierAssignment(4, pid)
		if err != nil {
			t.Fatalf("GetTierAssignment(%s): %v", pid, err)
		}
		if asgn.AssignedTier != controlv1.Tier_TIER_2 {
			t.Fatalf("expected graduated peer %s in TIER_2, got %v", pid, asgn.AssignedTier)
		}
		if err := scheduler.VerifyAssignment(schedCfg, coordKey.PublicKey(), comm, roster, asgn, beacon.Verifier()); err != nil {
			t.Fatalf("independent VRF verification failed: %v", err)
		}
		pipeID = asgn.PipelineId
		stagePeers = asgn.PipelinePeers
	}

	// Enqueue 1 micro-shard, lease token=1 to worker 0, expire TTL, lease token=2 to worker 1, reject zombie token=1, commit token=2.
	if _, err := leader.EnqueueShards(4, leases.GenerateDeterministicShards(4, 0, 1, 2048), 2*time.Second); err != nil {
		t.Fatalf("EnqueueShards: %v", err)
	}
	t0 := int64(1796241000000)
	g1, err := leader.RequestLease(4, workerIDs[0], t0, 2*time.Second)
	if err != nil || g1.LeaseGrant.FencingToken != 1 {
		t.Fatalf("RequestLease token=1 failed: %v", err)
	}
	g2, err := leader.RequestLease(4, workerIDs[1], t0+4000, 2*time.Second)
	if err != nil || g2.LeaseGrant.FencingToken != 2 {
		t.Fatalf("RequestLease token=2 failed: %v", err)
	}
	zAck, err := leader.CommitLease(&controlv1.CommitRequest{
		RoundId: 4, PeerId: workerIDs[0], ShardId: g1.LeaseGrant.ShardId, FencingToken: 1, TokensProcessed: 2048,
	}, t0+4100, 2*time.Second)
	if err != nil || zAck.CommitAck.Status != controlv1.CommitStatus_COMMIT_STATUS_REJECT_STALE {
		t.Fatalf("expected zombie REJECT_STALE, got err=%v ack=%+v", err, zAck)
	}
	okAck, err := leader.CommitLease(&controlv1.CommitRequest{
		RoundId: 4, PeerId: workerIDs[1], ShardId: g2.LeaseGrant.ShardId, FencingToken: 2, TokensProcessed: 2048,
	}, t0+4200, 2*time.Second)
	if err != nil || okAck.CommitAck.Status != controlv1.CommitStatus_COMMIT_STATUS_ACCEPTED {
		t.Fatalf("expected token=2 ACCEPTED, got err=%v ack=%+v", err, okAck)
	}
	// Verify inclusion proof of the committed fence record in the Transparency Log!
	ip, err := leader.FSM().Log().GetInclusionProof(okAck.CommitAck.LogLeafIndex, 0)
	if err != nil {
		t.Fatalf("GetInclusionProof for fence commit: %v", err)
	}
	if err := merklelog.VerifyInclusionProofProto(ip, coordKey.PublicKey()); err != nil {
		t.Fatalf("VerifyInclusionProofProto for fence commit: %v", err)
	}

	// Neighbor-signed FaultReports from Stage 1 and Stage 3 accusing Stage 2 -> penalizes Stage 2 and logs to Merkle tree!
	keyByPeer := make(map[string]*crypto.KeyPair)
	for _, kp := range workerKeys {
		keyByPeer[kp.PeerID()] = kp
	}
	s1, s2, s3 := stagePeers[1], stagePeers[2], stagePeers[3]
	mkReport := func(repStage *controlv1.PipelineStagePeer) *controlv1.FaultReport {
		kp := keyByPeer[repStage.PeerId]
		fr := &controlv1.FaultReport{
			RoundId: 4, PipelineId: pipeID,
			ReporterPeerId: repStage.PeerId, ReporterStageIndex: repStage.StageIndex,
			AccusedPeerId: s2.PeerId, AccusedStageIndex: s2.StageIndex,
			FaultReason: "keepalive_timeout", DetectedUnixMs: t0 + 5000,
			ReporterPubKey: kp.PublicKey(),
		}
		fr.ReporterSig = kp.SignDomain(crypto.DomainFaultReport, reliability.CanonicalFaultReportPayload(fr))
		return fr
	}
	f1, err := leader.ReportFault(mkReport(s1), 2*time.Second)
	if err != nil || f1.FaultAck.PenaltyApplied || !f1.FaultAck.SpilloverToTier3 {
		t.Fatalf("unexpected 1st fault ack: err=%v ack=%+v", err, f1)
	}
	f2, err := leader.ReportFault(mkReport(s3), 2*time.Second)
	if err != nil || !f2.FaultAck.PenaltyApplied {
		t.Fatalf("expected 2nd fault ack to apply penalty: err=%v ack=%+v", err, f2)
	}

	// Snapshot & verify all followers converge to identical STH and reliability score!
	if err := leader.SnapshotNow(); err != nil {
		t.Fatalf("SnapshotNow: %v", err)
	}
	leaderSTH := leader.FSM().Log().GetSTH()
	for _, n := range nodes {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && n.FSM().Log().Size() < leaderSTH.TreeSize {
			time.Sleep(15 * time.Millisecond)
		}
		if !proto.Equal(leaderSTH, n.FSM().Log().GetSTH()) {
			t.Fatalf("node %s STH mismatch with leader", n.ID())
		}
		rec, ok := n.FSM().GetPeerReliability(s2.PeerId)
		if !ok || rec.Status != controlv1.PeerStatus_PEER_STATUS_PROBATION {
			t.Fatalf("node %s expected accused stage 2 in PROBATION, got %+v", n.ID(), rec)
		}
	}
}
