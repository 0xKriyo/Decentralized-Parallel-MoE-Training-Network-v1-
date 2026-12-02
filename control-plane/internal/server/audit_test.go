package server_test

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/merklelog"
	"github.com/dmoe/control-plane/internal/raftfsm"
	"github.com/dmoe/control-plane/internal/reliability"
	"github.com/dmoe/control-plane/internal/scheduler"
	"github.com/dmoe/control-plane/internal/server"
)

func TestAuditService_ReplayVerdictLogsEvictionAndBansFromNextRoundVRF(t *testing.T) {
	coordKey, _ := crypto.GenerateKeyPair()
	auditorKey, _ := crypto.GenerateKeyPair()
	cheaterKey, _ := crypto.GenerateKeyPair()
	honestKey, _ := crypto.GenerateKeyPair()

	beacon, err := scheduler.NewMockDrandBeacon([]byte("phase6-audit-beacon-seed-32bytes"))
	if err != nil {
		t.Fatalf("NewMockDrandBeacon: %v", err)
	}
	relCfg := reliability.DefaultConfig()
	relCfg.ProbationRounds = 1

	node, err := raftfsm.NewNode(raftfsm.NodeConfig{
		NodeID:            "coord-1",
		ClusterID:         "dmoe-audit-test",
		BindAddr:          "127.0.0.1:0",
		DataDir:           filepath.Join(t.TempDir(), "coord-1"),
		CoordinatorKey:    coordKey,
		ReliabilityConfig: &relCfg,
		BeaconVerifier:    beacon.Verifier(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer node.Shutdown()

	if err := node.Bootstrap([]raftfsm.PeerConfig{{ID: node.ID(), Address: node.LocalAddr()}}); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if _, err := node.WaitForLeader(3 * time.Second); err != nil {
		t.Fatalf("WaitForLeader: %v", err)
	}

	// Admit cheater and honest peer into Tier 1.
	for i, kp := range []*crypto.KeyPair{cheaterKey, honestKey, auditorKey} {
		if _, err := node.SubmitTelemetry(&controlv1.TelemetryReport{
			Identity: &controlv1.PeerIdentity{
				PeerId:        kp.PeerID(),
				Ed25519PubKey: kp.PublicKey(),
				Region:        "us-east",
				Asn:           uint32(65000 + i),
				IpPrefix:      "203.0.113.1",
			},
			VramMb:              24576,
			SystemRamMb:         65536,
			SustainedUploadMbps: 200.0,
			RttToCoordinatorMs:  15.0,
			JitterP95Ms:         3.0,
		}, 2*time.Second); err != nil {
			t.Fatalf("SubmitTelemetry: %v", err)
		}
	}
	if _, err := node.RecordCleanRound(1, []string{cheaterKey.PeerID(), honestKey.PeerID(), auditorKey.PeerID()}, 2*time.Second); err != nil {
		t.Fatalf("RecordCleanRound: %v", err)
	}

	// Start mTLS + Ed25519 gRPC server.
	pki, _ := server.NewDevClusterPKI("dmoe-audit")
	srvTLS, _ := pki.IssueServerTLSConfig([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	srv, err := server.NewCoordinatorServer(node, srvTLS)
	if err != nil {
		t.Fatalf("NewCoordinatorServer: %v", err)
	}
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	auditorTLS, _ := pki.IssueWorkerClientTLSConfig(auditorKey, "localhost")
	conn, err := grpc.NewClient(
		addr,
		grpc.WithTransportCredentials(credentials.NewTLS(auditorTLS)),
		grpc.WithUnaryInterceptor(server.ClientAuthUnaryInterceptor(auditorKey)),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	auditClient := dataplanev1.NewAuditServiceClient(conn)
	transClient := transparencyv1.NewTransparencyServiceClient(conn)

	// Register the drand-assigned ReplayAuditChallenge in Raft BEFORE accepting verdict.
	if _, err := node.RegisterAuditChallenge(&dataplanev1.ReplayAuditChallenge{
		ChallengeId:   "audit-2-cheater",
		RoundId:       2,
		TargetPeerId:  cheaterKey.PeerID(),
		AuditorPeerId: auditorKey.PeerID(),
	}, 2*time.Second); err != nil {
		t.Fatalf("RegisterAuditChallenge: %v", err)
	}

	// Verify PollAuditChallenges returns the assigned challenge to auditorKey.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pollResp, err := auditClient.PollAuditChallenges(ctx, &dataplanev1.PollAuditChallengesRequest{
		AuditorPeerId: auditorKey.PeerID(),
	})
	if err != nil || len(pollResp.Challenges) != 1 || pollResp.Challenges[0].ChallengeId != "audit-2-cheater" {
		t.Fatalf("PollAuditChallenges unexpected: err=%v challenges=%+v", err, pollResp)
	}

	// Auditor submits signed ReplayAuditVerdict proving stealth cheat at step 27.
	verdict := &dataplanev1.ReplayAuditVerdict{
		ChallengeId:        "audit-2-cheater",
		RoundId:            2,
		TargetPeerId:       cheaterKey.PeerID(),
		AuditorPeerId:      auditorKey.PeerID(),
		AuditorPubKey:      auditorKey.PublicKey(),
		Outcome:            dataplanev1.AuditOutcome_AUDIT_OUTCOME_CHEAT_DETECTED,
		DivergentStepIndex: 27,
		ExpectedStepHash:   []byte("expected-hash-32-bytes-000000000"),
		ObservedStepHash:   []byte("poisoned-hash-32-bytes-111111111"),
		MaxUlpDelta:        42000.0,
		MaxAbsDelta:        0.0025,
		AuditorGpuArch:     "sm_89",
		VerifiedUnixMs:     time.Now().UnixMilli(),
	}
	verdict.AuditorSig = auditorKey.SignDomain(crypto.DomainAuditVerdict, server.CanonicalAuditVerdictPayload(verdict))

	resp, err := auditClient.SubmitReplayAuditVerdict(ctx, &dataplanev1.SubmitReplayAuditVerdictRequest{Verdict: verdict})
	if err != nil {
		t.Fatalf("SubmitReplayAuditVerdict: %v", err)
	}
	if !resp.Ack.Accepted || !resp.Ack.TargetEvicted {
		t.Fatalf("expected target evicted, got %+v", resp.Ack)
	}

	// Verify eviction entry is logged & cryptographically included in RFC 6962 Transparency Log!
	ipResp, err := transClient.GetInclusionProof(ctx, &transparencyv1.GetInclusionProofRequest{
		LeafIndex: resp.Ack.LogLeafIndex,
	})
	if err != nil {
		t.Fatalf("GetInclusionProof: %v", err)
	}
	if err := merklelog.VerifyInclusionProofProto(ipResp.Proof, coordKey.PublicKey()); err != nil {
		t.Fatalf("VerifyInclusionProofProto: %v", err)
	}

	// Commit next round's VRF roster -> evicted cheater MUST be permanently excluded!
	commRes, err := node.CommitRoster(3, 500, time.Now().UnixMilli(), "blake3:round3", 2*time.Second)
	if err != nil {
		t.Fatalf("CommitRoster round 3: %v", err)
	}
	out := beacon.Emit(commRes.VRFCommitment.RevealDrandRound)
	if _, err := node.RevealRound(3, out.Randomness, out.Signature, 2*time.Second); err != nil {
		t.Fatalf("RevealRound round 3: %v", err)
	}

	_, roster, err := node.FSM().GetRoundRoster(3)
	if err != nil {
		t.Fatalf("GetRoundRoster: %v", err)
	}
	for _, leaf := range roster {
		if leaf.Identity.PeerId == cheaterKey.PeerID() {
			t.Fatalf("evicted cheater %s appeared in next round's VRF roster!", cheaterKey.PeerID())
		}
	}
	if _, err := node.FSM().GetTierAssignment(3, cheaterKey.PeerID()); err == nil {
		t.Fatalf("evicted cheater must not receive a TierAssignment in round 3")
	}
	if _, err := node.FSM().GetTierAssignment(3, honestKey.PeerID()); err != nil {
		t.Fatalf("honest peer should still receive round 3 assignment: %v", err)
	}
}
