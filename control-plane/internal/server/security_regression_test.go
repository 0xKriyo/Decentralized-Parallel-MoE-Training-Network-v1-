package server_test

import (
	"context"
	"encoding/hex"
	"math"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/admission"
	"github.com/dmoe/control-plane/internal/anchor"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/leases"
	"github.com/dmoe/control-plane/internal/merklelog"
	"github.com/dmoe/control-plane/internal/raftfsm"
	"github.com/dmoe/control-plane/internal/reliability"
	"github.com/dmoe/control-plane/internal/scheduler"
	"github.com/dmoe/control-plane/internal/server"
)

func TestSecurityRegressions_GoControlPlane(t *testing.T) {
	coordKey, _ := crypto.GenerateKeyPair()
	honestKey, _ := crypto.GenerateKeyPair()
	attackerKey, _ := crypto.GenerateKeyPair()
	auditorKey, _ := crypto.GenerateKeyPair()

	beacon, err := scheduler.NewMockDrandBeacon([]byte("security-regression-drand-32byte"))
	if err != nil {
		t.Fatalf("NewMockDrandBeacon: %v", err)
	}
	relCfg := reliability.DefaultConfig()
	relCfg.ProbationRounds = 1

	node, err := raftfsm.NewNode(raftfsm.NodeConfig{
		NodeID:            "coord-sec-1",
		ClusterID:         "dmoe-sec-test",
		BindAddr:          "127.0.0.1:0",
		DataDir:           filepath.Join(t.TempDir(), "coord-sec-1"),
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

	// Admit honestKey & auditorKey (attackerKey remains in probation).
	for i, kp := range []*crypto.KeyPair{honestKey, auditorKey, attackerKey} {
		if _, err := node.SubmitTelemetry(&controlv1.TelemetryReport{
			Identity: &controlv1.PeerIdentity{
				PeerId:        kp.PeerID(),
				Ed25519PubKey: kp.PublicKey(),
				Region:        "us-east",
				Asn:           uint32(65100 + i),
				IpPrefix:      "203.0.113.1",
			},
			VramMb:                 24576,
			SystemRamMb:            65536,
			SustainedUploadMbps:    200.0,
			RttToCoordinatorMs:     15.0,
			JitterP95Ms:            3.0,
			BenchmarkStepLatencyMs: 50.0,
		}, 2*time.Second); err != nil {
			t.Fatalf("SubmitTelemetry: %v", err)
		}
	}
	if _, err := node.RecordCleanRound(1, []string{honestKey.PeerID(), auditorKey.PeerID()}, 2*time.Second); err != nil {
		t.Fatalf("RecordCleanRound: %v", err)
	}

	pki, _ := server.NewDevClusterPKI("dmoe-sec")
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

	dialPeer := func(kp *crypto.KeyPair) *grpc.ClientConn {
		tlsCfg, _ := pki.IssueWorkerClientTLSConfig(kp, "localhost")
		conn, err := grpc.NewClient(
			addr,
			grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
			grpc.WithUnaryInterceptor(server.ClientAuthUnaryInterceptor(kp)),
		)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return conn
	}

	attackerConn := dialPeer(attackerKey)
	defer attackerConn.Close()
	auditorConn := dialPeer(auditorKey)
	defer auditorConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. CRITICAL: Unauthorized peer CANNOT evict honest peer via SubmitReplayAuditVerdict!
	fakeVerdict := &dataplanev1.ReplayAuditVerdict{
		ChallengeId:        "forged-challenge-999",
		RoundId:            2,
		TargetPeerId:       honestKey.PeerID(),
		AuditorPeerId:      attackerKey.PeerID(),
		AuditorPubKey:      attackerKey.PublicKey(),
		Outcome:            dataplanev1.AuditOutcome_AUDIT_OUTCOME_CHEAT_DETECTED,
		DivergentStepIndex: 5,
		VerifiedUnixMs:     time.Now().UnixMilli(),
	}
	fakeVerdict.AuditorSig = attackerKey.SignDomain(crypto.DomainAuditVerdict, server.CanonicalAuditVerdictPayload(fakeVerdict))
	_, err = dataplanev1.NewAuditServiceClient(attackerConn).SubmitReplayAuditVerdict(ctx, &dataplanev1.SubmitReplayAuditVerdictRequest{
		Verdict: fakeVerdict,
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for unauthorized auditor verdict, got %v", err)
	}
	if rec, _ := node.FSM().GetPeerReliability(honestKey.PeerID()); rec.Status == controlv1.PeerStatus_PEER_STATUS_EVICTED {
		t.Fatalf("honest peer was evicted by unauthorized attacker!")
	}

	// 2. CRITICAL: Forged ordered-size EquivocationProof on two HONEST STHs with corrupt consistency proof MUST be rejected!
	_, sth1, _ := func() (*transparencyv1.TransparencyLogEntry, *transparencyv1.SignedTreeHead, error) {
		r, err := node.AppendLog(transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT, 1, []byte("e1"), 2*time.Second)
		return r.Entry, r.STH, err
	}()
	_, sth2, _ := func() (*transparencyv1.TransparencyLogEntry, *transparencyv1.SignedTreeHead, error) {
		r, err := node.AppendLog(transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT, 1, []byte("e2"), 2*time.Second)
		return r.Entry, r.STH, err
	}()
	forgedEq := &transparencyv1.EquivocationProof{
		FirstSth:       sth1,
		SecondSth:      sth2,
		ReporterPubKey: attackerKey.PublicKey(),
		DetectedUnixMs: time.Now().UnixMilli(),
		Reason:         "forged_consistency_failure",
		FailedConsistencyProof: &transparencyv1.ConsistencyProof{
			FirstTreeSize:  sth1.TreeSize,
			SecondTreeSize: sth2.TreeSize,
			FirstSth:       sth1,
			SecondSth:      sth2,
			ProofHashes:    [][]byte{make([]byte, 32)}, // junk hashes!
		},
	}
	forgedEq.ReporterSig = attackerKey.SignDomain(crypto.DomainEquivocation, merklelog.CanonicalEquivocationPayload(forgedEq))
	_, err = transparencyv1.NewTransparencyServiceClient(attackerConn).ReportEquivocation(ctx, &transparencyv1.ReportEquivocationRequest{
		Proof: forgedEq,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for forged ordered-size EquivocationProof, got %v", err)
	}

	// Also reject EquivocationProof signed by a rogue/non-cluster coordinator key!
	rogueCoord, _ := crypto.GenerateKeyPair()
	rogueLog, _ := merklelog.New("rogue", rogueCoord)
	_, rSTH1, _ := rogueLog.Append(transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT, 1, 1, 1000, []byte("a"))
	rSTH2 := proto.Clone(rSTH1).(*transparencyv1.SignedTreeHead)
	rSTH2.RootHash = append([]byte(nil), rSTH1.RootHash...)
	rSTH2.RootHash[0] ^= 0xff
	p2, _ := crypto.CanonicalSTHPayload(rSTH2.ClusterId, rSTH2.TreeSize, rSTH2.RootHash, rSTH2.TimestampUnixMs, rSTH2.RaftTerm)
	rSTH2.CoordinatorSig = rogueCoord.SignDomain(crypto.DomainSTH, p2)
	rogueEq := &transparencyv1.EquivocationProof{
		FirstSth:       rSTH1,
		SecondSth:      rSTH2,
		ReporterPubKey: attackerKey.PublicKey(),
		DetectedUnixMs: time.Now().UnixMilli(),
		Reason:         "rogue_key_spam",
	}
	rogueEq.ReporterSig = attackerKey.SignDomain(crypto.DomainEquivocation, merklelog.CanonicalEquivocationPayload(rogueEq))
	_, err = transparencyv1.NewTransparencyServiceClient(attackerConn).ReportEquivocation(ctx, &transparencyv1.ReportEquivocationRequest{
		Proof: rogueEq,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for non-cluster coordinator key EquivocationProof, got %v", err)
	}

	// 3. CRITICAL: Token-weight inflation via CommitLease MUST be rejected!
	if _, err := node.EnqueueShards(2, leases.GenerateDeterministicShards(2, 0, 1, 256), 2*time.Second); err != nil {
		t.Fatalf("EnqueueShards: %v", err)
	}
	gRes, err := node.RequestLease(2, honestKey.PeerID(), time.Now().UnixMilli(), 2*time.Second)
	if err != nil || !gRes.LeaseGrant.Granted {
		t.Fatalf("RequestLease failed: %v", err)
	}
	inflatedAck, err := node.CommitLease(&controlv1.CommitRequest{
		RoundId:         2,
		PeerId:          honestKey.PeerID(),
		ShardId:         gRes.LeaseGrant.ShardId,
		FencingToken:    gRes.LeaseGrant.FencingToken,
		TokensProcessed: 999_999_999, // Attack!
	}, time.Now().UnixMilli(), 2*time.Second)
	if err != nil {
		t.Fatalf("CommitLease returned unexpected error: %v", err)
	}
	if inflatedAck.CommitAck.Status != controlv1.CommitStatus_COMMIT_STATUS_REJECT_INVALID {
		t.Fatalf("expected COMMIT_STATUS_REJECT_INVALID for inflated TokensProcessed, got %v", inflatedAck.CommitAck.Status)
	}

	// 4. HIGH: Replayed RPC nonce within skew window MUST be rejected!
	rawTLS, _ := pki.IssueWorkerClientTLSConfig(auditorKey, "localhost")
	rawConn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(rawTLS)))
	if err != nil {
		t.Fatalf("dial raw: %v", err)
	}
	defer rawConn.Close()
	req := &transparencyv1.GetSignedTreeHeadRequest{}
	reqBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	tsMs := time.Now().UnixMilli()
	fixedNonce := "0123456789abcdef0123456789abcdef"
	sig := auditorKey.SignDomain(
		server.DomainRPCAuth,
		server.CanonicalRPCAuthPayload("/dmoe.transparency.v1.TransparencyService/GetSignedTreeHead", tsMs, fixedNonce, reqBytes),
	)
	replayCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		server.MetaPeerID, auditorKey.PeerID(),
		server.MetaTimestampMs, strconv.FormatInt(tsMs, 10),
		server.MetaNonce, fixedNonce,
		server.MetaSignature, hex.EncodeToString(sig),
	))
	rawClient := transparencyv1.NewTransparencyServiceClient(rawConn)
	if _, err := rawClient.GetSignedTreeHead(replayCtx, req); err != nil {
		t.Fatalf("first call with fresh nonce should succeed: %v", err)
	}
	if _, err := rawClient.GetSignedTreeHead(replayCtx, req); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated on replayed RPC nonce, got %v", err)
	}

	// 5. HIGH: Telemetry NaN/Inf/negative metrics MUST be rejected and Raft snapshot MUST still succeed!
	if _, err := node.SubmitTelemetry(&controlv1.TelemetryReport{
		Identity:            &controlv1.PeerIdentity{PeerId: attackerKey.PeerID(), Ed25519PubKey: attackerKey.PublicKey()},
		SustainedUploadMbps: math.NaN(),
		RttToCoordinatorMs:  -5.0,
	}, 2*time.Second); err == nil {
		t.Fatalf("expected NaN/negative telemetry to be rejected")
	}
	if err := node.SnapshotNow(); err != nil {
		t.Fatalf("Raft SnapshotNow failed after rejecting NaN telemetry: %v", err)
	}

	// 6. HIGH: SubmitTOPLOCProof MUST verify Ed25519 signature!
	forgedTOPLOC := &dataplanev1.TOPLOCProof{
		RoundId:          2,
		WorkerPeerId:     auditorKey.PeerID(),
		WorkerPubKey:     auditorKey.PublicKey(),
		TaskId:           "task-1",
		TokenCount:       16,
		TopkIndices:      []uint32{0},
		PolyCoefficients: [][]byte{{0, 0, 0, 0}},
		WorkerSig:        make([]byte, 64),
	}
	if _, err := dataplanev1.NewAuditServiceClient(auditorConn).SubmitTOPLOCProof(ctx, &dataplanev1.SubmitTOPLOCProofRequest{
		Proof: forgedTOPLOC,
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for forged TOPLOCProof signature, got %v", err)
	}

	// 7. HIGH: anchor.VerifyToken MUST fail closed when trustedCert == nil!
	tsa, _ := anchor.StartMockTSA("127.0.0.1:0")
	defer tsa.Close()
	rec, err := anchor.NewClient(tsa.URL(), tsa.Certificate()).AnchorSTH(ctx, sth2)
	if err != nil {
		t.Fatalf("AnchorSTH: %v", err)
	}
	if _, err := anchor.VerifyToken(rec.Rfc3161Token, sth2, nil, nil); err == nil {
		t.Fatalf("VerifyToken accepted nil trustedCert!")
	}

	// 8. MEDIUM: VerifySTH rejects empty tree with non-empty root; VerifyAssignment fails closed on nil pubkey;
	// zero/NaN latency cannot enter Tier 2 pipelines; boundary stage single-neighbor report doesn't penalize!
	badEmptySTH := proto.Clone(sth1).(*transparencyv1.SignedTreeHead)
	badEmptySTH.TreeSize = 0
	p0, _ := crypto.CanonicalSTHPayload(badEmptySTH.ClusterId, 0, badEmptySTH.RootHash, badEmptySTH.TimestampUnixMs, badEmptySTH.RaftTerm)
	badEmptySTH.CoordinatorSig = coordKey.SignDomain(crypto.DomainSTH, p0)
	if err := merklelog.VerifySTH(badEmptySTH, coordKey.PublicKey()); err == nil {
		t.Fatalf("VerifySTH accepted tree_size=0 with non-empty root hash")
	}

	if err := scheduler.VerifyAssignment(scheduler.DefaultConfig(), nil, &controlv1.VRFCommitment{}, nil, &controlv1.TierAssignment{}, beacon.Verifier()); err == nil {
		t.Fatalf("VerifyAssignment accepted nil coordinatorPubKey")
	}

	// RequireASNLookup clears self-declared ASN when lookup misses.
	admCfg := admission.DefaultConfig()
	admCfg.RequireASNLookup = true
	admReg := admission.NewRegistry(admCfg, nil)
	st, err := admReg.UpdateTelemetry(&controlv1.TelemetryReport{
		Identity: &controlv1.PeerIdentity{
			PeerId:   attackerKey.PeerID(),
			Asn:      99999,
			IpPrefix: "198.51.100.1",
		},
		VramMb: 12288, SystemRamMb: 32768, SustainedUploadMbps: 80, RttToCoordinatorMs: 15, JitterP95Ms: 4,
	})
	if err != nil {
		t.Fatalf("UpdateTelemetry: %v", err)
	}
	if st.Identity.Asn != 0 || st.Identity.IpPrefix != "" {
		t.Fatalf("expected self-declared ASN/prefix cleared when RequireASNLookup=true, got asn=%d pfx=%q", st.Identity.Asn, st.Identity.IpPrefix)
	}

	// Boundary-stage single neighbor report triggers spillover WITHOUT unilateral -0.25 penalty.
	tr := reliability.NewTracker(reliability.DefaultConfig())
	kp0, _ := crypto.GenerateKeyPair()
	kp1, _ := crypto.GenerateKeyPair()
	kp2, _ := crypto.GenerateKeyPair()
	kp3, _ := crypto.GenerateKeyPair()
	stages := []*controlv1.PipelineStagePeer{
		{StageIndex: 0, PeerId: kp0.PeerID(), Ed25519PubKey: kp0.PublicKey()},
		{StageIndex: 1, PeerId: kp1.PeerID(), Ed25519PubKey: kp1.PublicKey()},
		{StageIndex: 2, PeerId: kp2.PeerID(), Ed25519PubKey: kp2.PublicKey()},
		{StageIndex: 3, PeerId: kp3.PeerID(), Ed25519PubKey: kp3.PublicKey()},
	}
	fr0 := &controlv1.FaultReport{
		RoundId: 1, PipelineId: 1,
		ReporterPeerId: kp1.PeerID(), ReporterStageIndex: 1,
		AccusedPeerId: kp0.PeerID(), AccusedStageIndex: 0,
		FaultReason: "griefing", DetectedUnixMs: 1000, ReporterPubKey: kp1.PublicKey(),
	}
	fr0.ReporterSig = kp1.SignDomain(crypto.DomainFaultReport, reliability.CanonicalFaultReportPayload(fr0))
	penalized, spillover, _, err := tr.SubmitFaultReport(fr0, &reliability.PipelineRoster{RoundID: 1, PipelineID: 1, Stages: stages})
	if err != nil {
		t.Fatalf("SubmitFaultReport boundary: %v", err)
	}
	if penalized || !spillover {
		t.Fatalf("expected boundary single-neighbor report to spill over without unilateral penalty (penalized=%v spillover=%v)", penalized, spillover)
	}
}

func TestSecurityRegressions_RaftMTLSTransport(t *testing.T) {
	coordKey, _ := crypto.GenerateKeyPair()
	pki, err := server.NewDevClusterPKI("dmoe-raft-mtls")
	if err != nil {
		t.Fatalf("NewDevClusterPKI: %v", err)
	}
	tmpDir := t.TempDir()
	nodeIDs := []string{"mtls-1", "mtls-2", "mtls-3"}
	nodes := make([]*raftfsm.Node, 3)
	for i, id := range nodeIDs {
		nodeKey, _ := crypto.GenerateKeyPair()
		srvTLS, err := pki.IssueServerTLSConfig([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatalf("IssueServerTLSConfig: %v", err)
		}
		cliTLS, err := pki.IssueWorkerClientTLSConfig(nodeKey, "localhost")
		if err != nil {
			t.Fatalf("IssueWorkerClientTLSConfig: %v", err)
		}
		n, err := raftfsm.NewNode(raftfsm.NodeConfig{
			NodeID:              id,
			ClusterID:           "dmoe-raft-mtls",
			BindAddr:            "127.0.0.1:0",
			DataDir:             filepath.Join(tmpDir, id),
			CoordinatorKey:      coordKey,
			RaftServerTLSConfig: srvTLS,
			RaftClientTLSConfig: cliTLS,
			HeartbeatTimeout:    200 * time.Millisecond,
			ElectionTimeout:     200 * time.Millisecond,
			LeaderLease:         150 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewNode(%s): %v", id, err)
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
		t.Fatalf("Bootstrap: %v", err)
	}
	var leader *raftfsm.Node
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range nodes {
			if n.IsLeader() {
				leader = n
				break
			}
		}
		if leader != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leader == nil {
		t.Fatalf("3-node mTLS Raft cluster failed to elect leader")
	}
	if _, err := leader.AppendLog(transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT, 1, []byte("mtls-ok"), 2*time.Second); err != nil {
		t.Fatalf("AppendLog over mTLS Raft failed: %v", err)
	}
}
