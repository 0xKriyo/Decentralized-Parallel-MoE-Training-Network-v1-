package server_test

import (
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/anchor"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/merklelog"
	"github.com/dmoe/control-plane/internal/raftfsm"
	"github.com/dmoe/control-plane/internal/server"
)

func TestCoordinatorGRPC_mTLSAndEd25519Authentication(t *testing.T) {
	coordKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair coord: %v", err)
	}
	workerKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair worker: %v", err)
	}
	rogueKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair rogue: %v", err)
	}

	// Start single-node Raft for RPC test + Mock RFC 3161 TSA.
	tmpDir := t.TempDir()
	node, err := raftfsm.NewNode(raftfsm.NodeConfig{
		NodeID:         "coord-1",
		ClusterID:      "dmoe-grpc-test",
		BindAddr:       "127.0.0.1:0",
		DataDir:        filepath.Join(tmpDir, "coord-1"),
		CoordinatorKey: coordKey,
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

	// Append 5 entries and record a mock RFC 3161 TSA anchor.
	for i := 0; i < 5; i++ {
		if _, err := node.AppendLog(
			transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT,
			1,
			[]byte{byte(i), 0xaa, 0xbb},
			2*time.Second,
		); err != nil {
			t.Fatalf("AppendLog(%d): %v", i, err)
		}
	}
	tsa, err := anchor.StartMockTSA("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartMockTSA: %v", err)
	}
	defer tsa.Close()
	anchorRec, err := anchor.NewClient(tsa.URL(), tsa.Certificate()).AnchorSTH(context.Background(), node.FSM().Log().GetSTH())
	if err != nil {
		t.Fatalf("AnchorSTH: %v", err)
	}
	if _, err := node.RecordAnchor(anchorRec, 2*time.Second); err != nil {
		t.Fatalf("RecordAnchor: %v", err)
	}

	// Build mTLS PKI and start CoordinatorServer.
	pki, err := server.NewDevClusterPKI("dmoe-test")
	if err != nil {
		t.Fatalf("NewDevClusterPKI: %v", err)
	}
	srvTLS, err := pki.IssueServerTLSConfig([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerTLSConfig: %v", err)
	}
	srv, err := server.NewCoordinatorServer(node, srvTLS)
	if err != nil {
		t.Fatalf("NewCoordinatorServer: %v", err)
	}
	grpcAddr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start gRPC: %v", err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Valid mTLS + Ed25519 worker client succeeds on all Transparency & Control RPCs.
	workerTLS, err := pki.IssueWorkerClientTLSConfig(workerKey, "localhost")
	if err != nil {
		t.Fatalf("IssueWorkerClientTLSConfig: %v", err)
	}
	conn, err := grpc.NewClient(
		grpcAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(workerTLS)),
		grpc.WithUnaryInterceptor(server.ClientAuthUnaryInterceptor(workerKey)),
	)
	if err != nil {
		t.Fatalf("dial valid worker: %v", err)
	}
	defer conn.Close()

	tClient := transparencyv1.NewTransparencyServiceClient(conn)
	cClient := controlv1.NewControlServiceClient(conn)

	sthResp, err := tClient.GetSignedTreeHead(ctx, &transparencyv1.GetSignedTreeHeadRequest{})
	if err != nil {
		t.Fatalf("GetSignedTreeHead failed: %v", err)
	}
	if sthResp.Sth.TreeSize != 6 { // 5 appends + 1 TSA anchor entry
		t.Fatalf("expected tree_size=6 got %d", sthResp.Sth.TreeSize)
	}
	if err := merklelog.VerifySTH(sthResp.Sth, coordKey.PublicKey()); err != nil {
		t.Fatalf("VerifySTH failed: %v", err)
	}

	cpResp, err := tClient.GetConsistencyProof(ctx, &transparencyv1.GetConsistencyProofRequest{
		FirstTreeSize:  2,
		SecondTreeSize: 6,
	})
	if err != nil {
		t.Fatalf("GetConsistencyProof failed: %v", err)
	}
	if err := merklelog.VerifyConsistencyProofProto(cpResp.Proof, coordKey.PublicKey()); err != nil {
		t.Fatalf("VerifyConsistencyProofProto failed: %v", err)
	}

	ipResp, err := tClient.GetInclusionProof(ctx, &transparencyv1.GetInclusionProofRequest{
		LeafIndex: 3,
		TreeSize:  6,
	})
	if err != nil {
		t.Fatalf("GetInclusionProof failed: %v", err)
	}
	if err := merklelog.VerifyInclusionProofProto(ipResp.Proof, coordKey.PublicKey()); err != nil {
		t.Fatalf("VerifyInclusionProofProto failed: %v", err)
	}

	anchorResp, err := tClient.GetLatestAnchor(ctx, &transparencyv1.GetLatestAnchorRequest{})
	if err != nil {
		t.Fatalf("GetLatestAnchor failed: %v", err)
	}
	if _, err := anchor.VerifyToken(anchorResp.Anchor.Rfc3161Token, anchorResp.Anchor.AnchoredSth, nil, tsa.Certificate()); err != nil {
		t.Fatalf("VerifyToken on RPC anchor failed: %v", err)
	}

	// Send signed Heartbeat RPC.
	nowMs := time.Now().UnixMilli()
	hbPayload := server.CanonicalHeartbeatPayload(workerKey.PeerID(), 7, nowMs)
	hbResp, err := cClient.SendHeartbeat(ctx, &controlv1.SendHeartbeatRequest{
		PeerId:          workerKey.PeerID(),
		CurrentRoundId:  7,
		TimestampUnixMs: nowMs,
		PeerSig:         workerKey.SignDomain(crypto.DomainHeartbeat, hbPayload),
	})
	if err != nil {
		t.Fatalf("SendHeartbeat failed: %v", err)
	}
	if !hbResp.Alive || hbResp.LatestSth.TreeSize != 6 {
		t.Fatalf("unexpected heartbeat response: %+v", hbResp)
	}

	// 2. Plaintext (non-TLS) client MUST be rejected.
	plainConn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial plaintext: %v", err)
	}
	defer plainConn.Close()
	if _, err := transparencyv1.NewTransparencyServiceClient(plainConn).GetSignedTreeHead(ctx, &transparencyv1.GetSignedTreeHeadRequest{}); err == nil {
		t.Fatalf("expected plaintext client to be rejected")
	}

	// 3. TLS client WITHOUT a valid CA-signed client cert MUST be rejected.
	noClientCertTLS := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pki.CAPool, ServerName: "localhost"}
	noCertConn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(credentials.NewTLS(noClientCertTLS)))
	if err != nil {
		t.Fatalf("dial no client cert: %v", err)
	}
	defer noCertConn.Close()
	if _, err := transparencyv1.NewTransparencyServiceClient(noCertConn).GetSignedTreeHead(ctx, &transparencyv1.GetSignedTreeHeadRequest{}); err == nil {
		t.Fatalf("expected client without mTLS cert to be rejected")
	}

	// 4. Valid mTLS cert, but signed with WRONG Ed25519 key (key-substitution attack) MUST be rejected with Unauthenticated!
	mismatchConn, err := grpc.NewClient(
		grpcAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(workerTLS)),
		grpc.WithUnaryInterceptor(server.ClientAuthUnaryInterceptor(rogueKey)),
	)
	if err != nil {
		t.Fatalf("dial mismatched key: %v", err)
	}
	defer mismatchConn.Close()
	_, err = transparencyv1.NewTransparencyServiceClient(mismatchConn).GetSignedTreeHead(ctx, &transparencyv1.GetSignedTreeHeadRequest{})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for mismatched Ed25519 key, got %v", err)
	}

	// 5. Valid mTLS cert, but missing Ed25519 RPC auth headers MUST be rejected with Unauthenticated!
	unsignedConn, err := grpc.NewClient(
		grpcAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(workerTLS)),
	)
	if err != nil {
		t.Fatalf("dial unsigned: %v", err)
	}
	defer unsignedConn.Close()
	_, err = transparencyv1.NewTransparencyServiceClient(unsignedConn).GetSignedTreeHead(ctx, &transparencyv1.GetSignedTreeHeadRequest{})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for unsigned RPC, got %v", err)
	}
}
