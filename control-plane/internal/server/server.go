package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/merklelog"
	"github.com/dmoe/control-plane/internal/raftfsm"
)

// CoordinatorServer exposes TransparencyService and ControlService over mTLS + Ed25519 auth.
type CoordinatorServer struct {
	transparencyv1.UnimplementedTransparencyServiceServer
	controlv1.UnimplementedControlServiceServer
	dataplanev1.UnimplementedAuditServiceServer

	node        *raftfsm.Node
	grpcServer  *grpc.Server
	listener    net.Listener
	raftTimeout time.Duration
}

// NewCoordinatorServer builds a CoordinatorServer bound to a Raft node and mTLS config.
func NewCoordinatorServer(node *raftfsm.Node, tlsCfg *tls.Config) (*CoordinatorServer, error) {
	if node == nil {
		return nil, errors.New("raft node is required")
	}
	if tlsCfg == nil {
		return nil, errors.New("mTLS config is required")
	}
	s := &CoordinatorServer{
		node:        node,
		raftTimeout: 3 * time.Second,
	}
	nonceCache := NewNonceCache(2 * DefaultAuthClockSkew)
	s.grpcServer = grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsCfg)),
		grpc.UnaryInterceptor(UnaryAuthInterceptorWithCache(DefaultAuthClockSkew, nonceCache)),
		grpc.StreamInterceptor(StreamAuthInterceptor(DefaultAuthClockSkew, nonceCache)),
	)
	transparencyv1.RegisterTransparencyServiceServer(s.grpcServer, s)
	controlv1.RegisterControlServiceServer(s.grpcServer, s)
	dataplanev1.RegisterAuditServiceServer(s.grpcServer, s)
	return s, nil
}

// Start listens on addr (e.g. "127.0.0.1:0") and begins serving gRPC requests in a goroutine.
func (s *CoordinatorServer) Start(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("listen gRPC %s: %w", addr, err)
	}
	s.listener = ln
	go func() {
		_ = s.grpcServer.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// Stop gracefully stops the gRPC server.
func (s *CoordinatorServer) Stop() {
	if s.grpcServer != nil {
		s.grpcServer.GracefulStop()
	}
}

// --- TransparencyService RPCs ---

func (s *CoordinatorServer) GetSignedTreeHead(
	_ context.Context,
	_ *transparencyv1.GetSignedTreeHeadRequest,
) (*transparencyv1.GetSignedTreeHeadResponse, error) {
	return &transparencyv1.GetSignedTreeHeadResponse{
		Sth: s.node.FSM().Log().GetSTH(),
	}, nil
}

func (s *CoordinatorServer) GetInclusionProof(
	_ context.Context,
	req *transparencyv1.GetInclusionProofRequest,
) (*transparencyv1.GetInclusionProofResponse, error) {
	proof, err := s.node.FSM().Log().GetInclusionProof(req.LeafIndex, req.TreeSize)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "inclusion proof: %v", err)
	}
	return &transparencyv1.GetInclusionProofResponse{Proof: proof}, nil
}

func (s *CoordinatorServer) GetConsistencyProof(
	_ context.Context,
	req *transparencyv1.GetConsistencyProofRequest,
) (*transparencyv1.GetConsistencyProofResponse, error) {
	proof, err := s.node.FSM().Log().GetConsistencyProof(req.FirstTreeSize, req.SecondTreeSize)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "consistency proof: %v", err)
	}
	return &transparencyv1.GetConsistencyProofResponse{Proof: proof}, nil
}

func (s *CoordinatorServer) GetLogEntry(
	_ context.Context,
	req *transparencyv1.GetLogEntryRequest,
) (*transparencyv1.GetLogEntryResponse, error) {
	entry, err := s.node.FSM().Log().GetEntry(req.LeafIndex)
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "log entry %d: %v", req.LeafIndex, err)
	}
	return &transparencyv1.GetLogEntryResponse{Entry: entry}, nil
}

func (s *CoordinatorServer) GetLatestAnchor(
	_ context.Context,
	_ *transparencyv1.GetLatestAnchorRequest,
) (*transparencyv1.GetLatestAnchorResponse, error) {
	rec := s.node.FSM().LatestAnchor()
	if rec == nil {
		return nil, status.Error(codes.NotFound, "no RFC 3161 TSA anchor recorded yet")
	}
	return &transparencyv1.GetLatestAnchorResponse{Anchor: rec}, nil
}

func (s *CoordinatorServer) ReportEquivocation(
	ctx context.Context,
	req *transparencyv1.ReportEquivocationRequest,
) (*transparencyv1.ReportEquivocationResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	proof := req.GetProof()
	if proof == nil || proof.FirstSth == nil || proof.SecondSth == nil {
		return nil, status.Error(codes.InvalidArgument, "equivocation proof requires both STHs")
	}
	if !bytes.Equal(proof.ReporterPubKey, authPeer.PublicKey) {
		return nil, status.Error(codes.PermissionDenied, "reporter_pub_key must match authenticated mTLS peer")
	}
	if err := merklelog.VerifyEquivocationReporterSig(proof); err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "invalid reporter signature on EquivocationProof: %v", err)
	}
	// Pin both STHs to THIS cluster's trusted coordinator Ed25519 public key!
	coordPubKey := s.node.FSM().CoordinatorPubKey()
	if err := merklelog.VerifySTH(proof.FirstSth, coordPubKey); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "first STH invalid: %v", err)
	}
	if err := merklelog.VerifySTH(proof.SecondSth, coordPubKey); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "second STH invalid: %v", err)
	}
	// Verify that the two STHs genuinely demonstrate equivocation.
	// Note: an unsigned third-party FailedConsistencyProof cannot be trusted on its own;
	// for ordered-size STHs we verify against the cluster's own committed RFC 6962 log.
	if proof.FirstSth.TreeSize == proof.SecondSth.TreeSize {
		if bytes.Equal(proof.FirstSth.RootHash, proof.SecondSth.RootHash) {
			return nil, status.Error(codes.InvalidArgument, "STHs are identical; no equivocation")
		}
	} else {
		older, newer := proof.FirstSth, proof.SecondSth
		if older.TreeSize > newer.TreeSize {
			older, newer = newer, older
		}
		// Check whether our own committed log contradicts either signed STH (proving a fork).
		localOlder, errOlder := s.node.FSM().Log().GetSTHAtSize(older.TreeSize)
		localNewer, errNewer := s.node.FSM().Log().GetSTHAtSize(newer.TreeSize)
		contradictsLocal := (errOlder == nil && !bytes.Equal(localOlder.RootHash, older.RootHash)) ||
			(errNewer == nil && !bytes.Equal(localNewer.RootHash, newer.RootHash))
		if !contradictsLocal {
			if errOlder == nil && errNewer == nil {
				// Both STHs match our own consistent append-only tree -> not equivocation!
				return nil, status.Error(codes.InvalidArgument, "ordered-size STHs are consistent with committed log; no equivocation")
			}
			// Neither STH contradicts our log and we cannot verify a future size from an unsigned proof.
			return nil, status.Error(codes.InvalidArgument, "ordered-size equivocation cannot be established from an unsigned consistency proof")
		}
	}

	res, err := s.node.RecordEquivocation(proof, s.raftTimeout)
	if err != nil {
		if errors.Is(err, raftfsm.ErrNotLeader) {
			leaderAddr, _ := s.node.LeaderAddr()
			return nil, status.Errorf(codes.FailedPrecondition, "not raft leader (leader=%s)", leaderAddr)
		}
		return nil, status.Errorf(codes.Internal, "record equivocation: %v", err)
	}
	return &transparencyv1.ReportEquivocationResponse{
		Accepted:     true,
		LogLeafIndex: res.Entry.LeafIndex,
	}, nil
}

// --- ControlService RPCs (Phase 1 baseline; scheduling/leases/reliability added in Phase 2) ---

// CanonicalHeartbeatPayload encodes SendHeartbeatRequest fields for message-level Ed25519 signing.
func CanonicalHeartbeatPayload(peerID string, roundID uint64, timestampUnixMs int64) []byte {
	p := []byte(peerID)
	buf := make([]byte, 0, 4+len(p)+8+8)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(p)))
	buf = append(buf, p...)
	buf = binary.BigEndian.AppendUint64(buf, roundID)
	buf = binary.BigEndian.AppendUint64(buf, uint64(timestampUnixMs))
	return buf
}

func (s *CoordinatorServer) mapRaftErr(op string, err error) error {
	if errors.Is(err, raftfsm.ErrNotLeader) {
		leaderAddr, _ := s.node.LeaderAddr()
		return status.Errorf(codes.FailedPrecondition, "not raft leader (leader=%s)", leaderAddr)
	}
	return status.Errorf(codes.Internal, "%s: %v", op, err)
}

func (s *CoordinatorServer) SubmitTelemetry(
	ctx context.Context,
	req *controlv1.SubmitTelemetryRequest,
) (*controlv1.SubmitTelemetryResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	rep := req.GetReport()
	if rep == nil || rep.Identity == nil {
		return nil, status.Error(codes.InvalidArgument, "missing telemetry report or identity")
	}
	if rep.Identity.PeerId != authPeer.PeerID {
		return nil, status.Errorf(codes.PermissionDenied, "telemetry peer_id %q does not match mTLS peer %q", rep.Identity.PeerId, authPeer.PeerID)
	}
	if len(rep.Identity.Ed25519PubKey) > 0 && !bytes.Equal(rep.Identity.Ed25519PubKey, authPeer.PublicKey) {
		return nil, status.Error(codes.PermissionDenied, "telemetry ed25519_pub_key does not match mTLS cert")
	}
	rep.Identity.Ed25519PubKey = append([]byte(nil), authPeer.PublicKey...)

	res, err := s.node.SubmitTelemetry(rep, s.raftTimeout)
	if err != nil {
		return nil, s.mapRaftErr("submit telemetry", err)
	}
	return &controlv1.SubmitTelemetryResponse{Ack: res.TelemetryAck}, nil
}

func (s *CoordinatorServer) SendHeartbeat(
	ctx context.Context,
	req *controlv1.SendHeartbeatRequest,
) (*controlv1.SendHeartbeatResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	if req.PeerId != authPeer.PeerID {
		return nil, status.Errorf(codes.PermissionDenied, "heartbeat peer_id %q does not match mTLS peer %q", req.PeerId, authPeer.PeerID)
	}
	hbPayload := CanonicalHeartbeatPayload(req.PeerId, req.CurrentRoundId, req.TimestampUnixMs)
	if !crypto.VerifyDomain(authPeer.PublicKey, crypto.DomainHeartbeat, hbPayload, req.PeerSig) {
		return nil, status.Error(codes.Unauthenticated, "invalid heartbeat Ed25519 signature")
	}
	activeRound := s.node.FSM().ActiveRoundID()
	if activeRound == 0 {
		activeRound = req.CurrentRoundId
	}
	return &controlv1.SendHeartbeatResponse{
		Alive:         true,
		ActiveRoundId: activeRound,
		LatestSth:     s.node.FSM().Log().GetSTH(),
	}, nil
}

func (s *CoordinatorServer) GetRoundRoster(
	_ context.Context,
	req *controlv1.GetRoundRosterRequest,
) (*controlv1.GetRoundRosterResponse, error) {
	comm, roster, err := s.node.FSM().GetRoundRoster(req.RoundId)
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "round roster: %v", err)
	}
	return &controlv1.GetRoundRosterResponse{
		VrfCommitment: comm,
		Roster:        roster,
		LatestSth:     s.node.FSM().Log().GetSTH(),
	}, nil
}

func (s *CoordinatorServer) GetTierAssignment(
	ctx context.Context,
	req *controlv1.GetTierAssignmentRequest,
) (*controlv1.GetTierAssignmentResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	peerID := req.PeerId
	if peerID == "" {
		peerID = authPeer.PeerID
	}
	asgn, err := s.node.FSM().GetTierAssignment(req.RoundId, peerID)
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "tier assignment: %v", err)
	}
	return &controlv1.GetTierAssignmentResponse{Assignment: asgn}, nil
}

func (s *CoordinatorServer) RequestLease(
	ctx context.Context,
	req *controlv1.RequestLeaseRequest,
) (*controlv1.RequestLeaseResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	lr := req.GetLeaseRequest()
	if lr == nil {
		return nil, status.Error(codes.InvalidArgument, "missing lease_request")
	}
	if lr.PeerId != authPeer.PeerID {
		return nil, status.Errorf(codes.PermissionDenied, "lease peer_id %q does not match mTLS peer %q", lr.PeerId, authPeer.PeerID)
	}
	res, err := s.node.RequestLease(lr.RoundId, lr.PeerId, 0, s.raftTimeout)
	if err != nil {
		return nil, s.mapRaftErr("request lease", err)
	}
	return &controlv1.RequestLeaseResponse{LeaseGrant: res.LeaseGrant}, nil
}

func (s *CoordinatorServer) CommitLease(
	ctx context.Context,
	req *controlv1.CommitLeaseRequest,
) (*controlv1.CommitLeaseResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	cr := req.GetCommitRequest()
	if cr == nil {
		return nil, status.Error(codes.InvalidArgument, "missing commit_request")
	}
	if cr.PeerId != authPeer.PeerID {
		return nil, status.Errorf(codes.PermissionDenied, "commit peer_id %q does not match mTLS peer %q", cr.PeerId, authPeer.PeerID)
	}
	res, err := s.node.CommitLease(cr, 0, s.raftTimeout)
	if err != nil {
		return nil, s.mapRaftErr("commit lease", err)
	}
	return &controlv1.CommitLeaseResponse{CommitAck: res.CommitAck}, nil
}

func (s *CoordinatorServer) ReportFault(
	ctx context.Context,
	req *controlv1.ReportFaultRequest,
) (*controlv1.ReportFaultResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	fr := req.GetFaultReport()
	if fr == nil {
		return nil, status.Error(codes.InvalidArgument, "missing fault_report")
	}
	if fr.ReporterPeerId != authPeer.PeerID {
		return nil, status.Errorf(codes.PermissionDenied, "fault reporter %q does not match mTLS peer %q", fr.ReporterPeerId, authPeer.PeerID)
	}
	res, err := s.node.ReportFault(fr, s.raftTimeout)
	if err != nil {
		return nil, s.mapRaftErr("report fault", err)
	}
	return &controlv1.ReportFaultResponse{Ack: res.FaultAck}, nil
}
