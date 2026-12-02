package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	"github.com/dmoe/control-plane/internal/crypto"
)

// CanonicalTOPLOCPayload is the byte-for-byte mirror of Python's
// `pipeline.tier3_spillover.canonical_toploc_payload`.
func CanonicalTOPLOCPayload(proof *dataplanev1.TOPLOCProof) []byte {
	h := sha256.New()
	h.Write([]byte("dmoe-toploc-proof-v1:"))
	var u64 [8]byte
	var u32 [4]byte
	binary.BigEndian.PutUint64(u64[:], proof.RoundId)
	h.Write(u64[:])
	for _, s := range []string{proof.WorkerPeerId, proof.TaskId, proof.ModelCheckpointBlake3, proof.GpuArch} {
		b := []byte(s)
		binary.BigEndian.PutUint32(u32[:], uint32(len(b)))
		h.Write(u32[:])
		h.Write(b)
	}
	binary.BigEndian.PutUint32(u32[:], proof.ChunkIndex)
	h.Write(u32[:])
	binary.BigEndian.PutUint32(u32[:], proof.TokenCount)
	h.Write(u32[:])
	binary.BigEndian.PutUint32(u32[:], uint32(len(proof.TopkIndices)))
	h.Write(u32[:])
	for _, idx := range proof.TopkIndices {
		binary.BigEndian.PutUint32(u32[:], idx)
		h.Write(u32[:])
	}
	binary.BigEndian.PutUint32(u32[:], uint32(len(proof.PolyCoefficients)))
	h.Write(u32[:])
	for _, coef := range proof.PolyCoefficients {
		binary.BigEndian.PutUint32(u32[:], uint32(len(coef)))
		h.Write(u32[:])
		h.Write(coef)
	}
	return h.Sum(nil)
}

// CanonicalAuditVerdictPayload is the byte-for-byte mirror of Python's
// `verification.replay.canonical_audit_verdict_payload`.
func CanonicalAuditVerdictPayload(v *dataplanev1.ReplayAuditVerdict) []byte {
	cid := []byte(v.ChallengeId)
	tid := []byte(v.TargetPeerId)
	aid := []byte(v.AuditorPeerId)
	arch := []byte(v.AuditorGpuArch)
	buf := make([]byte, 0, 128+len(cid)+len(tid)+len(aid)+len(arch)+len(v.ExpectedStepHash)+len(v.ObservedStepHash))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(cid)))
	buf = append(buf, cid...)
	buf = binary.BigEndian.AppendUint64(buf, v.RoundId)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(tid)))
	buf = append(buf, tid...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(aid)))
	buf = append(buf, aid...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(v.Outcome))
	buf = binary.BigEndian.AppendUint64(buf, v.DivergentStepIndex)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(v.ExpectedStepHash)))
	buf = append(buf, v.ExpectedStepHash...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(v.ObservedStepHash)))
	buf = append(buf, v.ObservedStepHash...)
	buf = binary.BigEndian.AppendUint64(buf, math.Float64bits(v.MaxUlpDelta))
	buf = binary.BigEndian.AppendUint64(buf, math.Float64bits(v.MaxAbsDelta))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(arch)))
	buf = append(buf, arch...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(v.VerifiedUnixMs))
	return buf
}

// SubmitTOPLOCProof verifies and accepts a worker-signed Tier 3 TOPLOC fingerprint proof.
func (s *CoordinatorServer) SubmitTOPLOCProof(
	ctx context.Context,
	req *dataplanev1.SubmitTOPLOCProofRequest,
) (*dataplanev1.SubmitTOPLOCProofResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	proof := req.GetProof()
	if proof == nil {
		return nil, status.Error(codes.InvalidArgument, "missing TOPLOCProof")
	}
	if proof.WorkerPeerId != authPeer.PeerID || !bytes.Equal(proof.WorkerPubKey, authPeer.PublicKey) {
		return nil, status.Error(codes.PermissionDenied, "TOPLOC proof worker identity mismatch")
	}
	if len(proof.TopkIndices) == 0 || len(proof.TopkIndices) != len(proof.PolyCoefficients) {
		return nil, status.Error(codes.InvalidArgument, "malformed TOPLOC topk_indices / poly_coefficients")
	}
	for _, coef := range proof.PolyCoefficients {
		if len(coef) == 0 || len(coef)%4 != 0 {
			return nil, status.Error(codes.InvalidArgument, "malformed TOPLOC polynomial coefficient bytes")
		}
	}
	if !crypto.VerifyDomain(authPeer.PublicKey, crypto.DomainTOPLOCProof, CanonicalTOPLOCPayload(proof), proof.WorkerSig) {
		return nil, status.Error(codes.Unauthenticated, "invalid Ed25519 signature on TOPLOCProof")
	}
	return &dataplanev1.SubmitTOPLOCProofResponse{
		Ack: &dataplanev1.TOPLOCProofAck{
			Accepted:             true,
			SelectedForSpotCheck: false,
		},
	}, nil
}

// PollAuditChallenges returns pending drand-assigned replay audit challenges for an auditor peer.
func (s *CoordinatorServer) PollAuditChallenges(
	ctx context.Context,
	_ *dataplanev1.PollAuditChallengesRequest,
) (*dataplanev1.PollAuditChallengesResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	challenges := s.node.FSM().GetPendingAuditChallenges(authPeer.PeerID)
	return &dataplanev1.PollAuditChallengesResponse{
		Challenges: challenges,
	}, nil
}

// SubmitReplayAuditVerdict verifies the auditor's Ed25519 signature and Raft-registered
// drand challenge authorization before consuming the challenge and evicting on CHEAT_DETECTED.
func (s *CoordinatorServer) SubmitReplayAuditVerdict(
	ctx context.Context,
	req *dataplanev1.SubmitReplayAuditVerdictRequest,
) (*dataplanev1.SubmitReplayAuditVerdictResponse, error) {
	authPeer, ok := PeerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated peer")
	}
	v := req.GetVerdict()
	if v == nil {
		return nil, status.Error(codes.InvalidArgument, "missing ReplayAuditVerdict")
	}
	if v.AuditorPeerId != authPeer.PeerID || !bytes.Equal(v.AuditorPubKey, authPeer.PublicKey) {
		return nil, status.Error(codes.PermissionDenied, "verdict auditor identity does not match mTLS peer")
	}
	if math.IsNaN(v.MaxUlpDelta) || math.IsInf(v.MaxUlpDelta, 0) ||
		math.IsNaN(v.MaxAbsDelta) || math.IsInf(v.MaxAbsDelta, 0) {
		return nil, status.Error(codes.InvalidArgument, "verdict contains non-finite drift metrics")
	}
	payload := CanonicalAuditVerdictPayload(v)
	if !crypto.VerifyDomain(authPeer.PublicKey, crypto.DomainAuditVerdict, payload, v.AuditorSig) {
		return nil, status.Error(codes.Unauthenticated, "invalid Ed25519 signature on ReplayAuditVerdict")
	}

	res, err := s.node.ConsumeAuditVerdict(v, s.raftTimeout)
	if err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "audit verdict rejected: %v", err)
	}
	var leafIdx uint64
	if res.Entry != nil {
		leafIdx = res.Entry.LeafIndex
	}
	return &dataplanev1.SubmitReplayAuditVerdictResponse{
		Ack: &dataplanev1.ReplayAuditVerdictAck{
			Accepted:      true,
			TargetEvicted: res.TargetEvicted,
			LogLeafIndex:  leafIdx,
			LatestSth:     res.STH,
		},
	}, nil
}
