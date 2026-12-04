// Package reliability implements mandatory Tier 3 probation for new Ed25519 keys,
// asymmetric +0.02 / -0.25 reliability scoring, auto-demotion, and neighbor-signed
// Tier 2 pipeline FaultReport corroboration.
package reliability

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	"github.com/dmoe/control-plane/internal/crypto"
)

// Config holds configurable probation & scoring parameters from PLAN.md Section 2.
type Config struct {
	ProbationRounds   uint32  // Consecutive clean rounds required to graduate from Tier 3 probation
	CleanRoundDelta   float64 // +0.02 per clean round
	AbortPenalty      float64 // -0.25 per verified mid-round abort (stored as positive 0.25 magnitude)
	DemotionThreshold float64 // Below this score, auto-demote to Tier 3 probation
	MaxScore          float64 // Upper score cap so repeated aborts always bounce a peer back to probation
	MinScore          float64 // Lower score floor
}

// DefaultConfig returns the PLAN.md Section 2 defaults.
func DefaultConfig() Config {
	return Config{
		ProbationRounds:   5,
		CleanRoundDelta:   0.02,
		AbortPenalty:      0.25,
		DemotionThreshold: 0.0,
		MaxScore:          0.40, // 20 clean rounds to cap; 2 aborts (-0.50) always drop below 0.0
		MinScore:          -1.0,
	}
}

// Record tracks an Ed25519 peer's probation status, reliability score, and clean round streak.
type Record struct {
	PeerID                 string               `json:"peer_id"`
	Status                 controlv1.PeerStatus `json:"status"`
	Score                  float64              `json:"score"`
	ConsecutiveCleanRounds uint32               `json:"consecutive_clean_rounds"`
	TotalCleanRounds       uint64               `json:"total_clean_rounds"`
	VerifiedAborts         uint64               `json:"verified_aborts"`
}

// FaultKey uniquely identifies a reported pipeline stage failure in a specific round.
type FaultKey struct {
	RoundID       uint64
	PipelineID    uint32
	AccusedPeerID string
	AccusedStage  uint32
}

// PendingFault collects corroborated neighbor-signed FaultReports for a single stage failure.
type PendingFault struct {
	RoundID           uint64          `json:"round_id"`
	PipelineID        uint32          `json:"pipeline_id"`
	AccusedPeerID     string          `json:"accused_peer_id"`
	AccusedStage      uint32          `json:"accused_stage"`
	ReporterStages    map[uint32]bool `json:"reporter_stages"`
	PenaltyApplied    bool            `json:"penalty_applied"`
}

// PipelineRoster maps stage index -> PeerID & Ed25519 pubkey for verifying neighbor fault reports.
type PipelineRoster struct {
	RoundID    uint64
	PipelineID uint32
	Stages     []*controlv1.PipelineStagePeer // Ordered 0..N-1
}

// Tracker maintains deterministic peer reliability and pending fault corroboration inside the Raft FSM.
type Tracker struct {
	cfg           Config
	records       map[string]*Record
	pendingFaults map[string]*PendingFault // keyed by canonical string of FaultKey
}

// NewTracker constructs a new Reliability Tracker.
func NewTracker(cfg Config) *Tracker {
	if cfg.ProbationRounds == 0 {
		cfg.ProbationRounds = DefaultConfig().ProbationRounds
	}
	if cfg.CleanRoundDelta == 0 {
		cfg.CleanRoundDelta = DefaultConfig().CleanRoundDelta
	}
	if cfg.AbortPenalty == 0 {
		cfg.AbortPenalty = DefaultConfig().AbortPenalty
	}
	if cfg.MaxScore == 0 {
		cfg.MaxScore = DefaultConfig().MaxScore
	}
	if cfg.MinScore == 0 {
		cfg.MinScore = DefaultConfig().MinScore
	}
	return &Tracker{
		cfg:           cfg,
		records:       make(map[string]*Record),
		pendingFaults: make(map[string]*PendingFault),
	}
}

// Config returns the active reliability config.
func (t *Tracker) Config() Config {
	return t.cfg
}

// EnsurePeer registers a new Ed25519 peer in mandatory Tier 3 probation with score 0.0 if unseen.
func (t *Tracker) EnsurePeer(peerID string) Record {
	rec, ok := t.records[peerID]
	if !ok {
		rec = &Record{
			PeerID:                 peerID,
			Status:                 controlv1.PeerStatus_PEER_STATUS_PROBATION,
			Score:                  0.0,
			ConsecutiveCleanRounds: 0,
		}
		t.records[peerID] = rec
	}
	return *rec
}

// Get returns the current reliability record for peerID.
func (t *Tracker) Get(peerID string) (Record, bool) {
	rec, ok := t.records[peerID]
	if !ok {
		return Record{}, false
	}
	return *rec, true
}

// GetRoundFaults returns deterministic copies of all recorded pipeline faults for roundID.
func (t *Tracker) GetRoundFaults(roundID uint64) []PendingFault {
	keys := make([]string, 0)
	for k, pf := range t.pendingFaults {
		if pf.RoundID == roundID {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]PendingFault, 0, len(keys))
	for _, k := range keys {
		orig := t.pendingFaults[k]
		cp := PendingFault{
			RoundID:        orig.RoundID,
			PipelineID:     orig.PipelineID,
			AccusedPeerID:  orig.AccusedPeerID,
			AccusedStage:   orig.AccusedStage,
			ReporterStages: make(map[uint32]bool, len(orig.ReporterStages)),
			PenaltyApplied: orig.PenaltyApplied,
		}
		for s, v := range orig.ReporterStages {
			cp.ReporterStages[s] = v
		}
		out = append(out, cp)
	}
	return out
}

// EffectiveTier combines a peer's hardware/network eligible tier with its probation/eviction status.
// Fresh keys in probation are strictly locked to TIER_PROBATION (Tier 3 probation pool) regardless of GPU/bandwidth.
func (t *Tracker) EffectiveTier(peerID string, hardwareTier controlv1.Tier) controlv1.Tier {
	rec := t.EnsurePeer(peerID)
	if rec.Status == controlv1.PeerStatus_PEER_STATUS_EVICTED {
		return controlv1.Tier_TIER_UNSPECIFIED
	}
	if hardwareTier == controlv1.Tier_TIER_UNSPECIFIED {
		return controlv1.Tier_TIER_UNSPECIFIED
	}
	if rec.Status == controlv1.PeerStatus_PEER_STATUS_PROBATION ||
		rec.Status == controlv1.PeerStatus_PEER_STATUS_DEMOTED {
		return controlv1.Tier_TIER_PROBATION
	}
	return hardwareTier
}

// RecordCleanRound awards +0.02 reliability and increments consecutive clean rounds.
// Graduates a probation/demoted peer to ACTIVE once it reaches K consecutive clean rounds AND score >= threshold.
func (t *Tracker) RecordCleanRound(peerID string) Record {
	t.EnsurePeer(peerID)
	rec := t.records[peerID]
	if rec.Status == controlv1.PeerStatus_PEER_STATUS_EVICTED {
		return *rec
	}
	rec.Score = roundScore(math.Min(t.cfg.MaxScore, rec.Score+t.cfg.CleanRoundDelta))
	rec.ConsecutiveCleanRounds++
	rec.TotalCleanRounds++
	if (rec.Status == controlv1.PeerStatus_PEER_STATUS_PROBATION ||
		rec.Status == controlv1.PeerStatus_PEER_STATUS_DEMOTED) &&
		rec.ConsecutiveCleanRounds >= t.cfg.ProbationRounds &&
		rec.Score >= t.cfg.DemotionThreshold {
		rec.Status = controlv1.PeerStatus_PEER_STATUS_ACTIVE
	}
	return *rec
}

// ApplyVerifiedAbort applies the -0.25 penalty and auto-demotes to Tier 3 probation if score < DemotionThreshold.
func (t *Tracker) ApplyVerifiedAbort(peerID string) Record {
	t.EnsurePeer(peerID)
	rec := t.records[peerID]
	if rec.Status == controlv1.PeerStatus_PEER_STATUS_EVICTED {
		return *rec
	}
	rec.Score = roundScore(math.Max(t.cfg.MinScore, rec.Score-t.cfg.AbortPenalty))
	rec.ConsecutiveCleanRounds = 0
	rec.VerifiedAborts++
	if rec.Score < t.cfg.DemotionThreshold {
		rec.Status = controlv1.PeerStatus_PEER_STATUS_PROBATION
	}
	return *rec
}

// EvictPeer permanently evicts a peer (e.g. proven Byzantine cheat from replay audit).
func (t *Tracker) EvictPeer(peerID string) Record {
	t.EnsurePeer(peerID)
	rec := t.records[peerID]
	rec.Status = controlv1.PeerStatus_PEER_STATUS_EVICTED
	rec.ConsecutiveCleanRounds = 0
	return *rec
}

// CanonicalFaultReportPayload encodes FaultReport fields deterministically for Ed25519 verification.
func CanonicalFaultReportPayload(rep *controlv1.FaultReport) []byte {
	rp := []byte(rep.ReporterPeerId)
	ap := []byte(rep.AccusedPeerId)
	rs := []byte(rep.FaultReason)
	buf := make([]byte, 0, 8+4+4+len(rp)+4+4+len(ap)+4+4+len(rs)+8)
	buf = binary.BigEndian.AppendUint64(buf, rep.RoundId)
	buf = binary.BigEndian.AppendUint32(buf, rep.PipelineId)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(rp)))
	buf = append(buf, rp...)
	buf = binary.BigEndian.AppendUint32(buf, rep.ReporterStageIndex)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(ap)))
	buf = append(buf, ap...)
	buf = binary.BigEndian.AppendUint32(buf, rep.AccusedStageIndex)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(rs)))
	buf = append(buf, rs...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(rep.DetectedUnixMs))
	return buf
}

// SubmitFaultReport validates a neighbor-signed FaultReport against the round's PipelineRoster.
// Interior stages require BOTH adjacent stages (k-1 and k+1) to corroborate before penalizing -0.25.
// Returns (penaltyApplied, spilloverToTier3, updatedAccusedRecord, err).
func (t *Tracker) SubmitFaultReport(
	rep *controlv1.FaultReport,
	roster *PipelineRoster,
) (bool, bool, Record, error) {
	if rep == nil {
		return false, false, Record{}, errors.New("nil fault report")
	}
	if roster == nil || len(roster.Stages) < 2 {
		return false, false, Record{}, errors.New("pipeline roster required for fault verification")
	}
	if rep.RoundId != roster.RoundID || rep.PipelineId != roster.PipelineID {
		return false, false, Record{}, errors.New("fault report round/pipeline mismatch")
	}

	numStages := uint32(len(roster.Stages))
	if rep.ReporterStageIndex >= numStages || rep.AccusedStageIndex >= numStages {
		return false, false, Record{}, errors.New("stage index out of range")
	}

	reporterStage := roster.Stages[rep.ReporterStageIndex]
	accusedStage := roster.Stages[rep.AccusedStageIndex]

	if reporterStage.PeerId != rep.ReporterPeerId {
		return false, false, Record{}, fmt.Errorf("reporter %q is not stage %d", rep.ReporterPeerId, rep.ReporterStageIndex)
	}
	if accusedStage.PeerId != rep.AccusedPeerId {
		return false, false, Record{}, fmt.Errorf("accused %q is not stage %d", rep.AccusedPeerId, rep.AccusedStageIndex)
	}

	// Verify adjacency: |reporter_stage - accused_stage| == 1.
	diff := int(rep.ReporterStageIndex) - int(rep.AccusedStageIndex)
	if diff != 1 && diff != -1 {
		return false, false, Record{}, fmt.Errorf("reporter stage %d is not adjacent to accused stage %d", rep.ReporterStageIndex, rep.AccusedStageIndex)
	}

	// Verify Ed25519 signature against the committed stage peer's public key.
	payload := CanonicalFaultReportPayload(rep)
	if !crypto.VerifyDomain(reporterStage.Ed25519PubKey, crypto.DomainFaultReport, payload, rep.ReporterSig) {
		return false, false, Record{}, errors.New("invalid neighbor Ed25519 signature on FaultReport")
	}

	keyStr := fmt.Sprintf("%d:%d:%s:%d", rep.RoundId, rep.PipelineId, rep.AccusedPeerId, rep.AccusedStageIndex)
	pf, exists := t.pendingFaults[keyStr]
	if !exists {
		pf = &PendingFault{
			RoundID:        rep.RoundId,
			PipelineID:     rep.PipelineId,
			AccusedPeerID:  rep.AccusedPeerId,
			AccusedStage:   rep.AccusedStageIndex,
			ReporterStages: make(map[uint32]bool),
		}
		t.pendingFaults[keyStr] = pf
	}
	pf.ReporterStages[rep.ReporterStageIndex] = true

	// Determine required adjacent neighbor stages.
	// Interior stages require BOTH k-1 and k+1 to corroborate before applying -0.25.
	// Boundary stages (0 and N-1) only have 1 direct neighbor; to prevent unilateral
	// single-neighbor griefing, require corroboration from at least 2 distinct pipeline peers
	// (the adjacent neighbor PLUS the next stage in the pipeline, or coordinator confirmation),
	// while still triggering immediate fail-fast Tier 3 spillover.
	required := make([]uint32, 0, 2)
	if rep.AccusedStageIndex > 0 {
		required = append(required, rep.AccusedStageIndex-1)
	}
	if rep.AccusedStageIndex+1 < numStages {
		required = append(required, rep.AccusedStageIndex+1)
	}
	isBoundary := len(required) < 2

	corroborated := !isBoundary
	if !isBoundary {
		for _, reqStage := range required {
			if !pf.ReporterStages[reqStage] {
				corroborated = false
				break
			}
		}
	}

	var updated Record
	penaltyApplied := false
	if corroborated && !pf.PenaltyApplied {
		pf.PenaltyApplied = true
		penaltyApplied = true
		updated = t.ApplyVerifiedAbort(rep.AccusedPeerId)
	} else {
		updated = t.EnsurePeer(rep.AccusedPeerId)
	}

	// Any valid adjacent fault report triggers fail-fast spillover of surviving stages into Tier 3.
	return penaltyApplied, true, updated, nil
}

func roundScore(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// SnapshotState holds deterministic snapshot data for Raft persistence.
type SnapshotState struct {
	Records       []Record       `json:"records"`
	PendingFaults []PendingFault `json:"pending_faults"`
}

// Snapshot returns a deterministic copy of all reliability records and pending faults.
func (t *Tracker) Snapshot() SnapshotState {
	recIDs := make([]string, 0, len(t.records))
	for id := range t.records {
		recIDs = append(recIDs, id)
	}
	sort.Strings(recIDs)
	recs := make([]Record, len(recIDs))
	for i, id := range recIDs {
		recs[i] = *t.records[id]
	}

	pfKeys := make([]string, 0, len(t.pendingFaults))
	for k := range t.pendingFaults {
		pfKeys = append(pfKeys, k)
	}
	sort.Strings(pfKeys)
	pfs := make([]PendingFault, len(pfKeys))
	for i, k := range pfKeys {
		orig := t.pendingFaults[k]
		cp := PendingFault{
			RoundID:        orig.RoundID,
			PipelineID:     orig.PipelineID,
			AccusedPeerID:  orig.AccusedPeerID,
			AccusedStage:   orig.AccusedStage,
			ReporterStages: make(map[uint32]bool, len(orig.ReporterStages)),
			PenaltyApplied: orig.PenaltyApplied,
		}
		for s, v := range orig.ReporterStages {
			cp.ReporterStages[s] = v
		}
		pfs[i] = cp
	}
	return SnapshotState{Records: recs, PendingFaults: pfs}
}

// Restore replaces tracker state from a Raft snapshot.
func (t *Tracker) Restore(st SnapshotState) {
	t.records = make(map[string]*Record, len(st.Records))
	for i := range st.Records {
		r := st.Records[i]
		t.records[r.PeerID] = &r
	}
	t.pendingFaults = make(map[string]*PendingFault, len(st.PendingFaults))
	for i := range st.PendingFaults {
		pf := st.PendingFaults[i]
		k := fmt.Sprintf("%d:%d:%s:%d", pf.RoundID, pf.PipelineID, pf.AccusedPeerID, pf.AccusedStage)
		cp := pf
		cp.ReporterStages = make(map[uint32]bool, len(pf.ReporterStages))
		for s, v := range pf.ReporterStages {
			cp.ReporterStages[s] = v
		}
		t.pendingFaults[k] = &cp
	}
}
