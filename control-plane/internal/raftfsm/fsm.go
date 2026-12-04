// Package raftfsm implements the deterministic HashiCorp Raft FSM backed by BoltDB,
// RFC 6962 Merkle Transparency Log, admission gates, reliability scoring, fenced micro-shard
// leases, and Commit-Reveal drand VRF scheduling with full snapshotting.
package raftfsm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/admission"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/leases"
	"github.com/dmoe/control-plane/internal/merklelog"
	"github.com/dmoe/control-plane/internal/reliability"
	"github.com/dmoe/control-plane/internal/scheduler"
)

// CommandType identifies deterministic state transitions applied through Raft.
type CommandType string

const (
	CmdAppendLog          CommandType = "append_log"
	CmdRecordAnchor       CommandType = "record_anchor"
	CmdRecordEquivocation CommandType = "record_equivocation"

	// Phase 2 control-plane state transitions
	CmdSubmitTelemetry  CommandType = "submit_telemetry"
	CmdEnqueueShards    CommandType = "enqueue_shards"
	CmdRequestLease     CommandType = "request_lease"
	CmdCommitLease      CommandType = "commit_lease"
	CmdCommitRoster     CommandType = "commit_roster"
	CmdRevealRound      CommandType = "reveal_round"
	CmdRecordCleanRound       CommandType = "record_clean_round"
	CmdReportFault            CommandType = "report_fault"
	CmdEvictPeer              CommandType = "evict_peer"
	CmdRegisterAuditChallenge CommandType = "register_audit_challenge"
	CmdConsumeAuditVerdict    CommandType = "consume_audit_verdict"
)

// FSMConfig configures all control-plane subsystems hosted inside the deterministic Raft FSM.
type FSMConfig struct {
	ClusterID         string
	CoordinatorKey    *crypto.KeyPair
	AdmissionConfig   admission.Config
	ASNLookup         admission.ASNLookup
	ReliabilityConfig reliability.Config
	LeaseConfig       leases.Config
	SchedulerConfig   scheduler.Config
	BeaconVerifier    scheduler.BeaconVerifier
}

// Command is the JSON-encoded deterministic Raft log entry payload.
type Command struct {
	Type             CommandType                 `json:"type"`
	EntryType        transparencyv1.LogEntryType `json:"entry_type,omitempty"`
	RoundID          uint64                      `json:"round_id,omitempty"`
	TimestampUnixMs  int64                       `json:"timestamp_unix_ms"`
	Payload          []byte                      `json:"payload,omitempty"`
	AnchorProto      []byte                      `json:"anchor_proto,omitempty"`
	EquivProto       []byte                      `json:"equiv_proto,omitempty"`
	TelemetryProto   []byte                      `json:"telemetry_proto,omitempty"`
	Shards           []leases.MicroShard         `json:"shards,omitempty"`
	PeerID           string                      `json:"peer_id,omitempty"`
	PeerIDs          []string                    `json:"peer_ids,omitempty"`
	CommitReqProto   []byte                      `json:"commit_req_proto,omitempty"`
	FaultReportProto []byte                      `json:"fault_report_proto,omitempty"`
	CommitDrandRound uint64                      `json:"commit_drand_round,omitempty"`
	RoundStartUnixMs int64                       `json:"round_start_unix_ms,omitempty"`
	CheckpointBlake3 string                      `json:"checkpoint_blake3,omitempty"`
	DrandRandomness     []byte `json:"drand_randomness,omitempty"`
	DrandSignature      []byte `json:"drand_signature,omitempty"`
	EvictReason         string `json:"evict_reason,omitempty"`
	AuditChallengeProto []byte `json:"audit_challenge_proto,omitempty"`
	AuditVerdictProto   []byte `json:"audit_verdict_proto,omitempty"`
}

// AuditChallengeRecord tracks an authorized, single-use drand-assigned replay audit challenge.
type AuditChallengeRecord struct {
	ChallengeID    string `json:"challenge_id"`
	RoundID        uint64 `json:"round_id"`
	TargetPeerID   string `json:"target_peer_id"`
	AuditorPeerID  string `json:"auditor_peer_id"`
	Consumed       bool   `json:"consumed"`
	ChallengeProto []byte `json:"challenge_proto"`
}

// RoundState stores the committed roster and revealed VRF assignments for a training round.
type RoundState struct {
	RoundID          uint64
	Commitment       *controlv1.VRFCommitment
	Roster           []*controlv1.RosterLeaf
	CheckpointBlake3 string
	Revealed         bool
	Schedule         *scheduler.RoundSchedule
}

// ApplyResult is returned by FSM.Apply for every committed Raft command.
type ApplyResult struct {
	Entry         *transparencyv1.TransparencyLogEntry
	STH           *transparencyv1.SignedTreeHead
	TelemetryAck  *controlv1.TelemetryAck
	LeaseGrant    *controlv1.LeaseGrant
	CommitAck     *controlv1.CommitAck
	FaultAck      *controlv1.FaultReportAck
	VRFCommitment *controlv1.VRFCommitment
	TargetEvicted bool
	Err           error
}

// FSM implements raft.FSM deterministically across all coordinator replicas.
type FSM struct {
	mu             sync.RWMutex
	coordKey       *crypto.KeyPair
	log            *merklelog.Log
	latestAnchor   *transparencyv1.TSAAnchorRecord
	equivocations  []*transparencyv1.EquivocationProof
	admission      *admission.Registry
	reliability    *reliability.Tracker
	leases         *leases.Broker
	schedCfg       scheduler.Config
	beaconVerifier scheduler.BeaconVerifier
	activeRoundID  uint64
	rounds         map[uint64]*RoundState
	challenges     map[string]*AuditChallengeRecord
}

// NewFSM creates a deterministic Raft FSM with default Phase 2 subsystem configs.
func NewFSM(clusterID string, coordinatorKey *crypto.KeyPair) (*FSM, error) {
	return NewFSMWithConfig(FSMConfig{
		ClusterID:         clusterID,
		CoordinatorKey:    coordinatorKey,
		AdmissionConfig:   admission.DefaultConfig(),
		ReliabilityConfig: reliability.DefaultConfig(),
		LeaseConfig:       leases.DefaultConfig(),
		SchedulerConfig:   scheduler.DefaultConfig(),
	})
}

// NewFSMWithConfig creates a deterministic Raft FSM with explicit subsystem configurations.
func NewFSMWithConfig(cfg FSMConfig) (*FSM, error) {
	if cfg.ClusterID == "" {
		cfg.ClusterID = "dmoe-cluster-v1"
	}
	ml, err := merklelog.New(cfg.ClusterID, cfg.CoordinatorKey)
	if err != nil {
		return nil, err
	}
	broker, err := leases.NewBroker(cfg.LeaseConfig, cfg.CoordinatorKey)
	if err != nil {
		return nil, err
	}
	return &FSM{
		coordKey:       cfg.CoordinatorKey,
		log:            ml,
		admission:      admission.NewRegistry(cfg.AdmissionConfig, cfg.ASNLookup),
		reliability:    reliability.NewTracker(cfg.ReliabilityConfig),
		leases:         broker,
		schedCfg:       cfg.SchedulerConfig,
		beaconVerifier: cfg.BeaconVerifier,
		rounds:         make(map[uint64]*RoundState),
		challenges:     make(map[string]*AuditChallengeRecord),
	}, nil
}

// CoordinatorPubKey returns the trusted cluster coordinator Ed25519 public key.
func (f *FSM) CoordinatorPubKey() []byte {
	return f.coordKey.PublicKey()
}

// GetPendingAuditChallenges returns all unconsumed replay audit challenges assigned to auditorPeerID.
func (f *FSM) GetPendingAuditChallenges(auditorPeerID string) []*dataplanev1.ReplayAuditChallenge {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ids := make([]string, 0)
	for id, rec := range f.challenges {
		if !rec.Consumed && rec.AuditorPeerID == auditorPeerID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	out := make([]*dataplanev1.ReplayAuditChallenge, 0, len(ids))
	for _, id := range ids {
		var ch dataplanev1.ReplayAuditChallenge
		if err := proto.Unmarshal(f.challenges[id].ChallengeProto, &ch); err == nil {
			out = append(out, &ch)
		}
	}
	return out
}

// Log returns the underlying RFC 6962 Merkle Transparency Log for read-only proof queries.
func (f *FSM) Log() *merklelog.Log {
	return f.log
}

// ActiveRoundID returns the most recently revealed training round ID.
func (f *FSM) ActiveRoundID() uint64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.activeRoundID
}

// SchedulerConfig returns the active VRF scheduler config.
func (f *FSM) SchedulerConfig() scheduler.Config {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.schedCfg
}

// LatestAnchor returns a clone of the most recent RFC 3161 TSA anchor record, or nil if none.
func (f *FSM) LatestAnchor() *transparencyv1.TSAAnchorRecord {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.latestAnchor == nil {
		return nil
	}
	return proto.Clone(f.latestAnchor).(*transparencyv1.TSAAnchorRecord)
}

// Equivocations returns clones of all recorded equivocation proofs.
func (f *FSM) Equivocations() []*transparencyv1.EquivocationProof {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]*transparencyv1.EquivocationProof, len(f.equivocations))
	for i, p := range f.equivocations {
		out[i] = proto.Clone(p).(*transparencyv1.EquivocationProof)
	}
	return out
}

// GetPeerReliability returns a peer's reliability record.
func (f *FSM) GetPeerReliability(peerID string) (reliability.Record, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.reliability.Get(peerID)
}

// GetPeerAdmission returns a peer's EWMA admission state.
func (f *FSM) GetPeerAdmission(peerID string) (*admission.PeerState, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.admission.GetPeer(peerID)
}

// GetAllPeers returns all admitted peers' reliability & admission summaries in sorted peer_id order.
func (f *FSM) GetAllPeers() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	snap := f.reliability.Snapshot()
	ids := make([]string, len(snap.Records))
	for i, r := range snap.Records {
		ids[i] = r.PeerID
	}
	return ids
}

// GetRoundShards returns deterministic copies of all micro-shard lease records for roundID.
func (f *FSM) GetRoundShards(roundID uint64) []leases.MicroShard {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.leases.GetRoundShards(roundID)
}

// GetRoundFaults returns deterministic copies of all recorded pipeline faults for roundID.
func (f *FSM) GetRoundFaults(roundID uint64) []reliability.PendingFault {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.reliability.GetRoundFaults(roundID)
}

// GetAuditChallengeStatus returns a copy of the registered ReplayAuditChallenge record.
func (f *FSM) GetAuditChallengeStatus(challengeID string) (AuditChallengeRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rec, ok := f.challenges[challengeID]
	if !ok {
		return AuditChallengeRecord{}, false
	}
	cp := *rec
	cp.ChallengeProto = append([]byte(nil), rec.ChallengeProto...)
	return cp, true
}

// GetRoundAssignments returns all revealed TierAssignments for roundID.
func (f *FSM) GetRoundAssignments(roundID uint64) (map[string]*controlv1.TierAssignment, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rs, ok := f.rounds[roundID]
	if !ok || !rs.Revealed || rs.Schedule == nil {
		return nil, fmt.Errorf("round %d not revealed", roundID)
	}
	out := make(map[string]*controlv1.TierAssignment, len(rs.Schedule.Assignments))
	for k, v := range rs.Schedule.Assignments {
		out[k] = proto.Clone(v).(*controlv1.TierAssignment)
	}
	return out, nil
}

// GetRoundRoster returns clones of the committed VRFCommitment and frozen sorted Roster for roundID.
func (f *FSM) GetRoundRoster(roundID uint64) (*controlv1.VRFCommitment, []*controlv1.RosterLeaf, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rs, ok := f.rounds[roundID]
	if !ok {
		return nil, nil, fmt.Errorf("round %d not found", roundID)
	}
	roster := make([]*controlv1.RosterLeaf, len(rs.Roster))
	for i, l := range rs.Roster {
		roster[i] = proto.Clone(l).(*controlv1.RosterLeaf)
	}
	return proto.Clone(rs.Commitment).(*controlv1.VRFCommitment), roster, nil
}

// GetTierAssignment returns a clone of the peer's deterministic TierAssignment for roundID.
func (f *FSM) GetTierAssignment(roundID uint64, peerID string) (*controlv1.TierAssignment, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rs, ok := f.rounds[roundID]
	if !ok {
		return nil, fmt.Errorf("round %d not found", roundID)
	}
	if !rs.Revealed || rs.Schedule == nil {
		return nil, fmt.Errorf("round %d randomness not yet revealed", roundID)
	}
	asgn, ok := rs.Schedule.Assignments[peerID]
	if !ok {
		return nil, fmt.Errorf("peer %q not assigned in round %d", peerID, roundID)
	}
	cp := proto.Clone(asgn).(*controlv1.TierAssignment)
	cp.LatestSth = f.log.GetSTH()
	return cp, nil
}

// Apply deterministically applies a committed Raft log entry to the FSM.
func (f *FSM) Apply(rlog *raft.Log) any {
	var cmd Command
	if err := json.Unmarshal(rlog.Data, &cmd); err != nil {
		return &ApplyResult{Err: fmt.Errorf("unmarshal raft command: %w", err)}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch cmd.Type {
	case CmdAppendLog:
		entry, sth, err := f.log.Append(cmd.EntryType, cmd.RoundID, rlog.Term, cmd.TimestampUnixMs, cmd.Payload)
		return &ApplyResult{Entry: entry, STH: sth, Err: err}

	case CmdRecordAnchor:
		var rec transparencyv1.TSAAnchorRecord
		if err := proto.Unmarshal(cmd.AnchorProto, &rec); err != nil {
			return &ApplyResult{Err: fmt.Errorf("unmarshal TSAAnchorRecord: %w", err)}
		}
		entry, sth, err := f.log.Append(
			transparencyv1.LogEntryType_LOG_ENTRY_TYPE_TSA_ANCHOR,
			cmd.RoundID,
			rlog.Term,
			cmd.TimestampUnixMs,
			cmd.AnchorProto,
		)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		f.latestAnchor = &rec
		return &ApplyResult{Entry: entry, STH: sth}

	case CmdRecordEquivocation:
		var eq transparencyv1.EquivocationProof
		if err := proto.Unmarshal(cmd.EquivProto, &eq); err != nil {
			return &ApplyResult{Err: fmt.Errorf("unmarshal EquivocationProof: %w", err)}
		}
		entry, sth, err := f.log.Append(
			transparencyv1.LogEntryType_LOG_ENTRY_TYPE_EQUIVOCATION_ALERT,
			cmd.RoundID,
			rlog.Term,
			cmd.TimestampUnixMs,
			cmd.EquivProto,
		)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		f.equivocations = append(f.equivocations, &eq)
		return &ApplyResult{Entry: entry, STH: sth}

	case CmdSubmitTelemetry:
		var rep controlv1.TelemetryReport
		if err := proto.Unmarshal(cmd.TelemetryProto, &rep); err != nil {
			return &ApplyResult{Err: fmt.Errorf("unmarshal TelemetryReport: %w", err)}
		}
		if rep.Identity != nil {
			if rec, exists := f.reliability.Get(rep.Identity.PeerId); exists && rec.Status == controlv1.PeerStatus_PEER_STATUS_EVICTED {
				return &ApplyResult{Err: fmt.Errorf("peer %q is permanently evicted", rep.Identity.PeerId)}
			}
		}
		st, err := f.admission.UpdateTelemetry(&rep)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		rec := f.reliability.EnsurePeer(st.Identity.PeerId)
		effTier := f.reliability.EffectiveTier(st.Identity.PeerId, st.HardwareTier)
		sth := f.log.GetSTH()
		return &ApplyResult{
			STH: sth,
			TelemetryAck: &controlv1.TelemetryAck{
				Accepted:               effTier != controlv1.Tier_TIER_UNSPECIFIED,
				CurrentTier:            effTier,
				Status:                 rec.Status,
				ReliabilityScore:       rec.Score,
				ConsecutiveCleanRounds: rec.ConsecutiveCleanRounds,
				LatestSth:              sth,
			},
		}

	case CmdEnqueueShards:
		if err := f.leases.EnqueueShards(cmd.RoundID, cmd.Shards); err != nil {
			return &ApplyResult{Err: err}
		}
		return &ApplyResult{STH: f.log.GetSTH()}

	case CmdRequestLease:
		if rec, exists := f.reliability.Get(cmd.PeerID); exists && rec.Status == controlv1.PeerStatus_PEER_STATUS_EVICTED {
			return &ApplyResult{Err: fmt.Errorf("peer %q is permanently evicted", cmd.PeerID)}
		}
		if rs, ok := f.rounds[cmd.RoundID]; ok && rs.Revealed && rs.Schedule != nil {
			if _, assigned := rs.Schedule.Assignments[cmd.PeerID]; !assigned {
				return &ApplyResult{Err: fmt.Errorf("peer %q is not assigned to round %d", cmd.PeerID, cmd.RoundID)}
			}
		}
		grant, err := f.leases.RequestLease(cmd.RoundID, cmd.PeerID, cmd.TimestampUnixMs)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		return &ApplyResult{LeaseGrant: grant, STH: f.log.GetSTH()}

	case CmdCommitLease:
		var req controlv1.CommitRequest
		if err := proto.Unmarshal(cmd.CommitReqProto, &req); err != nil {
			return &ApplyResult{Err: fmt.Errorf("unmarshal CommitRequest: %w", err)}
		}
		if rec, exists := f.reliability.Get(req.PeerId); exists && rec.Status == controlv1.PeerStatus_PEER_STATUS_EVICTED {
			return &ApplyResult{Err: fmt.Errorf("peer %q is permanently evicted", req.PeerId)}
		}
		ack, fencePayload, err := f.leases.CommitLease(&req, cmd.TimestampUnixMs)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		if ack.Status == controlv1.CommitStatus_COMMIT_STATUS_ACCEPTED {
			entry, sth, err := f.log.Append(
				transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT,
				req.RoundId,
				rlog.Term,
				cmd.TimestampUnixMs,
				fencePayload,
			)
			if err != nil {
				return &ApplyResult{Err: err}
			}
			ack.LogLeafIndex = entry.LeafIndex
			ack.LatestSth = sth
			return &ApplyResult{Entry: entry, STH: sth, CommitAck: ack}
		}
		ack.LatestSth = f.log.GetSTH()
		return &ApplyResult{STH: ack.LatestSth, CommitAck: ack}

	case CmdCommitRoster:
		if _, exists := f.rounds[cmd.RoundID]; exists {
			return &ApplyResult{Err: fmt.Errorf("round %d roster already committed", cmd.RoundID)}
		}
		peers := f.admission.AllPeersSorted()
		roster := make([]*controlv1.RosterLeaf, 0, len(peers))
		for _, p := range peers {
			effTier := f.reliability.EffectiveTier(p.Identity.PeerId, p.HardwareTier)
			if effTier == controlv1.Tier_TIER_UNSPECIFIED {
				continue
			}
			rec := f.reliability.EnsurePeer(p.Identity.PeerId)
			roster = append(roster, &controlv1.RosterLeaf{
				Identity:               p.Identity,
				EligibleTier:           effTier,
				ReliabilityScore:       rec.Score,
				BenchmarkStepLatencyMs: p.EWMABenchStepLatencyMs,
				ConsecutiveCleanRounds: rec.ConsecutiveCleanRounds,
			})
		}
		comm, sorted, err := scheduler.BuildRosterCommitment(
			f.schedCfg,
			cmd.RoundID,
			cmd.CommitDrandRound,
			cmd.RoundStartUnixMs,
			roster,
			f.coordKey,
		)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		commPayload := scheduler.CanonicalVRFCommitmentPayload(comm)
		entry, sth, err := f.log.Append(
			transparencyv1.LogEntryType_LOG_ENTRY_TYPE_ROSTER_COMMITMENT,
			cmd.RoundID,
			rlog.Term,
			cmd.TimestampUnixMs,
			commPayload,
		)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		comm.LogLeafIndex = entry.LeafIndex
		f.rounds[cmd.RoundID] = &RoundState{
			RoundID:          cmd.RoundID,
			Commitment:       comm,
			Roster:           sorted,
			CheckpointBlake3: cmd.CheckpointBlake3,
		}
		return &ApplyResult{
			Entry:         entry,
			STH:           sth,
			VRFCommitment: proto.Clone(comm).(*controlv1.VRFCommitment),
		}

	case CmdRevealRound:
		rs, ok := f.rounds[cmd.RoundID]
		if !ok {
			return &ApplyResult{Err: fmt.Errorf("cannot reveal round %d: roster not committed", cmd.RoundID)}
		}
		if rs.Revealed {
			return &ApplyResult{Err: fmt.Errorf("round %d randomness already revealed", cmd.RoundID)}
		}
		if f.beaconVerifier == nil {
			return &ApplyResult{Err: errors.New("beaconVerifier not configured in FSM")}
		}
		revealedComm := proto.Clone(rs.Commitment).(*controlv1.VRFCommitment)
		revealedComm.DrandRandomness = append([]byte(nil), cmd.DrandRandomness...)
		revealedComm.DrandSignature = append([]byte(nil), cmd.DrandSignature...)

		sched, err := scheduler.ComputeAssignments(
			f.schedCfg,
			revealedComm,
			rs.Roster,
			f.beaconVerifier,
			rs.CheckpointBlake3,
		)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		rs.Commitment = revealedComm
		rs.Revealed = true
		rs.Schedule = sched
		if cmd.RoundID > f.activeRoundID {
			f.activeRoundID = cmd.RoundID
		}
		return &ApplyResult{
			STH:           f.log.GetSTH(),
			VRFCommitment: proto.Clone(revealedComm).(*controlv1.VRFCommitment),
		}

	case CmdRecordCleanRound:
		for _, pid := range cmd.PeerIDs {
			f.reliability.RecordCleanRound(pid)
		}
		return &ApplyResult{STH: f.log.GetSTH()}

	case CmdReportFault:
		var rep controlv1.FaultReport
		if err := proto.Unmarshal(cmd.FaultReportProto, &rep); err != nil {
			return &ApplyResult{Err: fmt.Errorf("unmarshal FaultReport: %w", err)}
		}
		if f.activeRoundID > 0 && rep.RoundId != f.activeRoundID {
			return &ApplyResult{Err: fmt.Errorf("fault report round %d != active round %d", rep.RoundId, f.activeRoundID)}
		}
		rs, ok := f.rounds[rep.RoundId]
		if !ok || !rs.Revealed || rs.Schedule == nil {
			return &ApplyResult{Err: fmt.Errorf("round %d pipeline roster not found", rep.RoundId)}
		}
		stages, ok := rs.Schedule.Pipelines[rep.PipelineId]
		if !ok {
			return &ApplyResult{Err: fmt.Errorf("pipeline %d not found in round %d", rep.PipelineId, rep.RoundId)}
		}
		roster := &reliability.PipelineRoster{
			RoundID:    rep.RoundId,
			PipelineID: rep.PipelineId,
			Stages:     stages,
		}
		penaltyApplied, spillover, _, err := f.reliability.SubmitFaultReport(&rep, roster)
		if err != nil {
			return &ApplyResult{Err: err}
		}
		var entry *transparencyv1.TransparencyLogEntry
		sth := f.log.GetSTH()
		if penaltyApplied {
			entry, sth, err = f.log.Append(
				transparencyv1.LogEntryType_LOG_ENTRY_TYPE_FAULT_PENALTY,
				rep.RoundId,
				rlog.Term,
				cmd.TimestampUnixMs,
				reliability.CanonicalFaultReportPayload(&rep),
			)
			if err != nil {
				return &ApplyResult{Err: err}
			}
		}
		return &ApplyResult{
			Entry: entry,
			STH:   sth,
			FaultAck: &controlv1.FaultReportAck{
				Accepted:         true,
				PenaltyApplied:   penaltyApplied,
				SpilloverToTier3: spillover,
				LatestSth:        sth,
			},
		}

	case CmdEvictPeer:
		f.reliability.EvictPeer(cmd.PeerID)
		entry, sth, err := f.log.Append(
			transparencyv1.LogEntryType_LOG_ENTRY_TYPE_AUDIT_EVICTION,
			cmd.RoundID,
			rlog.Term,
			cmd.TimestampUnixMs,
			[]byte(cmd.PeerID+":"+cmd.EvictReason),
		)
		return &ApplyResult{Entry: entry, STH: sth, TargetEvicted: true, Err: err}

	case CmdRegisterAuditChallenge:
		var ch dataplanev1.ReplayAuditChallenge
		if err := proto.Unmarshal(cmd.AuditChallengeProto, &ch); err != nil {
			return &ApplyResult{Err: fmt.Errorf("unmarshal ReplayAuditChallenge: %w", err)}
		}
		if ch.ChallengeId == "" || ch.TargetPeerId == "" || ch.AuditorPeerId == "" {
			return &ApplyResult{Err: errors.New("audit challenge missing required fields")}
		}
		if ch.TargetPeerId == ch.AuditorPeerId {
			return &ApplyResult{Err: errors.New("auditor cannot audit itself")}
		}
		if _, exists := f.challenges[ch.ChallengeId]; exists {
			return &ApplyResult{Err: fmt.Errorf("audit challenge %q already registered", ch.ChallengeId)}
		}
		f.challenges[ch.ChallengeId] = &AuditChallengeRecord{
			ChallengeID:    ch.ChallengeId,
			RoundID:        ch.RoundId,
			TargetPeerID:   ch.TargetPeerId,
			AuditorPeerID:  ch.AuditorPeerId,
			Consumed:       false,
			ChallengeProto: append([]byte(nil), cmd.AuditChallengeProto...),
		}
		return &ApplyResult{STH: f.log.GetSTH()}

	case CmdConsumeAuditVerdict:
		var v dataplanev1.ReplayAuditVerdict
		if err := proto.Unmarshal(cmd.AuditVerdictProto, &v); err != nil {
			return &ApplyResult{Err: fmt.Errorf("unmarshal ReplayAuditVerdict: %w", err)}
		}
		ch, ok := f.challenges[v.ChallengeId]
		if !ok {
			return &ApplyResult{Err: fmt.Errorf("unauthorized audit verdict: unknown challenge_id %q", v.ChallengeId)}
		}
		if ch.Consumed {
			return &ApplyResult{Err: fmt.Errorf("audit challenge %q already consumed", v.ChallengeId)}
		}
		if ch.AuditorPeerID != v.AuditorPeerId || ch.TargetPeerID != v.TargetPeerId || ch.RoundID != v.RoundId {
			return &ApplyResult{Err: fmt.Errorf("unauthorized audit verdict: challenge %q assignment mismatch", v.ChallengeId)}
		}
		audRec, exists := f.reliability.Get(v.AuditorPeerId)
		if !exists || audRec.Status != controlv1.PeerStatus_PEER_STATUS_ACTIVE {
			return &ApplyResult{Err: fmt.Errorf("auditor %q is not an active peer", v.AuditorPeerId)}
		}
		ch.Consumed = true
		if v.Outcome == dataplanev1.AuditOutcome_AUDIT_OUTCOME_CHEAT_DETECTED {
			f.reliability.EvictPeer(v.TargetPeerId)
			reason := fmt.Sprintf("replay_audit_cheat:challenge=%s:step=%d", v.ChallengeId, v.DivergentStepIndex)
			entry, sth, err := f.log.Append(
				transparencyv1.LogEntryType_LOG_ENTRY_TYPE_AUDIT_EVICTION,
				v.RoundId,
				rlog.Term,
				cmd.TimestampUnixMs,
				[]byte(v.TargetPeerId+":"+reason),
			)
			return &ApplyResult{Entry: entry, STH: sth, TargetEvicted: true, Err: err}
		}
		return &ApplyResult{STH: f.log.GetSTH(), TargetEvicted: false}

	default:
		return &ApplyResult{Err: fmt.Errorf("unknown raft command type %q", cmd.Type)}
	}
}

type snapshotRound struct {
	RoundID          uint64   `json:"round_id"`
	CommitmentProto  []byte   `json:"commitment_proto"`
	RosterProtos     [][]byte `json:"roster_protos"`
	CheckpointBlake3 string   `json:"checkpoint_blake3"`
	Revealed         bool     `json:"revealed"`
}

type snapshotState struct {
	Entries       [][]byte                  `json:"entries"`
	LatestAnchor  []byte                    `json:"latest_anchor,omitempty"`
	Equivocations [][]byte                  `json:"equivocations,omitempty"`
	Admission     []*admission.PeerState    `json:"admission,omitempty"`
	Reliability   reliability.SnapshotState `json:"reliability"`
	Leases        leases.SnapshotState      `json:"leases"`
	ActiveRoundID uint64                    `json:"active_round_id"`
	Rounds        []snapshotRound           `json:"rounds,omitempty"`
	Challenges    []AuditChallengeRecord    `json:"challenges,omitempty"`
}

// Snapshot returns a point-in-time snapshot of the full deterministic control-plane FSM state.
func (f *FSM) Snapshot() (raft.FSMSnapshot, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	rawEntries := f.log.SnapshotEntries()
	encodedEntries := make([][]byte, len(rawEntries))
	for i, e := range rawEntries {
		b, err := proto.Marshal(e)
		if err != nil {
			return nil, fmt.Errorf("marshal entry %d: %w", i, err)
		}
		encodedEntries[i] = b
	}

	var encodedAnchor []byte
	if f.latestAnchor != nil {
		b, err := proto.Marshal(f.latestAnchor)
		if err != nil {
			return nil, fmt.Errorf("marshal latest anchor: %w", err)
		}
		encodedAnchor = b
	}

	encodedEquivs := make([][]byte, len(f.equivocations))
	for i, eq := range f.equivocations {
		b, err := proto.Marshal(eq)
		if err != nil {
			return nil, fmt.Errorf("marshal equivocation %d: %w", i, err)
		}
		encodedEquivs[i] = b
	}

	roundIDs := make([]uint64, 0, len(f.rounds))
	for id := range f.rounds {
		roundIDs = append(roundIDs, id)
	}
	sort.Slice(roundIDs, func(i, j int) bool { return roundIDs[i] < roundIDs[j] })

	snapRounds := make([]snapshotRound, len(roundIDs))
	for i, id := range roundIDs {
		rs := f.rounds[id]
		commB, err := proto.Marshal(rs.Commitment)
		if err != nil {
			return nil, fmt.Errorf("marshal round %d commitment: %w", id, err)
		}
		rosterB := make([][]byte, len(rs.Roster))
		for j, leaf := range rs.Roster {
			lb, err := proto.Marshal(leaf)
			if err != nil {
				return nil, fmt.Errorf("marshal round %d leaf %d: %w", id, j, err)
			}
			rosterB[j] = lb
		}
		snapRounds[i] = snapshotRound{
			RoundID:          rs.RoundID,
			CommitmentProto:  commB,
			RosterProtos:     rosterB,
			CheckpointBlake3: rs.CheckpointBlake3,
			Revealed:         rs.Revealed,
		}
	}

	chIDs := make([]string, 0, len(f.challenges))
	for id := range f.challenges {
		chIDs = append(chIDs, id)
	}
	sort.Strings(chIDs)
	snapChallenges := make([]AuditChallengeRecord, len(chIDs))
	for i, id := range chIDs {
		orig := f.challenges[id]
		snapChallenges[i] = AuditChallengeRecord{
			ChallengeID:    orig.ChallengeID,
			RoundID:        orig.RoundID,
			TargetPeerID:   orig.TargetPeerID,
			AuditorPeerID:  orig.AuditorPeerID,
			Consumed:       orig.Consumed,
			ChallengeProto: append([]byte(nil), orig.ChallengeProto...),
		}
	}

	return &fsmSnapshot{
		state: snapshotState{
			Entries:       encodedEntries,
			LatestAnchor:  encodedAnchor,
			Equivocations: encodedEquivs,
			Admission:     f.admission.Snapshot(),
			Reliability:   f.reliability.Snapshot(),
			Leases:        f.leases.Snapshot(),
			ActiveRoundID: f.activeRoundID,
			Rounds:        snapRounds,
			Challenges:    snapChallenges,
		},
	}, nil
}

// Restore reconstructs the entire FSM, Merkle tree, admission/reliability/lease state, and VRF schedules from snapshot.
func (f *FSM) Restore(rc io.ReadCloser) error {
	defer rc.Close()

	raw, err := io.ReadAll(rc)
	if err != nil {
		return fmt.Errorf("read snapshot: %w", err)
	}
	var st snapshotState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("unmarshal snapshot: %w", err)
	}

	entries := make([]*transparencyv1.TransparencyLogEntry, len(st.Entries))
	for i, b := range st.Entries {
		var e transparencyv1.TransparencyLogEntry
		if err := proto.Unmarshal(b, &e); err != nil {
			return fmt.Errorf("unmarshal snapshot entry %d: %w", i, err)
		}
		entries[i] = &e
	}

	var latestAnchor *transparencyv1.TSAAnchorRecord
	if len(st.LatestAnchor) > 0 {
		var rec transparencyv1.TSAAnchorRecord
		if err := proto.Unmarshal(st.LatestAnchor, &rec); err != nil {
			return fmt.Errorf("unmarshal snapshot anchor: %w", err)
		}
		latestAnchor = &rec
	}

	equivs := make([]*transparencyv1.EquivocationProof, len(st.Equivocations))
	for i, b := range st.Equivocations {
		var eq transparencyv1.EquivocationProof
		if err := proto.Unmarshal(b, &eq); err != nil {
			return fmt.Errorf("unmarshal snapshot equivocation %d: %w", i, err)
		}
		equivs[i] = &eq
	}

	restoredRounds := make(map[uint64]*RoundState, len(st.Rounds))
	for _, sr := range st.Rounds {
		var comm controlv1.VRFCommitment
		if err := proto.Unmarshal(sr.CommitmentProto, &comm); err != nil {
			return fmt.Errorf("unmarshal snapshot commitment round %d: %w", sr.RoundID, err)
		}
		roster := make([]*controlv1.RosterLeaf, len(sr.RosterProtos))
		for j, lb := range sr.RosterProtos {
			var leaf controlv1.RosterLeaf
			if err := proto.Unmarshal(lb, &leaf); err != nil {
				return fmt.Errorf("unmarshal snapshot leaf round %d idx %d: %w", sr.RoundID, j, err)
			}
			roster[j] = &leaf
		}
		rs := &RoundState{
			RoundID:          sr.RoundID,
			Commitment:       &comm,
			Roster:           roster,
			CheckpointBlake3: sr.CheckpointBlake3,
			Revealed:         sr.Revealed,
		}
		if sr.Revealed && f.beaconVerifier != nil {
			sched, err := scheduler.ComputeAssignments(f.schedCfg, &comm, roster, f.beaconVerifier, sr.CheckpointBlake3)
			if err != nil {
				return fmt.Errorf("recompute round %d schedule on restore: %w", sr.RoundID, err)
			}
			rs.Schedule = sched
		}
		restoredRounds[sr.RoundID] = rs
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.log.RestoreFromEntries(entries); err != nil {
		return fmt.Errorf("restore merkle log: %w", err)
	}
	f.latestAnchor = latestAnchor
	f.equivocations = equivs
	f.admission.Restore(st.Admission)
	f.reliability.Restore(st.Reliability)
	f.leases.Restore(st.Leases)
	f.activeRoundID = st.ActiveRoundID
	f.rounds = restoredRounds
	f.challenges = make(map[string]*AuditChallengeRecord, len(st.Challenges))
	for i := range st.Challenges {
		rec := st.Challenges[i]
		cp := rec
		cp.ChallengeProto = append([]byte(nil), rec.ChallengeProto...)
		f.challenges[cp.ChallengeID] = &cp
	}
	return nil
}

type fsmSnapshot struct {
	state snapshotState
}

func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) error {
	data, err := json.Marshal(s.state)
	if err != nil {
		_ = sink.Cancel()
		return err
	}
	if _, err := sink.Write(data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (s *fsmSnapshot) Release() {}
