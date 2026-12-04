// Package leases implements a deterministic pull-based micro-shard lease broker
// with strictly monotonic per-shard fencing tokens and coordinator-signed CommitAcks.
package leases

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sort"
	"time"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	"github.com/dmoe/control-plane/internal/crypto"
)

const (
	// DefaultProductionTTL is the 35-second lease TTL from PLAN.md Section 2.
	DefaultProductionTTL = 35 * time.Second
	// DefaultSimulationTTL is the 3-second fast-clock simulation override from PLAN.md Section 2.
	DefaultSimulationTTL = 3 * time.Second
)

// ShardStatus tracks lifecycle state of a dataset micro-shard.
type ShardStatus string

const (
	ShardQueued    ShardStatus = "queued"
	ShardLeased    ShardStatus = "leased"
	ShardCommitted ShardStatus = "committed"
)

// MicroShard represents a single content-addressed dataset micro-shard.
type MicroShard struct {
	RoundID         uint64      `json:"round_id"`
	ShardID         string      `json:"shard_id"`
	DatasetOffset   uint64      `json:"dataset_offset"`
	TokenCount      uint32      `json:"token_count"`
	FencingToken    uint64      `json:"fencing_token"`
	Status          ShardStatus `json:"status"`
	HolderPeerID    string      `json:"holder_peer_id,omitempty"`
	IssuedUnixMs    int64       `json:"issued_unix_ms,omitempty"`
	ExpiresUnixMs   int64       `json:"expires_unix_ms,omitempty"`
	CommittedTokens uint32      `json:"committed_tokens,omitempty"`
}

// Config configures the micro-shard lease broker.
type Config struct {
	LeaseTTL time.Duration
}

// DefaultConfig returns the PLAN.md Section 2 production defaults.
func DefaultConfig() Config {
	return Config{
		LeaseTTL: DefaultProductionTTL,
	}
}

// Broker manages pull-based micro-shard queues and monotonic fencing tokens deterministically inside Raft FSM.
type Broker struct {
	cfg            Config
	coordinatorKey *crypto.KeyPair
	// rounds[roundID] stores shards in deterministic queue order; shardIndex maps shard_id -> *MicroShard.
	roundOrder map[uint64][]string
	shards     map[uint64]map[string]*MicroShard
}

// NewBroker creates a new fenced micro-shard lease broker.
func NewBroker(cfg Config, coordinatorKey *crypto.KeyPair) (*Broker, error) {
	if coordinatorKey == nil {
		return nil, errors.New("coordinator signing key is required")
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = DefaultProductionTTL
	}
	return &Broker{
		cfg:            cfg,
		coordinatorKey: coordinatorKey,
		roundOrder:     make(map[uint64][]string),
		shards:         make(map[uint64]map[string]*MicroShard),
	}, nil
}

// EnqueueShards adds content-addressed micro-shards to roundID's pull queue.
func (b *Broker) EnqueueShards(roundID uint64, specs []MicroShard) error {
	if _, ok := b.shards[roundID]; !ok {
		b.shards[roundID] = make(map[string]*MicroShard)
	}
	for _, s := range specs {
		if s.ShardID == "" {
			return errors.New("shard_id is required")
		}
		if _, exists := b.shards[roundID][s.ShardID]; exists {
			continue
		}
		cp := s
		cp.RoundID = roundID
		cp.Status = ShardQueued
		cp.FencingToken = 0
		b.shards[roundID][cp.ShardID] = &cp
		b.roundOrder[roundID] = append(b.roundOrder[roundID], cp.ShardID)
	}
	return nil
}

// GenerateDeterministicShards creates `count` content-addressed micro-shards for a round.
func GenerateDeterministicShards(roundID uint64, baseOffset uint64, count int, tokensPerShard uint32) []MicroShard {
	out := make([]MicroShard, count)
	for i := 0; i < count; i++ {
		offset := baseOffset + uint64(i)*uint64(tokensPerShard)
		h := sha256.New()
		var buf [20]byte
		binary.BigEndian.PutUint64(buf[0:8], roundID)
		binary.BigEndian.PutUint64(buf[8:16], offset)
		binary.BigEndian.PutUint32(buf[16:20], tokensPerShard)
		h.Write([]byte("dmoe-microshard-v1:"))
		h.Write(buf[:])
		sum := h.Sum(nil)
		out[i] = MicroShard{
			RoundID:       roundID,
			ShardID:       "shard:" + hex.EncodeToString(sum[:16]),
			DatasetOffset: offset,
			TokenCount:    tokensPerShard,
		}
	}
	return out
}

// CanonicalLeaseGrantPayload deterministically encodes LeaseGrant fields for coordinator Ed25519 signing.
func CanonicalLeaseGrantPayload(g *controlv1.LeaseGrant) []byte {
	sBytes := []byte(g.ShardId)
	buf := make([]byte, 0, 8+4+len(sBytes)+8+8+4+8+8)
	buf = binary.BigEndian.AppendUint64(buf, g.RoundId)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(sBytes)))
	buf = append(buf, sBytes...)
	buf = binary.BigEndian.AppendUint64(buf, g.FencingToken)
	buf = binary.BigEndian.AppendUint64(buf, g.DatasetOffset)
	buf = binary.BigEndian.AppendUint32(buf, g.TokenCount)
	buf = binary.BigEndian.AppendUint64(buf, uint64(g.IssuedUnixMs))
	buf = binary.BigEndian.AppendUint64(buf, uint64(g.ExpiresUnixMs))
	return buf
}

// RequestLease grants either an expired-TTL micro-shard (incrementing its fencing_token) or
// the next queued micro-shard (setting fencing_token = 1). Deterministic for a given nowUnixMs.
func (b *Broker) RequestLease(roundID uint64, peerID string, nowUnixMs int64) (*controlv1.LeaseGrant, error) {
	if peerID == "" {
		return nil, errors.New("peer_id is required")
	}
	order := b.roundOrder[roundID]
	shardMap := b.shards[roundID]
	if len(order) == 0 {
		return &controlv1.LeaseGrant{Granted: false, RoundId: roundID}, nil
	}

	var chosen *MicroShard
	// Priority 1: Reclaim any expired uncommitted lease (monotonic fencing token increment).
	for _, id := range order {
		s := shardMap[id]
		if s.Status == ShardLeased && nowUnixMs >= s.ExpiresUnixMs {
			chosen = s
			break
		}
	}
	// Priority 2: Pop next unleased shard in deterministic queue order.
	if chosen == nil {
		for _, id := range order {
			s := shardMap[id]
			if s.Status == ShardQueued {
				chosen = s
				break
			}
		}
	}
	if chosen == nil {
		return &controlv1.LeaseGrant{Granted: false, RoundId: roundID}, nil
	}

	chosen.FencingToken++
	chosen.Status = ShardLeased
	chosen.HolderPeerID = peerID
	chosen.IssuedUnixMs = nowUnixMs
	chosen.ExpiresUnixMs = nowUnixMs + b.cfg.LeaseTTL.Milliseconds()

	grant := &controlv1.LeaseGrant{
		Granted:       true,
		RoundId:       roundID,
		ShardId:       chosen.ShardID,
		FencingToken:  chosen.FencingToken,
		DatasetOffset: chosen.DatasetOffset,
		TokenCount:    chosen.TokenCount,
		IssuedUnixMs:  chosen.IssuedUnixMs,
		ExpiresUnixMs: chosen.ExpiresUnixMs,
	}
	grant.CoordinatorSig = b.coordinatorKey.SignDomain(crypto.DomainLeaseGrant, CanonicalLeaseGrantPayload(grant))
	return grant, nil
}

// CommitLease validates (shard_id, fencing_token) against the highest issued token.
// Rejects zombie/stale commits with COMMIT_STATUS_REJECT_STALE; otherwise marks the shard committed
// and returns a coordinator-signed CommitAck + canonical fence payload for Merkle Transparency Log insertion.
func (b *Broker) CommitLease(req *controlv1.CommitRequest, nowUnixMs int64) (*controlv1.CommitAck, []byte, error) {
	if req == nil || req.PeerId == "" || req.ShardId == "" {
		return nil, nil, errors.New("invalid CommitRequest")
	}
	shardMap, ok := b.shards[req.RoundId]
	if !ok {
		return &controlv1.CommitAck{
			Status:       controlv1.CommitStatus_COMMIT_STATUS_REJECT_INVALID,
			RoundId:      req.RoundId,
			PeerId:       req.PeerId,
			ShardId:      req.ShardId,
			FencingToken: req.FencingToken,
		}, nil, nil
	}
	shard, ok := shardMap[req.ShardId]
	if !ok {
		return &controlv1.CommitAck{
			Status:       controlv1.CommitStatus_COMMIT_STATUS_REJECT_INVALID,
			RoundId:      req.RoundId,
			PeerId:       req.PeerId,
			ShardId:      req.ShardId,
			FencingToken: req.FencingToken,
		}, nil, nil
	}

	// Strictly enforce monotonic fencing token, active holder, uncommitted state, and TTL window.
	if shard.Status == ShardCommitted ||
		shard.Status != ShardLeased ||
		req.FencingToken != shard.FencingToken ||
		req.PeerId != shard.HolderPeerID ||
		nowUnixMs > shard.ExpiresUnixMs {
		return &controlv1.CommitAck{
			Status:              controlv1.CommitStatus_COMMIT_STATUS_REJECT_STALE,
			RoundId:             req.RoundId,
			PeerId:              req.PeerId,
			ShardId:             req.ShardId,
			FencingToken:        req.FencingToken,
			CurrentHighestToken: shard.FencingToken,
		}, nil, nil
	}

	if req.TokensProcessed != 0 && req.TokensProcessed != shard.TokenCount {
		return &controlv1.CommitAck{
			Status:              controlv1.CommitStatus_COMMIT_STATUS_REJECT_INVALID,
			RoundId:             req.RoundId,
			PeerId:              req.PeerId,
			ShardId:             req.ShardId,
			FencingToken:        req.FencingToken,
			CurrentHighestToken: shard.FencingToken,
		}, nil, nil
	}
	tokens := shard.TokenCount
	shard.Status = ShardCommitted
	shard.CommittedTokens = tokens

	ackPayload := crypto.CanonicalCommitAckPayload(
		req.RoundId,
		req.PeerId,
		req.ShardId,
		req.FencingToken,
		tokens,
	)
	coordSig := b.coordinatorKey.SignDomain(crypto.DomainCommitAck, ackPayload)

	ack := &controlv1.CommitAck{
		Status:              controlv1.CommitStatus_COMMIT_STATUS_ACCEPTED,
		RoundId:             req.RoundId,
		PeerId:              req.PeerId,
		ShardId:             req.ShardId,
		FencingToken:        req.FencingToken,
		TokensProcessed:     tokens,
		CurrentHighestToken: shard.FencingToken,
		CoordinatorSig:      coordSig,
	}
	return ack, ackPayload, nil
}

// GetShard returns a copy of a micro-shard's state.
func (b *Broker) GetShard(roundID uint64, shardID string) (MicroShard, bool) {
	sm, ok := b.shards[roundID]
	if !ok {
		return MicroShard{}, false
	}
	s, ok := sm[shardID]
	if !ok {
		return MicroShard{}, false
	}
	return *s, true
}

// GetRoundShards returns deterministic copies of all micro-shards for roundID.
func (b *Broker) GetRoundShards(roundID uint64) []MicroShard {
	order := b.roundOrder[roundID]
	sm := b.shards[roundID]
	out := make([]MicroShard, 0, len(order))
	for _, id := range order {
		if s, ok := sm[id]; ok {
			out = append(out, *s)
		}
	}
	return out
}

// SnapshotState holds deterministic lease broker state for Raft snapshotting.
type SnapshotState struct {
	Shards []MicroShard `json:"shards"`
}

// Snapshot serializes all rounds' micro-shards in deterministic order.
func (b *Broker) Snapshot() SnapshotState {
	rounds := make([]uint64, 0, len(b.roundOrder))
	for r := range b.roundOrder {
		rounds = append(rounds, r)
	}
	sort.Slice(rounds, func(i, j int) bool { return rounds[i] < rounds[j] })

	var out []MicroShard
	for _, r := range rounds {
		for _, id := range b.roundOrder[r] {
			out = append(out, *b.shards[r][id])
		}
	}
	return SnapshotState{Shards: out}
}

// Restore reconstructs lease broker state from a Raft snapshot.
func (b *Broker) Restore(st SnapshotState) {
	b.roundOrder = make(map[uint64][]string)
	b.shards = make(map[uint64]map[string]*MicroShard)
	for i := range st.Shards {
		s := st.Shards[i]
		if _, ok := b.shards[s.RoundID]; !ok {
			b.shards[s.RoundID] = make(map[string]*MicroShard)
		}
		cp := s
		b.shards[s.RoundID][cp.ShardID] = &cp
		b.roundOrder[s.RoundID] = append(b.roundOrder[s.RoundID], cp.ShardID)
	}
}
