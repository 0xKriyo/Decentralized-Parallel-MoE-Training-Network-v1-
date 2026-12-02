package scheduler

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/merklelog"
)

const (
	// DrandRevealOffset is the commit-reveal gap (reveal at a + 2) specified in PLAN.md Section 2.
	DrandRevealOffset = 2
	// DefaultPipelineStages is the 4-stage Tier 2 pipeline depth specified in PLAN.md.
	DefaultPipelineStages = 4
)

// Config defines scheduling invariants for Commit-Reveal VRF tier assignment.
type Config struct {
	MinRegionalPoolSize  int     // Minimum eligible Tier 2 peers in a region to activate pipelines
	MinRegionalASNs      int     // Minimum distinct ASNs in a region (must be >= PipelineStages)
	PipelineStages       int     // Number of pipeline stages per Tier 2 pipeline (default 4)
	MaxLatencyRatioDelta float64 // Max allowed (max-min)/min latency spread within a pipeline (default 0.20 = 20%)
	Tier1GroupSize       int     // Target peers per Tier 1 expert group (default 4)
	TotalExperts         uint32  // Total MoE experts partitioned across expert groups (default 16)
	RoundDurationSec     uint32  // Outer DyLU compute window (default 300s; sim override 20s)
	GraceDurationSec     uint32  // Bounded grace barrier (default 25s; sim override 5s)
	DefaultCompression   controlv1.PipelineCompressionMode
}

// DefaultConfig returns the production PLAN.md Section 2 scheduling parameters.
func DefaultConfig() Config {
	return Config{
		MinRegionalPoolSize:  4,
		MinRegionalASNs:      4,
		PipelineStages:       DefaultPipelineStages,
		MaxLatencyRatioDelta: 0.20,
		Tier1GroupSize:       4,
		TotalExperts:         16,
		RoundDurationSec:     300,
		GraceDurationSec:     25,
		DefaultCompression:   controlv1.PipelineCompressionMode_PIPELINE_COMPRESSION_MODE_SUBSPACE,
	}
}

// RoundSchedule is the complete deterministic output of a Commit-Reveal VRF round.
type RoundSchedule struct {
	RoundID     uint64
	Commitment  *controlv1.VRFCommitment
	Roster      []*controlv1.RosterLeaf
	RoundSeed   []byte
	Assignments map[string]*controlv1.TierAssignment // keyed by PeerID
	Pipelines   map[uint32][]*controlv1.PipelineStagePeer
}

// CanonicalRosterLeafBytes serializes a RosterLeaf deterministically for RFC 6962 Merkle hashing.
func CanonicalRosterLeafBytes(leaf *controlv1.RosterLeaf) []byte {
	id := leaf.Identity
	peerID := []byte(id.PeerId)
	region := []byte(id.Region)
	prefix := []byte(id.IpPrefix)
	arch := []byte(id.GpuArch)
	irohID := []byte(id.IrohNodeId)

	buf := make([]byte, 0, 128+len(peerID)+len(region)+len(prefix)+len(arch)+len(irohID))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(peerID)))
	buf = append(buf, peerID...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(id.Ed25519PubKey)))
	buf = append(buf, id.Ed25519PubKey...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(irohID)))
	buf = append(buf, irohID...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(arch)))
	buf = append(buf, arch...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(region)))
	buf = append(buf, region...)
	buf = binary.BigEndian.AppendUint32(buf, id.Asn)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(prefix)))
	buf = append(buf, prefix...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(leaf.EligibleTier))
	buf = binary.BigEndian.AppendUint64(buf, math.Float64bits(leaf.ReliabilityScore))
	buf = binary.BigEndian.AppendUint64(buf, math.Float64bits(leaf.BenchmarkStepLatencyMs))
	buf = binary.BigEndian.AppendUint32(buf, leaf.ConsecutiveCleanRounds)
	return buf
}

// SortRoster returns a deterministically sorted deep copy of roster ordered by PeerID.
func SortRoster(roster []*controlv1.RosterLeaf) []*controlv1.RosterLeaf {
	out := make([]*controlv1.RosterLeaf, len(roster))
	for i, l := range roster {
		out[i] = proto.Clone(l).(*controlv1.RosterLeaf)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Identity.PeerId < out[j].Identity.PeerId
	})
	return out
}

// ComputeRosterMerkleRoot computes the RFC 6962 binary Merkle root over a sorted RosterLeaf slice.
func ComputeRosterMerkleRoot(sortedRoster []*controlv1.RosterLeaf) []byte {
	if len(sortedRoster) == 0 {
		h := merklelog.EmptyRootHash
		return h[:]
	}
	leaves := make([][32]byte, len(sortedRoster))
	for i, leaf := range sortedRoster {
		leaves[i] = merklelog.HashLeaf(CanonicalRosterLeafBytes(leaf))
	}
	root := mthSlice(leaves)
	return root[:]
}

func mthSlice(hashes [][32]byte) [32]byte {
	n := len(hashes)
	if n == 0 {
		return merklelog.EmptyRootHash
	}
	if n == 1 {
		return hashes[0]
	}
	k := 1
	for (k << 1) < n {
		k <<= 1
	}
	return merklelog.HashChildren(mthSlice(hashes[:k]), mthSlice(hashes[k:]))
}

// CanonicalVRFCommitmentPayload encodes the pre-reveal commitment fields signed by the coordinator at round a.
func CanonicalVRFCommitmentPayload(c *controlv1.VRFCommitment) []byte {
	buf := make([]byte, 0, 8+32+4+8+8+8+4+4)
	buf = binary.BigEndian.AppendUint64(buf, c.RoundId)
	buf = append(buf, c.RosterMerkleRoot...)
	buf = binary.BigEndian.AppendUint32(buf, c.RosterSize)
	buf = binary.BigEndian.AppendUint64(buf, c.CommitDrandRound)
	buf = binary.BigEndian.AppendUint64(buf, c.RevealDrandRound)
	buf = binary.BigEndian.AppendUint64(buf, uint64(c.RoundStartUnixMs))
	buf = binary.BigEndian.AppendUint32(buf, c.RoundDurationSec)
	buf = binary.BigEndian.AppendUint32(buf, c.GraceDurationSec)
	return buf
}

// BuildRosterCommitment freezes the sorted roster at drand round `commitDrandRound` (a),
// schedules reveal at `a + 2`, and signs the VRFCommitment with coordinatorKey.
func BuildRosterCommitment(
	cfg Config,
	roundID uint64,
	commitDrandRound uint64,
	roundStartUnixMs int64,
	roster []*controlv1.RosterLeaf,
	coordinatorKey *crypto.KeyPair,
) (*controlv1.VRFCommitment, []*controlv1.RosterLeaf, error) {
	if coordinatorKey == nil {
		return nil, nil, errors.New("coordinatorKey is required")
	}
	if commitDrandRound > math.MaxUint64-DrandRevealOffset {
		return nil, nil, errors.New("commit_drand_round overflow")
	}
	sorted := SortRoster(roster)
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Identity.PeerId == sorted[i-1].Identity.PeerId {
			return nil, nil, fmt.Errorf("duplicate peer_id %q in roster", sorted[i].Identity.PeerId)
		}
	}
	root := ComputeRosterMerkleRoot(sorted)
	comm := &controlv1.VRFCommitment{
		RoundId:          roundID,
		RosterMerkleRoot: root,
		RosterSize:       uint32(len(sorted)),
		CommitDrandRound: commitDrandRound,
		RevealDrandRound: commitDrandRound + DrandRevealOffset,
		RoundStartUnixMs: roundStartUnixMs,
		RoundDurationSec: cfg.RoundDurationSec,
		GraceDurationSec: cfg.GraceDurationSec,
	}
	comm.CoordinatorSig = coordinatorKey.SignDomain(crypto.DomainVRFCommitment, CanonicalVRFCommitmentPayload(comm))
	return comm, sorted, nil
}

// DeriveRoundSeed derives the 32-byte deterministic VRF seed from round_id, committed roster root, and drand output.
func DeriveRoundSeed(roundID uint64, rosterMerkleRoot, drandRandomness []byte) []byte {
	h := sha256.New()
	h.Write([]byte("dmoe-vrf-seed-v1:"))
	var rb [8]byte
	binary.BigEndian.PutUint64(rb[:], roundID)
	h.Write(rb[:])
	h.Write(rosterMerkleRoot)
	h.Write(drandRandomness)
	sum := h.Sum(nil)
	return sum
}

func vrfScore(roundSeed []byte, tag, peerID string) [32]byte {
	h := sha256.New()
	h.Write(roundSeed)
	h.Write([]byte("|"))
	h.Write([]byte(tag))
	h.Write([]byte("|"))
	h.Write([]byte(peerID))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func shuffleByVRF(roundSeed []byte, tag string, leaves []*controlv1.RosterLeaf) []*controlv1.RosterLeaf {
	type scored struct {
		leaf  *controlv1.RosterLeaf
		score [32]byte
	}
	arr := make([]scored, len(leaves))
	for i, l := range leaves {
		arr[i] = scored{leaf: l, score: vrfScore(roundSeed, tag, l.Identity.PeerId)}
	}
	sort.Slice(arr, func(i, j int) bool {
		cmp := bytes.Compare(arr[i].score[:], arr[j].score[:])
		if cmp != 0 {
			return cmp < 0
		}
		return arr[i].leaf.Identity.PeerId < arr[j].leaf.Identity.PeerId
	})
	out := make([]*controlv1.RosterLeaf, len(arr))
	for i := range arr {
		out[i] = arr[i].leaf
	}
	return out
}

// ComputeAssignments is a PURE deterministic function usable by both the coordinator and
// independent worker verifiers to compute all tier, expert group, and pipeline placements.
func ComputeAssignments(
	cfg Config,
	commitment *controlv1.VRFCommitment,
	roster []*controlv1.RosterLeaf,
	beaconVerifier BeaconVerifier,
	checkpointBlake3 string,
) (*RoundSchedule, error) {
	if commitment == nil {
		return nil, errors.New("nil VRFCommitment")
	}
	if len(commitment.RosterMerkleRoot) != 32 {
		return nil, fmt.Errorf("invalid roster_merkle_root length %d", len(commitment.RosterMerkleRoot))
	}
	if commitment.CommitDrandRound > math.MaxUint64-DrandRevealOffset ||
		commitment.RevealDrandRound != commitment.CommitDrandRound+DrandRevealOffset {
		return nil, fmt.Errorf("invalid reveal round %d (expected commit %d + %d)",
			commitment.RevealDrandRound, commitment.CommitDrandRound, DrandRevealOffset)
	}
	if beaconVerifier == nil {
		return nil, errors.New("beaconVerifier is required")
	}
	if err := beaconVerifier.VerifyBeacon(commitment.RevealDrandRound, commitment.DrandRandomness, commitment.DrandSignature); err != nil {
		return nil, fmt.Errorf("drand beacon verification failed: %w", err)
	}

	// Verify roster integrity against the committed Merkle root frozen at round a.
	sorted := SortRoster(roster)
	if uint32(len(sorted)) != commitment.RosterSize {
		return nil, fmt.Errorf("roster size mismatch: got %d, committed %d", len(sorted), commitment.RosterSize)
	}
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Identity.PeerId == sorted[i-1].Identity.PeerId {
			return nil, fmt.Errorf("duplicate peer_id %q in roster", sorted[i].Identity.PeerId)
		}
	}
	computedRoot := ComputeRosterMerkleRoot(sorted)
	if !bytes.Equal(computedRoot, commitment.RosterMerkleRoot) {
		return nil, fmt.Errorf("roster Merkle root mismatch: computed %x != committed %x", computedRoot, commitment.RosterMerkleRoot)
	}

	if cfg.PipelineStages <= 0 {
		cfg.PipelineStages = DefaultPipelineStages
	}
	if cfg.MinRegionalASNs < cfg.PipelineStages {
		cfg.MinRegionalASNs = cfg.PipelineStages
	}
	if cfg.MinRegionalPoolSize < cfg.PipelineStages {
		cfg.MinRegionalPoolSize = cfg.PipelineStages
	}
	if cfg.Tier1GroupSize <= 0 {
		cfg.Tier1GroupSize = 4
	}
	if cfg.TotalExperts == 0 {
		cfg.TotalExperts = 16
	}
	if cfg.DefaultCompression == controlv1.PipelineCompressionMode_PIPELINE_COMPRESSION_MODE_UNSPECIFIED {
		cfg.DefaultCompression = controlv1.PipelineCompressionMode_PIPELINE_COMPRESSION_MODE_SUBSPACE
	}

	roundSeed := DeriveRoundSeed(commitment.RoundId, commitment.RosterMerkleRoot, commitment.DrandRandomness)

	var tier1Pool []*controlv1.RosterLeaf
	tier2ByRegion := make(map[string][]*controlv1.RosterLeaf)
	var tier3Pool []*controlv1.RosterLeaf
	var probationPool []*controlv1.RosterLeaf

	for _, leaf := range sorted {
		switch leaf.EligibleTier {
		case controlv1.Tier_TIER_1:
			tier1Pool = append(tier1Pool, leaf)
		case controlv1.Tier_TIER_2:
			reg := leaf.Identity.Region
			if reg == "" {
				reg = "global-unknown"
			}
			tier2ByRegion[reg] = append(tier2ByRegion[reg], leaf)
		case controlv1.Tier_TIER_3:
			tier3Pool = append(tier3Pool, leaf)
		case controlv1.Tier_TIER_PROBATION:
			probationPool = append(probationPool, leaf)
		}
	}

	assignments := make(map[string]*controlv1.TierAssignment, len(sorted))
	pipelines := make(map[uint32][]*controlv1.PipelineStagePeer)
	var nextPipelineID uint32 = 1

	// --- 1. Tier 2 Regional Pipeline Formation with Anti-Sybil ASN, Subnet, and 20% Latency Gates ---
	regions := make([]string, 0, len(tier2ByRegion))
	for reg := range tier2ByRegion {
		regions = append(regions, reg)
	}
	sort.Strings(regions)

	var formedPipelines [][]*controlv1.RosterLeaf
	for _, reg := range regions {
		candidates := tier2ByRegion[reg]
		distinctASNs := make(map[uint32]struct{})
		for _, c := range candidates {
			if c.Identity.Asn != 0 {
				distinctASNs[c.Identity.Asn] = struct{}{}
			}
		}

		// Hard Sybil gate: region MUST meet both pool size and ASN diversity floors.
		if len(candidates) < cfg.MinRegionalPoolSize || len(distinctASNs) < cfg.MinRegionalASNs {
			tier3Pool = append(tier3Pool, candidates...)
			continue
		}

		shuffled := shuffleByVRF(roundSeed, "tier2-region:"+reg, candidates)
		used := make([]bool, len(shuffled))

		for i := 0; i < len(shuffled); i++ {
			if used[i] {
				continue
			}
			anchor := shuffled[i]
			if anchor.Identity.Asn == 0 || anchor.Identity.IpPrefix == "" ||
				math.IsNaN(anchor.BenchmarkStepLatencyMs) || math.IsInf(anchor.BenchmarkStepLatencyMs, 0) ||
				anchor.BenchmarkStepLatencyMs <= 0 {
				continue
			}
			groupIdx := []int{i}
			usedASNs := map[uint32]bool{anchor.Identity.Asn: true}
			usedPrefixes := map[string]bool{anchor.Identity.IpPrefix: true}
			minLat := anchor.BenchmarkStepLatencyMs
			maxLat := anchor.BenchmarkStepLatencyMs

			for j := i + 1; j < len(shuffled) && len(groupIdx) < cfg.PipelineStages; j++ {
				if used[j] {
					continue
				}
				cand := shuffled[j]
				if cand.Identity.Asn == 0 || cand.Identity.IpPrefix == "" ||
					math.IsNaN(cand.BenchmarkStepLatencyMs) || math.IsInf(cand.BenchmarkStepLatencyMs, 0) ||
					cand.BenchmarkStepLatencyMs <= 0 {
					continue
				}
				if usedASNs[cand.Identity.Asn] || usedPrefixes[cand.Identity.IpPrefix] {
					continue
				}
				newMin := math.Min(minLat, cand.BenchmarkStepLatencyMs)
				newMax := math.Max(maxLat, cand.BenchmarkStepLatencyMs)
				if newMax > newMin*(1.0+cfg.MaxLatencyRatioDelta+1e-9) {
					continue
				}
				groupIdx = append(groupIdx, j)
				usedASNs[cand.Identity.Asn] = true
				usedPrefixes[cand.Identity.IpPrefix] = true
				minLat = newMin
				maxLat = newMax
			}

			if len(groupIdx) == cfg.PipelineStages {
				pipe := make([]*controlv1.RosterLeaf, cfg.PipelineStages)
				for sIdx, idx := range groupIdx {
					used[idx] = true
					pipe[sIdx] = shuffled[idx]
				}
				formedPipelines = append(formedPipelines, pipe)
			}
		}

		// Cleanly fall back any unplaced regional Tier 2 peers into Tier 3.
		for i, c := range shuffled {
			if !used[i] {
				tier3Pool = append(tier3Pool, c)
			}
		}
	}

	// --- 2. Tier 1 Global VRF Expert Groups ---
	shuffledTier1 := shuffleByVRF(roundSeed, "tier1-global", tier1Pool)
	numTier1Groups := 0
	if len(shuffledTier1) > 0 {
		numTier1Groups = (len(shuffledTier1) + cfg.Tier1GroupSize - 1) / cfg.Tier1GroupSize
	}
	totalGroups := numTier1Groups + len(formedPipelines)
	if totalGroups == 0 {
		totalGroups = 1
	}

	expertSlice := func(groupID uint32) []uint32 {
		var ids []uint32
		for e := uint32(0); e < cfg.TotalExperts; e++ {
			if e%uint32(totalGroups) == groupID {
				ids = append(ids, e)
			}
		}
		return ids
	}

	for g := 0; g < numTier1Groups; g++ {
		start := g * cfg.Tier1GroupSize
		end := start + cfg.Tier1GroupSize
		if end > len(shuffledTier1) {
			end = len(shuffledTier1)
		}
		groupMembers := shuffledTier1[start:end]
		groupPeers := make([]*controlv1.PeerIdentity, len(groupMembers))
		for i, m := range groupMembers {
			groupPeers[i] = proto.Clone(m.Identity).(*controlv1.PeerIdentity)
		}
		experts := expertSlice(uint32(g))
		for _, m := range groupMembers {
			assignments[m.Identity.PeerId] = &controlv1.TierAssignment{
				RoundId:              commitment.RoundId,
				PeerId:               m.Identity.PeerId,
				AssignedTier:         controlv1.Tier_TIER_1,
				ExpertGroupId:        uint32(g),
				AssignedExpertIds:    experts,
				ExpertGroupPeers:     groupPeers,
				RoundSeed:            append([]byte(nil), roundSeed...),
				CheckpointBlake3Root: checkpointBlake3,
				VrfCommitment:        proto.Clone(commitment).(*controlv1.VRFCommitment),
			}
		}
	}

	// Assign formed Tier 2 pipelines.
	for pIdx, pipe := range formedPipelines {
		pid := nextPipelineID
		nextPipelineID++
		egID := uint32(numTier1Groups + pIdx)
		experts := expertSlice(egID)

		stagePeers := make([]*controlv1.PipelineStagePeer, len(pipe))
		egPeers := make([]*controlv1.PeerIdentity, len(pipe))
		for sIdx, m := range pipe {
			stagePeers[sIdx] = &controlv1.PipelineStagePeer{
				StageIndex:             uint32(sIdx),
				PeerId:                 m.Identity.PeerId,
				Ed25519PubKey:          append([]byte(nil), m.Identity.Ed25519PubKey...),
				IrohNodeId:             m.Identity.IrohNodeId,
				Asn:                    m.Identity.Asn,
				IpPrefix:               m.Identity.IpPrefix,
				BenchmarkStepLatencyMs: m.BenchmarkStepLatencyMs,
			}
			egPeers[sIdx] = proto.Clone(m.Identity).(*controlv1.PeerIdentity)
		}
		pipelines[pid] = stagePeers

		for sIdx, m := range pipe {
			assignments[m.Identity.PeerId] = &controlv1.TierAssignment{
				RoundId:              commitment.RoundId,
				PeerId:               m.Identity.PeerId,
				AssignedTier:         controlv1.Tier_TIER_2,
				ExpertGroupId:        egID,
				AssignedExpertIds:    experts,
				PipelineId:           pid,
				PipelineStageIndex:   uint32(sIdx),
				PipelinePeers:        stagePeers,
				ExpertGroupPeers:     egPeers,
				CompressionMode:      cfg.DefaultCompression,
				RoundSeed:            append([]byte(nil), roundSeed...),
				CheckpointBlake3Root: checkpointBlake3,
				VrfCommitment:        proto.Clone(commitment).(*controlv1.VRFCommitment),
			}
		}
	}

	// --- 3. Tier 3 Stateless Rollout/Audit Pool & Mandatory Tier 3 Probation Pool ---
	for _, m := range tier3Pool {
		assignments[m.Identity.PeerId] = &controlv1.TierAssignment{
			RoundId:              commitment.RoundId,
			PeerId:               m.Identity.PeerId,
			AssignedTier:         controlv1.Tier_TIER_3,
			RoundSeed:            append([]byte(nil), roundSeed...),
			CheckpointBlake3Root: checkpointBlake3,
			VrfCommitment:        proto.Clone(commitment).(*controlv1.VRFCommitment),
		}
	}
	for _, m := range probationPool {
		assignments[m.Identity.PeerId] = &controlv1.TierAssignment{
			RoundId:              commitment.RoundId,
			PeerId:               m.Identity.PeerId,
			AssignedTier:         controlv1.Tier_TIER_PROBATION,
			RoundSeed:            append([]byte(nil), roundSeed...),
			CheckpointBlake3Root: checkpointBlake3,
			VrfCommitment:        proto.Clone(commitment).(*controlv1.VRFCommitment),
		}
	}

	return &RoundSchedule{
		RoundID:     commitment.RoundId,
		Commitment:  proto.Clone(commitment).(*controlv1.VRFCommitment),
		Roster:      sorted,
		RoundSeed:   roundSeed,
		Assignments: assignments,
		Pipelines:   pipelines,
	}, nil
}

// VerifyAssignment independently verifies that a peer's TierAssignment was honestly derived
// from the coordinator's pre-committed roster Merkle root (round a) and verified drand output (round a + 2).
func VerifyAssignment(
	cfg Config,
	coordinatorPubKey []byte,
	commitment *controlv1.VRFCommitment,
	roster []*controlv1.RosterLeaf,
	claimed *controlv1.TierAssignment,
	beaconVerifier BeaconVerifier,
) error {
	if claimed == nil || commitment == nil {
		return errors.New("nil commitment or claimed assignment")
	}
	if len(coordinatorPubKey) != crypto.PublicKeySize {
		return fmt.Errorf("invalid coordinator public key length %d (expected %d)", len(coordinatorPubKey), crypto.PublicKeySize)
	}
	if !crypto.VerifyDomain(coordinatorPubKey, crypto.DomainVRFCommitment, CanonicalVRFCommitmentPayload(commitment), commitment.CoordinatorSig) {
		return errors.New("invalid coordinator Ed25519 signature on VRFCommitment")
	}
	sched, err := ComputeAssignments(cfg, commitment, roster, beaconVerifier, claimed.CheckpointBlake3Root)
	if err != nil {
		return err
	}
	expected, ok := sched.Assignments[claimed.PeerId]
	if !ok {
		return fmt.Errorf("peer %q not present in committed roster", claimed.PeerId)
	}
	// Compare full assignment ignoring LatestSth (which advances independently as new entries arrive).
	claimedCmp := proto.Clone(claimed).(*controlv1.TierAssignment)
	claimedCmp.LatestSth = nil
	expectedCmp := proto.Clone(expected).(*controlv1.TierAssignment)
	expectedCmp.LatestSth = nil

	if !proto.Equal(expectedCmp, claimedCmp) {
		return fmt.Errorf("VRF assignment mismatch for peer %q: coordinator altered placement after roster commitment", claimed.PeerId)
	}
	return nil
}
