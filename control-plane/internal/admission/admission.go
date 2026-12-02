// Package admission implements EWMA bandwidth/jitter/RTT telemetry tracking,
// pluggable ASN & /24-/48 IP prefix classification, and Tier 1/2/3 hardware/network gates.
package admission

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
)

const (
	// MaxPeerRTTSamples caps per-report and stored peer RTT matrix entries to prevent snapshot bloat.
	MaxPeerRTTSamples = 256
)

// Config defines production defaults (overridable for simulation/tests) for Tier 1/2/3 floors.
type Config struct {
	EWMAAlpha float64 // Smoothing factor in (0, 1], default 0.3

	// Tier 1 floors (>= 24 GB VRAM, >= 150 Mbps up, < 40 ms RTT, < 10 ms jitter)
	Tier1MinVRAMMB      uint64
	Tier1MinUploadMbps  float64
	Tier1MaxRTTMs       float64
	Tier1MaxJitterP95Ms float64

	// Tier 2 floors (8-16+ GB VRAM, >= 32 GB RAM, >= 50 Mbps up, < 30 ms cluster RTT)
	Tier2MinVRAMMB         uint64
	Tier2MinRAMMB          uint64
	Tier2MinUploadMbps     float64
	Tier2MaxClusterRTTMs   float64
	Tier2MaxJitterP95Ms    float64

	// Tier 3 floors (4-6+ GB VRAM, >= 16 GB RAM, >= 15 Mbps up, < 100 ms RTT)
	Tier3MinVRAMMB     uint64
	Tier3MinRAMMB      uint64
	Tier3MinUploadMbps float64
	Tier3MaxRTTMs      float64

	// RequireASNLookup rejects self-declared ASN/IpPrefix when an authoritative GeoIP/ASN lookup misses.
	RequireASNLookup bool
}

// DefaultConfig returns the exact reference contract floors from PLAN.md Section 2.
func DefaultConfig() Config {
	return Config{
		EWMAAlpha: 0.3,

		Tier1MinVRAMMB:      24576, // 24 GB
		Tier1MinUploadMbps:  150.0,
		Tier1MaxRTTMs:       40.0,
		Tier1MaxJitterP95Ms: 10.0,

		Tier2MinVRAMMB:       8192,  // 8 GB
		Tier2MinRAMMB:        32768, // 32 GB
		Tier2MinUploadMbps:   50.0,
		Tier2MaxClusterRTTMs: 30.0,
		Tier2MaxJitterP95Ms:  20.0,

		Tier3MinVRAMMB:     4096,  // 4 GB
		Tier3MinRAMMB:      16384, // 16 GB
		Tier3MinUploadMbps: 15.0,
		Tier3MaxRTTMs:      100.0,
	}
}

// ASNLookup resolves an IP address or peer ID to (ASN, Region, CanonicalPrefix).
type ASNLookup interface {
	Lookup(peerID string, rawIPOrPrefix string) (asn uint32, region string, prefix string, ok bool)
}

// StaticASNMap is a deterministic fixture map for tests and simulations.
type StaticASNMap struct {
	ByPeerID map[string]ASNInfo
	ByPrefix map[string]ASNInfo
}

// ASNInfo holds authoritative ASN/region/prefix metadata.
type ASNInfo struct {
	ASN    uint32
	Region string
	Prefix string
}

// Lookup implements ASNLookup deterministically.
func (s *StaticASNMap) Lookup(peerID, rawIPOrPrefix string) (uint32, string, string, bool) {
	if s == nil {
		return 0, "", "", false
	}
	if info, ok := s.ByPeerID[peerID]; ok {
		return info.ASN, info.Region, info.Prefix, true
	}
	if pfx, err := CanonicalSubnetPrefix(rawIPOrPrefix); err == nil {
		if info, ok := s.ByPrefix[pfx]; ok {
			return info.ASN, info.Region, pfx, true
		}
	}
	return 0, "", "", false
}

// CanonicalSubnetPrefix normalizes an IP or CIDR string into a canonical /24 (IPv4) or /48 (IPv6) prefix.
func CanonicalSubnetPrefix(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty IP/prefix")
	}
	var addr netip.Addr
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", fmt.Errorf("parse prefix %q: %w", raw, err)
		}
		addr = p.Addr().Unmap()
	} else {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			return "", fmt.Errorf("parse IP %q: %w", raw, err)
		}
		addr = a.Unmap()
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String(), nil
	}
	return netip.PrefixFrom(addr, 48).Masked().String(), nil
}

// PeerState tracks EWMA network metrics, hardware profile, and inter-peer RTTs for a peer.
// All fields are JSON-serializable for deterministic Raft FSM snapshotting.
type PeerState struct {
	Identity               *controlv1.PeerIdentity `json:"identity"`
	VRAMMB                 uint64                  `json:"vram_mb"`
	SystemRAMMB            uint64                  `json:"system_ram_mb"`
	EWMAUploadMbps         float64                 `json:"ewma_upload_mbps"`
	EWMADownloadMbps       float64                 `json:"ewma_download_mbps"`
	EWMACoordRTTMs         float64                 `json:"ewma_coord_rtt_ms"`
	EWMAJitterP95Ms        float64                 `json:"ewma_jitter_p95_ms"`
	EWMABenchStepLatencyMs float64                 `json:"ewma_bench_step_latency_ms"`
	PeerRTTMatrixMs        map[string]float64      `json:"peer_rtt_matrix_ms"`
	LastSeenUnixMs         int64                   `json:"last_seen_unix_ms"`
	SampleCount            uint64                  `json:"sample_count"`
	HardwareTier           controlv1.Tier          `json:"hardware_tier"`
}

// Registry maintains deterministic admission state for all known peers inside the Raft FSM.
type Registry struct {
	cfg    Config
	lookup ASNLookup
	peers  map[string]*PeerState
}

// NewRegistry creates an empty admission Registry.
func NewRegistry(cfg Config, lookup ASNLookup) *Registry {
	if cfg.EWMAAlpha <= 0 || cfg.EWMAAlpha > 1 {
		cfg.EWMAAlpha = 0.3
	}
	return &Registry{
		cfg:    cfg,
		lookup: lookup,
		peers:  make(map[string]*PeerState),
	}
}

// SetASNLookup attaches or replaces the pluggable GeoIP/ASN resolver.
func (r *Registry) SetASNLookup(lookup ASNLookup) {
	r.lookup = lookup
}

// Config returns the active admission threshold configuration.
func (r *Registry) Config() Config {
	return r.cfg
}

func isValidNonNegFloat(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

// UpdateTelemetry ingests a verified TelemetryReport, updates EWMA metrics and RTT matrix,
// resolves ASN/subnet prefix, and re-evaluates the peer's hardware/network eligible tier.
func (r *Registry) UpdateTelemetry(rep *controlv1.TelemetryReport) (*PeerState, error) {
	if rep == nil || rep.Identity == nil || rep.Identity.PeerId == "" {
		return nil, errors.New("telemetry report missing peer identity")
	}
	if !isValidNonNegFloat(rep.SustainedUploadMbps) ||
		!isValidNonNegFloat(rep.SustainedDownloadMbps) ||
		!isValidNonNegFloat(rep.RttToCoordinatorMs) ||
		!isValidNonNegFloat(rep.JitterP95Ms) ||
		!isValidNonNegFloat(rep.BenchmarkStepLatencyMs) {
		return nil, errors.New("telemetry report contains non-finite or negative metric")
	}
	if len(rep.PeerRtts) > MaxPeerRTTSamples {
		return nil, fmt.Errorf("telemetry peer_rtts count %d exceeds limit %d", len(rep.PeerRtts), MaxPeerRTTSamples)
	}
	for _, sample := range rep.PeerRtts {
		if !isValidNonNegFloat(sample.RttMs) {
			return nil, errors.New("telemetry peer RTT sample contains non-finite or negative value")
		}
	}

	id := proto.Clone(rep.Identity).(*controlv1.PeerIdentity)

	// Normalize /24 or /48 prefix when provided, and apply authoritative ASN lookup if configured.
	if id.IpPrefix != "" {
		if pfx, err := CanonicalSubnetPrefix(id.IpPrefix); err == nil {
			id.IpPrefix = pfx
		} else {
			id.IpPrefix = ""
		}
	}
	if r.lookup != nil {
		if asn, region, pfx, ok := r.lookup.Lookup(id.PeerId, id.IpPrefix); ok {
			id.Asn = asn
			if region != "" {
				id.Region = region
			}
			if pfx != "" {
				id.IpPrefix = pfx
			}
		} else if r.cfg.RequireASNLookup {
			// Prevent Sybil self-declaration of ASN/prefix when authoritative lookup misses.
			id.Asn = 0
			id.IpPrefix = ""
		}
	} else if r.cfg.RequireASNLookup {
		id.Asn = 0
		id.IpPrefix = ""
	}

	st, exists := r.peers[id.PeerId]
	if !exists {
		st = &PeerState{
			Identity:               id,
			VRAMMB:                 rep.VramMb,
			SystemRAMMB:            rep.SystemRamMb,
			EWMAUploadMbps:         rep.SustainedUploadMbps,
			EWMADownloadMbps:       rep.SustainedDownloadMbps,
			EWMACoordRTTMs:         rep.RttToCoordinatorMs,
			EWMAJitterP95Ms:        rep.JitterP95Ms,
			EWMABenchStepLatencyMs: rep.BenchmarkStepLatencyMs,
			PeerRTTMatrixMs:        make(map[string]float64),
			LastSeenUnixMs:         rep.TimestampUnixMs,
			SampleCount:            1,
		}
		r.peers[id.PeerId] = st
	} else {
		a := r.cfg.EWMAAlpha
		st.Identity = id
		st.VRAMMB = rep.VramMb
		st.SystemRAMMB = rep.SystemRamMb
		st.EWMAUploadMbps = ewma(st.EWMAUploadMbps, rep.SustainedUploadMbps, a)
		st.EWMADownloadMbps = ewma(st.EWMADownloadMbps, rep.SustainedDownloadMbps, a)
		st.EWMACoordRTTMs = ewma(st.EWMACoordRTTMs, rep.RttToCoordinatorMs, a)
		st.EWMAJitterP95Ms = ewma(st.EWMAJitterP95Ms, rep.JitterP95Ms, a)
		if rep.BenchmarkStepLatencyMs > 0 {
			if st.EWMABenchStepLatencyMs == 0 {
				st.EWMABenchStepLatencyMs = rep.BenchmarkStepLatencyMs
			} else {
				st.EWMABenchStepLatencyMs = ewma(st.EWMABenchStepLatencyMs, rep.BenchmarkStepLatencyMs, a)
			}
		}
		st.LastSeenUnixMs = rep.TimestampUnixMs
		st.SampleCount++
	}

	for _, sample := range rep.PeerRtts {
		if sample.TargetPeerId == "" {
			continue
		}
		if prev, ok := st.PeerRTTMatrixMs[sample.TargetPeerId]; ok {
			st.PeerRTTMatrixMs[sample.TargetPeerId] = ewma(prev, sample.RttMs, r.cfg.EWMAAlpha)
		} else if len(st.PeerRTTMatrixMs) < MaxPeerRTTSamples {
			st.PeerRTTMatrixMs[sample.TargetPeerId] = sample.RttMs
		}
	}

	st.HardwareTier = r.ClassifyHardwareTier(st)
	return st.Clone(), nil
}

func ewma(prev, sample, alpha float64) float64 {
	return alpha*sample + (1.0-alpha)*prev
}

// ClassifyHardwareTier evaluates strict Tier 1 / Tier 2 / Tier 3 hardware & EWMA network floors.
// Returns TIER_UNSPECIFIED if the peer falls below even Tier 3 floors.
func (r *Registry) ClassifyHardwareTier(st *PeerState) controlv1.Tier {
	if st == nil {
		return controlv1.Tier_TIER_UNSPECIFIED
	}
	c := r.cfg
	// Tier 1: >= 24 GB VRAM, >= 150 Mbps up, < 40 ms RTT, < 10 ms jitter
	if st.VRAMMB >= c.Tier1MinVRAMMB &&
		st.EWMAUploadMbps >= c.Tier1MinUploadMbps &&
		st.EWMACoordRTTMs < c.Tier1MaxRTTMs &&
		st.EWMAJitterP95Ms < c.Tier1MaxJitterP95Ms {
		return controlv1.Tier_TIER_1
	}
	// Tier 2: >= 8 GB VRAM, >= 32 GB RAM, >= 50 Mbps up, < 30 ms cluster RTT
	if st.VRAMMB >= c.Tier2MinVRAMMB &&
		st.SystemRAMMB >= c.Tier2MinRAMMB &&
		st.EWMAUploadMbps >= c.Tier2MinUploadMbps &&
		st.EWMACoordRTTMs < c.Tier2MaxClusterRTTMs &&
		st.EWMAJitterP95Ms < c.Tier2MaxJitterP95Ms {
		return controlv1.Tier_TIER_2
	}
	// Tier 3: >= 4 GB VRAM, >= 16 GB RAM, >= 15 Mbps up, < 100 ms RTT
	if st.VRAMMB >= c.Tier3MinVRAMMB &&
		st.SystemRAMMB >= c.Tier3MinRAMMB &&
		st.EWMAUploadMbps >= c.Tier3MinUploadMbps &&
		st.EWMACoordRTTMs < c.Tier3MaxRTTMs {
		return controlv1.Tier_TIER_3
	}
	return controlv1.Tier_TIER_UNSPECIFIED
}

// GetPeer returns a clone of PeerState for peerID.
func (r *Registry) GetPeer(peerID string) (*PeerState, bool) {
	st, ok := r.peers[peerID]
	if !ok {
		return nil, false
	}
	return st.Clone(), true
}

// AllPeersSorted returns clones of all tracked peers sorted deterministically by PeerID.
func (r *Registry) AllPeersSorted() []*PeerState {
	ids := make([]string, 0, len(r.peers))
	for id := range r.peers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*PeerState, len(ids))
	for i, id := range ids {
		out[i] = r.peers[id].Clone()
	}
	return out
}

// InterPeerRTT returns the measured EWMA RTT between two peers if available, else the max coordinator RTT.
func (r *Registry) InterPeerRTT(peerA, peerB string) (float64, bool) {
	if a, ok := r.peers[peerA]; ok {
		if rtt, found := a.PeerRTTMatrixMs[peerB]; found {
			return rtt, true
		}
	}
	if b, ok := r.peers[peerB]; ok {
		if rtt, found := b.PeerRTTMatrixMs[peerA]; found {
			return rtt, true
		}
	}
	return 0, false
}

// Clone deep-copies a PeerState.
func (p *PeerState) Clone() *PeerState {
	if p == nil {
		return nil
	}
	cp := *p
	if p.Identity != nil {
		cp.Identity = proto.Clone(p.Identity).(*controlv1.PeerIdentity)
	}
	cp.PeerRTTMatrixMs = make(map[string]float64, len(p.PeerRTTMatrixMs))
	for k, v := range p.PeerRTTMatrixMs {
		cp.PeerRTTMatrixMs[k] = v
	}
	return &cp
}

// Snapshot returns a deterministic slice of all PeerStates for Raft snapshotting.
func (r *Registry) Snapshot() []*PeerState {
	return r.AllPeersSorted()
}

// Restore replaces the registry contents from a snapshot.
func (r *Registry) Restore(peers []*PeerState) {
	r.peers = make(map[string]*PeerState, len(peers))
	for _, p := range peers {
		if p != nil && p.Identity != nil {
			r.peers[p.Identity.PeerId] = p.Clone()
		}
	}
}
