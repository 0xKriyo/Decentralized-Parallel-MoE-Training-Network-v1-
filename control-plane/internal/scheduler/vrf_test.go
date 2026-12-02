package scheduler_test

import (
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/scheduler"
)

func makeLeaf(t *testing.T, tier controlv1.Tier, region string, asn uint32, prefix string, latencyMs float64) *controlv1.RosterLeaf {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return &controlv1.RosterLeaf{
		Identity: &controlv1.PeerIdentity{
			PeerId:        kp.PeerID(),
			Ed25519PubKey: kp.PublicKey(),
			IrohNodeId:    "iroh-" + kp.PeerID()[:12],
			GpuArch:       "sm_89",
			Region:        region,
			Asn:           asn,
			IpPrefix:      prefix,
		},
		EligibleTier:           tier,
		ReliabilityScore:       0.20,
		BenchmarkStepLatencyMs: latencyMs,
		ConsecutiveCleanRounds: 10,
	}
}

func TestVRF_Sybil50PeersSingleASNRejectedFromTier2(t *testing.T) {
	coordKey, _ := crypto.GenerateKeyPair()
	beacon, err := scheduler.NewMockDrandBeacon([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewMockDrandBeacon: %v", err)
	}
	cfg := scheduler.DefaultConfig()

	// Sybil attack: 50 Tier 2 peers all from 1 ASN (ASN 64512) even with distinct /24 subnets.
	roster := make([]*controlv1.RosterLeaf, 50)
	for i := 0; i < 50; i++ {
		roster[i] = makeLeaf(
			t,
			controlv1.Tier_TIER_2,
			"us-east",
			64512, // Single ASN!
			fmt.Sprintf("198.51.%d.0/24", i),
			100.0,
		)
	}

	comm, sorted, err := scheduler.BuildRosterCommitment(cfg, 1, 1000, 1796240000000, roster, coordKey)
	if err != nil {
		t.Fatalf("BuildRosterCommitment: %v", err)
	}
	out := beacon.Emit(comm.RevealDrandRound)
	comm.DrandRandomness = out.Randomness
	comm.DrandSignature = out.Signature

	sched, err := scheduler.ComputeAssignments(cfg, comm, sorted, beacon.Verifier(), "blake3:init")
	if err != nil {
		t.Fatalf("ComputeAssignments: %v", err)
	}
	if len(sched.Pipelines) != 0 {
		t.Fatalf("Sybil attack succeeded! expected 0 Tier 2 pipelines for 50 peers from 1 ASN, got %d", len(sched.Pipelines))
	}
	for pid, asgn := range sched.Assignments {
		if asgn.AssignedTier != controlv1.Tier_TIER_3 {
			t.Fatalf("Sybil peer %s was not fallen back cleanly to TIER_3 (got %v)", pid, asgn.AssignedTier)
		}
		// Independent verifier must also confirm fallback assignment.
		if err := scheduler.VerifyAssignment(cfg, coordKey.PublicKey(), comm, sorted, asgn, beacon.Verifier()); err != nil {
			t.Fatalf("VerifyAssignment failed for Sybil fallback peer %s: %v", pid, err)
		}
	}
}

func TestVRF_RegionalDiversity20PercentLatencyAndAntiManipulation(t *testing.T) {
	coordKey, _ := crypto.GenerateKeyPair()
	beacon, err := scheduler.NewMockDrandBeacon([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatalf("NewMockDrandBeacon: %v", err)
	}
	cfg := scheduler.DefaultConfig()

	var roster []*controlv1.RosterLeaf
	// 4 Tier 1 global peers.
	for i := 0; i < 4; i++ {
		roster = append(roster, makeLeaf(t, controlv1.Tier_TIER_1, "global", uint32(65000+i), fmt.Sprintf("10.%d.0.0/24", i), 40.0))
	}
	// 4 legitimate Tier 2 peers in eu-central across 4 distinct ASNs & 4 distinct /24s within 20% latency (100..118 ms).
	roster = append(roster,
		makeLeaf(t, controlv1.Tier_TIER_2, "eu-central", 64601, "203.0.113.0/24", 100.0),
		makeLeaf(t, controlv1.Tier_TIER_2, "eu-central", 64602, "203.0.114.0/24", 105.0),
		makeLeaf(t, controlv1.Tier_TIER_2, "eu-central", 64603, "203.0.115.0/24", 112.0),
		makeLeaf(t, controlv1.Tier_TIER_2, "eu-central", 64604, "203.0.116.0/24", 118.0),
	)
	// 1 Tier 2 straggler peer in eu-central with 250 ms latency (>20% slower) -> must NOT enter pipeline.
	straggler := makeLeaf(t, controlv1.Tier_TIER_2, "eu-central", 64605, "203.0.117.0/24", 250.0)
	roster = append(roster, straggler)
	// 2 probation peers -> must remain TIER_PROBATION.
	prob1 := makeLeaf(t, controlv1.Tier_TIER_PROBATION, "us-west", 64701, "192.0.2.0/24", 90.0)
	roster = append(roster, prob1)

	comm, sorted, err := scheduler.BuildRosterCommitment(cfg, 7, 5000, 1796240000000, roster, coordKey)
	if err != nil {
		t.Fatalf("BuildRosterCommitment: %v", err)
	}
	if comm.RevealDrandRound != 5002 {
		t.Fatalf("expected reveal round a+2=5002, got %d", comm.RevealDrandRound)
	}

	out := beacon.Emit(comm.RevealDrandRound)
	comm.DrandRandomness = out.Randomness
	comm.DrandSignature = out.Signature

	sched, err := scheduler.ComputeAssignments(cfg, comm, sorted, beacon.Verifier(), "blake3:ckpt7")
	if err != nil {
		t.Fatalf("ComputeAssignments: %v", err)
	}

	// Verify exactly 1 Tier 2 4-stage pipeline was formed with 4 distinct ASNs, 4 distinct /24s, and <=20% latency spread.
	if len(sched.Pipelines) != 1 {
		t.Fatalf("expected 1 Tier 2 pipeline, got %d", len(sched.Pipelines))
	}
	pipe := sched.Pipelines[1]
	if len(pipe) != 4 {
		t.Fatalf("expected 4 pipeline stages, got %d", len(pipe))
	}
	asns := make(map[uint32]bool)
	pfxs := make(map[string]bool)
	minLat, maxLat := pipe[0].BenchmarkStepLatencyMs, pipe[0].BenchmarkStepLatencyMs
	for _, st := range pipe {
		if asns[st.Asn] {
			t.Fatalf("duplicate ASN %d in Tier 2 pipeline", st.Asn)
		}
		if pfxs[st.IpPrefix] {
			t.Fatalf("duplicate subnet %s in Tier 2 pipeline", st.IpPrefix)
		}
		asns[st.Asn] = true
		pfxs[st.IpPrefix] = true
		if st.BenchmarkStepLatencyMs < minLat {
			minLat = st.BenchmarkStepLatencyMs
		}
		if st.BenchmarkStepLatencyMs > maxLat {
			maxLat = st.BenchmarkStepLatencyMs
		}
	}
	if maxLat > minLat*1.20+1e-9 {
		t.Fatalf("pipeline latency spread exceeded 20%%: min=%.2f max=%.2f", minLat, maxLat)
	}
	if sched.Assignments[straggler.Identity.PeerId].AssignedTier != controlv1.Tier_TIER_3 {
		t.Fatalf("expected 250ms straggler to fall back to TIER_3, got %v", sched.Assignments[straggler.Identity.PeerId].AssignedTier)
	}
	if sched.Assignments[prob1.Identity.PeerId].AssignedTier != controlv1.Tier_TIER_PROBATION {
		t.Fatalf("expected probation peer to remain TIER_PROBATION, got %v", sched.Assignments[prob1.Identity.PeerId].AssignedTier)
	}

	// Independent verifier confirms ALL honest assignments.
	for _, asgn := range sched.Assignments {
		if err := scheduler.VerifyAssignment(cfg, coordKey.PublicKey(), comm, sorted, asgn, beacon.Verifier()); err != nil {
			t.Fatalf("honest VerifyAssignment failed for %s: %v", asgn.PeerId, err)
		}
	}

	// Anti-manipulation Test 1: Coordinator tries to alter a peer's pipeline stage after committing roster at round a -> MUST FAIL!
	tamperedAsgn := proto.Clone(sched.Assignments[pipe[0].PeerId]).(*controlv1.TierAssignment)
	tamperedAsgn.PipelineStageIndex = 3
	if err := scheduler.VerifyAssignment(cfg, coordKey.PublicKey(), comm, sorted, tamperedAsgn, beacon.Verifier()); err == nil {
		t.Fatalf("VerifyAssignment failed to catch altered pipeline stage!")
	}

	// Anti-manipulation Test 2: Coordinator tries to silently swap/drop a peer in the roster after round a -> Merkle root mismatch MUST FAIL!
	tamperedRoster := append([]*controlv1.RosterLeaf(nil), sorted...)
	tamperedRoster[0] = proto.Clone(sorted[0]).(*controlv1.RosterLeaf)
	tamperedRoster[0].Identity.Asn = 99999
	if err := scheduler.VerifyAssignment(cfg, coordKey.PublicKey(), comm, tamperedRoster, sched.Assignments[pipe[0].PeerId], beacon.Verifier()); err == nil {
		t.Fatalf("VerifyAssignment failed to catch post-commitment roster tampering!")
	}

	// Anti-manipulation Test 3: Coordinator tries to substitute drand output from round a+1 instead of a+2 -> MUST FAIL!
	wrongDrand := beacon.Emit(comm.CommitDrandRound + 1)
	badComm := proto.Clone(comm).(*controlv1.VRFCommitment)
	badComm.DrandRandomness = wrongDrand.Randomness
	badComm.DrandSignature = wrongDrand.Signature
	if err := scheduler.VerifyAssignment(cfg, coordKey.PublicKey(), badComm, sorted, sched.Assignments[pipe[0].PeerId], beacon.Verifier()); err == nil {
		t.Fatalf("VerifyAssignment failed to catch substituted drand round output!")
	}
}
