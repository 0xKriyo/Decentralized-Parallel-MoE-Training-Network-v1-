package admission_test

import (
	"testing"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	"github.com/dmoe/control-plane/internal/admission"
)

func TestAdmission_EWMADemotionAndSubnetNormalization(t *testing.T) {
	asnMap := &admission.StaticASNMap{
		ByPrefix: map[string]admission.ASNInfo{
			"203.0.113.0/24":  {ASN: 64501, Region: "us-east", Prefix: "203.0.113.0/24"},
			"2001:db8:abcd::/48": {ASN: 64502, Region: "eu-central", Prefix: "2001:db8:abcd::/48"},
		},
	}
	reg := admission.NewRegistry(admission.DefaultConfig(), asnMap)

	// Start with a healthy Tier 1 PC (24 GB VRAM, 200 Mbps up, 20 ms RTT, 4 ms jitter).
	st, err := reg.UpdateTelemetry(&controlv1.TelemetryReport{
		Identity: &controlv1.PeerIdentity{
			PeerId:   "peer-tier1",
			IpPrefix: "203.0.113.42", // IPv4 host should normalize to /24
		},
		VramMb:                 24576,
		SystemRamMb:            65536,
		SustainedUploadMbps:    200.0,
		RttToCoordinatorMs:     20.0,
		JitterP95Ms:            4.0,
		BenchmarkStepLatencyMs: 50.0,
	})
	if err != nil {
		t.Fatalf("UpdateTelemetry: %v", err)
	}
	if st.HardwareTier != controlv1.Tier_TIER_1 {
		t.Fatalf("expected TIER_1, got %v", st.HardwareTier)
	}
	if st.Identity.IpPrefix != "203.0.113.0/24" || st.Identity.Asn != 64501 || st.Identity.Region != "us-east" {
		t.Fatalf("unexpected normalized ASN/prefix: %+v", st.Identity)
	}

	// Simulate home upload link degradation (sustained drop to 60 Mbps) -> EWMA automatically demotes to Tier 2.
	for i := 0; i < 6; i++ {
		st, err = reg.UpdateTelemetry(&controlv1.TelemetryReport{
			Identity:               &controlv1.PeerIdentity{PeerId: "peer-tier1", IpPrefix: "203.0.113.42"},
			VramMb:                 24576,
			SystemRamMb:            65536,
			SustainedUploadMbps:    60.0,
			RttToCoordinatorMs:     22.0,
			JitterP95Ms:            5.0,
			BenchmarkStepLatencyMs: 50.0,
		})
		if err != nil {
			t.Fatalf("UpdateTelemetry degrade %d: %v", i, err)
		}
	}
	if st.HardwareTier != controlv1.Tier_TIER_2 {
		t.Fatalf("expected automatic demotion to TIER_2 after link degradation, got %v (ewma_up=%.2f)", st.HardwareTier, st.EWMAUploadMbps)
	}

	// IPv6 /48 normalization check for a Tier 2 peer.
	st6, err := reg.UpdateTelemetry(&controlv1.TelemetryReport{
		Identity:            &controlv1.PeerIdentity{PeerId: "peer-v6", IpPrefix: "2001:db8:abcd:1234::99"},
		VramMb:              12288,
		SystemRamMb:         32768,
		SustainedUploadMbps: 80.0,
		RttToCoordinatorMs:  18.0,
		JitterP95Ms:         6.0,
	})
	if err != nil {
		t.Fatalf("UpdateTelemetry v6: %v", err)
	}
	if st6.Identity.IpPrefix != "2001:db8:abcd::/48" || st6.Identity.Asn != 64502 || st6.HardwareTier != controlv1.Tier_TIER_2 {
		t.Fatalf("unexpected v6 peer state: tier=%v id=%+v", st6.HardwareTier, st6.Identity)
	}

	// Below Tier 3 floor (e.g. 5 Mbps upload) must be rejected (TIER_UNSPECIFIED).
	stBad, err := reg.UpdateTelemetry(&controlv1.TelemetryReport{
		Identity:            &controlv1.PeerIdentity{PeerId: "peer-weak", IpPrefix: "198.51.100.1"},
		VramMb:              4096,
		SystemRamMb:         16384,
		SustainedUploadMbps: 5.0,
		RttToCoordinatorMs:  50.0,
	})
	if err != nil {
		t.Fatalf("UpdateTelemetry weak: %v", err)
	}
	if stBad.HardwareTier != controlv1.Tier_TIER_UNSPECIFIED {
		t.Fatalf("expected TIER_UNSPECIFIED for 5 Mbps peer, got %v", stBad.HardwareTier)
	}
}
