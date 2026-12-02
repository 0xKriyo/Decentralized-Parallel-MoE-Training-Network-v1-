package reliability_test

import (
	"testing"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/reliability"
)

func signFaultReport(kp *crypto.KeyPair, roundID uint64, pipeID uint32, repStage uint32, accusedID string, accStage uint32) *controlv1.FaultReport {
	fr := &controlv1.FaultReport{
		RoundId:            roundID,
		PipelineId:         pipeID,
		ReporterPeerId:     kp.PeerID(),
		ReporterStageIndex: repStage,
		AccusedPeerId:      accusedID,
		AccusedStageIndex:  accStage,
		FaultReason:        "keepalive_timeout",
		DetectedUnixMs:     1796240000000,
		ReporterPubKey:     kp.PublicKey(),
	}
	fr.ReporterSig = kp.SignDomain(crypto.DomainFaultReport, reliability.CanonicalFaultReportPayload(fr))
	return fr
}

func TestReliability_WhitewashingProbationAndTwoAbortDemotion(t *testing.T) {
	tr := reliability.NewTracker(reliability.DefaultConfig())

	// 1. Whitewashing simulation: fresh Ed25519 keys with Tier 1/2 hardware MUST stay locked in Tier 3 probation.
	kps := make([]*crypto.KeyPair, 4)
	for i := 0; i < 4; i++ {
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair %d: %v", i, err)
		}
		kps[i] = kp
		eff := tr.EffectiveTier(kp.PeerID(), controlv1.Tier_TIER_2)
		if eff != controlv1.Tier_TIER_PROBATION {
			t.Fatalf("fresh key %d was not locked in TIER_PROBATION (got %v)", i, eff)
		}
	}

	// After K-1 clean rounds (4 of 5), keys MUST still be in probation.
	for r := 0; r < 4; r++ {
		for _, kp := range kps {
			tr.RecordCleanRound(kp.PeerID())
		}
	}
	if eff := tr.EffectiveTier(kps[2].PeerID(), controlv1.Tier_TIER_2); eff != controlv1.Tier_TIER_PROBATION {
		t.Fatalf("peer graduated too early after 4 rounds: got %v", eff)
	}

	// After the 5th clean round (+0.02 * 5 = +0.10), keys graduate to ACTIVE Tier 2!
	for _, kp := range kps {
		tr.RecordCleanRound(kp.PeerID())
	}
	if eff := tr.EffectiveTier(kps[2].PeerID(), controlv1.Tier_TIER_2); eff != controlv1.Tier_TIER_2 {
		t.Fatalf("peer failed to graduate to TIER_2 after 5 clean rounds: got %v", eff)
	}

	// Run 15 more clean rounds so Stage 2 reaches max score (0.40) to test worst-case veteran griefing!
	for r := 0; r < 15; r++ {
		for _, kp := range kps {
			tr.RecordCleanRound(kp.PeerID())
		}
	}
	recBefore, _ := tr.Get(kps[2].PeerID())
	if recBefore.Score != 0.40 {
		t.Fatalf("expected capped score 0.40, got %.4f", recBefore.Score)
	}

	makeRoster := func(roundID uint64) *reliability.PipelineRoster {
		stages := make([]*controlv1.PipelineStagePeer, 4)
		for i, kp := range kps {
			stages[i] = &controlv1.PipelineStagePeer{
				StageIndex:    uint32(i),
				PeerId:        kp.PeerID(),
				Ed25519PubKey: kp.PublicKey(),
			}
		}
		return &reliability.PipelineRoster{RoundID: roundID, PipelineID: 1, Stages: stages}
	}

	// 2. Non-adjacent reporter (Stage 0 accusing Stage 2) MUST be rejected.
	nonAdj := signFaultReport(kps[0], 21, 1, 0, kps[2].PeerID(), 2)
	if _, _, _, err := tr.SubmitFaultReport(nonAdj, makeRoster(21)); err == nil {
		t.Fatalf("expected non-adjacent fault report to fail")
	}

	// 3. Forged signature MUST be rejected.
	forged := signFaultReport(kps[1], 21, 1, 1, kps[2].PeerID(), 2)
	forged.ReporterSig[0] ^= 0xff
	if _, _, _, err := tr.SubmitFaultReport(forged, makeRoster(21)); err == nil {
		t.Fatalf("expected forged fault report signature to fail")
	}

	// 4. First verified abort (Round 21): single neighbor (Stage 1) MUST NOT penalize Stage 2 yet (innocent partner protection).
	r21Roster := makeRoster(21)
	rep1 := signFaultReport(kps[1], 21, 1, 1, kps[2].PeerID(), 2)
	penalized, spillover, recAfterOne, err := tr.SubmitFaultReport(rep1, r21Roster)
	if err != nil {
		t.Fatalf("SubmitFaultReport stage 1: %v", err)
	}
	if penalized || !spillover {
		t.Fatalf("single neighbor report should not penalize yet (penalized=%v spillover=%v)", penalized, spillover)
	}
	if recAfterOne.Score != 0.40 {
		t.Fatalf("score changed before corroboration: %.4f", recAfterOne.Score)
	}

	// Stage 3 corroborates -> Stage 2 drops by -0.25 (0.40 -> 0.15), innocent neighbors untouched!
	rep3 := signFaultReport(kps[3], 21, 1, 3, kps[2].PeerID(), 2)
	penalized, spillover, recAfterAbort1, err := tr.SubmitFaultReport(rep3, r21Roster)
	if err != nil {
		t.Fatalf("SubmitFaultReport stage 3: %v", err)
	}
	if !penalized || !spillover {
		t.Fatalf("expected corroborated penalty (penalized=%v spillover=%v)", penalized, spillover)
	}
	if recAfterAbort1.Score != 0.15 || recAfterAbort1.Status != controlv1.PeerStatus_PEER_STATUS_ACTIVE {
		t.Fatalf("unexpected record after 1st abort: %+v", recAfterAbort1)
	}
	// Verify innocent partner Stage 1 was NOT penalized.
	partner1, _ := tr.Get(kps[1].PeerID())
	if partner1.Score != 0.40 {
		t.Fatalf("innocent partner Stage 1 was penalized! score=%.4f", partner1.Score)
	}

	// 5. Second verified abort (Round 22): corroborated by Stages 1 & 3 -> 0.15 - 0.25 = -0.10 < 0.0 -> BOUNCED BACK TO PROBATION!
	r22Roster := makeRoster(22)
	if _, _, _, err := tr.SubmitFaultReport(signFaultReport(kps[1], 22, 1, 1, kps[2].PeerID(), 2), r22Roster); err != nil {
		t.Fatalf("round 22 stage 1: %v", err)
	}
	penalized2, _, recAfterAbort2, err := tr.SubmitFaultReport(signFaultReport(kps[3], 22, 1, 3, kps[2].PeerID(), 2), r22Roster)
	if err != nil {
		t.Fatalf("round 22 stage 3: %v", err)
	}
	if !penalized2 {
		t.Fatalf("expected 2nd abort penalty to apply")
	}
	if recAfterAbort2.Score != -0.10 || recAfterAbort2.Status != controlv1.PeerStatus_PEER_STATUS_PROBATION {
		t.Fatalf("expected Stage 2 bounced to PROBATION with score -0.10 after 2 aborts, got %+v", recAfterAbort2)
	}
	if eff := tr.EffectiveTier(kps[2].PeerID(), controlv1.Tier_TIER_2); eff != controlv1.Tier_TIER_PROBATION {
		t.Fatalf("expected effective tier TIER_PROBATION after 2 aborts, got %v", eff)
	}
}
