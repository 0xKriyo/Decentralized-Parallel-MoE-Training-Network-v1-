package leases_test

import (
	"testing"
	"time"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/leases"
)

func TestLeaseBroker_ZombieLeaseRejection(t *testing.T) {
	coordKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	broker, err := leases.NewBroker(leases.Config{LeaseTTL: 3 * time.Second}, coordKey)
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}

	shards := leases.GenerateDeterministicShards(1, 0, 1, 4096)
	if err := broker.EnqueueShards(1, shards); err != nil {
		t.Fatalf("EnqueueShards: %v", err)
	}

	t0 := int64(1796240000000)

	// 1. Worker A leases shard -> receives fencing_token = 1.
	grantA, err := broker.RequestLease(1, "worker-A", t0)
	if err != nil {
		t.Fatalf("RequestLease A: %v", err)
	}
	if !grantA.Granted || grantA.FencingToken != 1 {
		t.Fatalf("expected grantA token=1, got %+v", grantA)
	}
	if !crypto.VerifyDomain(coordKey.PublicKey(), crypto.DomainLeaseGrant, leases.CanonicalLeaseGrantPayload(grantA), grantA.CoordinatorSig) {
		t.Fatalf("grantA coordinator signature failed verification")
	}

	// 2. Worker A stalls past the 3s TTL. Worker B requests a lease at t0 + 3500ms -> receives SAME shard with fencing_token = 2.
	tRelease := t0 + 3500
	grantB, err := broker.RequestLease(1, "worker-B", tRelease)
	if err != nil {
		t.Fatalf("RequestLease B: %v", err)
	}
	if !grantB.Granted || grantB.ShardId != grantA.ShardId || grantB.FencingToken != 2 {
		t.Fatalf("expected re-leased shard %s with token=2, got shard=%s token=%d", grantA.ShardId, grantB.ShardId, grantB.FencingToken)
	}

	// 3. Zombie Worker A wakes up and attempts COMMIT(shard, token=1) -> MUST be rejected with REJECT_STALE!
	zombieAck, zombiePayload, err := broker.CommitLease(&controlv1.CommitRequest{
		RoundId:         1,
		PeerId:          "worker-A",
		ShardId:         grantA.ShardId,
		FencingToken:    1,
		TokensProcessed: 4096,
	}, tRelease+200)
	if err != nil {
		t.Fatalf("CommitLease zombie: %v", err)
	}
	if zombieAck.Status != controlv1.CommitStatus_COMMIT_STATUS_REJECT_STALE {
		t.Fatalf("expected COMMIT_STATUS_REJECT_STALE for token=1 after token=2 issued, got %v", zombieAck.Status)
	}
	if zombieAck.CurrentHighestToken != 2 {
		t.Fatalf("expected CurrentHighestToken=2, got %d", zombieAck.CurrentHighestToken)
	}
	if zombiePayload != nil || len(zombieAck.CoordinatorSig) != 0 {
		t.Fatalf("stale commit must not produce coordinator-signed ack")
	}

	// 4. Worker B commits with token=2 within TTL -> MUST be accepted with verifiable coordinator Ed25519 signature!
	ackB, fencePayload, err := broker.CommitLease(&controlv1.CommitRequest{
		RoundId:         1,
		PeerId:          "worker-B",
		ShardId:         grantB.ShardId,
		FencingToken:    2,
		TokensProcessed: 4096,
	}, tRelease+500)
	if err != nil {
		t.Fatalf("CommitLease B: %v", err)
	}
	if ackB.Status != controlv1.CommitStatus_COMMIT_STATUS_ACCEPTED {
		t.Fatalf("expected COMMIT_STATUS_ACCEPTED for token=2, got %v", ackB.Status)
	}
	if !crypto.VerifyDomain(coordKey.PublicKey(), crypto.DomainCommitAck, fencePayload, ackB.CoordinatorSig) {
		t.Fatalf("CommitAck coordinator Ed25519 signature failed verification")
	}

	// 5. Duplicate commit attempt of token=2 MUST also be rejected as stale (zero duplicate tokens).
	dupAck, _, err := broker.CommitLease(&controlv1.CommitRequest{
		RoundId:         1,
		PeerId:          "worker-B",
		ShardId:         grantB.ShardId,
		FencingToken:    2,
		TokensProcessed: 4096,
	}, tRelease+600)
	if err != nil {
		t.Fatalf("CommitLease dup: %v", err)
	}
	if dupAck.Status != controlv1.CommitStatus_COMMIT_STATUS_REJECT_STALE {
		t.Fatalf("expected duplicate commit to be rejected with REJECT_STALE, got %v", dupAck.Status)
	}
}
