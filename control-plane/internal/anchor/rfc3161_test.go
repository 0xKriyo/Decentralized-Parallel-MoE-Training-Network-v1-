package anchor_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/anchor"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/merklelog"
)

func TestMockTSA_AnchorAndTamperDetection(t *testing.T) {
	tsa, err := anchor.StartMockTSA("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartMockTSA: %v", err)
	}
	defer tsa.Close()

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	log, err := merklelog.New("dmoe-tsa-test", kp)
	if err != nil {
		t.Fatalf("merklelog.New: %v", err)
	}
	_, sth, err := log.Append(
		transparencyv1.LogEntryType_LOG_ENTRY_TYPE_ROSTER_COMMITMENT,
		1,
		1,
		time.Now().UnixMilli(),
		[]byte("roster-root-round-1"),
	)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	client := anchor.NewClient(tsa.URL(), tsa.Certificate())
	rec, err := client.AnchorSTH(context.Background(), sth)
	if err != nil {
		t.Fatalf("AnchorSTH: %v", err)
	}
	if len(rec.Rfc3161Token) == 0 {
		t.Fatalf("expected non-empty RFC 3161 token")
	}

	// Verify token validates against original STH.
	if _, err := anchor.VerifyToken(rec.Rfc3161Token, sth, nil, tsa.Certificate()); err != nil {
		t.Fatalf("VerifyToken failed on valid token: %v", err)
	}

	// Tampered STH must fail TSA token verification.
	tampered := proto.Clone(sth).(*transparencyv1.SignedTreeHead)
	tampered.RootHash[0] ^= 0xff
	if _, err := anchor.VerifyToken(rec.Rfc3161Token, tampered, nil, tsa.Certificate()); err == nil {
		t.Fatalf("VerifyToken accepted tampered STH!")
	}
}

func TestPeriodicAnchorer(t *testing.T) {
	tsa, err := anchor.StartMockTSA("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartMockTSA: %v", err)
	}
	defer tsa.Close()

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	log, err := merklelog.New("dmoe-periodic-test", kp)
	if err != nil {
		t.Fatalf("merklelog.New: %v", err)
	}
	_, _, err = log.Append(
		transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT,
		1,
		1,
		time.Now().UnixMilli(),
		[]byte("shard-1-token-1"),
	)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	var anchored atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	anchorer := anchor.NewPeriodicAnchorer(
		anchor.NewClient(tsa.URL(), tsa.Certificate()),
		30*time.Millisecond,
		func() bool { return true },
		log.GetSTH,
		func(_ context.Context, rec *transparencyv1.TSAAnchorRecord) error {
			if rec != nil && len(rec.Rfc3161Token) > 0 {
				anchored.Add(1)
				cancel()
			}
			return nil
		},
	)
	go anchorer.Run(ctx)

	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for periodic TSA anchor")
	}
	if anchored.Load() < 1 {
		t.Fatalf("expected at least 1 TSA anchor, got %d", anchored.Load())
	}
}
