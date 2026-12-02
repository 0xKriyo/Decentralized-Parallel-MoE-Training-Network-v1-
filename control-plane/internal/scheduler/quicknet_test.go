package scheduler_test

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dmoe/control-plane/internal/scheduler"
)

// Real historical drand Quicknet round 1000 golden vector from:
// https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/1000
const (
	quicknetRound1000           uint64 = 1000
	quicknetRound1000Randomness        = "fe290beca10872ef2fb164d2aa4442de4566183ec51c56ff3cd603d930e54fdd"
	quicknetRound1000Signature         = "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39"
)

func TestQuicknetBLS12381_RealHistoricalGoldenVectorAndTamperRejection(t *testing.T) {
	verifier, err := scheduler.NewQuicknetBeaconVerifier()
	if err != nil {
		t.Fatalf("NewQuicknetBeaconVerifier: %v", err)
	}
	if verifier.ChainHash() != scheduler.QuicknetChainHash {
		t.Fatalf("unexpected chain hash %s", verifier.ChainHash())
	}

	randBytes, err := hex.DecodeString(quicknetRound1000Randomness)
	if err != nil {
		t.Fatalf("decode randomness: %v", err)
	}
	sigBytes, err := hex.DecodeString(quicknetRound1000Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}

	// 1. Real historical Quicknet round 1000 MUST pass BLS12-381 pairing verification.
	if err := verifier.VerifyBeacon(quicknetRound1000, randBytes, sigBytes); err != nil {
		t.Fatalf("real Quicknet round 1000 BLS12-381 verification failed: %v", err)
	}

	// 2. Wrong round number (round 1001 with round 1000 signature) MUST fail pairing check.
	if err := verifier.VerifyBeacon(quicknetRound1000+1, randBytes, sigBytes); err == nil {
		t.Fatalf("expected wrong round number to fail BLS12-381 verification")
	}

	// 3. Tampered randomness MUST fail SHA-256(sig) check.
	badRand := append([]byte(nil), randBytes...)
	badRand[0] ^= 0xff
	if err := verifier.VerifyBeacon(quicknetRound1000, badRand, sigBytes); err == nil {
		t.Fatalf("expected tampered randomness to fail verification")
	}

	// 4. Tampered signature MUST fail G1 decode or pairing check.
	badSig := append([]byte(nil), sigBytes...)
	badSig[len(badSig)-1] ^= 0x01
	if err := verifier.VerifyBeacon(quicknetRound1000, randBytes, badSig); err == nil {
		t.Fatalf("expected tampered signature to fail verification")
	}
}

func TestQuicknetHTTPClient_FetchAndVerify(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedPath := "/" + scheduler.QuicknetChainHash + "/public/1000"
		if r.URL.Path != expectedPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"round":1000,"randomness":"` + quicknetRound1000Randomness + `","signature":"` + quicknetRound1000Signature + `"}`))
	}))
	defer ts.Close()

	client, err := scheduler.NewQuicknetHTTPClient(ts.URL)
	if err != nil {
		t.Fatalf("NewQuicknetHTTPClient: %v", err)
	}
	out, err := client.FetchRound(context.Background(), quicknetRound1000)
	if err != nil {
		t.Fatalf("FetchRound(1000): %v", err)
	}
	if out.Round != quicknetRound1000 || hex.EncodeToString(out.Randomness) != quicknetRound1000Randomness {
		t.Fatalf("unexpected BeaconOutput: %+v", out)
	}
}
