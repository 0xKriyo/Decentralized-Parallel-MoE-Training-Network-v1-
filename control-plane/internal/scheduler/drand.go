// Package scheduler implements the Commit-Reveal drand VRF roster scheduler,
// regional Tier 2 ASN/subnet/latency pipeline bucketing, and standalone pure-function verifier.
package scheduler

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/dmoe/control-plane/internal/crypto"
)

const drandMockDomain = "dmoe.drand.quicknet.v1"

// BeaconOutput represents a verified drand randomness round output.
type BeaconOutput struct {
	Round      uint64 `json:"round"`
	Randomness []byte `json:"randomness"` // 32 bytes: SHA256(Signature)
	Signature  []byte `json:"signature"`
}

// BeaconVerifier independently verifies a drand round signature and randomness.
type BeaconVerifier interface {
	VerifyBeacon(round uint64, randomness, signature []byte) error
}

// MockDrandBeacon is a deterministic local drand beacon for offline testing and simulations.
// Like real drand quicknet, randomness = SHA-256(signature) and any peer can independently
// verify a beacon output given the beacon's public key.
type MockDrandBeacon struct {
	keyPair *crypto.KeyPair
}

// NewMockDrandBeacon creates a deterministic mock drand beacon from a 32-byte seed.
func NewMockDrandBeacon(seed []byte) (*MockDrandBeacon, error) {
	kp, err := crypto.KeyPairFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return &MockDrandBeacon{keyPair: kp}, nil
}

// PublicKey returns the 32-byte Ed25519 public key used to verify mock drand beacon outputs.
func (m *MockDrandBeacon) PublicKey() []byte {
	return m.keyPair.PublicKey()
}

// Emit deterministically produces the beacon signature and randomness for drand round r.
func (m *MockDrandBeacon) Emit(round uint64) BeaconOutput {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], round)
	sig := m.keyPair.SignDomain(drandMockDomain, msg[:])
	randHash := sha256.Sum256(sig)
	return BeaconOutput{
		Round:      round,
		Randomness: randHash[:],
		Signature:  sig,
	}
}

// Verifier returns a standalone public-key-only BeaconVerifier usable by untrusted workers.
func (m *MockDrandBeacon) Verifier() BeaconVerifier {
	return &MockDrandVerifier{PubKey: m.keyPair.PublicKey()}
}

// MockDrandVerifier verifies MockDrandBeacon outputs using only the beacon's public key.
type MockDrandVerifier struct {
	PubKey []byte
}

// VerifyBeacon verifies that signature is valid for round and randomness == SHA-256(signature).
func (v *MockDrandVerifier) VerifyBeacon(round uint64, randomness, signature []byte) error {
	if len(v.PubKey) != crypto.PublicKeySize {
		return errors.New("invalid beacon verifier public key")
	}
	if len(randomness) != 32 {
		return fmt.Errorf("drand randomness must be 32 bytes, got %d", len(randomness))
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], round)
	if !crypto.VerifyDomain(v.PubKey, drandMockDomain, msg[:], signature) {
		return fmt.Errorf("invalid drand signature for round %d", round)
	}
	expectedRand := sha256.Sum256(signature)
	if !bytes.Equal(expectedRand[:], randomness) {
		return errors.New("drand randomness does not equal SHA-256(signature)")
	}
	return nil
}
