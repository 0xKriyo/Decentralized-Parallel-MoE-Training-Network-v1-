// Package crypto provides deterministic RFC 8032 Ed25519 identity, domain-separated
// signing/verification, and canonical protocol payload encoders shared with Rust and Python.
package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// SeedSize is the Ed25519 private seed size in bytes.
	SeedSize = ed25519.SeedSize
	// PublicKeySize is the Ed25519 public key size in bytes.
	PublicKeySize = ed25519.PublicKeySize
	// SignatureSize is the Ed25519 signature size in bytes.
	SignatureSize = ed25519.SignatureSize
	// RootHashSize is the SHA-256 Merkle root hash size in bytes.
	RootHashSize = 32

	domainPrefix = "dmoe-v1:"
)

// Protocol signing domains shared identically across Go, Rust, and Python.
const (
	DomainSTH                = "dmoe.transparency.v1.SignedTreeHead"
	DomainEquivocation       = "dmoe.transparency.v1.EquivocationProof"
	DomainTelemetry          = "dmoe.control.v1.TelemetryReport"
	DomainHeartbeat          = "dmoe.control.v1.SendHeartbeatRequest"
	DomainVRFCommitment      = "dmoe.control.v1.VRFCommitment"
	DomainLeaseRequest       = "dmoe.control.v1.LeaseRequest"
	DomainLeaseGrant         = "dmoe.control.v1.LeaseGrant"
	DomainCommitRequest      = "dmoe.control.v1.CommitRequest"
	DomainCommitAck          = "dmoe.control.v1.CommitAck"
	DomainFaultReport        = "dmoe.control.v1.FaultReport"
	DomainSparseLoCoEnvelope = "dmoe.dataplane.v1.SparseLoCoEnvelope"
	DomainTOPLOCProof        = "dmoe.dataplane.v1.TOPLOCProof"
	DomainAuditChallenge     = "dmoe.dataplane.v1.ReplayAuditChallenge"
	DomainAuditVerdict       = "dmoe.dataplane.v1.ReplayAuditVerdict"
)

var (
	ErrInvalidSeedLength      = errors.New("ed25519 seed must be 32 bytes")
	ErrInvalidPublicKeyLength = errors.New("ed25519 public key must be 32 bytes")
	ErrInvalidSignatureLength = errors.New("ed25519 signature must be 64 bytes")
	ErrInvalidRootHashLength  = errors.New("merkle root hash must be 32 bytes")
)

// KeyPair wraps an Ed25519 private/public keypair derived from a 32-byte seed.
type KeyPair struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
}

// GenerateKeyPair creates a fresh cryptographically random Ed25519 keypair.
func GenerateKeyPair() (*KeyPair, error) {
	seed := make([]byte, SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("read random seed: %w", err)
	}
	return KeyPairFromSeed(seed)
}

// KeyPairFromSeed deterministically derives an Ed25519 keypair from a 32-byte RFC 8032 seed.
func KeyPairFromSeed(seed []byte) (*KeyPair, error) {
	if len(seed) != SeedSize {
		return nil, ErrInvalidSeedLength
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &KeyPair{
		privateKey: priv,
		publicKey:  pub,
	}, nil
}

// Seed returns a copy of the 32-byte Ed25519 private seed.
func (k *KeyPair) Seed() []byte {
	out := make([]byte, SeedSize)
	copy(out, k.privateKey.Seed())
	return out
}

// PublicKey returns a copy of the 32-byte Ed25519 public key.
func (k *KeyPair) PublicKey() []byte {
	out := make([]byte, PublicKeySize)
	copy(out, k.publicKey)
	return out
}

// PeerID returns the canonical lowercase hex peer identifier derived from the public key.
func (k *KeyPair) PeerID() string {
	return PeerIDFromPublicKey(k.publicKey)
}

// PeerIDFromPublicKey derives the canonical lowercase hex peer ID from a 32-byte public key.
func PeerIDFromPublicKey(pubKey []byte) string {
	return hex.EncodeToString(pubKey)
}

// SignRaw signs raw message bytes using deterministic RFC 8032 Ed25519 without a domain prefix.
func (k *KeyPair) SignRaw(message []byte) []byte {
	return ed25519.Sign(k.privateKey, message)
}

// VerifyRaw verifies a raw RFC 8032 Ed25519 signature over message.
func VerifyRaw(pubKey, message, sig []byte) bool {
	if len(pubKey) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubKey), message, sig)
}

// BuildDomainSigningInput constructs the injective domain-separated byte sequence:
// "dmoe-v1:" || uint32_be(len(domain)) || domain || uint64_be(len(payload)) || payload.
func BuildDomainSigningInput(domain string, payload []byte) []byte {
	domBytes := []byte(domain)
	buf := make([]byte, 0, len(domainPrefix)+4+len(domBytes)+8+len(payload))
	buf = append(buf, domainPrefix...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(domBytes)))
	buf = append(buf, domBytes...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(payload)))
	buf = append(buf, payload...)
	return buf
}

// SignDomain produces a deterministic domain-separated Ed25519 signature.
func (k *KeyPair) SignDomain(domain string, payload []byte) []byte {
	return k.SignRaw(BuildDomainSigningInput(domain, payload))
}

// VerifyDomain verifies a domain-separated Ed25519 signature.
func VerifyDomain(pubKey []byte, domain string, payload, sig []byte) bool {
	return VerifyRaw(pubKey, BuildDomainSigningInput(domain, payload), sig)
}

// CanonicalSTHPayload encodes SignedTreeHead signing fields identically across Go, Rust, and Python.
func CanonicalSTHPayload(clusterID string, treeSize uint64, rootHash []byte, timestampUnixMs int64, raftTerm uint64) ([]byte, error) {
	if len(rootHash) != RootHashSize {
		return nil, ErrInvalidRootHashLength
	}
	cid := []byte(clusterID)
	buf := make([]byte, 0, 4+len(cid)+8+RootHashSize+8+8)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(cid)))
	buf = append(buf, cid...)
	buf = binary.BigEndian.AppendUint64(buf, treeSize)
	buf = append(buf, rootHash...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(timestampUnixMs))
	buf = binary.BigEndian.AppendUint64(buf, raftTerm)
	return buf, nil
}

// CanonicalCommitAckPayload encodes CommitAck signing fields identically across Go, Rust, and Python.
func CanonicalCommitAckPayload(roundID uint64, peerID, shardID string, fencingToken uint64, tokensProcessed uint32) []byte {
	pBytes := []byte(peerID)
	sBytes := []byte(shardID)
	buf := make([]byte, 0, 8+4+len(pBytes)+4+len(sBytes)+8+4)
	buf = binary.BigEndian.AppendUint64(buf, roundID)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(pBytes)))
	buf = append(buf, pBytes...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(sBytes)))
	buf = append(buf, sBytes...)
	buf = binary.BigEndian.AppendUint64(buf, fencingToken)
	buf = binary.BigEndian.AppendUint32(buf, tokensProcessed)
	return buf
}
