package merklelog

import (
	"bytes"
	"encoding/binary"
	"fmt"

	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
)

func toHash32(b []byte) ([32]byte, error) {
	var h [32]byte
	if len(b) != 32 {
		return h, fmt.Errorf("%w: hash must be 32 bytes, got %d", ErrProofMismatch, len(b))
	}
	copy(h[:], b)
	return h, nil
}

// VerifySTH checks the Ed25519 signature and structure of a SignedTreeHead.
// If expectedPubKey is non-nil, it also checks that sth.CoordinatorPubKey matches expectedPubKey.
func VerifySTH(sth *transparencyv1.SignedTreeHead, expectedPubKey []byte) error {
	if sth == nil {
		return fmt.Errorf("%w: nil STH", ErrInvalidSTH)
	}
	if len(sth.RootHash) != 32 {
		return fmt.Errorf("%w: root hash length %d", ErrInvalidSTH, len(sth.RootHash))
	}
	if sth.TreeSize == 0 && !bytes.Equal(sth.RootHash, EmptyRootHash[:]) {
		return fmt.Errorf("%w: empty tree (size=0) must have SHA-256(\"\") root hash", ErrInvalidSTH)
	}
	if expectedPubKey != nil && !bytes.Equal(sth.CoordinatorPubKey, expectedPubKey) {
		return fmt.Errorf("%w: coordinator public key mismatch", ErrInvalidSTH)
	}
	payload, err := crypto.CanonicalSTHPayload(
		sth.ClusterId,
		sth.TreeSize,
		sth.RootHash,
		sth.TimestampUnixMs,
		sth.RaftTerm,
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSTH, err)
	}
	if !crypto.VerifyDomain(sth.CoordinatorPubKey, crypto.DomainSTH, payload, sth.CoordinatorSig) {
		return fmt.Errorf("%w: invalid Ed25519 signature", ErrInvalidSTH)
	}
	return nil
}

// VerifyInclusionProof verifies an RFC 6962 inclusion proof against rootHash.
func VerifyInclusionProof(
	leafIndex uint64,
	treeSize uint64,
	leafHash []byte,
	rootHash []byte,
	auditPath [][]byte,
) error {
	if treeSize == 0 || leafIndex >= treeSize {
		return fmt.Errorf("%w: leafIndex=%d treeSize=%d", ErrInvalidIndex, leafIndex, treeSize)
	}
	r, err := toHash32(leafHash)
	if err != nil {
		return err
	}
	expectedRoot, err := toHash32(rootHash)
	if err != nil {
		return err
	}

	fn := leafIndex
	sn := treeSize - 1
	for _, rawP := range auditPath {
		if sn == 0 {
			return fmt.Errorf("%w: excess audit path nodes", ErrProofMismatch)
		}
		p, err := toHash32(rawP)
		if err != nil {
			return err
		}
		if (fn&1) == 1 || fn == sn {
			r = HashChildren(p, r)
			for fn != 0 && (fn&1) == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = HashChildren(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return fmt.Errorf("%w: incomplete audit path", ErrProofMismatch)
	}
	if r != expectedRoot {
		return fmt.Errorf("%w: computed root %x != expected %x", ErrProofMismatch, r, expectedRoot)
	}
	return nil
}

// VerifyInclusionProofProto verifies both the STH signature and the RFC 6962 inclusion proof.
func VerifyInclusionProofProto(proof *transparencyv1.InclusionProof, expectedPubKey []byte) error {
	if proof == nil || proof.Sth == nil {
		return fmt.Errorf("%w: missing proof or STH", ErrProofMismatch)
	}
	if err := VerifySTH(proof.Sth, expectedPubKey); err != nil {
		return err
	}
	if proof.TreeSize != proof.Sth.TreeSize {
		return fmt.Errorf("%w: proof tree_size %d != STH tree_size %d", ErrProofMismatch, proof.TreeSize, proof.Sth.TreeSize)
	}
	return VerifyInclusionProof(proof.LeafIndex, proof.TreeSize, proof.LeafHash, proof.Sth.RootHash, proof.AuditPath)
}

// VerifyEntryInclusion recomputes the RFC 6962 leaf hash from the raw entry and verifies its inclusion proof.
func VerifyEntryInclusion(
	entry *transparencyv1.TransparencyLogEntry,
	proof *transparencyv1.InclusionProof,
	expectedPubKey []byte,
) error {
	if entry == nil || proof == nil {
		return fmt.Errorf("%w: nil entry or proof", ErrProofMismatch)
	}
	if entry.LeafIndex != proof.LeafIndex {
		return fmt.Errorf("%w: entry index %d != proof index %d", ErrProofMismatch, entry.LeafIndex, proof.LeafIndex)
	}
	canonical := CanonicalEntryBytes(entry.EntryType, entry.RoundId, entry.RaftTerm, entry.TimestampUnixMs, entry.Payload)
	recomputed := HashLeaf(canonical)
	if !bytes.Equal(recomputed[:], proof.LeafHash) {
		return fmt.Errorf("%w: recomputed leaf hash %x != proof leaf hash %x", ErrProofMismatch, recomputed, proof.LeafHash)
	}
	return VerifyInclusionProofProto(proof, expectedPubKey)
}

// VerifyConsistencyProof verifies an RFC 6962 / RFC 9162 consistency proof between two tree sizes.
func VerifyConsistencyProof(
	firstSize uint64,
	secondSize uint64,
	firstRoot []byte,
	secondRoot []byte,
	proof [][]byte,
) error {
	if firstSize > secondSize {
		return fmt.Errorf("%w: firstSize %d > secondSize %d", ErrInvalidTreeSize, firstSize, secondSize)
	}
	firstH, err := toHash32(firstRoot)
	if err != nil {
		return err
	}
	secondH, err := toHash32(secondRoot)
	if err != nil {
		return err
	}

	if firstSize == 0 {
		if firstH != EmptyRootHash {
			return fmt.Errorf("%w: empty tree root mismatch", ErrProofMismatch)
		}
		if len(proof) != 0 {
			return fmt.Errorf("%w: expected empty proof for firstSize=0", ErrProofMismatch)
		}
		return nil
	}

	if firstSize == secondSize {
		if len(proof) != 0 {
			return fmt.Errorf("%w: expected empty proof for equal sizes", ErrProofMismatch)
		}
		if firstH != secondH {
			return fmt.Errorf("%w: equal size roots differ", ErrProofMismatch)
		}
		return nil
	}

	if len(proof) == 0 {
		return fmt.Errorf("%w: empty proof for %d -> %d", ErrProofMismatch, firstSize, secondSize)
	}

	fn := firstSize - 1
	sn := secondSize - 1
	for (fn & 1) == 1 {
		fn >>= 1
		sn >>= 1
	}

	var fr, sr [32]byte
	startIdx := 0
	if firstSize&(firstSize-1) == 0 {
		// firstSize is an exact power of 2: firstRoot is the implicit starting node.
		fr = firstH
		sr = firstH
	} else {
		p0, err := toHash32(proof[0])
		if err != nil {
			return err
		}
		fr = p0
		sr = p0
		startIdx = 1
	}

	for _, rawC := range proof[startIdx:] {
		if sn == 0 {
			return fmt.Errorf("%w: excess consistency proof nodes", ErrProofMismatch)
		}
		c, err := toHash32(rawC)
		if err != nil {
			return err
		}
		if (fn&1) == 1 || fn == sn {
			fr = HashChildren(c, fr)
			sr = HashChildren(c, sr)
			for fn != 0 && (fn&1) == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = HashChildren(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}

	if sn != 0 {
		return fmt.Errorf("%w: incomplete consistency proof", ErrProofMismatch)
	}
	if fr != firstH {
		return fmt.Errorf("%w: reconstructed first root %x != expected %x", ErrProofMismatch, fr, firstH)
	}
	if sr != secondH {
		return fmt.Errorf("%w: reconstructed second root %x != expected %x", ErrProofMismatch, sr, secondH)
	}
	return nil
}

// VerifyConsistencyProofProto verifies both STH signatures and the RFC 6962 consistency proof.
func VerifyConsistencyProofProto(proof *transparencyv1.ConsistencyProof, expectedPubKey []byte) error {
	if proof == nil || proof.FirstSth == nil || proof.SecondSth == nil {
		return fmt.Errorf("%w: missing proof or STHs", ErrProofMismatch)
	}
	if err := VerifySTH(proof.FirstSth, expectedPubKey); err != nil {
		return fmt.Errorf("first STH: %w", err)
	}
	if err := VerifySTH(proof.SecondSth, expectedPubKey); err != nil {
		return fmt.Errorf("second STH: %w", err)
	}
	if proof.FirstTreeSize != proof.FirstSth.TreeSize || proof.SecondTreeSize != proof.SecondSth.TreeSize {
		return fmt.Errorf("%w: tree size mismatch between proof and STHs", ErrProofMismatch)
	}
	return VerifyConsistencyProof(
		proof.FirstTreeSize,
		proof.SecondTreeSize,
		proof.FirstSth.RootHash,
		proof.SecondSth.RootHash,
		proof.ProofHashes,
	)
}

// CanonicalEquivocationPayload mirrors Rust's `gossip_sth::merkle::canonical_equivocation_payload` byte-for-byte.
func CanonicalEquivocationPayload(proof *transparencyv1.EquivocationProof) []byte {
	first := proof.FirstSth
	second := proof.SecondSth
	rBytes := []byte(proof.Reason)
	buf := make([]byte, 0, 8+len(first.RootHash)+len(first.CoordinatorSig)+8+len(second.RootHash)+len(second.CoordinatorSig)+8+4+len(rBytes))
	buf = binary.BigEndian.AppendUint64(buf, first.TreeSize)
	buf = append(buf, first.RootHash...)
	buf = append(buf, first.CoordinatorSig...)
	buf = binary.BigEndian.AppendUint64(buf, second.TreeSize)
	buf = append(buf, second.RootHash...)
	buf = append(buf, second.CoordinatorSig...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(proof.DetectedUnixMs))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(rBytes)))
	buf = append(buf, rBytes...)
	return buf
}

// VerifyEquivocationReporterSig verifies the reporter's Ed25519 signature over an EquivocationProof.
func VerifyEquivocationReporterSig(proof *transparencyv1.EquivocationProof) error {
	if proof == nil || proof.FirstSth == nil || proof.SecondSth == nil {
		return fmt.Errorf("%w: missing equivocation proof or STHs", ErrInvalidSTH)
	}
	payload := CanonicalEquivocationPayload(proof)
	if !crypto.VerifyDomain(proof.ReporterPubKey, crypto.DomainEquivocation, payload, proof.ReporterSig) {
		return fmt.Errorf("%w: invalid reporter Ed25519 signature", ErrInvalidSTH)
	}
	return nil
}
