// Package merklelog implements an RFC 6962 append-only binary Merkle Transparency Log
// with Ed25519 Signed Tree Heads (STH), inclusion proofs, and consistency proofs.
package merklelog

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"sync"

	"google.golang.org/protobuf/proto"

	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
)

const (
	leafHashPrefix byte = 0x00
	nodeHashPrefix byte = 0x01
)

var (
	// EmptyRootHash is SHA-256("") per RFC 6962 Section 2.1.
	EmptyRootHash = sha256.Sum256(nil)

	ErrInvalidTreeSize = errors.New("invalid tree size")
	ErrInvalidIndex    = errors.New("leaf index out of range")
	ErrProofMismatch   = errors.New("merkle proof verification failed")
	ErrInvalidSTH      = errors.New("signed tree head verification failed")
)

// HashLeaf computes RFC 6962 leaf hash: SHA-256(0x00 || data).
func HashLeaf(data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{leafHashPrefix})
	h.Write(data)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// HashChildren computes RFC 6962 interior node hash: SHA-256(0x01 || left || right).
func HashChildren(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{nodeHashPrefix})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// CanonicalEntryBytes serializes a transparency log entry deterministically for leaf hashing.
func CanonicalEntryBytes(
	entryType transparencyv1.LogEntryType,
	roundID uint64,
	raftTerm uint64,
	timestampUnixMs int64,
	payload []byte,
) []byte {
	buf := make([]byte, 0, 4+8+8+8+8+len(payload))
	buf = binary.BigEndian.AppendUint32(buf, uint32(entryType))
	buf = binary.BigEndian.AppendUint64(buf, roundID)
	buf = binary.BigEndian.AppendUint64(buf, raftTerm)
	buf = binary.BigEndian.AppendUint64(buf, uint64(timestampUnixMs))
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(payload)))
	buf = append(buf, payload...)
	return buf
}

// largestPowerOf2LessThan returns the largest power of 2 strictly less than n (n >= 2).
func largestPowerOf2LessThan(n uint64) uint64 {
	return uint64(1) << (bits.Len64(n-1) - 1)
}

// Log is a thread-safe RFC 6962 append-only Merkle Transparency Log.
type Log struct {
	mu        sync.RWMutex
	clusterID string
	signer    *crypto.KeyPair
	entries   []*transparencyv1.TransparencyLogEntry
	// levels[lvl][idx] stores the complete binary subtree hash of size 2^lvl at [idx*2^lvl, (idx+1)*2^lvl).
	levels    [][][32]byte
	latestSTH *transparencyv1.SignedTreeHead
	sths      []*transparencyv1.SignedTreeHead // sths[treeSize] stores STH at that size
}

// New creates an empty RFC 6962 Transparency Log signed by coordinatorKey.
func New(clusterID string, coordinatorKey *crypto.KeyPair) (*Log, error) {
	if coordinatorKey == nil {
		return nil, errors.New("coordinator signing key is required")
	}
	l := &Log{
		clusterID: clusterID,
		signer:    coordinatorKey,
		levels:    make([][][32]byte, 1),
	}
	sth0, err := l.signSTHLocked(0, EmptyRootHash[:], 0, 0)
	if err != nil {
		return nil, err
	}
	l.latestSTH = sth0
	l.sths = []*transparencyv1.SignedTreeHead{sth0}
	return l, nil
}

// Append adds a new entry to the transparency log and returns the stored entry and signed tree head.
func (l *Log) Append(
	entryType transparencyv1.LogEntryType,
	roundID uint64,
	raftTerm uint64,
	timestampUnixMs int64,
	payload []byte,
) (*transparencyv1.TransparencyLogEntry, *transparencyv1.SignedTreeHead, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	idx := uint64(len(l.entries))
	payloadCopy := append([]byte(nil), payload...)
	canonical := CanonicalEntryBytes(entryType, roundID, raftTerm, timestampUnixMs, payloadCopy)
	leafHash := HashLeaf(canonical)

	entry := &transparencyv1.TransparencyLogEntry{
		LeafIndex:       idx,
		EntryType:       entryType,
		RoundId:         roundID,
		RaftTerm:        raftTerm,
		TimestampUnixMs: timestampUnixMs,
		Payload:         payloadCopy,
		LeafHash:        append([]byte(nil), leafHash[:]...),
	}

	// Stage level updates and roll back cleanly if signing fails so entries/levels/sths never desync.
	l.entries = append(l.entries, entry)
	prevLevelLens := make([]int, len(l.levels))
	for i := range l.levels {
		prevLevelLens[i] = len(l.levels[i])
	}
	l.pushLeafHashLocked(leafHash)

	treeSize := uint64(len(l.entries))
	root := l.mthLocked(0, treeSize)
	sth, err := l.signSTHLocked(treeSize, root[:], timestampUnixMs, raftTerm)
	if err != nil {
		l.entries = l.entries[:idx]
		l.levels = l.levels[:len(prevLevelLens)]
		for i, n := range prevLevelLens {
			l.levels[i] = l.levels[i][:n]
		}
		return nil, nil, err
	}
	l.latestSTH = sth
	l.sths = append(l.sths, sth)

	return proto.Clone(entry).(*transparencyv1.TransparencyLogEntry), proto.Clone(sth).(*transparencyv1.SignedTreeHead), nil
}

// pushLeafHashLocked appends a leaf hash to level 0 and eagerly computes any newly completed power-of-2 parent nodes.
func (l *Log) pushLeafHashLocked(h [32]byte) {
	l.levels[0] = append(l.levels[0], h)
	lvl := 0
	for len(l.levels[lvl])%2 == 0 {
		n := len(l.levels[lvl])
		parent := HashChildren(l.levels[lvl][n-2], l.levels[lvl][n-1])
		if len(l.levels) <= lvl+1 {
			l.levels = append(l.levels, nil)
		}
		l.levels[lvl+1] = append(l.levels[lvl+1], parent)
		lvl++
	}
}

// mthLocked computes RFC 6962 MTH(D[start..end]) in O(log(end-start)) using cached complete subtrees.
func (l *Log) mthLocked(start, end uint64) [32]byte {
	n := end - start
	if n == 0 {
		return EmptyRootHash
	}
	if n == 1 {
		return l.levels[0][start]
	}
	// If n is a power of 2 and start is aligned to n, return the cached complete subtree in O(1).
	if n&(n-1) == 0 && start%n == 0 {
		lvl := bits.TrailingZeros64(n)
		return l.levels[lvl][start>>lvl]
	}
	k := largestPowerOf2LessThan(n)
	left := l.mthLocked(start, start+k)
	right := l.mthLocked(start+k, end)
	return HashChildren(left, right)
}

func (l *Log) signSTHLocked(treeSize uint64, rootHash []byte, timestampUnixMs int64, raftTerm uint64) (*transparencyv1.SignedTreeHead, error) {
	payload, err := crypto.CanonicalSTHPayload(l.clusterID, treeSize, rootHash, timestampUnixMs, raftTerm)
	if err != nil {
		return nil, err
	}
	sig := l.signer.SignDomain(crypto.DomainSTH, payload)
	return &transparencyv1.SignedTreeHead{
		TreeSize:          treeSize,
		RootHash:          append([]byte(nil), rootHash...),
		TimestampUnixMs:   timestampUnixMs,
		RaftTerm:          raftTerm,
		CoordinatorPubKey: l.signer.PublicKey(),
		CoordinatorSig:    sig,
		ClusterId:         l.clusterID,
	}, nil
}

// Size returns the current number of entries in the log.
func (l *Log) Size() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return uint64(len(l.entries))
}

// GetSTH returns the latest SignedTreeHead.
func (l *Log) GetSTH() *transparencyv1.SignedTreeHead {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return proto.Clone(l.latestSTH).(*transparencyv1.SignedTreeHead)
}

// GetSTHAtSize returns the historical SignedTreeHead for a specific treeSize.
func (l *Log) GetSTHAtSize(treeSize uint64) (*transparencyv1.SignedTreeHead, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if treeSize >= uint64(len(l.sths)) {
		return nil, fmt.Errorf("%w: requested %d, current %d", ErrInvalidTreeSize, treeSize, len(l.entries))
	}
	return proto.Clone(l.sths[treeSize]).(*transparencyv1.SignedTreeHead), nil
}

// GetEntry returns a clone of the transparency log entry at leafIndex.
func (l *Log) GetEntry(leafIndex uint64) (*transparencyv1.TransparencyLogEntry, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if leafIndex >= uint64(len(l.entries)) {
		return nil, fmt.Errorf("%w: index %d >= size %d", ErrInvalidIndex, leafIndex, len(l.entries))
	}
	return proto.Clone(l.entries[leafIndex]).(*transparencyv1.TransparencyLogEntry), nil
}

// GetInclusionProof generates an RFC 6962 inclusion proof for leafIndex at treeSize.
// If treeSize == 0, the current tree size is used.
func (l *Log) GetInclusionProof(leafIndex, treeSize uint64) (*transparencyv1.InclusionProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	currentSize := uint64(len(l.entries))
	if treeSize == 0 {
		treeSize = currentSize
	}
	if treeSize == 0 || treeSize > currentSize {
		return nil, fmt.Errorf("%w: treeSize=%d current=%d", ErrInvalidTreeSize, treeSize, currentSize)
	}
	if leafIndex >= treeSize {
		return nil, fmt.Errorf("%w: leafIndex=%d treeSize=%d", ErrInvalidIndex, leafIndex, treeSize)
	}

	path := l.auditPathLocked(leafIndex, 0, treeSize)
	auditBytes := make([][]byte, len(path))
	for i, h := range path {
		auditBytes[i] = append([]byte(nil), h[:]...)
	}

	return &transparencyv1.InclusionProof{
		LeafIndex: leafIndex,
		TreeSize:  treeSize,
		LeafHash:  append([]byte(nil), l.entries[leafIndex].LeafHash...),
		AuditPath: auditBytes,
		Sth:       proto.Clone(l.sths[treeSize]).(*transparencyv1.SignedTreeHead),
	}, nil
}

func (l *Log) auditPathLocked(m, start, end uint64) [][32]byte {
	n := end - start
	if n <= 1 {
		return nil
	}
	k := largestPowerOf2LessThan(n)
	if m < k {
		path := l.auditPathLocked(m, start, start+k)
		return append(path, l.mthLocked(start+k, end))
	}
	path := l.auditPathLocked(m-k, start+k, end)
	return append(path, l.mthLocked(start, start+k))
}

// GetConsistencyProof generates an RFC 6962 consistency proof between oldSize and newSize.
// If newSize == 0, the current tree size is used.
func (l *Log) GetConsistencyProof(oldSize, newSize uint64) (*transparencyv1.ConsistencyProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	currentSize := uint64(len(l.entries))
	if newSize == 0 {
		newSize = currentSize
	}
	if newSize > currentSize || oldSize > newSize {
		return nil, fmt.Errorf("%w: oldSize=%d newSize=%d current=%d", ErrInvalidTreeSize, oldSize, newSize, currentSize)
	}

	var hashes [][32]byte
	if oldSize > 0 && oldSize < newSize {
		hashes = l.subproofLocked(oldSize, 0, newSize, true)
	}
	proofBytes := make([][]byte, len(hashes))
	for i, h := range hashes {
		proofBytes[i] = append([]byte(nil), h[:]...)
	}

	return &transparencyv1.ConsistencyProof{
		FirstTreeSize:  oldSize,
		SecondTreeSize: newSize,
		ProofHashes:    proofBytes,
		FirstSth:       proto.Clone(l.sths[oldSize]).(*transparencyv1.SignedTreeHead),
		SecondSth:      proto.Clone(l.sths[newSize]).(*transparencyv1.SignedTreeHead),
	}, nil
}

func (l *Log) subproofLocked(m, start, end uint64, complete bool) [][32]byte {
	n := end - start
	if m == n {
		if complete {
			return nil
		}
		return [][32]byte{l.mthLocked(start, end)}
	}
	k := largestPowerOf2LessThan(n)
	if m <= k {
		sub := l.subproofLocked(m, start, start+k, complete)
		return append(sub, l.mthLocked(start+k, end))
	}
	sub := l.subproofLocked(m-k, start+k, end, false)
	return append(sub, l.mthLocked(start, start+k))
}

// SnapshotEntries returns a deep copy of all entries for deterministic Raft snapshotting.
func (l *Log) SnapshotEntries() []*transparencyv1.TransparencyLogEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]*transparencyv1.TransparencyLogEntry, len(l.entries))
	for i, e := range l.entries {
		out[i] = proto.Clone(e).(*transparencyv1.TransparencyLogEntry)
	}
	return out
}

// RestoreFromEntries rebuilds the entire Merkle tree and STH history deterministically from snapshot entries.
func (l *Log) RestoreFromEntries(entries []*transparencyv1.TransparencyLogEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.entries = make([]*transparencyv1.TransparencyLogEntry, 0, len(entries))
	l.levels = make([][][32]byte, 1)
	sth0, err := l.signSTHLocked(0, EmptyRootHash[:], 0, 0)
	if err != nil {
		return err
	}
	l.latestSTH = sth0
	l.sths = []*transparencyv1.SignedTreeHead{sth0}

	for i, raw := range entries {
		e := proto.Clone(raw).(*transparencyv1.TransparencyLogEntry)
		if e.LeafIndex != uint64(i) {
			return fmt.Errorf("snapshot entry index mismatch: got %d want %d", e.LeafIndex, i)
		}
		canonical := CanonicalEntryBytes(e.EntryType, e.RoundId, e.RaftTerm, e.TimestampUnixMs, e.Payload)
		leafHash := HashLeaf(canonical)
		if len(e.LeafHash) == 32 {
			var stored [32]byte
			copy(stored[:], e.LeafHash)
			if stored != leafHash {
				return fmt.Errorf("snapshot entry %d leaf hash tampered", i)
			}
		} else {
			e.LeafHash = append([]byte(nil), leafHash[:]...)
		}
		l.entries = append(l.entries, e)
		l.pushLeafHashLocked(leafHash)

		treeSize := uint64(len(l.entries))
		root := l.mthLocked(0, treeSize)
		sth, err := l.signSTHLocked(treeSize, root[:], e.TimestampUnixMs, e.RaftTerm)
		if err != nil {
			return err
		}
		l.latestSTH = sth
		l.sths = append(l.sths, sth)
	}
	return nil
}
