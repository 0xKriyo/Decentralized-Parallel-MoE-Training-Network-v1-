package merklelog_test

import (
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/merklelog"
)

func TestMerkleLog_1000SequentialAppendsConsistencyAndTamperDetection(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	log, err := merklelog.New("dmoe-test-cluster", kp)
	if err != nil {
		t.Fatalf("merklelog.New: %v", err)
	}

	const total = 1000
	entries := make([]*transparencyv1.TransparencyLogEntry, total)
	sths := make([]*transparencyv1.SignedTreeHead, total+1)
	sths[0] = log.GetSTH()

	if err := merklelog.VerifySTH(sths[0], kp.PublicKey()); err != nil {
		t.Fatalf("empty STH failed verification: %v", err)
	}

	for i := 0; i < total; i++ {
		payload := []byte(fmt.Sprintf("lease-fence-commit-shard-%04d-token-%d", i, i+1))
		entry, sth, err := log.Append(
			transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT,
			uint64(i/50+1),
			uint64(i/200+1),
			1796240000000+int64(i*100),
			payload,
		)
		if err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
		entries[i] = entry
		sths[i+1] = sth

		if err := merklelog.VerifySTH(sth, kp.PublicKey()); err != nil {
			t.Fatalf("STH %d failed signature verification: %v", i+1, err)
		}

		// Verify sequential consistency proof from i -> i+1 on every single append.
		cp, err := log.GetConsistencyProof(uint64(i), uint64(i+1))
		if err != nil {
			t.Fatalf("GetConsistencyProof(%d, %d): %v", i, i+1, err)
		}
		if err := merklelog.VerifyConsistencyProofProto(cp, kp.PublicKey()); err != nil {
			t.Fatalf("VerifyConsistencyProof(%d -> %d) failed: %v", i, i+1, err)
		}
	}

	// Verify multi-span consistency proofs across power-of-2, odd, prime, and boundary sizes up to 1,000.
	checkpoints := []uint64{0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 31, 32, 63, 64, 100, 127, 128, 255, 256, 500, 511, 512, 777, 999, 1000}
	for i := 0; i < len(checkpoints); i++ {
		for j := i; j < len(checkpoints); j++ {
			oldSz, newSz := checkpoints[i], checkpoints[j]
			cp, err := log.GetConsistencyProof(oldSz, newSz)
			if err != nil {
				t.Fatalf("GetConsistencyProof(%d, %d): %v", oldSz, newSz, err)
			}
			if err := merklelog.VerifyConsistencyProofProto(cp, kp.PublicKey()); err != nil {
				t.Fatalf("VerifyConsistencyProof(%d -> %d) failed: %v", oldSz, newSz, err)
			}
		}
	}

	// Verify inclusion proofs for every single one of the 1,000 leaves against the final tree size 1,000.
	for i := 0; i < total; i++ {
		ip, err := log.GetInclusionProof(uint64(i), total)
		if err != nil {
			t.Fatalf("GetInclusionProof(%d, %d): %v", i, total, err)
		}
		if err := merklelog.VerifyEntryInclusion(entries[i], ip, kp.PublicKey()); err != nil {
			t.Fatalf("VerifyEntryInclusion(%d) failed: %v", i, err)
		}
	}

	// Tamper detection: mutating ANY historical leaf payload must fail both inclusion AND consistency checks.
	tamperIndices := []uint64{0, 1, 7, 16, 63, 128, 500, 512, 998, 999}
	for _, idx := range tamperIndices {
		// 1. Tampering with entry payload against committed inclusion proof must fail.
		ip, err := log.GetInclusionProof(idx, total)
		if err != nil {
			t.Fatalf("GetInclusionProof(%d): %v", idx, err)
		}
		tamperedEntry := proto.Clone(entries[idx]).(*transparencyv1.TransparencyLogEntry)
		tamperedEntry.Payload[0] ^= 0xff
		if err := merklelog.VerifyEntryInclusion(tamperedEntry, ip, kp.PublicKey()); err == nil {
			t.Fatalf("VerifyEntryInclusion accepted tampered leaf %d", idx)
		}

		// 2. Tampering with leaf hash in inclusion proof must fail.
		badProof := proto.Clone(ip).(*transparencyv1.InclusionProof)
		badProof.LeafHash[0] ^= 0x01
		if err := merklelog.VerifyInclusionProofProto(badProof, kp.PublicKey()); err == nil {
			t.Fatalf("VerifyInclusionProofProto accepted tampered leaf hash at %d", idx)
		}

		// 3. Rebuilding a forked tree where historical leaf idx was modified must fail consistency proof against old STH!
		forkedLog, err := merklelog.New("dmoe-test-cluster", kp)
		if err != nil {
			t.Fatalf("merklelog.New forked: %v", err)
		}
		for i := 0; i < total; i++ {
			p := append([]byte(nil), entries[i].Payload...)
			if uint64(i) == idx {
				p[0] ^= 0xff // Rewrite history at leaf idx
			}
			if _, _, err := forkedLog.Append(
				entries[i].EntryType,
				entries[i].RoundId,
				entries[i].RaftTerm,
				entries[i].TimestampUnixMs,
				p,
			); err != nil {
				t.Fatalf("forked Append(%d): %v", i, err)
			}
		}
		// Honest old STH at max(idx+1, 1) vs forked final STH at 1000 must fail consistency verification.
		oldSz := idx + 1
		forkedCP, err := forkedLog.GetConsistencyProof(oldSz, total)
		if err != nil {
			t.Fatalf("forked GetConsistencyProof: %v", err)
		}
		// Replace FirstSth with the honest historical STH observed earlier by peers.
		forkedCP.FirstSth = sths[oldSz]
		if err := merklelog.VerifyConsistencyProofProto(forkedCP, kp.PublicKey()); err == nil {
			t.Fatalf("consistency proof FAILED to detect rewritten historical leaf %d!", idx)
		}
	}

	// Snapshot & Restore determinism check.
	snap := log.SnapshotEntries()
	restored, err := merklelog.New("dmoe-test-cluster", kp)
	if err != nil {
		t.Fatalf("merklelog.New restored: %v", err)
	}
	if err := restored.RestoreFromEntries(snap); err != nil {
		t.Fatalf("RestoreFromEntries: %v", err)
	}
	if !proto.Equal(log.GetSTH(), restored.GetSTH()) {
		t.Fatalf("restored STH mismatch after snapshot restore")
	}
}
