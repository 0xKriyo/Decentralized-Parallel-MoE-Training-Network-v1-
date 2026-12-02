package crypto_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
)

type goldenVectorsFile struct {
	Version        string `json:"version"`
	RawVectors     []struct {
		Name         string `json:"name"`
		SeedHex      string `json:"seed_hex"`
		PublicKeyHex string `json:"public_key_hex"`
		PeerID       string `json:"peer_id"`
		MessageHex   string `json:"message_hex"`
		SignatureHex string `json:"signature_hex"`
	} `json:"raw_vectors"`
	DomainVectors []struct {
		Name            string `json:"name"`
		SeedHex         string `json:"seed_hex"`
		PublicKeyHex    string `json:"public_key_hex"`
		PeerID          string `json:"peer_id"`
		Domain          string `json:"domain"`
		PayloadHex      string `json:"payload_hex"`
		SigningInputHex string `json:"signing_input_hex"`
		SignatureHex    string `json:"signature_hex"`
	} `json:"domain_vectors"`
	CanonicalSTHCase struct {
		ClusterID            string `json:"cluster_id"`
		TreeSize             uint64 `json:"tree_size"`
		RootHashHex          string `json:"root_hash_hex"`
		TimestampUnixMs      int64  `json:"timestamp_unix_ms"`
		RaftTerm             uint64 `json:"raft_term"`
		ExpectedPayloadHex   string `json:"expected_payload_hex"`
		SeedHex              string `json:"seed_hex"`
		ExpectedSignatureHex string `json:"expected_signature_hex"`
	} `json:"canonical_sth_case"`
	CanonicalCommitAckCase struct {
		RoundID              uint64 `json:"round_id"`
		PeerID               string `json:"peer_id"`
		ShardID              string `json:"shard_id"`
		FencingToken         uint64 `json:"fencing_token"`
		TokensProcessed      uint32 `json:"tokens_processed"`
		ExpectedPayloadHex   string `json:"expected_payload_hex"`
		SeedHex              string `json:"seed_hex"`
		ExpectedSignatureHex string `json:"expected_signature_hex"`
	} `json:"canonical_commit_ack_case"`
}

func loadGoldenVectors(t *testing.T) goldenVectorsFile {
	t.Helper()
	path := filepath.Join("..", "..", "..", "testdata", "crypto_golden_vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden vectors %s: %v", path, err)
	}
	var doc goldenVectorsFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse golden vectors: %v", err)
	}
	return doc
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}

func TestGoldenRawVectors(t *testing.T) {
	doc := loadGoldenVectors(t)
	for _, v := range doc.RawVectors {
		t.Run(v.Name, func(t *testing.T) {
			seed := mustHex(t, v.SeedHex)
			msg := mustHex(t, v.MessageHex)
			expectedPub := mustHex(t, v.PublicKeyHex)
			expectedSig := mustHex(t, v.SignatureHex)

			kp, err := crypto.KeyPairFromSeed(seed)
			if err != nil {
				t.Fatalf("KeyPairFromSeed: %v", err)
			}
			if !bytes.Equal(kp.PublicKey(), expectedPub) {
				t.Fatalf("pub mismatch: got %x want %x", kp.PublicKey(), expectedPub)
			}
			if kp.PeerID() != v.PeerID {
				t.Fatalf("peer_id mismatch: got %s want %s", kp.PeerID(), v.PeerID)
			}

			sig := kp.SignRaw(msg)
			if !bytes.Equal(sig, expectedSig) {
				t.Fatalf("sig mismatch: got %x want %x", sig, expectedSig)
			}
			if !crypto.VerifyRaw(expectedPub, msg, expectedSig) {
				t.Fatalf("VerifyRaw rejected valid golden signature")
			}

			// Tampered signature must fail.
			badSig := append([]byte(nil), expectedSig...)
			badSig[0] ^= 0x01
			if crypto.VerifyRaw(expectedPub, msg, badSig) {
				t.Fatalf("VerifyRaw accepted tampered signature")
			}
		})
	}
}

func TestGoldenDomainVectors(t *testing.T) {
	doc := loadGoldenVectors(t)
	for _, v := range doc.DomainVectors {
		t.Run(v.Name, func(t *testing.T) {
			seed := mustHex(t, v.SeedHex)
			payload := mustHex(t, v.PayloadHex)
			expectedPub := mustHex(t, v.PublicKeyHex)
			expectedInput := mustHex(t, v.SigningInputHex)
			expectedSig := mustHex(t, v.SignatureHex)

			input := crypto.BuildDomainSigningInput(v.Domain, payload)
			if !bytes.Equal(input, expectedInput) {
				t.Fatalf("signing input mismatch:\n got  %x\n want %x", input, expectedInput)
			}

			kp, err := crypto.KeyPairFromSeed(seed)
			if err != nil {
				t.Fatalf("KeyPairFromSeed: %v", err)
			}
			sig := kp.SignDomain(v.Domain, payload)
			if !bytes.Equal(sig, expectedSig) {
				t.Fatalf("domain sig mismatch:\n got  %x\n want %x", sig, expectedSig)
			}
			if !crypto.VerifyDomain(expectedPub, v.Domain, payload, expectedSig) {
				t.Fatalf("VerifyDomain rejected valid golden signature")
			}

			// Wrong domain must fail (domain separation).
			if crypto.VerifyDomain(expectedPub, v.Domain+".tampered", payload, expectedSig) {
				t.Fatalf("VerifyDomain accepted wrong domain")
			}
			// Wrong payload must fail.
			badPayload := append([]byte(nil), payload...)
			if len(badPayload) > 0 {
				badPayload[len(badPayload)-1] ^= 0x80
			} else {
				badPayload = []byte{0x01}
			}
			if crypto.VerifyDomain(expectedPub, v.Domain, badPayload, expectedSig) {
				t.Fatalf("VerifyDomain accepted tampered payload")
			}
		})
	}
}

func TestCanonicalProtocolPayloadsAndProtoStubs(t *testing.T) {
	doc := loadGoldenVectors(t)

	// SignedTreeHead canonical payload + protobuf round-trip
	sc := doc.CanonicalSTHCase
	root := mustHex(t, sc.RootHashHex)
	sthPayload, err := crypto.CanonicalSTHPayload(sc.ClusterID, sc.TreeSize, root, sc.TimestampUnixMs, sc.RaftTerm)
	if err != nil {
		t.Fatalf("CanonicalSTHPayload: %v", err)
	}
	if !bytes.Equal(sthPayload, mustHex(t, sc.ExpectedPayloadHex)) {
		t.Fatalf("STH payload mismatch: got %x want %s", sthPayload, sc.ExpectedPayloadHex)
	}
	sthKP, err := crypto.KeyPairFromSeed(mustHex(t, sc.SeedHex))
	if err != nil {
		t.Fatalf("KeyPairFromSeed: %v", err)
	}
	sthSig := sthKP.SignDomain(crypto.DomainSTH, sthPayload)
	if !bytes.Equal(sthSig, mustHex(t, sc.ExpectedSignatureHex)) {
		t.Fatalf("STH sig mismatch: got %x want %s", sthSig, sc.ExpectedSignatureHex)
	}

	sthProto := &transparencyv1.SignedTreeHead{
		TreeSize:          sc.TreeSize,
		RootHash:          root,
		TimestampUnixMs:   sc.TimestampUnixMs,
		RaftTerm:          sc.RaftTerm,
		CoordinatorPubKey: sthKP.PublicKey(),
		CoordinatorSig:    sthSig,
		ClusterId:         sc.ClusterID,
	}
	wire, err := proto.Marshal(sthProto)
	if err != nil {
		t.Fatalf("marshal SignedTreeHead: %v", err)
	}
	var decodedSTH transparencyv1.SignedTreeHead
	if err := proto.Unmarshal(wire, &decodedSTH); err != nil {
		t.Fatalf("unmarshal SignedTreeHead: %v", err)
	}
	rebuiltSTHPayload, err := crypto.CanonicalSTHPayload(
		decodedSTH.ClusterId,
		decodedSTH.TreeSize,
		decodedSTH.RootHash,
		decodedSTH.TimestampUnixMs,
		decodedSTH.RaftTerm,
	)
	if err != nil {
		t.Fatalf("CanonicalSTHPayload decoded: %v", err)
	}
	if !crypto.VerifyDomain(decodedSTH.CoordinatorPubKey, crypto.DomainSTH, rebuiltSTHPayload, decodedSTH.CoordinatorSig) {
		t.Fatalf("failed to verify round-tripped SignedTreeHead proto")
	}

	// CommitAck canonical payload + protobuf round-trip
	cc := doc.CanonicalCommitAckCase
	ackPayload := crypto.CanonicalCommitAckPayload(cc.RoundID, cc.PeerID, cc.ShardID, cc.FencingToken, cc.TokensProcessed)
	if !bytes.Equal(ackPayload, mustHex(t, cc.ExpectedPayloadHex)) {
		t.Fatalf("CommitAck payload mismatch: got %x want %s", ackPayload, cc.ExpectedPayloadHex)
	}
	commitKP, err := crypto.KeyPairFromSeed(mustHex(t, cc.SeedHex))
	if err != nil {
		t.Fatalf("KeyPairFromSeed: %v", err)
	}
	ackSig := commitKP.SignDomain(crypto.DomainCommitAck, ackPayload)
	if !bytes.Equal(ackSig, mustHex(t, cc.ExpectedSignatureHex)) {
		t.Fatalf("CommitAck sig mismatch: got %x want %s", ackSig, cc.ExpectedSignatureHex)
	}

	// Verify controlv1 & dataplanev1 generated structs compile and marshal cleanly.
	ackProto := &controlv1.CommitAck{
		Status:          controlv1.CommitStatus_COMMIT_STATUS_ACCEPTED,
		RoundId:         cc.RoundID,
		PeerId:          cc.PeerID,
		ShardId:         cc.ShardID,
		FencingToken:    cc.FencingToken,
		TokensProcessed: cc.TokensProcessed,
		CoordinatorSig:  ackSig,
		LatestSth:       &decodedSTH,
	}
	envProto := &dataplanev1.SparseLoCoEnvelope{
		RoundId:              cc.RoundID,
		ExpertGroupId:        1,
		SenderPeerId:         cc.PeerID,
		SenderPubKey:         sthKP.PublicKey(),
		TotalTokensProcessed: uint64(cc.TokensProcessed),
		AckedManifest: []*dataplanev1.AckedShardManifestEntry{
			{
				ShardId:         ackProto.ShardId,
				FencingToken:    ackProto.FencingToken,
				TokensProcessed: ackProto.TokensProcessed,
				CoordinatorSig:  ackProto.CoordinatorSig,
			},
		},
		LatestSth: ackProto.LatestSth,
	}
	envWire, err := proto.Marshal(envProto)
	if err != nil || len(envWire) == 0 {
		t.Fatalf("marshal SparseLoCoEnvelope failed: %v", err)
	}
}
