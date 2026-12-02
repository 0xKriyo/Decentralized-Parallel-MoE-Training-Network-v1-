// Command crypto-tool is a small JSON CLI used by cross-language Ed25519 + Protobuf
// interoperability tests across Go, Rust, and Python.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"google.golang.org/protobuf/proto"

	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
)

type request struct {
	Op               string `json:"op"`
	SeedHex          string `json:"seed_hex,omitempty"`
	PublicKeyHex     string `json:"public_key_hex,omitempty"`
	Domain           string `json:"domain,omitempty"`
	PayloadHex       string `json:"payload_hex,omitempty"`
	SignatureHex     string `json:"signature_hex,omitempty"`
	STHProtoHex      string `json:"sth_proto_hex,omitempty"`
	ClusterID        string `json:"cluster_id,omitempty"`
	TreeSize         uint64 `json:"tree_size,omitempty"`
	RootHashHex      string `json:"root_hash_hex,omitempty"`
	TimestampUnixMs  int64  `json:"timestamp_unix_ms,omitempty"`
	RaftTerm         uint64 `json:"raft_term,omitempty"`
}

type response struct {
	PublicKeyHex string `json:"public_key_hex,omitempty"`
	PeerID       string `json:"peer_id,omitempty"`
	SignatureHex string `json:"signature_hex,omitempty"`
	STHProtoHex  string `json:"sth_proto_hex,omitempty"`
	Valid        bool   `json:"valid"`
	Error        string `json:"error,omitempty"`
}

func fail(err error) {
	_ = json.NewEncoder(os.Stdout).Encode(response{Valid: false, Error: err.Error()})
	os.Exit(1)
}

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fail(err)
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		fail(err)
	}

	switch req.Op {
	case "sign":
		var kp *crypto.KeyPair
		if req.SeedHex != "" {
			seed, err := hex.DecodeString(req.SeedHex)
			if err != nil {
				fail(err)
			}
			kp, err = crypto.KeyPairFromSeed(seed)
			if err != nil {
				fail(err)
			}
		} else {
			kp, err = crypto.GenerateKeyPair()
			if err != nil {
				fail(err)
			}
		}
		payload, err := hex.DecodeString(req.PayloadHex)
		if err != nil {
			fail(err)
		}
		sig := kp.SignDomain(req.Domain, payload)
		_ = json.NewEncoder(os.Stdout).Encode(response{
			PublicKeyHex: hex.EncodeToString(kp.PublicKey()),
			PeerID:       kp.PeerID(),
			SignatureHex: hex.EncodeToString(sig),
			Valid:        true,
		})

	case "verify":
		pub, err := hex.DecodeString(req.PublicKeyHex)
		if err != nil {
			fail(err)
		}
		payload, err := hex.DecodeString(req.PayloadHex)
		if err != nil {
			fail(err)
		}
		sig, err := hex.DecodeString(req.SignatureHex)
		if err != nil {
			fail(err)
		}
		ok := crypto.VerifyDomain(pub, req.Domain, payload, sig)
		_ = json.NewEncoder(os.Stdout).Encode(response{
			PeerID: crypto.PeerIDFromPublicKey(pub),
			Valid:  ok,
		})

	case "sign_sth_proto":
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			fail(err)
		}
		root, err := hex.DecodeString(req.RootHashHex)
		if err != nil {
			fail(err)
		}
		payload, err := crypto.CanonicalSTHPayload(req.ClusterID, req.TreeSize, root, req.TimestampUnixMs, req.RaftTerm)
		if err != nil {
			fail(err)
		}
		sig := kp.SignDomain(crypto.DomainSTH, payload)
		sth := &transparencyv1.SignedTreeHead{
			ClusterId:         req.ClusterID,
			TreeSize:          req.TreeSize,
			RootHash:          root,
			TimestampUnixMs:   req.TimestampUnixMs,
			RaftTerm:          req.RaftTerm,
			CoordinatorPubKey: kp.PublicKey(),
			CoordinatorSig:    sig,
		}
		wire, err := proto.Marshal(sth)
		if err != nil {
			fail(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(response{
			PublicKeyHex: hex.EncodeToString(kp.PublicKey()),
			PeerID:       kp.PeerID(),
			SignatureHex: hex.EncodeToString(sig),
			STHProtoHex:  hex.EncodeToString(wire),
			Valid:        true,
		})

	case "verify_sth_proto":
		wire, err := hex.DecodeString(req.STHProtoHex)
		if err != nil {
			fail(err)
		}
		var sth transparencyv1.SignedTreeHead
		if err := proto.Unmarshal(wire, &sth); err != nil {
			fail(err)
		}
		payload, err := crypto.CanonicalSTHPayload(sth.ClusterId, sth.TreeSize, sth.RootHash, sth.TimestampUnixMs, sth.RaftTerm)
		if err != nil {
			fail(err)
		}
		ok := crypto.VerifyDomain(sth.CoordinatorPubKey, crypto.DomainSTH, payload, sth.CoordinatorSig)
		_ = json.NewEncoder(os.Stdout).Encode(response{
			PublicKeyHex: hex.EncodeToString(sth.CoordinatorPubKey),
			PeerID:       crypto.PeerIDFromPublicKey(sth.CoordinatorPubKey),
			Valid:        ok,
		})

	default:
		fail(fmt.Errorf("unknown op %q", req.Op))
	}
}
