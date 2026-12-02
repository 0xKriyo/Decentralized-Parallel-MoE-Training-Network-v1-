package scheduler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

const (
	// QuicknetChainHash is the authoritative drand Quicknet chain hash (bls-unchained-g1-rfc9380).
	QuicknetChainHash = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"

	// QuicknetPublicKeyHex is the 96-byte compressed BLS12-381 G2 distributed public key of drand Quicknet.
	QuicknetPublicKeyHex = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"

	// QuicknetSchemeID identifies drand Quicknet's unchained RFC 9380 G1 signature scheme.
	QuicknetSchemeID = "bls-unchained-g1-rfc9380"

	// QuicknetGenesisUnix is the Quicknet genesis timestamp (2023-08-23T15:09:27Z).
	QuicknetGenesisUnix int64 = 1692803367

	// QuicknetPeriodSec is the 3-second Quicknet beacon cadence.
	QuicknetPeriodSec int64 = 3

	// DefaultQuicknetHTTPBase is the default public drand HTTP API base URL.
	DefaultQuicknetHTTPBase = "https://api.drand.sh"
)

var (
	// QuicknetDST is the RFC 9380 domain separation tag for drand Quicknet BLS12-381 G1 signatures.
	QuicknetDST = []byte("BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_")
)

// QuicknetBeaconVerifier verifies real drand Quicknet unchained BLS12-381 signatures
// (G1 48-byte signatures, G2 96-byte distributed public key, RFC 9380 hash-to-curve).
type QuicknetBeaconVerifier struct {
	chainHash string
	pubKeyG2  bls12381.G2Affine
	negG2Gen  bls12381.G2Affine
}

// NewQuicknetBeaconVerifier constructs a verifier pinned to the official drand Quicknet public key.
func NewQuicknetBeaconVerifier() (*QuicknetBeaconVerifier, error) {
	return NewQuicknetBeaconVerifierWithPubKey(QuicknetChainHash, QuicknetPublicKeyHex)
}

// NewQuicknetBeaconVerifierWithPubKey constructs a BLS12-381 Quicknet-scheme verifier for an explicit G2 public key.
func NewQuicknetBeaconVerifierWithPubKey(chainHash, pubKeyHex string) (*QuicknetBeaconVerifier, error) {
	pkBytes, err := hex.DecodeString(strings.TrimSpace(pubKeyHex))
	if err != nil {
		return nil, fmt.Errorf("decode quicknet G2 public key hex: %w", err)
	}
	if len(pkBytes) != bls12381.SizeOfG2AffineCompressed {
		return nil, fmt.Errorf("quicknet G2 public key must be %d bytes, got %d",
			bls12381.SizeOfG2AffineCompressed, len(pkBytes))
	}
	var pubKeyG2 bls12381.G2Affine
	if _, err := pubKeyG2.SetBytes(pkBytes); err != nil {
		return nil, fmt.Errorf("parse quicknet G2 public key: %w", err)
	}
	if pubKeyG2.IsInfinity() {
		return nil, errors.New("quicknet G2 public key is point at infinity")
	}

	_, _, _, g2Gen := bls12381.Generators()
	var negG2Gen bls12381.G2Affine
	negG2Gen.Neg(&g2Gen)

	return &QuicknetBeaconVerifier{
		chainHash: chainHash,
		pubKeyG2:  pubKeyG2,
		negG2Gen:  negG2Gen,
	}, nil
}

// ChainHash returns the pinned drand chain hash.
func (v *QuicknetBeaconVerifier) ChainHash() string {
	return v.chainHash
}

// VerifyBeacon performs full BLS12-381 pairing verification of a drand Quicknet unchained round:
//  1. randomness == SHA-256(signature)
//  2. signature decodes to a valid non-infinity point in the prime-order G1 subgroup
//  3. e(signature, -G2_gen) * e(HashToG1(SHA-256(uint64_be(round)), QuicknetDST), pubKeyG2) == 1
func (v *QuicknetBeaconVerifier) VerifyBeacon(round uint64, randomness, signature []byte) error {
	if round == 0 {
		return errors.New("quicknet round must be >= 1")
	}
	if len(randomness) != 32 {
		return fmt.Errorf("quicknet randomness must be 32 bytes, got %d", len(randomness))
	}
	if len(signature) != bls12381.SizeOfG1AffineCompressed {
		return fmt.Errorf("quicknet G1 signature must be %d bytes, got %d",
			bls12381.SizeOfG1AffineCompressed, len(signature))
	}

	expectedRand := sha256.Sum256(signature)
	if !bytes.Equal(expectedRand[:], randomness) {
		return errors.New("quicknet randomness does not match SHA-256(signature)")
	}

	var sigG1 bls12381.G1Affine
	if _, err := sigG1.SetBytes(signature); err != nil {
		return fmt.Errorf("invalid BLS12-381 G1 signature point: %w", err)
	}
	if sigG1.IsInfinity() {
		return errors.New("quicknet G1 signature is point at infinity")
	}

	var roundBE [8]byte
	binary.BigEndian.PutUint64(roundBE[:], round)
	msgDigest := sha256.Sum256(roundBE[:])

	hashG1, err := bls12381.HashToG1(msgDigest[:], QuicknetDST)
	if err != nil {
		return fmt.Errorf("hash round to G1: %w", err)
	}

	ok, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{sigG1, hashG1},
		[]bls12381.G2Affine{v.negG2Gen, v.pubKeyG2},
	)
	if err != nil {
		return fmt.Errorf("BLS12-381 pairing check error: %w", err)
	}
	if !ok {
		return fmt.Errorf("invalid BLS12-381 Quicknet signature for round %d", round)
	}
	return nil
}

// QuicknetHTTPClient fetches drand Quicknet rounds over HTTP and cryptographically verifies
// every response via QuicknetBeaconVerifier before returning it.
type QuicknetHTTPClient struct {
	BaseURL    string
	ChainHash  string
	HTTPClient *http.Client
	Verifier   *QuicknetBeaconVerifier
}

// NewQuicknetHTTPClient builds an HTTP fetcher pinned to official drand Quicknet verification.
func NewQuicknetHTTPClient(baseURL string) (*QuicknetHTTPClient, error) {
	verifier, err := NewQuicknetBeaconVerifier()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultQuicknetHTTPBase
	}
	return &QuicknetHTTPClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		ChainHash:  QuicknetChainHash,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
		Verifier:   verifier,
	}, nil
}

type drandPublicResponse struct {
	Round      uint64 `json:"round"`
	Randomness string `json:"randomness"`
	Signature  string `json:"signature"`
}

// FetchRound fetches and cryptographically verifies a specific Quicknet round.
func (c *QuicknetHTTPClient) FetchRound(ctx context.Context, round uint64) (BeaconOutput, error) {
	if round == 0 {
		return BeaconOutput{}, errors.New("round must be >= 1")
	}
	url := fmt.Sprintf("%s/%s/public/%d", c.BaseURL, c.ChainHash, round)
	out, err := c.fetchAndVerify(ctx, url)
	if err != nil {
		return BeaconOutput{}, err
	}
	if out.Round != round {
		return BeaconOutput{}, fmt.Errorf("drand returned round %d, expected %d", out.Round, round)
	}
	return out, nil
}

// FetchLatest fetches and cryptographically verifies the latest published Quicknet round.
func (c *QuicknetHTTPClient) FetchLatest(ctx context.Context) (BeaconOutput, error) {
	url := fmt.Sprintf("%s/%s/public/latest", c.BaseURL, c.ChainHash)
	return c.fetchAndVerify(ctx, url)
}

func (c *QuicknetHTTPClient) fetchAndVerify(ctx context.Context, url string) (BeaconOutput, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return BeaconOutput{}, fmt.Errorf("build drand request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return BeaconOutput{}, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return BeaconOutput{}, fmt.Errorf("drand HTTP status %d from %s", resp.StatusCode, url)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return BeaconOutput{}, fmt.Errorf("read drand body: %w", err)
	}
	var parsed drandPublicResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return BeaconOutput{}, fmt.Errorf("unmarshal drand response: %w", err)
	}
	randBytes, err := hex.DecodeString(parsed.Randomness)
	if err != nil {
		return BeaconOutput{}, fmt.Errorf("decode drand randomness hex: %w", err)
	}
	sigBytes, err := hex.DecodeString(parsed.Signature)
	if err != nil {
		return BeaconOutput{}, fmt.Errorf("decode drand signature hex: %w", err)
	}
	if err := c.Verifier.VerifyBeacon(parsed.Round, randBytes, sigBytes); err != nil {
		return BeaconOutput{}, err
	}
	return BeaconOutput{
		Round:      parsed.Round,
		Randomness: randBytes,
		Signature:  sigBytes,
	}, nil
}
