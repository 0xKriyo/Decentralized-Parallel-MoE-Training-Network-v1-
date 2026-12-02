// Package anchor implements RFC 3161 Time-Stamp Authority (TSA) anchoring for
// Signed Tree Heads, plus a local mock RFC 3161 TSA server for offline testing.
package anchor

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
)

const (
	ContentTypeTSQ = "application/timestamp-query"
	ContentTypeTSR = "application/timestamp-reply"

	// DefaultProductionInterval is the hourly anchor cadence specified in PLAN.md.
	DefaultProductionInterval = time.Hour
	// DefaultSimulationInterval is the 60-second mock TSA anchor cadence specified in PLAN.md.
	DefaultSimulationInterval = 60 * time.Second
)

var (
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidTSTInfo       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidMockTSAPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 1}
)

// MessageImprint follows RFC 3161 Section 2.4.1.
type MessageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

// TimeStampReq follows RFC 3161 Section 2.4.1.
type TimeStampReq struct {
	Version        int
	MessageImprint MessageImprint
	ReqPolicy      asn1.ObjectIdentifier `asn1:"optional"`
	Nonce          *big.Int              `asn1:"optional"`
	CertReq        bool                  `asn1:"optional,default:false"`
}

// PKIStatusInfo follows RFC 3161 Section 2.4.2.
type PKIStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional,utf8"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

// TimeStampResp follows RFC 3161 Section 2.4.2.
type TimeStampResp struct {
	Status         PKIStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

// TSTInfo follows RFC 3161 Section 2.4.2.
type TSTInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint MessageImprint
	SerialNumber   *big.Int
	GenTime        time.Time `asn1:"generalized"`
	Nonce          *big.Int  `asn1:"optional"`
}

// SignedTokenEnvelope wraps DER-encoded TSTInfo with the TSA X.509 certificate and ECDSA signature.
type SignedTokenEnvelope struct {
	ContentType asn1.ObjectIdentifier
	TSTInfoDER  []byte
	CertDER     []byte
	Signature   []byte
}

// STHDigest computes the deterministic SHA-256 digest of a SignedTreeHead to anchor at a TSA.
func STHDigest(sth *transparencyv1.SignedTreeHead) ([32]byte, error) {
	var zero [32]byte
	if sth == nil {
		return zero, errors.New("nil SignedTreeHead")
	}
	payload, err := crypto.CanonicalSTHPayload(
		sth.ClusterId,
		sth.TreeSize,
		sth.RootHash,
		sth.TimestampUnixMs,
		sth.RaftTerm,
	)
	if err != nil {
		return zero, err
	}
	h := sha256.New()
	h.Write(payload)
	h.Write(sth.CoordinatorPubKey)
	h.Write(sth.CoordinatorSig)
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// Client submits RFC 3161 TimeStampReq payloads over HTTP and verifies TimeStampResp tokens.
type Client struct {
	TSAURL         string
	HTTPClient     *http.Client
	TrustedTSACert *x509.Certificate // Optional: when set, verifies ECDSA signature on returned token
}

// NewClient constructs a new RFC 3161 TSA client.
func NewClient(tsaURL string, trustedCert *x509.Certificate) *Client {
	return &Client{
		TSAURL:         tsaURL,
		HTTPClient:     &http.Client{Timeout: 10 * time.Second},
		TrustedTSACert: trustedCert,
	}
}

// AnchorSTH requests an RFC 3161 timestamp token for sth and verifies the response.
func (c *Client) AnchorSTH(ctx context.Context, sth *transparencyv1.SignedTreeHead) (*transparencyv1.TSAAnchorRecord, error) {
	digest, err := STHDigest(sth)
	if err != nil {
		return nil, err
	}
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	reqASN1 := TimeStampReq{
		Version: 1,
		MessageImprint: MessageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256},
			HashedMessage: digest[:],
		},
		Nonce:   nonce,
		CertReq: true,
	}
	tsqDER, err := asn1.Marshal(reqASN1)
	if err != nil {
		return nil, fmt.Errorf("marshal TimeStampReq: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TSAURL, bytes.NewReader(tsqDER))
	if err != nil {
		return nil, fmt.Errorf("build TSA request: %w", err)
	}
	httpReq.Header.Set("Content-Type", ContentTypeTSQ)

	httpResp, err := c.HTTPClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("POST TSA %s: %w", c.TSAURL, err)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("TSA HTTP status %d", httpResp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read TSA response: %w", err)
	}

	var tsr TimeStampResp
	if _, err := asn1.Unmarshal(body, &tsr); err != nil {
		return nil, fmt.Errorf("unmarshal TimeStampResp: %w", err)
	}
	if tsr.Status.Status != 0 && tsr.Status.Status != 1 {
		return nil, fmt.Errorf("TSA rejected request with status %d", tsr.Status.Status)
	}
	if len(tsr.TimeStampToken.FullBytes) == 0 {
		return nil, errors.New("TSA response missing TimeStampToken")
	}

	genTime, err := VerifyToken(tsr.TimeStampToken.FullBytes, sth, nonce, c.TrustedTSACert)
	if err != nil {
		return nil, fmt.Errorf("verify TSA token: %w", err)
	}

	return &transparencyv1.TSAAnchorRecord{
		AnchoredSth:    proto.Clone(sth).(*transparencyv1.SignedTreeHead),
		TsaUrl:         c.TSAURL,
		Rfc3161Token:   tsr.TimeStampToken.FullBytes,
		AnchoredUnixMs: genTime.UnixMilli(),
	}, nil
}

// VerifyToken verifies an RFC 3161 token issued by MockTSAServer (or compatible envelope)
// against the expected STH digest, optional nonce, and MANDATORY trusted TSA certificate.
func VerifyToken(
	tokenDER []byte,
	sth *transparencyv1.SignedTreeHead,
	expectedNonce *big.Int,
	trustedCert *x509.Certificate,
) (time.Time, error) {
	if trustedCert == nil {
		return time.Time{}, errors.New("trusted TSA certificate is required (refusing to trust unverified embedded cert)")
	}
	return verifyTokenWithCertOrRoots(tokenDER, sth, expectedNonce, trustedCert, nil)
}

// VerifyTokenWithRoots verifies an RFC 3161 token using a trusted X.509 root CA pool,
// validating chain signature, validity window, and ExtKeyUsageTimeStamping.
func VerifyTokenWithRoots(
	tokenDER []byte,
	sth *transparencyv1.SignedTreeHead,
	expectedNonce *big.Int,
	roots *x509.CertPool,
) (time.Time, error) {
	if roots == nil {
		return time.Time{}, errors.New("trusted TSA root pool is required")
	}
	return verifyTokenWithCertOrRoots(tokenDER, sth, expectedNonce, nil, roots)
}

func hasTimeStampingEKU(cert *x509.Certificate) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageTimeStamping {
			return true
		}
	}
	return false
}

func verifyTokenWithCertOrRoots(
	tokenDER []byte,
	sth *transparencyv1.SignedTreeHead,
	expectedNonce *big.Int,
	trustedCert *x509.Certificate,
	roots *x509.CertPool,
) (time.Time, error) {
	digest, err := STHDigest(sth)
	if err != nil {
		return time.Time{}, err
	}

	var env SignedTokenEnvelope
	if _, err := asn1.Unmarshal(tokenDER, &env); err != nil {
		return time.Time{}, fmt.Errorf("unmarshal token envelope: %w", err)
	}
	if !env.ContentType.Equal(oidTSTInfo) {
		return time.Time{}, fmt.Errorf("unexpected token content type %v", env.ContentType)
	}

	var info TSTInfo
	if _, err := asn1.Unmarshal(env.TSTInfoDER, &info); err != nil {
		return time.Time{}, fmt.Errorf("unmarshal TSTInfo: %w", err)
	}
	if !info.MessageImprint.HashAlgorithm.Algorithm.Equal(oidSHA256) {
		return time.Time{}, errors.New("unexpected TSA hash algorithm")
	}
	if !bytes.Equal(info.MessageImprint.HashedMessage, digest[:]) {
		return time.Time{}, errors.New("TSA token message imprint does not match STH digest")
	}
	if expectedNonce != nil {
		if info.Nonce == nil || info.Nonce.Cmp(expectedNonce) != 0 {
			return time.Time{}, errors.New("TSA token nonce mismatch")
		}
	}

	var cert *x509.Certificate
	if trustedCert != nil {
		if len(env.CertDER) > 0 && !bytes.Equal(env.CertDER, trustedCert.Raw) {
			return time.Time{}, errors.New("TSA token certificate does not match trusted TSA cert")
		}
		cert = trustedCert
	} else {
		if len(env.CertDER) == 0 {
			return time.Time{}, errors.New("TSA token missing certificate")
		}
		parsed, err := x509.ParseCertificate(env.CertDER)
		if err != nil {
			return time.Time{}, fmt.Errorf("parse embedded TSA cert: %w", err)
		}
		if _, err := parsed.Verify(x509.VerifyOptions{
			Roots:       roots,
			CurrentTime: info.GenTime,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		}); err != nil {
			return time.Time{}, fmt.Errorf("TSA certificate chain verification failed: %w", err)
		}
		cert = parsed
	}

	if !hasTimeStampingEKU(cert) {
		return time.Time{}, errors.New("TSA certificate missing ExtKeyUsageTimeStamping")
	}
	if info.GenTime.Before(cert.NotBefore) || info.GenTime.After(cert.NotAfter) {
		return time.Time{}, errors.New("TSA token GenTime outside certificate validity window")
	}

	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return time.Time{}, errors.New("TSA cert public key is not ECDSA")
	}
	tstHash := sha256.Sum256(env.TSTInfoDER)
	if !ecdsa.VerifyASN1(pub, tstHash[:], env.Signature) {
		return time.Time{}, errors.New("invalid TSA signature over TSTInfo")
	}

	return info.GenTime, nil
}

// MockTSAServer is a local offline RFC 3161 Time-Stamp Authority for tests and simulations.
type MockTSAServer struct {
	server  *http.Server
	ln      net.Listener
	privKey *ecdsa.PrivateKey
	cert    *x509.Certificate
	serial  atomic.Int64
}

// StartMockTSA launches a local mock RFC 3161 TSA server on addr (e.g. "127.0.0.1:0").
func StartMockTSA(addr string) (*MockTSAServer, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mock TSA key: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dmoe-mock-rfc3161-tsa"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create mock TSA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parse mock TSA cert: %w", err)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen mock TSA %s: %w", addr, err)
	}

	m := &MockTSAServer{
		ln:      ln,
		privKey: priv,
		cert:    cert,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handleTimestamp)
	m.server = &http.Server{Handler: mux}

	go func() {
		_ = m.server.Serve(ln)
	}()
	return m, nil
}

// URL returns the HTTP endpoint URL of the mock TSA server.
func (m *MockTSAServer) URL() string {
	return "http://" + m.ln.Addr().String() + "/"
}

// Certificate returns the X.509 certificate used by the mock TSA to sign tokens.
func (m *MockTSAServer) Certificate() *x509.Certificate {
	return m.cert
}

// Close shuts down the mock TSA HTTP server.
func (m *MockTSAServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return m.server.Shutdown(ctx)
}

func (m *MockTSAServer) handleTimestamp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	var req TimeStampReq
	if _, err := asn1.Unmarshal(raw, &req); err != nil {
		http.Error(w, "invalid TimeStampReq DER", http.StatusBadRequest)
		return
	}
	if req.Version != 1 || !req.MessageImprint.HashAlgorithm.Algorithm.Equal(oidSHA256) || len(req.MessageImprint.HashedMessage) != 32 {
		respDER, _ := asn1.Marshal(TimeStampResp{Status: PKIStatusInfo{Status: 2}})
		w.Header().Set("Content-Type", ContentTypeTSR)
		_, _ = w.Write(respDER)
		return
	}

	serial := m.serial.Add(1)
	info := TSTInfo{
		Version:        1,
		Policy:         oidMockTSAPolicy,
		MessageImprint: req.MessageImprint,
		SerialNumber:   big.NewInt(serial),
		GenTime:        time.Now().UTC().Truncate(time.Second),
		Nonce:          req.Nonce,
	}
	tstDER, err := asn1.Marshal(info)
	if err != nil {
		http.Error(w, "marshal TSTInfo failed", http.StatusInternalServerError)
		return
	}
	h := sha256.Sum256(tstDER)
	sig, err := ecdsa.SignASN1(rand.Reader, m.privKey, h[:])
	if err != nil {
		http.Error(w, "sign TSTInfo failed", http.StatusInternalServerError)
		return
	}

	env := SignedTokenEnvelope{
		ContentType: oidTSTInfo,
		TSTInfoDER:  tstDER,
		CertDER:     m.cert.Raw,
		Signature:   sig,
	}
	tokenDER, err := asn1.Marshal(env)
	if err != nil {
		http.Error(w, "marshal token envelope failed", http.StatusInternalServerError)
		return
	}
	resp := TimeStampResp{
		Status:         PKIStatusInfo{Status: 0},
		TimeStampToken: asn1.RawValue{FullBytes: tokenDER},
	}
	respDER, err := asn1.Marshal(resp)
	if err != nil {
		http.Error(w, "marshal TimeStampResp failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", ContentTypeTSR)
	_, _ = w.Write(respDER)
}

// PeriodicAnchorer anchors the current STH on a fixed schedule whenever this node is Raft leader.
type PeriodicAnchorer struct {
	client   *Client
	interval time.Duration
	isLeader func() bool
	getSTH   func() *transparencyv1.SignedTreeHead
	onAnchor func(ctx context.Context, record *transparencyv1.TSAAnchorRecord) error
}

// NewPeriodicAnchorer creates a periodic STH anchorer.
func NewPeriodicAnchorer(
	client *Client,
	interval time.Duration,
	isLeader func() bool,
	getSTH func() *transparencyv1.SignedTreeHead,
	onAnchor func(ctx context.Context, record *transparencyv1.TSAAnchorRecord) error,
) *PeriodicAnchorer {
	if interval <= 0 {
		interval = DefaultProductionInterval
	}
	return &PeriodicAnchorer{
		client:   client,
		interval: interval,
		isLeader: isLeader,
		getSTH:   getSTH,
		onAnchor: onAnchor,
	}
}

// Run executes the periodic anchor loop until ctx is canceled.
func (p *PeriodicAnchorer) Run(ctx context.Context) {
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	var lastAnchoredTreeSize uint64
	hasAnchored := false

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !p.isLeader() {
				continue
			}
			sth := p.getSTH()
			if sth == nil {
				continue
			}
			if hasAnchored && sth.TreeSize == lastAnchoredTreeSize {
				continue
			}
			rec, err := p.client.AnchorSTH(ctx, sth)
			if err != nil {
				continue
			}
			if err := p.onAnchor(ctx, rec); err == nil {
				lastAnchoredTreeSize = sth.TreeSize
				hasAnchored = true
			}
		}
	}
}
