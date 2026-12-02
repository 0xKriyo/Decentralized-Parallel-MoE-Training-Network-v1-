// Package server exposes the mTLS + Ed25519-authenticated gRPC endpoints for the control plane.
package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/dmoe/control-plane/internal/crypto"
)

const WorkerEd25519URIPrefix = "urn:dmoe:ed25519:"

// DevClusterPKI generates an in-memory ECDSA P-256 X.509 CA (universally supported by
// TLS 1.3 stacks including Go crypto/tls, BoringSSL/grpcio, and rustls) and issues mTLS
// server and worker certificates. Worker client certificates embed the worker's Ed25519
// public key in a CA-signed SAN URI (`urn:dmoe:ed25519:<hex>`) and CN (`<peerID>`) so
// mTLS identity and Ed25519 RPC signing identity are cryptographically bound.
type DevClusterPKI struct {
	CACert    *x509.Certificate
	CACertPEM []byte
	CAPool    *x509.CertPool
	caPriv    *ecdsa.PrivateKey
}

// NewDevClusterPKI creates a self-signed ECDSA P-256 root CA for local clusters and tests.
func NewDevClusterPKI(org string) (*DevClusterPKI, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: org + " Root CA", Organization: []string{org}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return &DevClusterPKI{
		CACert:    cert,
		CACertPEM: certPEM,
		CAPool:    pool,
		caPriv:    priv,
	}, nil
}

// IssueServerCertPEM mints a PEM-encoded ECDSA P-256 mTLS server certificate & key.
func (p *DevClusterPKI) IssueServerCertPEM(dnsNames []string, ips []net.IP) (certPEM, keyPEM, caPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate server key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "dmoe-coordinator"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.CACert, &priv.PublicKey, p.caPriv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sign server cert: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal server private key: %w", err)
	}
	certPEM = append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		p.CACertPEM...,
	)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return certPEM, keyPEM, append([]byte(nil), p.CACertPEM...), nil
}

// IssueServerTLSConfig mints an ECDSA P-256 mTLS server tls.Config enforcing TLS 1.3 and verified client certs.
func (p *DevClusterPKI) IssueServerTLSConfig(dnsNames []string, ips []net.IP) (*tls.Config, error) {
	certPEM, keyPEM, _, err := p.IssueServerCertPEM(dnsNames, ips)
	if err != nil {
		return nil, err
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse server key pair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{tlsCert},
		ClientCAs:    p.CAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

// IssueWorkerCertPEM mints a PEM-encoded ECDSA P-256 client certificate & private key
// cryptographically bound by the cluster CA to workerKey's Ed25519 public key and peer ID.
func (p *DevClusterPKI) IssueWorkerCertPEM(workerKey *crypto.KeyPair) (certPEM, keyPEM, caPEM []byte, err error) {
	if workerKey == nil {
		return nil, nil, nil, errors.New("workerKey is required")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate worker TLS key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, nil, err
	}
	uri, err := url.Parse(WorkerEd25519URIPrefix + hex.EncodeToString(workerKey.PublicKey()))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("build worker identity URI: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: workerKey.PeerID()},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.CACert, &priv.PublicKey, p.caPriv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sign worker client cert: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal worker private key: %w", err)
	}
	certPEM = append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		p.CACertPEM...,
	)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return certPEM, keyPEM, append([]byte(nil), p.CACertPEM...), nil
}

// IssueWorkerClientTLSConfig mints an mTLS client tls.Config bound directly to the worker's Ed25519 KeyPair.
func (p *DevClusterPKI) IssueWorkerClientTLSConfig(workerKey *crypto.KeyPair, serverName string) (*tls.Config, error) {
	certPEM, keyPEM, _, err := p.IssueWorkerCertPEM(workerKey)
	if err != nil {
		return nil, err
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse worker key pair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{tlsCert},
		RootCAs:      p.CAPool,
		ServerName:   serverName,
	}, nil
}

// LoadServerTLSConfig loads PEM-encoded mTLS server cert, key, and client CA from disk.
func LoadServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server key pair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to parse CA PEM")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

// LoadClientTLSConfig loads PEM-encoded mTLS client cert, key, and root CA from disk (e.g., for Raft mTLS).
func LoadClientTLSConfig(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client key pair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to parse CA PEM")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
	}, nil
}
