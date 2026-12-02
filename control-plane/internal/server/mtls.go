// Package server exposes the mTLS + Ed25519-authenticated gRPC endpoints for the control plane.
package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/dmoe/control-plane/internal/crypto"
)

// DevClusterPKI generates an in-memory Ed25519-backed X.509 CA and issues mTLS server and worker certificates.
// Worker client certificates embed the worker's Ed25519 public key directly so mTLS identity and
// Ed25519 RPC signing identity are cryptographically bound.
type DevClusterPKI struct {
	CACert    *x509.Certificate
	CACertPEM []byte
	CAPool    *x509.CertPool
	caPriv    ed25519.PrivateKey
}

// NewDevClusterPKI creates a self-signed Ed25519 root CA for local clusters and tests.
func NewDevClusterPKI(org string) (*DevClusterPKI, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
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

// IssueServerTLSConfig mints an Ed25519 mTLS server tls.Config enforcing TLS 1.3 and verified client certs.
func (p *DevClusterPKI) IssueServerTLSConfig(dnsNames []string, ips []net.IP) (*tls.Config, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate server key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "dmoe-coordinator"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.CACert, pub, p.caPriv)
	if err != nil {
		return nil, fmt.Errorf("sign server cert: %w", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der, p.CACert.Raw},
		PrivateKey:  priv,
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{tlsCert},
		ClientCAs:    p.CAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

// IssueWorkerClientTLSConfig mints an mTLS client tls.Config bound directly to the worker's Ed25519 KeyPair.
func (p *DevClusterPKI) IssueWorkerClientTLSConfig(workerKey *crypto.KeyPair, serverName string) (*tls.Config, error) {
	if workerKey == nil {
		return nil, errors.New("workerKey is required")
	}
	priv := ed25519.NewKeyFromSeed(workerKey.Seed())
	pub := priv.Public().(ed25519.PublicKey)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: workerKey.PeerID()},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.CACert, pub, p.caPriv)
	if err != nil {
		return nil, fmt.Errorf("sign worker client cert: %w", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der, p.CACert.Raw},
		PrivateKey:  priv,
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
