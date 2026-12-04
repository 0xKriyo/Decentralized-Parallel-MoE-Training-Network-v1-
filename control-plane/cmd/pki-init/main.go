// Command pki-init provisions an isolated mTLS 1.3 PKI and Ed25519 worker identities
// into a shared volume for Docker Compose deployments (sim/docker-compose.yml).
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/server"
)

func writeOwnedFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	return os.Chmod(path, mode)
}

func main() {
	outDir := flag.String("out", "/etc/dmoe-pki", "Output directory for cluster PKI material")
	org := flag.String("org", "dmoe-sim-v1", "Cluster organization / CA name")
	coordHosts := flag.String("coord-hosts", "coord-1,coord-2,coord-3,localhost", "Comma-separated coordinator DNS SANs")
	coordSeedHex := flag.String(
		"coord-seed-hex",
		"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		"Shared 32-byte hex Ed25519 coordinator STH signing seed",
	)
	workersCSV := flag.String(
		"workers",
		"tier1-pc-1,tier1-pc-2,tier1-pc-3,tier2-pc-1,tier2-pc-2,tier2-pc-3,tier2-pc-4,tier2-pc-5,tier3-pc-1,tier3-pc-2,tier3-pc-3,tier3-pc-4",
		"Comma-separated worker service names to issue mTLS certs + Ed25519 seeds for",
	)
	coordUID := flag.Int("coord-uid", 10002, "UID/GID owning coordinator secrets")
	workerUID := flag.Int("worker-uid", 10001, "UID/GID owning worker secrets")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatalf("mkdir %s: %v", *outDir, err)
	}

	// Idempotent: if ca.pem already exists, keep existing PKI.
	if _, err := os.Stat(filepath.Join(*outDir, "ca.pem")); err == nil {
		log.Printf("pki-init: existing PKI found in %s; skipping regeneration", *outDir)
		return
	}

	pki, err := server.NewDevClusterPKI(*org)
	if err != nil {
		log.Fatalf("NewDevClusterPKI: %v", err)
	}
	if err := writeOwnedFile(filepath.Join(*outDir, "ca.pem"), pki.CACertPEM, 0o644, -1, -1); err != nil {
		log.Fatalf("write ca.pem: %v", err)
	}

	var dnsNames []string
	for _, h := range strings.Split(*coordHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			dnsNames = append(dnsNames, h)
		}
	}
	srvCert, srvKey, _, err := pki.IssueServerCertPEM(dnsNames, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		log.Fatalf("IssueServerCertPEM: %v", err)
	}
	if err := writeOwnedFile(filepath.Join(*outDir, "coord.pem"), srvCert, 0o644, *coordUID, *coordUID); err != nil {
		log.Fatalf("write coord.pem: %v", err)
	}
	if err := writeOwnedFile(filepath.Join(*outDir, "coord.key"), srvKey, 0o600, *coordUID, *coordUID); err != nil {
		log.Fatalf("write coord.key: %v", err)
	}

	seedBytes, err := hex.DecodeString(strings.TrimSpace(*coordSeedHex))
	if err != nil || len(seedBytes) != crypto.SeedSize {
		log.Fatalf("invalid --coord-seed-hex")
	}
	coordKP, err := crypto.KeyPairFromSeed(seedBytes)
	if err != nil {
		log.Fatalf("KeyPairFromSeed: %v", err)
	}
	if err := writeOwnedFile(
		filepath.Join(*outDir, "coord_seed.hex"),
		[]byte(strings.TrimSpace(*coordSeedHex)+"\n"),
		0o600,
		*coordUID,
		*coordUID,
	); err != nil {
		log.Fatalf("write coord_seed.hex: %v", err)
	}

	peerManifest := make(map[string]string)
	for _, name := range strings.Split(*workersCSV, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			log.Fatalf("GenerateKeyPair(%s): %v", name, err)
		}
		peerManifest[name] = kp.PeerID()
		wCert, wKey, _, err := pki.IssueWorkerCertPEM(kp)
		if err != nil {
			log.Fatalf("IssueWorkerCertPEM(%s): %v", name, err)
		}
		wDir := filepath.Join(*outDir, "workers", name)
		if err := writeOwnedFile(filepath.Join(wDir, "cert.pem"), wCert, 0o644, *workerUID, *workerUID); err != nil {
			log.Fatalf("write worker cert (%s): %v", name, err)
		}
		if err := writeOwnedFile(filepath.Join(wDir, "key.pem"), wKey, 0o600, *workerUID, *workerUID); err != nil {
			log.Fatalf("write worker key (%s): %v", name, err)
		}
		if err := writeOwnedFile(
			filepath.Join(wDir, "seed.hex"),
			[]byte(hex.EncodeToString(kp.Seed())+"\n"),
			0o600,
			*workerUID,
			*workerUID,
		); err != nil {
			log.Fatalf("write worker seed (%s): %v", name, err)
		}
	}

	manifestJSON, err := json.MarshalIndent(peerManifest, "", "  ")
	if err != nil {
		log.Fatalf("marshal manifest: %v", err)
	}
	if err := writeOwnedFile(filepath.Join(*outDir, "manifest.json"), append(manifestJSON, '\n'), 0o644, -1, -1); err != nil {
		log.Fatalf("write manifest.json: %v", err)
	}

	fmt.Printf("pki-init complete: out=%s coord_pub_hex=%s workers=%d\n",
		*outDir, hex.EncodeToString(coordKP.PublicKey()), len(peerManifest))
}
