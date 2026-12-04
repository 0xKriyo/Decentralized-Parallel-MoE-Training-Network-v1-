package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/admission"
	"github.com/dmoe/control-plane/internal/anchor"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/leases"
	"github.com/dmoe/control-plane/internal/raftfsm"
	"github.com/dmoe/control-plane/internal/reliability"
	"github.com/dmoe/control-plane/internal/scheduler"
	"github.com/dmoe/control-plane/internal/server"
)

func main() {
	var (
		nodeID            = flag.String("id", "coord-1", "Raft node ID")
		clusterID         = flag.String("cluster-id", "dmoe-v1", "Cluster ID embedded in STHs")
		raftAddr          = flag.String("raft-addr", "127.0.0.1:7001", "Raft TCP listen address")
		grpcAddr          = flag.String("grpc-addr", "127.0.0.1:8001", "gRPC mTLS listen address")
		simAdminAddr      = flag.String("sim-admin-addr", "", "Optional simulation admin/inspection HTTP address (disabled in production)")
		dataDir           = flag.String("data-dir", "./data/coord-1", "BoltDB and snapshot directory")
		bootstrapPeers    = flag.String("bootstrap-peers", "", "Comma-separated id=host:port list to bootstrap")
		coordSeedFile     = flag.String("coord-seed-file", "", "Path to 0600 file containing 32-byte hex Ed25519 coordinator STH signing seed")
		coordSeedHex      = flag.String("coord-seed-hex", "", "DEPRECATED (visible in /proc/cmdline): 32-byte hex Ed25519 coordinator seed")
		mockDrand         = flag.Bool("mock-drand", false, "Use offline MockDrandBeacon verifier instead of real drand Quicknet BLS12-381")
		mockDrandPubHex   = flag.String("drand-pubkey-hex", "", "32-byte hex MockDrandBeacon public key (only valid with --mock-drand)")
		mockDrandSeedHex  = flag.String("mock-drand-seed-hex", "", "32-byte hex MockDrandBeacon seed for offline sim round reveals (only valid with --mock-drand)")
		drandURL          = flag.String("drand-url", scheduler.DefaultQuicknetHTTPBase, "drand Quicknet HTTP API base URL")
		leaseTTL          = flag.Duration("lease-ttl", leases.DefaultProductionTTL, "Micro-shard lease TTL")
		probationRounds   = flag.Uint("probation-rounds", uint(reliability.DefaultConfig().ProbationRounds), "Clean rounds required to graduate from Tier 3 probation")
		roundDurationSec  = flag.Uint("round-duration-sec", uint(scheduler.DefaultConfig().RoundDurationSec), "DyLU outer round duration in seconds")
		graceDurationSec  = flag.Uint("grace-duration-sec", uint(scheduler.DefaultConfig().GraceDurationSec), "DyLU grace barrier duration in seconds")
		requireASNLookup  = flag.Bool("require-asn-lookup", false, "Reject self-declared ASN/prefix if authoritative ASN lookup misses")
		tsaURL            = flag.String("tsa-url", "", "RFC 3161 TSA URL (requires --tsa-cert-file unless --mock-tsa is set)")
		tsaCertFile       = flag.String("tsa-cert-file", "", "PEM-encoded trusted RFC 3161 TSA X.509 certificate")
		mockTSA           = flag.Bool("mock-tsa", false, "Start an embedded local mock RFC 3161 TSA server")
		anchorInterval    = flag.Duration("anchor-interval", anchor.DefaultProductionInterval, "RFC 3161 STH anchor interval")
		tlsCertFile       = flag.String("tls-cert", "", "Server TLS cert PEM (if empty, generates ephemeral dev mTLS PKI)")
		tlsKeyFile        = flag.String("tls-key", "", "Server TLS key PEM")
		tlsCAFile         = flag.String("tls-ca", "", "Client CA PEM")
		raftTLSCertFile   = flag.String("raft-tls-cert", "", "Raft inter-node mTLS cert PEM")
		raftTLSKeyFile    = flag.String("raft-tls-key", "", "Raft inter-node mTLS key PEM")
		raftTLSCAFile     = flag.String("raft-tls-ca", "", "Raft inter-node mTLS CA PEM")
		raftTLSServerName = flag.String("raft-tls-server-name", "dmoe-coordinator", "Expected TLS server name for Raft peers")
	)
	flag.Parse()

	var coordKey *crypto.KeyPair
	var err error
	if *coordSeedFile != "" {
		raw, readErr := os.ReadFile(*coordSeedFile)
		if readErr != nil {
			log.Fatalf("read coord-seed-file %q: %v", *coordSeedFile, readErr)
		}
		seed, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil {
			log.Fatalf("decode coord-seed-file: %v", decErr)
		}
		coordKey, err = crypto.KeyPairFromSeed(seed)
	} else if *coordSeedHex != "" {
		log.Printf("WARNING: --coord-seed-hex exposes signing key in process args; use --coord-seed-file in production")
		seed, decErr := hex.DecodeString(strings.TrimSpace(*coordSeedHex))
		if decErr != nil {
			log.Fatalf("decode coord-seed-hex: %v", decErr)
		}
		coordKey, err = crypto.KeyPairFromSeed(seed)
	} else if envSeed := strings.TrimSpace(os.Getenv("DMOE_COORD_SEED_HEX")); envSeed != "" {
		seed, decErr := hex.DecodeString(envSeed)
		if decErr != nil {
			log.Fatalf("decode DMOE_COORD_SEED_HEX: %v", decErr)
		}
		coordKey, err = crypto.KeyPairFromSeed(seed)
	} else {
		if *bootstrapPeers != "" {
			log.Printf("WARNING: generating ephemeral coordinator Ed25519 key; multi-node Raft clusters must share a single seed via --coord-seed-file")
		}
		coordKey, err = crypto.GenerateKeyPair()
	}
	if err != nil {
		log.Fatalf("init coordinator Ed25519 key: %v", err)
	}

	var beaconVerifier scheduler.BeaconVerifier
	var mockBeacon *scheduler.MockDrandBeacon
	if *mockDrand {
		if *mockDrandSeedHex != "" {
			seed, decErr := hex.DecodeString(strings.TrimSpace(*mockDrandSeedHex))
			if decErr != nil || len(seed) != crypto.SeedSize {
				log.Fatalf("invalid --mock-drand-seed-hex (expected 32-byte hex)")
			}
			mockBeacon, err = scheduler.NewMockDrandBeacon(seed)
			if err != nil {
				log.Fatalf("init mock drand beacon: %v", err)
			}
			beaconVerifier = mockBeacon.Verifier()
			log.Printf("drand verifier mode: OFFLINE MOCK (--mock-drand pubkey=%s)", hex.EncodeToString(mockBeacon.PublicKey()))
		} else {
			if *mockDrandPubHex == "" {
				log.Fatalf("--drand-pubkey-hex or --mock-drand-seed-hex is required when --mock-drand is enabled")
			}
			pk, decErr := hex.DecodeString(strings.TrimSpace(*mockDrandPubHex))
			if decErr != nil || len(pk) != crypto.PublicKeySize {
				log.Fatalf("invalid --drand-pubkey-hex (expected 32-byte hex)")
			}
			beaconVerifier = &scheduler.MockDrandVerifier{PubKey: pk}
			log.Printf("drand verifier mode: OFFLINE MOCK (--mock-drand)")
		}
	} else {
		qn, qErr := scheduler.NewQuicknetBeaconVerifier()
		if qErr != nil {
			log.Fatalf("init drand Quicknet BLS12-381 verifier: %v", qErr)
		}
		beaconVerifier = qn
		log.Printf("drand verifier mode: Quicknet BLS12-381 (chain=%s url=%s)", qn.ChainHash(), *drandURL)
	}

	var raftSrvTLS, raftCliTLS *tls.Config
	if *raftTLSCertFile != "" || *raftTLSKeyFile != "" || *raftTLSCAFile != "" {
		raftSrvTLS, err = server.LoadServerTLSConfig(*raftTLSCertFile, *raftTLSKeyFile, *raftTLSCAFile)
		if err != nil {
			log.Fatalf("configure Raft server mTLS: %v", err)
		}
		raftCliTLS, err = server.LoadClientTLSConfig(*raftTLSCertFile, *raftTLSKeyFile, *raftTLSCAFile, *raftTLSServerName)
		if err != nil {
			log.Fatalf("configure Raft client mTLS: %v", err)
		}
	}

	admCfg := admission.DefaultConfig()
	admCfg.RequireASNLookup = *requireASNLookup
	relCfg := reliability.DefaultConfig()
	if *probationRounds > 0 {
		relCfg.ProbationRounds = uint32(*probationRounds)
	}
	leaseCfg := leases.Config{LeaseTTL: *leaseTTL}
	schedCfg := scheduler.DefaultConfig()
	if *roundDurationSec > 0 {
		schedCfg.RoundDurationSec = uint32(*roundDurationSec)
	}
	if *graceDurationSec > 0 {
		schedCfg.GraceDurationSec = uint32(*graceDurationSec)
	}

	node, err := raftfsm.NewNode(raftfsm.NodeConfig{
		NodeID:              *nodeID,
		ClusterID:           *clusterID,
		BindAddr:            *raftAddr,
		DataDir:             *dataDir,
		CoordinatorKey:      coordKey,
		AdmissionConfig:     &admCfg,
		ReliabilityConfig:   &relCfg,
		LeaseConfig:         &leaseCfg,
		SchedulerConfig:     &schedCfg,
		BeaconVerifier:      beaconVerifier,
		RaftServerTLSConfig: raftSrvTLS,
		RaftClientTLSConfig: raftCliTLS,
		LogOutput:           os.Stderr,
	})
	if err != nil {
		log.Fatalf("start raft node: %v", err)
	}
	defer node.Shutdown()

	if *bootstrapPeers != "" {
		var peers []raftfsm.PeerConfig
		for _, item := range strings.Split(*bootstrapPeers, ",") {
			parts := strings.SplitN(strings.TrimSpace(item), "=", 2)
			if len(parts) != 2 {
				log.Fatalf("invalid bootstrap peer %q (expected id=addr)", item)
			}
			peers = append(peers, raftfsm.PeerConfig{ID: parts[0], Address: parts[1]})
		}
		if err := node.Bootstrap(peers); err != nil {
			log.Fatalf("bootstrap raft cluster: %v", err)
		}
	}

	var tlsCfg *tls.Config
	if *tlsCertFile != "" && *tlsKeyFile != "" && *tlsCAFile != "" {
		tlsCfg, err = server.LoadServerTLSConfig(*tlsCertFile, *tlsKeyFile, *tlsCAFile)
	} else {
		pki, pkiErr := server.NewDevClusterPKI(*clusterID)
		if pkiErr != nil {
			log.Fatalf("init dev mTLS PKI: %v", pkiErr)
		}
		tlsCfg, err = pki.IssueServerTLSConfig([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	}
	if err != nil {
		log.Fatalf("configure mTLS: %v", err)
	}

	srv, err := server.NewCoordinatorServer(node, tlsCfg)
	if err != nil {
		log.Fatalf("create coordinator server: %v", err)
	}
	boundGRPC, err := srv.Start(*grpcAddr)
	if err != nil {
		log.Fatalf("start gRPC server: %v", err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *simAdminAddr != "" {
		adminSrv := startSimAdminHTTP(*simAdminAddr, node, mockBeacon)
		defer func() {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer shutCancel()
			_ = adminSrv.Shutdown(shutCtx)
		}()
	}

	if *mockTSA {
		mTSA, tsaErr := anchor.StartMockTSA("127.0.0.1:0")
		if tsaErr != nil {
			log.Fatalf("start mock TSA: %v", tsaErr)
		}
		defer mTSA.Close()
		client := anchor.NewClient(mTSA.URL(), mTSA.Certificate())
		anchorer := anchor.NewPeriodicAnchorer(
			client,
			*anchorInterval,
			node.IsLeader,
			node.FSM().Log().GetSTH,
			func(_ context.Context, rec *transparencyv1.TSAAnchorRecord) error {
				_, recErr := node.RecordAnchor(rec, 3*time.Second)
				return recErr
			},
		)
		go anchorer.Run(ctx)
		log.Printf("mock RFC 3161 TSA active at %s (interval=%v)", mTSA.URL(), *anchorInterval)
	} else if *tsaURL != "" {
		if *tsaCertFile == "" {
			log.Fatalf("--tsa-cert-file is required when --tsa-url is set (refusing to trust unverified embedded TSA certs)")
		}
		pemBytes, readErr := os.ReadFile(*tsaCertFile)
		if readErr != nil {
			log.Fatalf("read --tsa-cert-file: %v", readErr)
		}
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			log.Fatalf("failed to decode PEM certificate from %s", *tsaCertFile)
		}
		trustedTSACert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			log.Fatalf("parse trusted TSA cert: %v", parseErr)
		}
		client := anchor.NewClient(*tsaURL, trustedTSACert)
		anchorer := anchor.NewPeriodicAnchorer(
			client,
			*anchorInterval,
			node.IsLeader,
			node.FSM().Log().GetSTH,
			func(_ context.Context, rec *transparencyv1.TSAAnchorRecord) error {
				_, recErr := node.RecordAnchor(rec, 3*time.Second)
				return recErr
			},
		)
		go anchorer.Run(ctx)
	}

	fmt.Printf("dmoe-coordinator ready: id=%s peer_id=%s raft=%s grpc_mtls=%s\n",
		node.ID(), coordKey.PeerID(), node.LocalAddr(), boundGRPC)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("shutting down coordinator %s...", node.ID())
}
