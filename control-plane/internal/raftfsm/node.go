package raftfsm

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"
	"google.golang.org/protobuf/proto"

	controlv1 "github.com/dmoe/control-plane/gen/proto/control/v1"
	dataplanev1 "github.com/dmoe/control-plane/gen/proto/dataplane/v1"
	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/admission"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/leases"
	"github.com/dmoe/control-plane/internal/reliability"
	"github.com/dmoe/control-plane/internal/scheduler"
)

var (
	ErrNotLeader = errors.New("node is not raft leader")
)

// PeerConfig identifies a single voting member in the 3-node Raft cluster.
type PeerConfig struct {
	ID      string
	Address string
}

// NodeConfig configures a Raft coordinator node.
type NodeConfig struct {
	NodeID            string
	ClusterID         string
	BindAddr          string
	AdvertiseAddr     string
	DataDir           string
	CoordinatorKey    *crypto.KeyPair
	AdmissionConfig   *admission.Config
	ASNLookup         admission.ASNLookup
	ReliabilityConfig *reliability.Config
	LeaseConfig       *leases.Config
	SchedulerConfig   *scheduler.Config
	BeaconVerifier    scheduler.BeaconVerifier
	HeartbeatTimeout  time.Duration
	ElectionTimeout   time.Duration
	LeaderLease       time.Duration
	SnapshotInterval    time.Duration
	SnapshotThreshold   uint64
	LogOutput           io.Writer
	RaftServerTLSConfig *tls.Config // Optional mTLS server config for encrypted inter-node Raft RPCs
	RaftClientTLSConfig *tls.Config // Optional mTLS client config for encrypted inter-node Raft RPCs
}

// tlsStreamLayer wraps a net.Listener and tls.Dialer to run HashiCorp Raft over TLS 1.3 mTLS.
type tlsStreamLayer struct {
	advertise net.Addr
	listener  net.Listener
	clientTLS *tls.Config
}

func newTLSStreamLayer(bindAddr string, advertise net.Addr, serverTLS, clientTLS *tls.Config) (*tlsStreamLayer, error) {
	if serverTLS == nil || clientTLS == nil {
		return nil, errors.New("both RaftServerTLSConfig and RaftClientTLSConfig are required for Raft mTLS")
	}
	ln, err := tls.Listen("tcp", bindAddr, serverTLS)
	if err != nil {
		return nil, fmt.Errorf("tls listen raft %s: %w", bindAddr, err)
	}
	if advertise == nil {
		advertise = ln.Addr()
	}
	return &tlsStreamLayer{
		advertise: advertise,
		listener:  ln,
		clientTLS: clientTLS,
	}, nil
}

func (t *tlsStreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return tls.DialWithDialer(dialer, "tcp", string(address), t.clientTLS)
}

func (t *tlsStreamLayer) Accept() (net.Conn, error) {
	return t.listener.Accept()
}

func (t *tlsStreamLayer) Close() error {
	return t.listener.Close()
}

func (t *tlsStreamLayer) Addr() net.Addr {
	return t.advertise
}

// Node wraps a HashiCorp Raft instance, its BoltDB store, and its deterministic FSM.
type Node struct {
	id        string
	raft      *raft.Raft
	fsm       *FSM
	boltStore *raftboltdb.BoltStore
	snapStore raft.SnapshotStore
	transport *raft.NetworkTransport
	localAddr string
}

// NewNode initializes and starts a Raft node backed by BoltDB and file snapshots.
func NewNode(cfg NodeConfig) (*Node, error) {
	if cfg.NodeID == "" {
		return nil, errors.New("NodeID is required")
	}
	if cfg.ClusterID == "" {
		cfg.ClusterID = "dmoe-cluster-v1"
	}
	if cfg.DataDir == "" {
		return nil, errors.New("DataDir is required")
	}
	if cfg.CoordinatorKey == nil {
		return nil, errors.New("CoordinatorKey is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	admCfg := admission.DefaultConfig()
	if cfg.AdmissionConfig != nil {
		admCfg = *cfg.AdmissionConfig
	}
	relCfg := reliability.DefaultConfig()
	if cfg.ReliabilityConfig != nil {
		relCfg = *cfg.ReliabilityConfig
	}
	leaseCfg := leases.DefaultConfig()
	if cfg.LeaseConfig != nil {
		leaseCfg = *cfg.LeaseConfig
	}
	schedCfg := scheduler.DefaultConfig()
	if cfg.SchedulerConfig != nil {
		schedCfg = *cfg.SchedulerConfig
	}

	fsm, err := NewFSMWithConfig(FSMConfig{
		ClusterID:         cfg.ClusterID,
		CoordinatorKey:    cfg.CoordinatorKey,
		AdmissionConfig:   admCfg,
		ASNLookup:         cfg.ASNLookup,
		ReliabilityConfig: relCfg,
		LeaseConfig:       leaseCfg,
		SchedulerConfig:   schedCfg,
		BeaconVerifier:    cfg.BeaconVerifier,
	})
	if err != nil {
		return nil, err
	}

	rc := raft.DefaultConfig()
	rc.LocalID = raft.ServerID(cfg.NodeID)
	rc.HeartbeatTimeout = defaultDuration(cfg.HeartbeatTimeout, 250*time.Millisecond)
	rc.ElectionTimeout = defaultDuration(cfg.ElectionTimeout, 250*time.Millisecond)
	rc.LeaderLeaseTimeout = defaultDuration(cfg.LeaderLease, 200*time.Millisecond)
	rc.CommitTimeout = 50 * time.Millisecond
	rc.SnapshotInterval = defaultDuration(cfg.SnapshotInterval, 30*time.Second)
	if cfg.SnapshotThreshold > 0 {
		rc.SnapshotThreshold = cfg.SnapshotThreshold
	} else {
		rc.SnapshotThreshold = 128
	}

	logOut := cfg.LogOutput
	if logOut == nil {
		logOut = io.Discard
	}
	rc.Logger = hclog.New(&hclog.LoggerOptions{
		Name:   "raft-" + cfg.NodeID,
		Output: logOut,
		Level:  hclog.Warn,
	})

	boltPath := filepath.Join(cfg.DataDir, "raft.bolt")
	boltStore, err := raftboltdb.NewBoltStore(boltPath)
	if err != nil {
		return nil, fmt.Errorf("open bolt store %s: %w", boltPath, err)
	}

	snapStore, err := raft.NewFileSnapshotStoreWithLogger(cfg.DataDir, 3, rc.Logger)
	if err != nil {
		_ = boltStore.Close()
		return nil, fmt.Errorf("create snapshot store: %w", err)
	}

	var advertise net.Addr
	if cfg.AdvertiseAddr != "" {
		advertise, err = net.ResolveTCPAddr("tcp", cfg.AdvertiseAddr)
		if err != nil {
			_ = boltStore.Close()
			return nil, fmt.Errorf("resolve advertise addr %q: %w", cfg.AdvertiseAddr, err)
		}
	}

	var transport *raft.NetworkTransport
	if cfg.RaftServerTLSConfig != nil || cfg.RaftClientTLSConfig != nil {
		layer, layerErr := newTLSStreamLayer(cfg.BindAddr, advertise, cfg.RaftServerTLSConfig, cfg.RaftClientTLSConfig)
		if layerErr != nil {
			_ = boltStore.Close()
			return nil, fmt.Errorf("create mTLS Raft transport on %q: %w", cfg.BindAddr, layerErr)
		}
		transport = raft.NewNetworkTransportWithLogger(layer, 5, 5*time.Second, rc.Logger)
	} else {
		transport, err = raft.NewTCPTransportWithLogger(cfg.BindAddr, advertise, 5, 5*time.Second, rc.Logger)
		if err != nil {
			_ = boltStore.Close()
			return nil, fmt.Errorf("create TCP transport on %q: %w", cfg.BindAddr, err)
		}
	}

	r, err := raft.NewRaft(rc, fsm, boltStore, boltStore, snapStore, transport)
	if err != nil {
		_ = transport.Close()
		_ = boltStore.Close()
		return nil, fmt.Errorf("start raft: %w", err)
	}

	return &Node{
		id:        cfg.NodeID,
		raft:      r,
		fsm:       fsm,
		boltStore: boltStore,
		snapStore: snapStore,
		transport: transport,
		localAddr: string(transport.LocalAddr()),
	}, nil
}

func defaultDuration(v, fallback time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return fallback
}

// ID returns this node's Raft server ID.
func (n *Node) ID() string {
	return n.id
}

// LocalAddr returns the resolved TCP address this Raft node is listening on.
func (n *Node) LocalAddr() string {
	return n.localAddr
}

// FSM returns the deterministic Raft FSM.
func (n *Node) FSM() *FSM {
	return n.fsm
}

// Bootstrap initializes a fresh Raft cluster with the provided voting peers.
func (n *Node) Bootstrap(peers []PeerConfig) error {
	hasState, err := raft.HasExistingState(n.boltStore, n.boltStore, n.snapStore)
	if err == nil && hasState {
		return nil
	}
	servers := make([]raft.Server, len(peers))
	for i, p := range peers {
		servers[i] = raft.Server{
			ID:      raft.ServerID(p.ID),
			Address: raft.ServerAddress(p.Address),
		}
	}
	f := n.raft.BootstrapCluster(raft.Configuration{Servers: servers})
	if err := f.Error(); err != nil && !errors.Is(err, raft.ErrCantBootstrap) {
		return fmt.Errorf("bootstrap cluster: %w", err)
	}
	return nil
}

// IsLeader returns true if this node is currently the elected Raft leader.
func (n *Node) IsLeader() bool {
	return n.raft.State() == raft.Leader
}

// LeaderAddr returns the current Raft leader's network address and ID.
func (n *Node) LeaderAddr() (string, string) {
	addr, id := n.raft.LeaderWithID()
	return string(addr), string(id)
}

// WaitForLeader blocks until a leader is elected or timeout elapses.
func (n *Node) WaitForLeader(timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		addr, _ := n.raft.LeaderWithID()
		if addr != "" {
			return string(addr), nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	return "", errors.New("timed out waiting for raft leader election")
}

// Barrier waits until all preceding Raft logs have been applied to this node's FSM.
func (n *Node) Barrier(timeout time.Duration) error {
	return n.raft.Barrier(timeout).Error()
}

// SnapshotNow triggers an immediate Raft snapshot to disk.
func (n *Node) SnapshotNow() error {
	return n.raft.Snapshot().Error()
}

func (n *Node) applyCommand(cmd Command, timeout time.Duration) (*ApplyResult, error) {
	if !n.IsLeader() {
		return nil, ErrNotLeader
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		return nil, fmt.Errorf("marshal raft command: %w", err)
	}
	fut := n.raft.Apply(raw, timeout)
	if err := fut.Error(); err != nil {
		return nil, err
	}
	res, ok := fut.Response().(*ApplyResult)
	if !ok {
		return nil, errors.New("unexpected raft FSM apply response type")
	}
	if res.Err != nil {
		return nil, res.Err
	}
	return res, nil
}

// AppendLog commits a new Transparency Log entry through Raft consensus.
func (n *Node) AppendLog(
	entryType transparencyv1.LogEntryType,
	roundID uint64,
	payload []byte,
	timeout time.Duration,
) (*ApplyResult, error) {
	return n.applyCommand(Command{
		Type:            CmdAppendLog,
		EntryType:       entryType,
		RoundID:         roundID,
		TimestampUnixMs: time.Now().UnixMilli(),
		Payload:         payload,
	}, timeout)
}

// RecordAnchor commits an RFC 3161 TSAAnchorRecord through Raft consensus.
func (n *Node) RecordAnchor(rec *transparencyv1.TSAAnchorRecord, timeout time.Duration) (*ApplyResult, error) {
	b, err := proto.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("marshal TSAAnchorRecord: %w", err)
	}
	return n.applyCommand(Command{
		Type:            CmdRecordAnchor,
		TimestampUnixMs: time.Now().UnixMilli(),
		AnchorProto:     b,
	}, timeout)
}

// RecordEquivocation commits a verified EquivocationProof through Raft consensus.
func (n *Node) RecordEquivocation(eq *transparencyv1.EquivocationProof, timeout time.Duration) (*ApplyResult, error) {
	b, err := proto.Marshal(eq)
	if err != nil {
		return nil, fmt.Errorf("marshal EquivocationProof: %w", err)
	}
	return n.applyCommand(Command{
		Type:            CmdRecordEquivocation,
		TimestampUnixMs: time.Now().UnixMilli(),
		EquivProto:      b,
	}, timeout)
}

// SubmitTelemetry replicates a peer's telemetry report through Raft consensus.
func (n *Node) SubmitTelemetry(rep *controlv1.TelemetryReport, timeout time.Duration) (*ApplyResult, error) {
	b, err := proto.Marshal(rep)
	if err != nil {
		return nil, fmt.Errorf("marshal TelemetryReport: %w", err)
	}
	return n.applyCommand(Command{
		Type:            CmdSubmitTelemetry,
		TimestampUnixMs: time.Now().UnixMilli(),
		TelemetryProto:  b,
	}, timeout)
}

// EnqueueShards replicates a round's dataset micro-shard queue through Raft consensus.
func (n *Node) EnqueueShards(roundID uint64, shards []leases.MicroShard, timeout time.Duration) (*ApplyResult, error) {
	return n.applyCommand(Command{
		Type:            CmdEnqueueShards,
		RoundID:         roundID,
		TimestampUnixMs: time.Now().UnixMilli(),
		Shards:          shards,
	}, timeout)
}

// RequestLease requests a fenced micro-shard lease through Raft consensus at nowUnixMs (or time.Now() if 0).
func (n *Node) RequestLease(roundID uint64, peerID string, nowUnixMs int64, timeout time.Duration) (*ApplyResult, error) {
	if nowUnixMs == 0 {
		nowUnixMs = time.Now().UnixMilli()
	}
	return n.applyCommand(Command{
		Type:            CmdRequestLease,
		RoundID:         roundID,
		PeerID:          peerID,
		TimestampUnixMs: nowUnixMs,
	}, timeout)
}

// CommitLease commits a fenced micro-shard through Raft consensus at nowUnixMs (or time.Now() if 0).
func (n *Node) CommitLease(req *controlv1.CommitRequest, nowUnixMs int64, timeout time.Duration) (*ApplyResult, error) {
	if nowUnixMs == 0 {
		nowUnixMs = time.Now().UnixMilli()
	}
	b, err := proto.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal CommitRequest: %w", err)
	}
	return n.applyCommand(Command{
		Type:            CmdCommitLease,
		RoundID:         req.RoundId,
		TimestampUnixMs: nowUnixMs,
		CommitReqProto:  b,
	}, timeout)
}

// CommitRoster freezes eligible peers at drand round `commitDrandRound` (a) and commits to Transparency Log.
func (n *Node) CommitRoster(
	roundID uint64,
	commitDrandRound uint64,
	roundStartUnixMs int64,
	checkpointBlake3 string,
	timeout time.Duration,
) (*ApplyResult, error) {
	return n.applyCommand(Command{
		Type:             CmdCommitRoster,
		RoundID:          roundID,
		CommitDrandRound: commitDrandRound,
		RoundStartUnixMs: roundStartUnixMs,
		CheckpointBlake3: checkpointBlake3,
		TimestampUnixMs:  time.Now().UnixMilli(),
	}, timeout)
}

// RevealRound reveals verified drand randomness for `a + 2` and deterministically computes all assignments.
func (n *Node) RevealRound(roundID uint64, randomness, signature []byte, timeout time.Duration) (*ApplyResult, error) {
	return n.applyCommand(Command{
		Type:            CmdRevealRound,
		RoundID:         roundID,
		DrandRandomness: randomness,
		DrandSignature:  signature,
		TimestampUnixMs: time.Now().UnixMilli(),
	}, timeout)
}

// RecordCleanRound awards +0.02 clean-round reliability to all listed peers through Raft consensus.
func (n *Node) RecordCleanRound(roundID uint64, peerIDs []string, timeout time.Duration) (*ApplyResult, error) {
	return n.applyCommand(Command{
		Type:            CmdRecordCleanRound,
		RoundID:         roundID,
		PeerIDs:         peerIDs,
		TimestampUnixMs: time.Now().UnixMilli(),
	}, timeout)
}

// ReportFault submits a neighbor-signed Tier 2 pipeline FaultReport through Raft consensus.
func (n *Node) ReportFault(rep *controlv1.FaultReport, timeout time.Duration) (*ApplyResult, error) {
	b, err := proto.Marshal(rep)
	if err != nil {
		return nil, fmt.Errorf("marshal FaultReport: %w", err)
	}
	return n.applyCommand(Command{
		Type:             CmdReportFault,
		RoundID:          rep.RoundId,
		TimestampUnixMs:  time.Now().UnixMilli(),
		FaultReportProto: b,
	}, timeout)
}

// EvictPeer permanently evicts a peer and appends an audit eviction record to the Transparency Log.
func (n *Node) EvictPeer(roundID uint64, peerID, reason string, timeout time.Duration) (*ApplyResult, error) {
	return n.applyCommand(Command{
		Type:            CmdEvictPeer,
		RoundID:         roundID,
		PeerID:          peerID,
		EvictReason:     reason,
		TimestampUnixMs: time.Now().UnixMilli(),
	}, timeout)
}

// RegisterAuditChallenge records an authorized drand-selected ReplayAuditChallenge in the Raft FSM.
func (n *Node) RegisterAuditChallenge(ch *dataplanev1.ReplayAuditChallenge, timeout time.Duration) (*ApplyResult, error) {
	b, err := proto.Marshal(ch)
	if err != nil {
		return nil, fmt.Errorf("marshal ReplayAuditChallenge: %w", err)
	}
	return n.applyCommand(Command{
		Type:                CmdRegisterAuditChallenge,
		RoundID:             ch.RoundId,
		TimestampUnixMs:     time.Now().UnixMilli(),
		AuditChallengeProto: b,
	}, timeout)
}

// ConsumeAuditVerdict atomically verifies challenge authorization, consumes the challenge, and evicts on cheat.
func (n *Node) ConsumeAuditVerdict(v *dataplanev1.ReplayAuditVerdict, timeout time.Duration) (*ApplyResult, error) {
	b, err := proto.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal ReplayAuditVerdict: %w", err)
	}
	return n.applyCommand(Command{
		Type:              CmdConsumeAuditVerdict,
		RoundID:           v.RoundId,
		TimestampUnixMs:   time.Now().UnixMilli(),
		AuditVerdictProto: b,
	}, timeout)
}

// Shutdown cleanly stops Raft, closes the TCP transport, and closes BoltDB.
func (n *Node) Shutdown() error {
	var firstErr error
	if n.raft != nil {
		if err := n.raft.Shutdown().Error(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if n.transport != nil {
		if err := n.transport.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if n.boltStore != nil {
		if err := n.boltStore.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
