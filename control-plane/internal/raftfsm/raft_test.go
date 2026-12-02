package raftfsm_test

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	transparencyv1 "github.com/dmoe/control-plane/gen/proto/transparency/v1"
	"github.com/dmoe/control-plane/internal/crypto"
	"github.com/dmoe/control-plane/internal/merklelog"
	"github.com/dmoe/control-plane/internal/raftfsm"
)

func findLeader(nodes []*raftfsm.Node, excludeID string, timeout time.Duration) (*raftfsm.Node, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, n := range nodes {
			if n == nil || n.ID() == excludeID {
				continue
			}
			if n.IsLeader() {
				return n, nil
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil, fmt.Errorf("no leader elected within %v", timeout)
}

func TestThreeNodeRaftCluster_FailoverUnder3SecondsZeroLossAndSnapshot(t *testing.T) {
	coordKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	tmpDir := t.TempDir()
	nodeIDs := []string{"coord-1", "coord-2", "coord-3"}
	nodes := make([]*raftfsm.Node, 3)

	for i, id := range nodeIDs {
		n, err := raftfsm.NewNode(raftfsm.NodeConfig{
			NodeID:            id,
			ClusterID:         "dmoe-raft-test",
			BindAddr:          "127.0.0.1:0",
			DataDir:           filepath.Join(tmpDir, id),
			CoordinatorKey:    coordKey,
			HeartbeatTimeout:  200 * time.Millisecond,
			ElectionTimeout:   200 * time.Millisecond,
			LeaderLease:       150 * time.Millisecond,
			SnapshotInterval:  time.Hour,
			SnapshotThreshold: 64,
		})
		if err != nil {
			t.Fatalf("NewNode(%s): %v", id, err)
		}
		nodes[i] = n
	}
	defer func() {
		for _, n := range nodes {
			if n != nil {
				_ = n.Shutdown()
			}
		}
	}()

	peers := make([]raftfsm.PeerConfig, 3)
	for i, n := range nodes {
		peers[i] = raftfsm.PeerConfig{ID: n.ID(), Address: n.LocalAddr()}
	}
	if err := nodes[0].Bootstrap(peers); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	// 1. Verify initial leader election.
	leader1, err := findLeader(nodes, "", 3*time.Second)
	if err != nil {
		t.Fatalf("initial leader election failed: %v", err)
	}
	t.Logf("Initial leader elected: %s (%s)", leader1.ID(), leader1.LocalAddr())

	// 2. Append 50 transparency log entries through the initial leader.
	const preFailoverCount = 50
	for i := 0; i < preFailoverCount; i++ {
		res, err := leader1.AppendLog(
			transparencyv1.LogEntryType_LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT,
			uint64(i/10+1),
			[]byte(fmt.Sprintf("pre-failover-entry-%03d", i)),
			2*time.Second,
		)
		if err != nil {
			t.Fatalf("AppendLog(%d): %v", i, err)
		}
		if res.Entry.LeafIndex != uint64(i) {
			t.Fatalf("expected leaf_index=%d got %d", i, res.Entry.LeafIndex)
		}
		if err := merklelog.VerifySTH(res.STH, coordKey.PublicKey()); err != nil {
			t.Fatalf("invalid STH at %d: %v", i, err)
		}
	}
	sthBeforeKill := leader1.FSM().Log().GetSTH()

	// 3. Kill the leader and measure failover latency (must be < 3 seconds!).
	killedID := leader1.ID()
	killedAddr := leader1.LocalAddr()
	killedIdx := -1
	for i, n := range nodes {
		if n.ID() == killedID {
			killedIdx = i
			break
		}
	}
	killStart := time.Now()
	if err := leader1.Shutdown(); err != nil {
		t.Fatalf("Shutdown leader %s: %v", killedID, err)
	}
	nodes[killedIdx] = nil

	leader2, err := findLeader(nodes, killedID, 3*time.Second)
	failoverElapsed := time.Since(killStart)
	if err != nil {
		t.Fatalf("leader failover failed after killing %s: %v", killedID, err)
	}
	t.Logf("Leader failover succeeded: %s -> %s in %v", killedID, leader2.ID(), failoverElapsed)
	if failoverElapsed >= 3*time.Second {
		t.Fatalf("failover took %v, exceeding 3s SLA", failoverElapsed)
	}

	// Ensure new leader has applied all committed entries from before the crash.
	if err := leader2.Barrier(2 * time.Second); err != nil {
		t.Fatalf("Barrier on new leader: %v", err)
	}
	if got := leader2.FSM().Log().Size(); got != preFailoverCount {
		t.Fatalf("lost entries on failover: got %d want %d", got, preFailoverCount)
	}
	// STH root hash must be bit-for-bit identical across replicas!
	sthAfterFailover := leader2.FSM().Log().GetSTH()
	if !proto.Equal(sthBeforeKill, sthAfterFailover) {
		t.Fatalf("STH diverged after failover!\nbefore: %v\nafter:  %v", sthBeforeKill, sthAfterFailover)
	}

	// 4. Append 50 more entries via the new leader and trigger a snapshot.
	const postFailoverCount = 50
	for i := 0; i < postFailoverCount; i++ {
		idx := preFailoverCount + i
		res, err := leader2.AppendLog(
			transparencyv1.LogEntryType_LOG_ENTRY_TYPE_ROSTER_COMMITMENT,
			uint64(idx/10+1),
			[]byte(fmt.Sprintf("post-failover-entry-%03d", idx)),
			2*time.Second,
		)
		if err != nil {
			t.Fatalf("post-failover AppendLog(%d): %v", idx, err)
		}
		if res.Entry.LeafIndex != uint64(idx) {
			t.Fatalf("expected leaf_index=%d got %d", idx, res.Entry.LeafIndex)
		}
	}

	const totalEntries = preFailoverCount + postFailoverCount
	if err := leader2.SnapshotNow(); err != nil {
		t.Fatalf("SnapshotNow: %v", err)
	}

	// Verify consistency proof across the failover boundary (size 50 -> size 100) on the new leader!
	cp, err := leader2.FSM().Log().GetConsistencyProof(preFailoverCount, totalEntries)
	if err != nil {
		t.Fatalf("GetConsistencyProof(50, 100): %v", err)
	}
	if err := merklelog.VerifyConsistencyProofProto(cp, coordKey.PublicKey()); err != nil {
		t.Fatalf("VerifyConsistencyProof(50 -> 100) failed: %v", err)
	}

	// Verify surviving follower also has all 100 entries with identical STH!
	for _, n := range nodes {
		if n == nil || n.ID() == leader2.ID() {
			continue
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && n.FSM().Log().Size() < totalEntries {
			time.Sleep(15 * time.Millisecond)
		}
		if got := n.FSM().Log().Size(); got != totalEntries {
			t.Fatalf("follower %s size=%d want %d", n.ID(), got, totalEntries)
		}
		if !proto.Equal(leader2.FSM().Log().GetSTH(), n.FSM().Log().GetSTH()) {
			t.Fatalf("follower %s STH differs from leader2 STH", n.ID())
		}
	}

	// 5. Restart the killed node from its BoltDB + snapshot directory and verify it rejoins & catches up to all 100 entries!
	restarted, err := raftfsm.NewNode(raftfsm.NodeConfig{
		NodeID:            killedID,
		ClusterID:         "dmoe-raft-test",
		BindAddr:          killedAddr,
		DataDir:           filepath.Join(tmpDir, killedID),
		CoordinatorKey:    coordKey,
		HeartbeatTimeout:  200 * time.Millisecond,
		ElectionTimeout:   200 * time.Millisecond,
		LeaderLease:       150 * time.Millisecond,
		SnapshotInterval:  time.Hour,
		SnapshotThreshold: 64,
	})
	if err != nil {
		t.Fatalf("restart killed node %s: %v", killedID, err)
	}
	nodes[killedIdx] = restarted

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && restarted.FSM().Log().Size() < totalEntries {
		time.Sleep(20 * time.Millisecond)
	}
	if got := restarted.FSM().Log().Size(); got != totalEntries {
		t.Fatalf("restarted node %s caught up to %d entries, want %d", killedID, got, totalEntries)
	}
	if !proto.Equal(leader2.FSM().Log().GetSTH(), restarted.FSM().Log().GetSTH()) {
		t.Fatalf("restarted node %s STH differs from leader2 STH", killedID)
	}
	t.Logf("Restarted node %s caught up via Raft snapshot/log replay to size=%d with identical STH", killedID, totalEntries)
}
