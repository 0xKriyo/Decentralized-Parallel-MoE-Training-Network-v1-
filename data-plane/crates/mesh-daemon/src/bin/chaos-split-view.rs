//! Phase 8 Scenario F runner: launches 4 real Rust Iroh QUIC `MeshNode`s, injects a
//! split-view rogue coordinator emitting two conflicting Ed25519-signed STHs to 2 peers,
//! triggers 1 Factored Gossip cycle, asserts all 4 honest peers detect equivocation and
//! halt with a cryptographically verified `EquivocationProof`, and prints structured JSON.

use std::time::{Duration, Instant};

use anyhow::Result;
use dmoe_common::crypto::{canonical_sth_payload, KeyPair, DOMAIN_STH};
use dmoe_common::proto::dmoe::dataplane::v1::SparseLoCoEnvelope;
use dmoe_common::proto::dmoe::transparency::v1::SignedTreeHead;
use gossip_sth::merkle::{hash_leaf, verify_equivocation_proof};
use mesh_daemon::{MeshConfig, MeshNode};
use serde_json::json;

fn sign_sth(
    coord_kp: &KeyPair,
    cluster_id: &str,
    tree_size: u64,
    root_hash: [u8; 32],
    ts_ms: i64,
    raft_term: u64,
) -> SignedTreeHead {
    let payload =
        canonical_sth_payload(cluster_id, tree_size, &root_hash, ts_ms, raft_term).unwrap();
    let sig = coord_kp.sign_domain(DOMAIN_STH, &payload);
    SignedTreeHead {
        tree_size,
        root_hash: root_hash.to_vec(),
        timestamp_unix_ms: ts_ms,
        raft_term,
        coordinator_pub_key: coord_kp.public_key().to_vec(),
        coordinator_sig: sig.to_vec(),
        cluster_id: cluster_id.to_string(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("dmoe-chaos-f-{}", std::process::id()));
    tokio::fs::create_dir_all(&tmp).await?;

    let coord_kp = KeyPair::generate();
    let coord_pub = coord_kp.public_key().to_vec();

    let mut nodes = Vec::new();
    for i in 0..4 {
        let kp = KeyPair::generate();
        let node = MeshNode::start(MeshConfig {
            identity_seed: kp.seed(),
            storage_dir: tmp.join(format!("peer-{i}")),
            checkpoint_dir: None,
            uds_path: None,
            bind_addr: None,
            coordinator_pub_key: Some(coord_pub.clone()),
            enable_relay: false,
        })
        .await?;
        nodes.push(node);
    }

    let addrs: Vec<_> = nodes.iter().map(|n| n.endpoint_addr()).collect();
    for (i, node) in nodes.iter().enumerate() {
        for (j, addr) in addrs.iter().enumerate() {
            if i != j {
                node.register_peer(addr.clone()).await;
            }
        }
    }

    let mut alert_rxs: Vec<_> = nodes
        .iter()
        .map(|n| n.gossip_sth().subscribe_equivocation_alerts())
        .collect();

    // Rogue split-view coordinator emits two conflicting signed STHs at tree_size=42 to Peer 0 & Peer 1!
    let sth_a = sign_sth(
        &coord_kp,
        "dmoe-phase8-chaos",
        42,
        hash_leaf(b"honest-branch-A"),
        1796250000000,
        5,
    );
    let sth_b = sign_sth(
        &coord_kp,
        "dmoe-phase8-chaos",
        42,
        hash_leaf(b"rogue-split-view-branch-B"),
        1796250000020,
        5,
    );

    // Split view: Peers 0 & 2 see STH_A; Peers 1 & 3 see conflicting STH_B!
    nodes[0].gossip_sth().observe_sth(sth_a.clone()).await?;
    nodes[2].gossip_sth().observe_sth(sth_a.clone()).await?;
    nodes[1].gossip_sth().observe_sth(sth_b.clone()).await?;
    nodes[3].gossip_sth().observe_sth(sth_b.clone()).await?;

    let t0 = Instant::now();
    // Single gossip cycle from Peer 0 piggybacking STH_A!
    let contacted = nodes[0]
        .gossip_sth()
        .gossip_delta(SparseLoCoEnvelope {
            round_id: 5,
            expert_group_id: 1,
            sender_peer_id: nodes[0].iroh_id_string(),
            total_tokens_processed: 4096,
            inner_steps: 50,
            latest_sth: Some(sth_a),
            created_unix_ms: 1796250000100,
            ..Default::default()
        })
        .await?;

    let mut verified_count = 0usize;
    let mut halted_count = 0usize;
    for rx in &mut alert_rxs {
        let proof = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await??;
        verify_equivocation_proof(&proof, Some(&coord_pub))?;
        verified_count += 1;
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    for node in &nodes {
        if node.gossip_sth().is_training_halted() {
            halted_count += 1;
        }
    }

    for node in nodes {
        node.shutdown().await?;
    }
    let _ = tokio::fs::remove_dir_all(&tmp).await;

    let report = json!({
        "passed": verified_count == 4 && halted_count == 4,
        "peers_total": 4,
        "peers_contacted_gossip": contacted,
        "equivocation_proofs_verified": verified_count,
        "honest_peers_halted": halted_count,
        "detection_latency_ms": (elapsed_ms * 100.0).round() / 100.0,
        "gossip_cycles": 1,
    });
    println!("{report}");
    Ok(())
}
