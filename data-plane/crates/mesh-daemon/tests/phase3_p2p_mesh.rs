use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use dmoe_common::crypto::{canonical_sth_payload, KeyPair, DOMAIN_STH};
use dmoe_common::proto::dmoe::dataplane::v1::mesh_daemon_service_client::MeshDaemonServiceClient;
use dmoe_common::proto::dmoe::dataplane::v1::{
    GossipDeltaRequest, PipelineFrame, PipelineFrameDirection, PutCheckpointRequest,
    RecvPipelineTensorRequest, SendPipelineTensorRequest, SparseLoCoEnvelope,
    SubscribeEquivocationAlertsRequest, SwarmCheckpointRequest,
};
use dmoe_common::proto::dmoe::transparency::v1::{ConsistencyProof, SignedTreeHead};
use gossip_sth::merkle::{
    hash_children, hash_leaf, verify_equivocation_proof, verify_equivocation_signatures,
};
use hyper_util::rt::TokioIo;
use mesh_daemon::{MeshConfig, MeshNode};
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio_stream::StreamExt;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

async fn connect_uds_client(uds_path: PathBuf) -> MeshDaemonServiceClient<Channel> {
    let channel = Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = uds_path.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .expect("connect Unix domain socket gRPC client");
    MeshDaemonServiceClient::new(channel)
}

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

fn generate_50mb_checkpoint(path: &Path) -> (u64, String) {
    const TOTAL_BYTES: usize = 50 * 1024 * 1024; // Exactly 50 MiB
    let mut data = vec![0u8; TOTAL_BYTES];
    // Deterministic high-entropy pattern so chunks have distinct BLAKE3 hashes (no accidental dedup).
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for chunk in data.chunks_exact_mut(8) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    let expected_hash = blake3::hash(&data).to_hex().to_string();
    std::fs::write(path, &data).expect("write 50 MiB checkpoint");
    (TOTAL_BYTES as u64, expected_hash)
}

#[tokio::test]
async fn test_4_peer_50mb_checkpoint_dag_swarm_zero_coordinator_bytes() {
    let tmp = TempDir::new().unwrap();
    let mut nodes = Vec::new();
    for i in 0..4 {
        let kp = KeyPair::generate();
        let node = MeshNode::start(MeshConfig {
            identity_seed: kp.seed(),
            storage_dir: tmp.path().join(format!("dag-{i}")),
            checkpoint_dir: Some(tmp.path().to_path_buf()),
            uds_path: Some(tmp.path().join(format!("mesh-{i}.sock"))),
            bind_addr: None,
            coordinator_pub_key: None,
            enable_relay: false,
        })
        .await
        .expect("start MeshNode");
        nodes.push(node);
    }

    // Wire full peer directory across all 4 Iroh QUIC endpoints (ZERO coordinator involvement).
    let addrs: Vec<_> = nodes.iter().map(|n| n.endpoint_addr()).collect();
    for (i, node) in nodes.iter().enumerate() {
        for (j, addr) in addrs.iter().enumerate() {
            if i != j {
                node.register_peer(addr.clone()).await;
            }
        }
    }

    // Create 50 MiB checkpoint on Peer 0 and ingest into Peer 0's BLAKE3 Merkle DAG via UDS gRPC.
    let src_ckpt = tmp.path().join("checkpoint-round-1.safetensors");
    let (expected_bytes, expected_file_blake3) = generate_50mb_checkpoint(&src_ckpt);

    let mut c0 = connect_uds_client(nodes[0].uds_path().unwrap().to_path_buf()).await;
    let put_resp = c0
        .put_checkpoint(PutCheckpointRequest {
            local_path: src_ckpt.to_string_lossy().to_string(),
            round_id: 1,
        })
        .await
        .expect("PutCheckpoint on peer 0")
        .into_inner();
    assert_eq!(put_resp.total_bytes, expected_bytes);
    assert_eq!(put_resp.blake3_root.len(), 64);

    let peer0_id = nodes[0].iroh_id_string();
    let peer1_id = nodes[1].iroh_id_string();

    // Stage A: Peer 1 swarms 50 MiB from Peer 0 via UDS gRPC -> Iroh QUIC.
    let mut c1 = connect_uds_client(nodes[1].uds_path().unwrap().to_path_buf()).await;
    let out1 = tmp.path().join("swarm-peer-1.safetensors");
    let sw1 = c1
        .swarm_checkpoint(SwarmCheckpointRequest {
            blake3_root: put_resp.blake3_root.clone(),
            peer_iroh_ids: vec![peer0_id.clone()],
            output_path: out1.to_string_lossy().to_string(),
        })
        .await
        .expect("SwarmCheckpoint on peer 1")
        .into_inner();
    assert!(sw1.verified);
    assert_eq!(sw1.total_bytes, expected_bytes);

    // Stage B: Peers 2 and 3 swarm 50 MiB concurrently from BOTH Peer 0 and Peer 1 (parallel multi-peer swarming!).
    let mut c2 = connect_uds_client(nodes[2].uds_path().unwrap().to_path_buf()).await;
    let mut c3 = connect_uds_client(nodes[3].uds_path().unwrap().to_path_buf()).await;
    let out2 = tmp.path().join("swarm-peer-2.safetensors");
    let out3 = tmp.path().join("swarm-peer-3.safetensors");

    let (res2, res3) = tokio::join!(
        c2.swarm_checkpoint(SwarmCheckpointRequest {
            blake3_root: put_resp.blake3_root.clone(),
            peer_iroh_ids: vec![peer0_id.clone(), peer1_id.clone()],
            output_path: out2.to_string_lossy().to_string(),
        }),
        c3.swarm_checkpoint(SwarmCheckpointRequest {
            blake3_root: put_resp.blake3_root.clone(),
            peer_iroh_ids: vec![peer1_id.clone(), peer0_id.clone()],
            output_path: out3.to_string_lossy().to_string(),
        })
    );
    let sw2 = res2.expect("SwarmCheckpoint peer 2").into_inner();
    let sw3 = res3.expect("SwarmCheckpoint peer 3").into_inner();
    assert!(sw2.verified && sw2.total_bytes == expected_bytes);
    assert!(sw3.verified && sw3.total_bytes == expected_bytes);

    // Verify whole-file BLAKE3 digests on all 3 leechers match Peer 0's source file bit-for-bit!
    for out in [&out1, &out2, &out3] {
        let bytes = std::fs::read(out).unwrap();
        assert_eq!(bytes.len() as u64, expected_bytes);
        assert_eq!(blake3::hash(&bytes).to_hex().to_string(), expected_file_blake3);
    }

    // Prove multi-peer P2P transfer happened directly between peers (both Peer 0 and Peer 1 served chunks!).
    let p0_sent = nodes[0].dag_swarm().metrics().bytes_sent.load(Ordering::Relaxed);
    let p1_sent = nodes[1].dag_swarm().metrics().bytes_sent.load(Ordering::Relaxed);
    assert!(
        p0_sent >= expected_bytes && p1_sent > 0,
        "expected multi-peer swarming: peer0_sent={p0_sent} peer1_sent={p1_sent}"
    );
    println!(
        "50 MiB DAG swarm verified across 4 peers: peer0_sent={} MiB, peer1_sent={} MiB, coordinator_bytes=0",
        p0_sent / (1024 * 1024),
        p1_sent / (1024 * 1024)
    );

    for node in nodes {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn test_split_view_coordinator_equivocation_proof_across_4_peers_within_1_gossip_cycle() {
    let tmp = TempDir::new().unwrap();
    let coord_kp = KeyPair::generate();
    let coord_pub = coord_kp.public_key().to_vec();

    let mut nodes = Vec::new();
    for i in 0..4 {
        let kp = KeyPair::generate();
        let node = MeshNode::start(MeshConfig {
            identity_seed: kp.seed(),
            storage_dir: tmp.path().join(format!("gossip-{i}")),
            checkpoint_dir: None,
            uds_path: Some(tmp.path().join(format!("gossip-{i}.sock"))),
            bind_addr: None,
            coordinator_pub_key: Some(coord_pub.clone()),
            enable_relay: false,
        })
        .await
        .expect("start MeshNode");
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

    // Subscribe all 4 peers to `SubscribeEquivocationAlerts` over their Unix-domain gRPC sockets!
    let mut alert_streams = Vec::new();
    for node in &nodes {
        let mut client = connect_uds_client(node.uds_path().unwrap().to_path_buf()).await;
        let stream = client
            .subscribe_equivocation_alerts(SubscribeEquivocationAlertsRequest {})
            .await
            .expect("SubscribeEquivocationAlerts")
            .into_inner();
        alert_streams.push(stream);
    }

    // Simulate a split-view rogue coordinator serving TWO conflicting signed STHs at tree_size=10!
    let root_a = hash_leaf(b"honest-history-branch-A");
    let root_b = hash_leaf(b"rogue-split-view-branch-B");
    let sth_a = sign_sth(&coord_kp, "dmoe-cluster", 10, root_a, 1796245000000, 3);
    let sth_b = sign_sth(&coord_kp, "dmoe-cluster", 10, root_b, 1796245000050, 3);

    // Peer 0 receives STH_A from the coordinator; Peers 1, 2, 3 receive conflicting STH_B!
    assert!(nodes[0].gossip_sth().observe_sth(sth_a.clone()).await.unwrap().is_none());
    for node in &nodes[1..] {
        assert!(node.gossip_sth().observe_sth(sth_b.clone()).await.unwrap().is_none());
    }

    // Single gossip cycle: Peer 0 publishes a SparseLoCoEnvelope via UDS gRPC carrying STH_A piggybacked!
    let mut c0 = connect_uds_client(nodes[0].uds_path().unwrap().to_path_buf()).await;
    let resp = c0
        .gossip_delta(GossipDeltaRequest {
            envelope: Some(SparseLoCoEnvelope {
                round_id: 5,
                expert_group_id: 1,
                sender_peer_id: nodes[0].iroh_id_string(),
                total_tokens_processed: 4096,
                inner_steps: 50,
                latest_sth: Some(sth_a),
                created_unix_ms: 1796245000100,
                ..Default::default()
            }),
        })
        .await
        .expect("GossipDelta")
        .into_inner();
    assert!(resp.published && resp.peers_contacted == 3);

    // Assert ALL 4 peers receive a cryptographically valid EquivocationProof alert and HALT training!
    for (idx, stream) in alert_streams.iter_mut().enumerate() {
        let msg = tokio::time::timeout(Duration::from_secs(3), stream.next())
            .await
            .unwrap_or_else(|_| panic!("peer {idx} timed out waiting for EquivocationProof"))
            .expect("stream yielded None")
            .expect("stream error");
        let proof = msg.proof.expect("missing EquivocationProof payload");
        verify_equivocation_proof(&proof, Some(&coord_pub))
            .unwrap_or_else(|e| panic!("peer {idx} received invalid EquivocationProof: {e}"));
        assert!(
            nodes[idx].gossip_sth().is_training_halted(),
            "peer {idx} did not halt training after EquivocationProof"
        );
    }

    // Also test ordered-size RFC 6962 consistency proof failure (tree_size=2 vs forked tree_size=3)!
    let l0 = hash_leaf(b"leaf-0");
    let l1 = hash_leaf(b"leaf-1");
    let l1_tampered = hash_leaf(b"leaf-1-tampered");
    let l2 = hash_leaf(b"leaf-2");
    let root2 = hash_children(&l0, &l1);
    let forked_root3 = hash_children(&hash_children(&l0, &l1_tampered), &l2);
    let sth2 = sign_sth(&coord_kp, "dmoe-ordered", 2, root2, 1796246000000, 4);
    let sth3_forked = sign_sth(&coord_kp, "dmoe-ordered", 3, forked_root3, 1796246001000, 4);

    let ordered_node = MeshNode::start(MeshConfig {
        identity_seed: KeyPair::generate().seed(),
        storage_dir: tmp.path().join("ordered"),
        checkpoint_dir: None,
        uds_path: None,
        bind_addr: None,
        coordinator_pub_key: Some(coord_pub.clone()),
        enable_relay: false,
    })
    .await
    .unwrap();
    // Mock coordinator returns a consistency proof from the forked tree (which CANNOT reconcile with honest sth2!).
    let sth2_c = sth2.clone();
    let sth3_c = sth3_forked.clone();
    ordered_node
        .gossip_sth()
        .set_consistency_fetcher(Arc::new(move |old_sz, new_sz| {
            let cp = ConsistencyProof {
                first_tree_size: old_sz,
                second_tree_size: new_sz,
                proof_hashes: vec![l2.to_vec()],
                first_sth: Some(sth2_c.clone()),
                second_sth: Some(sth3_c.clone()),
            };
            Box::pin(async move { Some(cp) })
        }))
        .await;

    assert!(ordered_node.gossip_sth().observe_sth(sth2).await.unwrap().is_none());
    let eq = ordered_node
        .gossip_sth()
        .observe_sth(sth3_forked)
        .await
        .unwrap()
        .expect("ordered-size forked STH MUST trigger EquivocationProof via RFC 6962 check");
    verify_equivocation_signatures(&eq, Some(&coord_pub))
        .expect("ordered EquivocationProof signatures must verify");
    assert!(ordered_node.gossip_sth().is_training_halted());

    drop(alert_streams);
    drop(c0);

    ordered_node.shutdown().await.unwrap();
    for node in nodes {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn test_pipeline_bus_direct_quic_and_fail_fast_abort() {
    let tmp = TempDir::new().unwrap();
    let stage0 = MeshNode::start(MeshConfig {
        identity_seed: KeyPair::generate().seed(),
        storage_dir: tmp.path().join("p0"),
        checkpoint_dir: None,
        uds_path: Some(tmp.path().join("p0.sock")),
        bind_addr: None,
        coordinator_pub_key: None,
        enable_relay: false,
    })
    .await
    .unwrap();
    let stage1 = MeshNode::start(MeshConfig {
        identity_seed: KeyPair::generate().seed(),
        storage_dir: tmp.path().join("p1"),
        checkpoint_dir: None,
        uds_path: Some(tmp.path().join("p1.sock")),
        bind_addr: None,
        coordinator_pub_key: None,
        enable_relay: false,
    })
    .await
    .unwrap();

    stage0
        .register_pipeline_stage(9, 1, 1, stage1.endpoint_addr())
        .await;
    stage1
        .register_pipeline_stage(9, 1, 0, stage0.endpoint_addr())
        .await;

    let mut c0 = connect_uds_client(stage0.uds_path().unwrap().to_path_buf()).await;
    let mut c1 = connect_uds_client(stage1.uds_path().unwrap().to_path_buf()).await;

    let mut rx_stream = c1
        .recv_pipeline_tensor(RecvPipelineTensorRequest {
            round_id: 9,
            pipeline_id: 1,
            local_stage: 1,
        })
        .await
        .unwrap()
        .into_inner();

    let activation_bytes = vec![0x42u8; 64 * 1024];
    let ack = c0
        .send_pipeline_tensor(SendPipelineTensorRequest {
            frame: Some(PipelineFrame {
                round_id: 9,
                pipeline_id: 1,
                micro_batch_id: 3,
                src_stage: 0,
                dst_stage: 1,
                direction: PipelineFrameDirection::Forward as i32,
                payload: activation_bytes.clone(),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .ack
        .unwrap();
    assert!(ack.accepted && ack.micro_batch_id == 3);

    let recvd = tokio::time::timeout(Duration::from_secs(2), rx_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .frame
        .unwrap();
    assert_eq!(recvd.payload, activation_bytes);
    assert_eq!(
        recvd.blake3_checksum,
        blake3::hash(&activation_bytes).as_bytes().to_vec()
    );

    // Send fail-fast abort signal and confirm delivery.
    c0.send_pipeline_tensor(SendPipelineTensorRequest {
        frame: Some(PipelineFrame {
            round_id: 9,
            pipeline_id: 1,
            micro_batch_id: 4,
            src_stage: 0,
            dst_stage: 1,
            abort_signal: true,
            ..Default::default()
        }),
    })
    .await
    .unwrap();

    let abort_frame = tokio::time::timeout(Duration::from_secs(2), rx_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .frame
        .unwrap();
    assert!(abort_frame.abort_signal);

    drop(rx_stream);
    drop(c0);
    drop(c1);

    stage0.shutdown().await.unwrap();
    stage1.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_gossip_blake3_lru_dedup_and_tier3_sth_only_scoping() {
    let tmp = TempDir::new().unwrap();
    let coord_kp = KeyPair::generate();
    let coord_pub = coord_kp.public_key().to_vec();

    // 2 Tier 1 peers in expert_group_id=0 + 1 Tier 3 peer in STH-only mode.
    let mut nodes = Vec::new();
    for i in 0..3 {
        let kp = KeyPair::generate();
        let node = MeshNode::start(MeshConfig {
            identity_seed: kp.seed(),
            storage_dir: tmp.path().join(format!("scope-{i}")),
            checkpoint_dir: None,
            uds_path: None,
            bind_addr: None,
            coordinator_pub_key: Some(coord_pub.clone()),
            enable_relay: false,
        })
        .await
        .expect("start MeshNode");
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
    // Scope expert_group_id=0 strictly to Tier 1 peers (nodes 0 & 1); put Tier 3 (node 2) in STH-only mode!
    nodes[0]
        .set_delta_group_peers(0, vec![addrs[0].clone(), addrs[1].clone()])
        .await;
    nodes[1]
        .set_delta_group_peers(0, vec![addrs[0].clone(), addrs[1].clone()])
        .await;
    nodes[2].set_sth_only_mode(true);

    let root = hash_leaf(b"tier3-sth-only-leaf");
    let sth = sign_sth(&coord_kp, "dmoe-cluster", 7, root, 1796245001000, 2);

    // Construct a ~256 KB SparseLoCoEnvelope with piggybacked STH.
    let big_payload = vec![0xABu8; 256 * 1024];
    let env = SparseLoCoEnvelope {
        round_id: 1,
        expert_group_id: 0,
        sender_peer_id: nodes[0].iroh_id_string(),
        total_tokens_processed: 512,
        inner_steps: 8,
        compressed_deltas: vec![dmoe_common::proto::dmoe::dataplane::v1::SparseLoCoChunk {
            tensor_name: "layers.0.experts.0.w1.weight".to_string(),
            total_elements: 65536,
            topk_count: 16384,
            indices_bytes: vec![0u8; 16384 * 4],
            quantized_2bit_values: big_payload,
            scale_factor: 0.01,
            zero_point: 0.0,
        }],
        latest_sth: Some(sth),
        created_unix_ms: 1796245001100,
        ..Default::default()
    };

    // First publish: sends delta to peer 1 ONLY, sends lightweight STH to peers 1 & 2!
    let contacted = nodes[0].gossip_sth().gossip_delta(env.clone()).await.unwrap();
    assert_eq!(contacted, 1, "expected delta fanout strictly to 1 expert-group peer");

    // Second publish of identical envelope MUST be deduplicated by BLAKE3 LRU cache (0 sends!).
    let dup_contacted = nodes[0].gossip_sth().gossip_delta(env).await.unwrap();
    assert_eq!(dup_contacted, 0, "duplicate envelope must be dropped by BLAKE3 LRU");
    assert!(nodes[0].gossip_sth().envelopes_deduped() >= 1);

    tokio::time::sleep(Duration::from_millis(300)).await;

    // Peer 1 (Tier 1 same group) received the delta AND STH.
    assert_eq!(nodes[1].gossip_sth().envelopes_recv(), 1);
    assert!(nodes[1].gossip_sth().delta_bytes_recv() > 256 * 1024);

    // Peer 2 (Tier 3 STH-only) received the STH (~200 bytes) and ZERO weight delta bytes!
    assert_eq!(nodes[2].gossip_sth().envelopes_recv(), 0);
    assert_eq!(nodes[2].gossip_sth().delta_bytes_recv(), 0);
    assert!(
        nodes[2].gossip_sth().sth_bytes_recv() > 0 && nodes[2].gossip_sth().sth_bytes_recv() < 4096,
        "Tier 3 STH-only peer should receive only kilobytes of STH traffic, got {} bytes",
        nodes[2].gossip_sth().sth_bytes_recv()
    );
    assert_eq!(
        nodes[2].gossip_sth().latest_sth().await.map(|s| s.tree_size),
        Some(7)
    );

    for node in nodes {
        node.shutdown().await.unwrap();
    }
}
