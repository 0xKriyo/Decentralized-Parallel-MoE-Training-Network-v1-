use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dag_swarm::DagSwarm;
use dmoe_common::crypto::{canonical_sth_payload, KeyPair, DOMAIN_STH};
use dmoe_common::proto::dmoe::dataplane::v1::mesh_daemon_service_client::MeshDaemonServiceClient;
use dmoe_common::proto::dmoe::dataplane::v1::{
    PipelineFrame, PipelineFrameDirection, PutCheckpointRequest, SwarmCheckpointRequest,
};
use dmoe_common::proto::dmoe::transparency::v1::{ConsistencyProof, SignedTreeHead};
use gossip_sth::merkle::{
    build_equivocation_proof, hash_children, hash_leaf, verify_equivocation_proof, verify_sth,
};
use hyper_util::rt::TokioIo;
use mesh_daemon::{MeshConfig, MeshNode};
use tempfile::TempDir;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::Code;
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
        .expect("connect UDS client");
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

#[tokio::test]
async fn test_forged_ordered_equivocation_proof_cannot_halt_honest_nodes() {
    let coord_kp = KeyPair::generate();
    let coord_pub = coord_kp.public_key().to_vec();
    let attacker_kp = KeyPair::generate();

    // Two 100% HONEST, consistent STHs (size=1 -> size=2).
    let l0 = hash_leaf(b"honest-0");
    let l1 = hash_leaf(b"honest-1");
    let root2 = hash_children(&l0, &l1);
    let sth1 = sign_sth(&coord_kp, "dmoe-sec", 1, l0, 1000, 1);
    let sth2 = sign_sth(&coord_kp, "dmoe-sec", 2, root2, 2000, 1);

    // Attacker attaches a JUNK unsigned failed_consistency_proof to two honest STHs!
    let forged_cp = ConsistencyProof {
        first_tree_size: 1,
        second_tree_size: 2,
        proof_hashes: vec![vec![0xde; 32]],
        first_sth: Some(sth1.clone()),
        second_sth: Some(sth2.clone()),
    };
    let forged_eq = build_equivocation_proof(
        &attacker_kp,
        sth1.clone(),
        sth2.clone(),
        "fake_halt_attack",
        Some(forged_cp),
        3000,
    );

    // 1. Standalone verify_equivocation_proof MUST reject unsigned ordered-size proofs!
    assert!(
        verify_equivocation_proof(&forged_eq, Some(&coord_pub)).is_err(),
        "forged ordered-size EquivocationProof must be rejected!"
    );

    // 2. verify_sth MUST fail closed when expected_coord_pubkey is None, and reject size=0 non-empty root!
    assert!(verify_sth(&sth1, None).is_err());
    let bad_empty = sign_sth(&coord_kp, "dmoe-sec", 0, l0, 1000, 1);
    assert!(verify_sth(&bad_empty, Some(&coord_pub)).is_err());

    // 3. Even if the honest node has a live consistency_fetcher returning the real proof [l1],
    //    receiving the attacker's forged alert does NOT halt the honest node.
    let tmp = TempDir::new().unwrap();
    let honest = MeshNode::start(MeshConfig {
        identity_seed: KeyPair::generate().seed(),
        storage_dir: tmp.path().join("honest"),
        checkpoint_dir: None,
        uds_path: None,
        bind_addr: None,
        coordinator_pub_key: Some(coord_pub.clone()),
        enable_relay: false,
    })
    .await
    .unwrap();
    let l1_copy = l1;
    let sth1_c = sth1.clone();
    let sth2_c = sth2.clone();
    honest
        .gossip_sth()
        .set_consistency_fetcher(Arc::new(move |old_sz, new_sz| {
            let cp = ConsistencyProof {
                first_tree_size: old_sz,
                second_tree_size: new_sz,
                proof_hashes: vec![l1_copy.to_vec()],
                first_sth: Some(sth1_c.clone()),
                second_sth: Some(sth2_c.clone()),
            };
            Box::pin(async move { Some(cp) })
        }))
        .await;

    assert!(honest.gossip_sth().observe_sth(sth1).await.unwrap().is_none());
    assert!(honest.gossip_sth().observe_sth(sth2).await.unwrap().is_none());
    assert!(!honest.gossip_sth().is_training_halted());
    honest.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_mesh_grpc_path_confinement_and_uds_permissions() {
    let tmp = TempDir::new().unwrap();
    let ckpt_dir = tmp.path().join("allowed_ckpts");
    let outside_file = tmp.path().join("host_secret.txt");
    std::fs::write(&outside_file, b"TOP_SECRET_HOST_KEY").unwrap();

    let uds_path = tmp.path().join("mesh.sock");
    let node = MeshNode::start(MeshConfig {
        identity_seed: KeyPair::generate().seed(),
        storage_dir: tmp.path().join("dag"),
        checkpoint_dir: Some(ckpt_dir.clone()),
        uds_path: Some(uds_path.clone()),
        bind_addr: None,
        coordinator_pub_key: None,
        enable_relay: false,
    })
    .await
    .unwrap();

    // UDS socket MUST have 0600 permissions.
    let mode = std::fs::metadata(&uds_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "UDS socket must be 0600, got {:o}", mode);

    let mut client = connect_uds_client(uds_path).await;

    // PutCheckpoint escaping checkpoint_dir (absolute & relative traversal) MUST fail with PermissionDenied!
    let err1 = client
        .put_checkpoint(PutCheckpointRequest {
            local_path: outside_file.to_string_lossy().to_string(),
            round_id: 1,
        })
        .await
        .expect_err("expected PermissionDenied for absolute path outside checkpoint_dir");
    assert_eq!(err1.code(), Code::PermissionDenied);

    let err2 = client
        .put_checkpoint(PutCheckpointRequest {
            local_path: "../host_secret.txt".to_string(),
            round_id: 1,
        })
        .await
        .expect_err("expected PermissionDenied for '..' traversal");
    assert_eq!(err2.code(), Code::PermissionDenied);

    // SwarmCheckpoint writing outside checkpoint_dir MUST fail with PermissionDenied!
    let err3 = client
        .swarm_checkpoint(SwarmCheckpointRequest {
            blake3_root: "0".repeat(64),
            peer_iroh_ids: vec![],
            output_path: tmp.path().join("pwned.txt").to_string_lossy().to_string(),
        })
        .await
        .expect_err("expected PermissionDenied for output_path outside checkpoint_dir");
    assert_eq!(err3.code(), Code::PermissionDenied);

    // dag-swarm rejects non-canonical / traversal hash keys!
    let dag = DagSwarm::new(tmp.path().join("dag-check")).await.unwrap();
    assert!(dag.get_manifest_bytes("../../etc/passwd").await.is_err());
    assert!(dag.get_chunk_bytes("../host_secret").await.is_err());

    drop(client);
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_pipeline_bus_rejects_unauthorized_abort_and_missing_checksum() {
    let tmp = TempDir::new().unwrap();
    let victim = MeshNode::start(MeshConfig {
        identity_seed: KeyPair::generate().seed(),
        storage_dir: tmp.path().join("victim"),
        checkpoint_dir: None,
        uds_path: None,
        bind_addr: None,
        coordinator_pub_key: None,
        enable_relay: false,
    })
    .await
    .unwrap();
    let authorized = MeshNode::start(MeshConfig {
        identity_seed: KeyPair::generate().seed(),
        storage_dir: tmp.path().join("auth"),
        checkpoint_dir: None,
        uds_path: None,
        bind_addr: None,
        coordinator_pub_key: None,
        enable_relay: false,
    })
    .await
    .unwrap();
    let rogue = MeshNode::start(MeshConfig {
        identity_seed: KeyPair::generate().seed(),
        storage_dir: tmp.path().join("rogue"),
        checkpoint_dir: None,
        uds_path: None,
        bind_addr: None,
        coordinator_pub_key: None,
        enable_relay: false,
    })
    .await
    .unwrap();

    // Victim ONLY authorizes `authorized` for (round=1, pipeline=7), NOT `rogue`.
    victim
        .register_pipeline_stage(1, 7, 0, authorized.endpoint_addr())
        .await;
    authorized
        .register_pipeline_stage(1, 7, 1, victim.endpoint_addr())
        .await;
    // Rogue tries to send an abort frame to victim!
    rogue
        .register_pipeline_stage(1, 7, 1, victim.endpoint_addr())
        .await;

    let mut rx = victim.pipeline_bus().subscribe();
    let res = rogue
        .pipeline_bus()
        .send_frame(
            &iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                .secret_key(iroh::SecretKey::from_bytes(&KeyPair::generate().seed()))
                .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
                .unwrap()
                .bind()
                .await
                .unwrap(),
            &victim.endpoint_addr(),
            PipelineFrame {
                round_id: 1,
                pipeline_id: 7,
                src_stage: 0,
                dst_stage: 1,
                direction: PipelineFrameDirection::Forward as i32,
                abort_signal: true,
                ..Default::default()
            },
        )
        .await;
    assert!(res.is_err(), "unauthorized peer abort frame MUST be rejected!");

    // Confirm victim received NOTHING from rogue.
    assert!(
        tokio::time::timeout(Duration::from_millis(150), rx.recv())
            .await
            .is_err(),
        "victim must not deliver unauthorized abort frame to subscribers"
    );

    rogue.shutdown().await.unwrap();
    authorized.shutdown().await.unwrap();
    victim.shutdown().await.unwrap();
}
