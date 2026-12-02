use std::path::PathBuf;

use dmoe_common::crypto::{
    build_domain_signing_input, canonical_commit_ack_payload, canonical_sth_payload, verify_domain,
    verify_raw, KeyPair, DOMAIN_COMMIT_ACK, DOMAIN_STH,
};
use dmoe_common::proto::dmoe::control::v1::{CommitAck, CommitStatus};
use dmoe_common::proto::dmoe::dataplane::v1::{AckedShardManifestEntry, SparseLoCoEnvelope};
use dmoe_common::proto::dmoe::transparency::v1::SignedTreeHead;
use prost::Message;
use serde::Deserialize;

#[derive(Deserialize)]
struct RawVector {
    name: String,
    seed_hex: String,
    public_key_hex: String,
    peer_id: String,
    message_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
struct DomainVector {
    name: String,
    seed_hex: String,
    public_key_hex: String,
    peer_id: String,
    domain: String,
    payload_hex: String,
    signing_input_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
struct CanonicalSthCase {
    cluster_id: String,
    tree_size: u64,
    root_hash_hex: String,
    timestamp_unix_ms: i64,
    raft_term: u64,
    expected_payload_hex: String,
    seed_hex: String,
    expected_signature_hex: String,
}

#[derive(Deserialize)]
struct CanonicalCommitAckCase {
    round_id: u64,
    peer_id: String,
    shard_id: String,
    fencing_token: u64,
    tokens_processed: u32,
    expected_payload_hex: String,
    seed_hex: String,
    expected_signature_hex: String,
}

#[derive(Deserialize)]
struct GoldenVectors {
    raw_vectors: Vec<RawVector>,
    domain_vectors: Vec<DomainVector>,
    canonical_sth_case: CanonicalSthCase,
    canonical_commit_ack_case: CanonicalCommitAckCase,
}

fn load_golden() -> GoldenVectors {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("../../../testdata/crypto_golden_vectors.json");
    let data = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    serde_json::from_str(&data).expect("valid golden vector JSON")
}

#[test]
fn test_golden_raw_vectors() {
    let doc = load_golden();
    for v in &doc.raw_vectors {
        let seed = hex::decode(&v.seed_hex).unwrap();
        let msg = hex::decode(&v.message_hex).unwrap();
        let expected_pub = hex::decode(&v.public_key_hex).unwrap();
        let expected_sig = hex::decode(&v.signature_hex).unwrap();

        let kp = KeyPair::from_seed(&seed).expect("valid seed");
        assert_eq!(kp.public_key().as_slice(), expected_pub.as_slice(), "{}", v.name);
        assert_eq!(kp.peer_id(), v.peer_id, "{}", v.name);

        let sig = kp.sign_raw(&msg);
        assert_eq!(sig.as_slice(), expected_sig.as_slice(), "{}", v.name);
        assert!(verify_raw(&expected_pub, &msg, &expected_sig), "{}", v.name);

        let mut bad_sig = expected_sig.clone();
        bad_sig[0] ^= 0x01;
        assert!(!verify_raw(&expected_pub, &msg, &bad_sig), "tampered sig {}", v.name);
    }
}

#[test]
fn test_golden_domain_vectors() {
    let doc = load_golden();
    for v in &doc.domain_vectors {
        let seed = hex::decode(&v.seed_hex).unwrap();
        let payload = hex::decode(&v.payload_hex).unwrap();
        let expected_pub = hex::decode(&v.public_key_hex).unwrap();
        let expected_input = hex::decode(&v.signing_input_hex).unwrap();
        let expected_sig = hex::decode(&v.signature_hex).unwrap();

        let input = build_domain_signing_input(&v.domain, &payload);
        assert_eq!(input, expected_input, "input {}", v.name);

        let kp = KeyPair::from_seed(&seed).expect("valid seed");
        assert_eq!(kp.peer_id(), v.peer_id, "peer_id {}", v.name);

        let sig = kp.sign_domain(&v.domain, &payload);
        assert_eq!(sig.as_slice(), expected_sig.as_slice(), "sig {}", v.name);
        assert!(verify_domain(&expected_pub, &v.domain, &payload, &expected_sig), "verify {}", v.name);

        // Domain separation negative test
        let wrong_domain = format!("{}.tampered", v.domain);
        assert!(!verify_domain(&expected_pub, &wrong_domain, &payload, &expected_sig));

        // Payload tampering negative test
        let mut bad_payload = payload.clone();
        if let Some(last) = bad_payload.last_mut() {
            *last ^= 0x80;
        } else {
            bad_payload.push(0x01);
        }
        assert!(!verify_domain(&expected_pub, &v.domain, &bad_payload, &expected_sig));
    }
}

#[test]
fn test_canonical_protocol_payloads_and_proto_stubs() {
    let doc = load_golden();

    // SignedTreeHead canonical payload + prost round-trip
    let sc = &doc.canonical_sth_case;
    let root = hex::decode(&sc.root_hash_hex).unwrap();
    let sth_payload = canonical_sth_payload(
        &sc.cluster_id,
        sc.tree_size,
        &root,
        sc.timestamp_unix_ms,
        sc.raft_term,
    )
    .expect("valid STH payload");
    assert_eq!(hex::encode(&sth_payload), sc.expected_payload_hex);

    let sth_kp = KeyPair::from_seed(&hex::decode(&sc.seed_hex).unwrap()).unwrap();
    let sth_sig = sth_kp.sign_domain(DOMAIN_STH, &sth_payload);
    assert_eq!(hex::encode(sth_sig), sc.expected_signature_hex);

    let sth_proto = SignedTreeHead {
        tree_size: sc.tree_size,
        root_hash: root,
        timestamp_unix_ms: sc.timestamp_unix_ms,
        raft_term: sc.raft_term,
        coordinator_pub_key: sth_kp.public_key().to_vec(),
        coordinator_sig: sth_sig.to_vec(),
        cluster_id: sc.cluster_id.clone(),
    };
    let wire = sth_proto.encode_to_vec();
    let decoded_sth = SignedTreeHead::decode(wire.as_slice()).expect("decode STH");
    let rebuilt_payload = canonical_sth_payload(
        &decoded_sth.cluster_id,
        decoded_sth.tree_size,
        &decoded_sth.root_hash,
        decoded_sth.timestamp_unix_ms,
        decoded_sth.raft_term,
    )
    .unwrap();
    assert!(verify_domain(
        &decoded_sth.coordinator_pub_key,
        DOMAIN_STH,
        &rebuilt_payload,
        &decoded_sth.coordinator_sig,
    ));

    // CommitAck canonical payload + control/dataplane prost stubs
    let cc = &doc.canonical_commit_ack_case;
    let ack_payload = canonical_commit_ack_payload(
        cc.round_id,
        &cc.peer_id,
        &cc.shard_id,
        cc.fencing_token,
        cc.tokens_processed,
    );
    assert_eq!(hex::encode(&ack_payload), cc.expected_payload_hex);

    let commit_kp = KeyPair::from_seed(&hex::decode(&cc.seed_hex).unwrap()).unwrap();
    let ack_sig = commit_kp.sign_domain(DOMAIN_COMMIT_ACK, &ack_payload);
    assert_eq!(hex::encode(ack_sig), cc.expected_signature_hex);

    let ack_proto = CommitAck {
        status: CommitStatus::Accepted as i32,
        round_id: cc.round_id,
        peer_id: cc.peer_id.clone(),
        shard_id: cc.shard_id.clone(),
        fencing_token: cc.fencing_token,
        tokens_processed: cc.tokens_processed,
        current_highest_token: cc.fencing_token,
        log_leaf_index: 1,
        coordinator_sig: ack_sig.to_vec(),
        latest_sth: Some(decoded_sth.clone()),
    };

    let env_proto = SparseLoCoEnvelope {
        round_id: cc.round_id,
        expert_group_id: 1,
        sender_peer_id: cc.peer_id.clone(),
        sender_pub_key: sth_kp.public_key().to_vec(),
        total_tokens_processed: u64::from(cc.tokens_processed),
        inner_steps: 50,
        compressed_deltas: vec![],
        acked_manifest: vec![AckedShardManifestEntry {
            shard_id: ack_proto.shard_id,
            fencing_token: ack_proto.fencing_token,
            tokens_processed: ack_proto.tokens_processed,
            coordinator_sig: ack_proto.coordinator_sig,
        }],
        sparse_step_hashes: vec![],
        latest_sth: Some(decoded_sth),
        base_checkpoint_blake3: "blake3:0000".to_string(),
        created_unix_ms: sc.timestamp_unix_ms,
        sender_sig: vec![],
    };
    let env_wire = env_proto.encode_to_vec();
    assert!(!env_wire.is_empty());
}
