use std::io::{self, Read};

use dmoe_common::crypto::{
    canonical_sth_payload, peer_id_from_public_key, verify_domain, KeyPair, DOMAIN_STH,
};
use dmoe_common::proto::dmoe::transparency::v1::SignedTreeHead;
use prost::Message;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Request {
    op: String,
    #[serde(default)]
    seed_hex: String,
    #[serde(default)]
    public_key_hex: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    payload_hex: String,
    #[serde(default)]
    signature_hex: String,
    #[serde(default)]
    sth_proto_hex: String,
    #[serde(default)]
    cluster_id: String,
    #[serde(default)]
    tree_size: u64,
    #[serde(default)]
    root_hash_hex: String,
    #[serde(default)]
    timestamp_unix_ms: i64,
    #[serde(default)]
    raft_term: u64,
}

#[derive(Serialize)]
struct Response {
    #[serde(skip_serializing_if = "String::is_empty")]
    public_key_hex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    peer_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    signature_hex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    sth_proto_hex: String,
    valid: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

fn fail(msg: impl Into<String>) -> ! {
    let resp = Response {
        public_key_hex: String::new(),
        peer_id: String::new(),
        signature_hex: String::new(),
        sth_proto_hex: String::new(),
        valid: false,
        error: msg.into(),
    };
    println!("{}", serde_json::to_string(&resp).unwrap());
    std::process::exit(1);
}

fn main() {
    let mut input = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut input) {
        fail(e.to_string());
    }
    let req: Request = match serde_json::from_str(&input) {
        Ok(r) => r,
        Err(e) => fail(e.to_string()),
    };

    match req.op.as_str() {
        "sign" => {
            let kp = if !req.seed_hex.is_empty() {
                let seed = hex::decode(&req.seed_hex).unwrap_or_else(|e| fail(e.to_string()));
                KeyPair::from_seed(&seed).unwrap_or_else(|e| fail(e.to_string()))
            } else {
                KeyPair::generate()
            };
            let payload = hex::decode(&req.payload_hex).unwrap_or_else(|e| fail(e.to_string()));
            let sig = kp.sign_domain(&req.domain, &payload);
            let resp = Response {
                public_key_hex: hex::encode(kp.public_key()),
                peer_id: kp.peer_id(),
                signature_hex: hex::encode(sig),
                sth_proto_hex: String::new(),
                valid: true,
                error: String::new(),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        "verify" => {
            let pub_key = hex::decode(&req.public_key_hex).unwrap_or_else(|e| fail(e.to_string()));
            let payload = hex::decode(&req.payload_hex).unwrap_or_else(|e| fail(e.to_string()));
            let sig = hex::decode(&req.signature_hex).unwrap_or_else(|e| fail(e.to_string()));
            let valid = verify_domain(&pub_key, &req.domain, &payload, &sig);
            let resp = Response {
                public_key_hex: String::new(),
                peer_id: peer_id_from_public_key(&pub_key),
                signature_hex: String::new(),
                sth_proto_hex: String::new(),
                valid,
                error: String::new(),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        "sign_sth_proto" => {
            let kp = KeyPair::generate();
            let root = hex::decode(&req.root_hash_hex).unwrap_or_else(|e| fail(e.to_string()));
            let payload = canonical_sth_payload(
                &req.cluster_id,
                req.tree_size,
                &root,
                req.timestamp_unix_ms,
                req.raft_term,
            )
            .unwrap_or_else(|e| fail(e.to_string()));
            let sig = kp.sign_domain(DOMAIN_STH, &payload);
            let sth = SignedTreeHead {
                cluster_id: req.cluster_id,
                tree_size: req.tree_size,
                root_hash: root,
                timestamp_unix_ms: req.timestamp_unix_ms,
                raft_term: req.raft_term,
                coordinator_pub_key: kp.public_key().to_vec(),
                coordinator_sig: sig.to_vec(),
            };
            let wire = sth.encode_to_vec();
            let resp = Response {
                public_key_hex: hex::encode(kp.public_key()),
                peer_id: kp.peer_id(),
                signature_hex: hex::encode(sig),
                sth_proto_hex: hex::encode(wire),
                valid: true,
                error: String::new(),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        "verify_sth_proto" => {
            let wire = hex::decode(&req.sth_proto_hex).unwrap_or_else(|e| fail(e.to_string()));
            let sth = SignedTreeHead::decode(wire.as_slice()).unwrap_or_else(|e| fail(e.to_string()));
            let payload = canonical_sth_payload(
                &sth.cluster_id,
                sth.tree_size,
                &sth.root_hash,
                sth.timestamp_unix_ms,
                sth.raft_term,
            )
            .unwrap_or_else(|e| fail(e.to_string()));
            let valid = verify_domain(
                &sth.coordinator_pub_key,
                DOMAIN_STH,
                &payload,
                &sth.coordinator_sig,
            );
            let resp = Response {
                public_key_hex: hex::encode(&sth.coordinator_pub_key),
                peer_id: peer_id_from_public_key(&sth.coordinator_pub_key),
                signature_hex: String::new(),
                sth_proto_hex: String::new(),
                valid,
                error: String::new(),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        other => fail(format!("unknown op: {other}")),
    }
}
