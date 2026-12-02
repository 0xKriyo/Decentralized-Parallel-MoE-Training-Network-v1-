//! Deterministic RFC 8032 Ed25519 identity, domain-separated signing/verification,
//! and canonical protocol payload encoders shared identically with Go and Python.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use thiserror::Error;

pub const SEED_SIZE: usize = 32;
pub const PUBLIC_KEY_SIZE: usize = 32;
pub const SIGNATURE_SIZE: usize = 64;
pub const ROOT_HASH_SIZE: usize = 32;

const DOMAIN_PREFIX: &[u8] = b"dmoe-v1:";

// Protocol signing domains shared identically across Go, Rust, and Python.
pub const DOMAIN_STH: &str = "dmoe.transparency.v1.SignedTreeHead";
pub const DOMAIN_EQUIVOCATION: &str = "dmoe.transparency.v1.EquivocationProof";
pub const DOMAIN_TELEMETRY: &str = "dmoe.control.v1.TelemetryReport";
pub const DOMAIN_HEARTBEAT: &str = "dmoe.control.v1.SendHeartbeatRequest";
pub const DOMAIN_VRF_COMMITMENT: &str = "dmoe.control.v1.VRFCommitment";
pub const DOMAIN_LEASE_REQUEST: &str = "dmoe.control.v1.LeaseRequest";
pub const DOMAIN_LEASE_GRANT: &str = "dmoe.control.v1.LeaseGrant";
pub const DOMAIN_COMMIT_REQUEST: &str = "dmoe.control.v1.CommitRequest";
pub const DOMAIN_COMMIT_ACK: &str = "dmoe.control.v1.CommitAck";
pub const DOMAIN_FAULT_REPORT: &str = "dmoe.control.v1.FaultReport";
pub const DOMAIN_SPARSELOCO_ENVELOPE: &str = "dmoe.dataplane.v1.SparseLoCoEnvelope";
pub const DOMAIN_TOPLOC_PROOF: &str = "dmoe.dataplane.v1.TOPLOCProof";
pub const DOMAIN_AUDIT_CHALLENGE: &str = "dmoe.dataplane.v1.ReplayAuditChallenge";
pub const DOMAIN_AUDIT_VERDICT: &str = "dmoe.dataplane.v1.ReplayAuditVerdict";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("ed25519 seed must be 32 bytes, got {0}")]
    InvalidSeedLength(usize),
    #[error("merkle root hash must be 32 bytes, got {0}")]
    InvalidRootHashLength(usize),
}

/// Ed25519 keypair derived from a 32-byte RFC 8032 seed.
#[derive(Clone)]
pub struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    /// Generates a fresh cryptographically random Ed25519 keypair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Deterministically derives an Ed25519 keypair from a 32-byte RFC 8032 seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; SEED_SIZE] = seed
            .try_into()
            .map_err(|_| CryptoError::InvalidSeedLength(seed.len()))?;
        Ok(Self {
            signing_key: SigningKey::from_bytes(&arr),
        })
    }

    /// Returns the 32-byte Ed25519 private seed.
    pub fn seed(&self) -> [u8; SEED_SIZE] {
        self.signing_key.to_bytes()
    }

    /// Returns the 32-byte Ed25519 public key.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the canonical lowercase hex peer identifier derived from the public key.
    pub fn peer_id(&self) -> String {
        peer_id_from_public_key(&self.public_key())
    }

    /// Signs raw message bytes using deterministic RFC 8032 Ed25519 without a domain prefix.
    pub fn sign_raw(&self, message: &[u8]) -> [u8; SIGNATURE_SIZE] {
        self.signing_key.sign(message).to_bytes()
    }

    /// Produces a deterministic domain-separated Ed25519 signature.
    pub fn sign_domain(&self, domain: &str, payload: &[u8]) -> [u8; SIGNATURE_SIZE] {
        let input = build_domain_signing_input(domain, payload);
        self.sign_raw(&input)
    }
}

/// Derives the canonical lowercase hex peer ID from a public key byte slice.
pub fn peer_id_from_public_key(pub_key: &[u8]) -> String {
    hex::encode(pub_key)
}

/// Verifies a raw RFC 8032 Ed25519 signature strictly.
pub fn verify_raw(pub_key: &[u8], message: &[u8], sig: &[u8]) -> bool {
    let Ok(pub_arr): Result<[u8; PUBLIC_KEY_SIZE], _> = pub_key.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; SIGNATURE_SIZE], _> = sig.try_into() else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pub_arr) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key.verify_strict(message, &signature).is_ok()
}

/// Constructs the injective domain-separated byte sequence:
/// `"dmoe-v1:" || uint32_be(len(domain)) || domain || uint64_be(len(payload)) || payload`.
pub fn build_domain_signing_input(domain: &str, payload: &[u8]) -> Vec<u8> {
    let dom = domain.as_bytes();
    let mut out = Vec::with_capacity(DOMAIN_PREFIX.len() + 4 + dom.len() + 8 + payload.len());
    out.extend_from_slice(DOMAIN_PREFIX);
    out.extend_from_slice(&(dom.len() as u32).to_be_bytes());
    out.extend_from_slice(dom);
    out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Verifies a domain-separated Ed25519 signature strictly.
pub fn verify_domain(pub_key: &[u8], domain: &str, payload: &[u8], sig: &[u8]) -> bool {
    let input = build_domain_signing_input(domain, payload);
    verify_raw(pub_key, &input, sig)
}

/// Encodes `SignedTreeHead` signing fields identically across Go, Rust, and Python.
pub fn canonical_sth_payload(
    cluster_id: &str,
    tree_size: u64,
    root_hash: &[u8],
    timestamp_unix_ms: i64,
    raft_term: u64,
) -> Result<Vec<u8>, CryptoError> {
    if root_hash.len() != ROOT_HASH_SIZE {
        return Err(CryptoError::InvalidRootHashLength(root_hash.len()));
    }
    let cid = cluster_id.as_bytes();
    let mut out = Vec::with_capacity(4 + cid.len() + 8 + ROOT_HASH_SIZE + 8 + 8);
    out.extend_from_slice(&(cid.len() as u32).to_be_bytes());
    out.extend_from_slice(cid);
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.extend_from_slice(root_hash);
    out.extend_from_slice(&timestamp_unix_ms.to_be_bytes());
    out.extend_from_slice(&raft_term.to_be_bytes());
    Ok(out)
}

/// Encodes `CommitAck` signing fields identically across Go, Rust, and Python.
pub fn canonical_commit_ack_payload(
    round_id: u64,
    peer_id: &str,
    shard_id: &str,
    fencing_token: u64,
    tokens_processed: u32,
) -> Vec<u8> {
    let peer = peer_id.as_bytes();
    let shard = shard_id.as_bytes();
    let mut out = Vec::with_capacity(8 + 4 + peer.len() + 4 + shard.len() + 8 + 4);
    out.extend_from_slice(&round_id.to_be_bytes());
    out.extend_from_slice(&(peer.len() as u32).to_be_bytes());
    out.extend_from_slice(peer);
    out.extend_from_slice(&(shard.len() as u32).to_be_bytes());
    out.extend_from_slice(shard);
    out.extend_from_slice(&fencing_token.to_be_bytes());
    out.extend_from_slice(&tokens_processed.to_be_bytes());
    out
}
