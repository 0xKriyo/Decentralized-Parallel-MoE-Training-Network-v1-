//! RFC 6962 / RFC 9162 Merkle Transparency Log consistency and SignedTreeHead
//! verification in Rust, matching `control-plane/internal/merklelog` byte-for-byte.

use dmoe_common::crypto::{
    canonical_sth_payload, verify_domain, KeyPair, DOMAIN_EQUIVOCATION, DOMAIN_STH,
};
use dmoe_common::proto::dmoe::transparency::v1::{
    ConsistencyProof, EquivocationProof, SignedTreeHead,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

const LEAF_HASH_PREFIX: u8 = 0x00;
const NODE_HASH_PREFIX: u8 = 0x01;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MerkleError {
    #[error("invalid signed tree head: {0}")]
    InvalidSth(String),
    #[error("invalid tree sizes: first={0} second={1}")]
    InvalidTreeSizes(u64, u64),
    #[error("merkle consistency proof verification failed: {0}")]
    ProofMismatch(String),
    #[error("invalid equivocation proof: {0}")]
    InvalidEquivocation(String),
}

/// Returns RFC 6962 empty tree root: `SHA-256("")`.
pub fn empty_root_hash() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([]);
    h.finalize().into()
}

/// Computes RFC 6962 leaf hash: `SHA-256(0x00 || data)`.
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([LEAF_HASH_PREFIX]);
    h.update(data);
    h.finalize().into()
}

/// Computes RFC 6962 interior node hash: `SHA-256(0x01 || left || right)`.
pub fn hash_children(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([NODE_HASH_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn to_hash32(bytes: &[u8]) -> Result<[u8; 32], MerkleError> {
    bytes.try_into().map_err(|_| {
        MerkleError::ProofMismatch(format!("hash must be 32 bytes, got {}", bytes.len()))
    })
}

/// Verifies the Ed25519 signature and structure of a `SignedTreeHead`.
/// Fails closed if `expected_coord_pubkey` is `None` so unpinned nodes cannot be halted by fake keys.
pub fn verify_sth(
    sth: &SignedTreeHead,
    expected_coord_pubkey: Option<&[u8]>,
) -> Result<(), MerkleError> {
    let expected = expected_coord_pubkey.ok_or_else(|| {
        MerkleError::InvalidSth("trusted coordinator public key is required".to_string())
    })?;
    if expected.len() != 32 {
        return Err(MerkleError::InvalidSth(format!(
            "trusted coordinator public key length {}",
            expected.len()
        )));
    }
    if sth.root_hash.len() != 32 {
        return Err(MerkleError::InvalidSth(format!(
            "root_hash length {}",
            sth.root_hash.len()
        )));
    }
    if sth.tree_size == 0 && sth.root_hash.as_slice() != empty_root_hash().as_slice() {
        return Err(MerkleError::InvalidSth(
            "empty tree (size=0) must have SHA-256(\"\") root hash".to_string(),
        ));
    }
    if sth.coordinator_pub_key.as_slice() != expected {
        return Err(MerkleError::InvalidSth(
            "coordinator_pub_key mismatch".to_string(),
        ));
    }
    let payload = canonical_sth_payload(
        &sth.cluster_id,
        sth.tree_size,
        &sth.root_hash,
        sth.timestamp_unix_ms,
        sth.raft_term,
    )
    .map_err(|e| MerkleError::InvalidSth(e.to_string()))?;

    if !verify_domain(
        &sth.coordinator_pub_key,
        DOMAIN_STH,
        &payload,
        &sth.coordinator_sig,
    ) {
        return Err(MerkleError::InvalidSth(
            "invalid Ed25519 signature".to_string(),
        ));
    }
    Ok(())
}

/// Verifies an RFC 6962 / RFC 9162 consistency proof between `first_size` and `second_size`.
pub fn verify_consistency_proof(
    first_size: u64,
    second_size: u64,
    first_root: &[u8],
    second_root: &[u8],
    proof: &[Vec<u8>],
) -> Result<(), MerkleError> {
    if first_size > second_size {
        return Err(MerkleError::InvalidTreeSizes(first_size, second_size));
    }
    let first_h = to_hash32(first_root)?;
    let second_h = to_hash32(second_root)?;

    if first_size == 0 {
        if first_h != empty_root_hash() {
            return Err(MerkleError::ProofMismatch(
                "empty tree root mismatch".to_string(),
            ));
        }
        if !proof.is_empty() {
            return Err(MerkleError::ProofMismatch(
                "expected empty proof for first_size=0".to_string(),
            ));
        }
        return Ok(());
    }

    if first_size == second_size {
        if !proof.is_empty() {
            return Err(MerkleError::ProofMismatch(
                "expected empty proof for equal sizes".to_string(),
            ));
        }
        if first_h != second_h {
            return Err(MerkleError::ProofMismatch(
                "equal size roots differ".to_string(),
            ));
        }
        return Ok(());
    }

    if proof.is_empty() {
        return Err(MerkleError::ProofMismatch(format!(
            "empty proof for {first_size} -> {second_size}"
        )));
    }

    let mut fn_idx = first_size - 1;
    let mut sn_idx = second_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    let (mut fr, mut sr, start_idx) = if first_size.is_power_of_two() {
        (first_h, first_h, 0usize)
    } else {
        let p0 = to_hash32(&proof[0])?;
        (p0, p0, 1usize)
    };

    for raw_c in &proof[start_idx..] {
        if sn_idx == 0 {
            return Err(MerkleError::ProofMismatch(
                "excess consistency proof nodes".to_string(),
            ));
        }
        let c = to_hash32(raw_c)?;
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = hash_children(&c, &fr);
            sr = hash_children(&c, &sr);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = hash_children(&sr, &c);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    if sn_idx != 0 {
        return Err(MerkleError::ProofMismatch(
            "incomplete consistency proof".to_string(),
        ));
    }
    if fr != first_h {
        return Err(MerkleError::ProofMismatch(
            "reconstructed first root does not match".to_string(),
        ));
    }
    if sr != second_h {
        return Err(MerkleError::ProofMismatch(
            "reconstructed second root does not match".to_string(),
        ));
    }
    Ok(())
}

/// Verifies both STHs and the RFC 6962 consistency proof inside a `ConsistencyProof` protobuf.
pub fn verify_consistency_proof_proto(
    proof: &ConsistencyProof,
    expected_coord_pubkey: Option<&[u8]>,
) -> Result<(), MerkleError> {
    let first = proof
        .first_sth
        .as_ref()
        .ok_or_else(|| MerkleError::ProofMismatch("missing first_sth".to_string()))?;
    let second = proof
        .second_sth
        .as_ref()
        .ok_or_else(|| MerkleError::ProofMismatch("missing second_sth".to_string()))?;

    verify_sth(first, expected_coord_pubkey)?;
    verify_sth(second, Some(first.coordinator_pub_key.as_slice()))?;

    if proof.first_tree_size != first.tree_size || proof.second_tree_size != second.tree_size {
        return Err(MerkleError::ProofMismatch(
            "tree size mismatch between proof and STHs".to_string(),
        ));
    }
    verify_consistency_proof(
        proof.first_tree_size,
        proof.second_tree_size,
        &first.root_hash,
        &second.root_hash,
        &proof.proof_hashes,
    )
}

/// Canonical signing payload for `EquivocationProof`.
pub fn canonical_equivocation_payload(
    first: &SignedTreeHead,
    second: &SignedTreeHead,
    detected_unix_ms: i64,
    reason: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&first.tree_size.to_be_bytes());
    out.extend_from_slice(&first.root_hash);
    out.extend_from_slice(&first.coordinator_sig);
    out.extend_from_slice(&second.tree_size.to_be_bytes());
    out.extend_from_slice(&second.root_hash);
    out.extend_from_slice(&second.coordinator_sig);
    out.extend_from_slice(&detected_unix_ms.to_be_bytes());
    out.extend_from_slice(&(reason.len() as u32).to_be_bytes());
    out.extend_from_slice(reason.as_bytes());
    out
}

/// Constructs and Ed25519-signs an `EquivocationProof` naming two conflicting coordinator STHs.
pub fn build_equivocation_proof(
    reporter: &KeyPair,
    first_sth: SignedTreeHead,
    second_sth: SignedTreeHead,
    reason: impl Into<String>,
    failed_consistency_proof: Option<ConsistencyProof>,
    detected_unix_ms: i64,
) -> EquivocationProof {
    let reason_str = reason.into();
    let payload = canonical_equivocation_payload(&first_sth, &second_sth, detected_unix_ms, &reason_str);
    let sig = reporter.sign_domain(DOMAIN_EQUIVOCATION, &payload);
    EquivocationProof {
        first_sth: Some(first_sth),
        second_sth: Some(second_sth),
        reporter_pub_key: reporter.public_key().to_vec(),
        detected_unix_ms,
        reason: reason_str,
        failed_consistency_proof,
        reporter_sig: sig.to_vec(),
    }
}

/// Verifies the reporter Ed25519 signature and both coordinator STH signatures on an `EquivocationProof`.
pub fn verify_equivocation_signatures<'a>(
    proof: &'a EquivocationProof,
    expected_coord_pubkey: Option<&[u8]>,
) -> Result<(&'a SignedTreeHead, &'a SignedTreeHead), MerkleError> {
    let first = proof
        .first_sth
        .as_ref()
        .ok_or_else(|| MerkleError::InvalidEquivocation("missing first_sth".to_string()))?;
    let second = proof
        .second_sth
        .as_ref()
        .ok_or_else(|| MerkleError::InvalidEquivocation("missing second_sth".to_string()))?;

    let payload =
        canonical_equivocation_payload(first, second, proof.detected_unix_ms, &proof.reason);
    if !verify_domain(
        &proof.reporter_pub_key,
        DOMAIN_EQUIVOCATION,
        &payload,
        &proof.reporter_sig,
    ) {
        return Err(MerkleError::InvalidEquivocation(
            "invalid reporter Ed25519 signature".to_string(),
        ));
    }

    verify_sth(first, expected_coord_pubkey)?;
    verify_sth(second, expected_coord_pubkey)?;
    Ok((first, second))
}

/// Independently verifies a self-contained third-party `EquivocationProof`:
/// 1. Reporter's Ed25519 signature is valid.
/// 2. Both STHs carry valid Ed25519 signatures from the pinned trusted coordinator public key.
/// 3. The two STHs mathematically contradict each other WITHOUT relying on an unsigned
///    third-party consistency proof (i.e. same `tree_size` with differing `root_hash`).
///
/// Ordered-size alerts (`first.tree_size != second.tree_size`) MUST NOT be accepted from
/// untrusted peers based on an unsigned `failed_consistency_proof`, because any attacker could
/// attach corrupt proof hashes to two honest STHs to trigger a global halt. Receivers must
/// instead fetch and verify consistency independently via their own `ConsistencyFetcher`.
pub fn verify_equivocation_proof(
    proof: &EquivocationProof,
    expected_coord_pubkey: Option<&[u8]>,
) -> Result<(), MerkleError> {
    let (first, second) = verify_equivocation_signatures(proof, expected_coord_pubkey)?;

    if first.tree_size == second.tree_size {
        if first.root_hash == second.root_hash {
            return Err(MerkleError::InvalidEquivocation(
                "same-size STHs have identical root hashes".to_string(),
            ));
        }
        return Ok(());
    }

    Err(MerkleError::InvalidEquivocation(
        "ordered-size equivocation cannot be verified from an unsigned third-party consistency proof; independent consistency fetch required".to_string(),
    ))
}
