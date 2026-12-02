"""Deterministic RFC 8032 Ed25519 identity, domain-separated signing/verification,
and canonical protocol payload encoders shared identically with Go and Rust.
"""

from __future__ import annotations

import os
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

SEED_SIZE = 32
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64
ROOT_HASH_SIZE = 32

_DOMAIN_PREFIX = b"dmoe-v1:"

# Protocol signing domains shared identically across Go, Rust, and Python.
DOMAIN_STH = "dmoe.transparency.v1.SignedTreeHead"
DOMAIN_EQUIVOCATION = "dmoe.transparency.v1.EquivocationProof"
DOMAIN_TELEMETRY = "dmoe.control.v1.TelemetryReport"
DOMAIN_HEARTBEAT = "dmoe.control.v1.SendHeartbeatRequest"
DOMAIN_VRF_COMMITMENT = "dmoe.control.v1.VRFCommitment"
DOMAIN_LEASE_REQUEST = "dmoe.control.v1.LeaseRequest"
DOMAIN_LEASE_GRANT = "dmoe.control.v1.LeaseGrant"
DOMAIN_COMMIT_REQUEST = "dmoe.control.v1.CommitRequest"
DOMAIN_COMMIT_ACK = "dmoe.control.v1.CommitAck"
DOMAIN_FAULT_REPORT = "dmoe.control.v1.FaultReport"
DOMAIN_SPARSELOCO_ENVELOPE = "dmoe.dataplane.v1.SparseLoCoEnvelope"
DOMAIN_TOPLOC_PROOF = "dmoe.dataplane.v1.TOPLOCProof"
DOMAIN_AUDIT_CHALLENGE = "dmoe.dataplane.v1.ReplayAuditChallenge"
DOMAIN_AUDIT_VERDICT = "dmoe.dataplane.v1.ReplayAuditVerdict"


class KeyPair:
    """Ed25519 keypair derived from a 32-byte RFC 8032 seed."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key
        self._public_key = private_key.public_key()

    @classmethod
    def generate(cls) -> KeyPair:
        """Generate a fresh cryptographically random Ed25519 keypair."""
        return cls.from_seed(os.urandom(SEED_SIZE))

    @classmethod
    def from_seed(cls, seed: bytes) -> KeyPair:
        """Deterministically derive an Ed25519 keypair from a 32-byte RFC 8032 seed."""
        if len(seed) != SEED_SIZE:
            raise ValueError(f"ed25519 seed must be {SEED_SIZE} bytes, got {len(seed)}")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    def seed(self) -> bytes:
        """Return the 32-byte Ed25519 private seed."""
        return self._private_key.private_bytes(
            encoding=Encoding.Raw,
            format=PrivateFormat.Raw,
            encryption_algorithm=NoEncryption(),
        )

    def public_key(self) -> bytes:
        """Return the 32-byte Ed25519 public key."""
        return self._public_key.public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )

    def peer_id(self) -> str:
        """Return the canonical lowercase hex peer ID derived from the public key."""
        return peer_id_from_public_key(self.public_key())

    def sign_raw(self, message: bytes) -> bytes:
        """Sign raw message bytes using deterministic RFC 8032 Ed25519."""
        return self._private_key.sign(message)

    def sign_domain(self, domain: str, payload: bytes) -> bytes:
        """Produce a deterministic domain-separated Ed25519 signature."""
        return self.sign_raw(build_domain_signing_input(domain, payload))


def peer_id_from_public_key(pub_key: bytes) -> str:
    """Derive the canonical lowercase hex peer ID from a public key."""
    return pub_key.hex()


def verify_raw(pub_key: bytes, message: bytes, sig: bytes) -> bool:
    """Verify a raw RFC 8032 Ed25519 signature."""
    if len(pub_key) != PUBLIC_KEY_SIZE or len(sig) != SIGNATURE_SIZE:
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(pub_key)
        key.verify(sig, message)
        return True
    except (ValueError, InvalidSignature):
        return False


def build_domain_signing_input(domain: str, payload: bytes) -> bytes:
    """Construct the injective domain-separated byte sequence:
    b'dmoe-v1:' || uint32_be(len(domain)) || domain || uint64_be(len(payload)) || payload.
    """
    dom = domain.encode("utf-8")
    return b"".join(
        (
            _DOMAIN_PREFIX,
            struct.pack(">I", len(dom)),
            dom,
            struct.pack(">Q", len(payload)),
            payload,
        )
    )


def verify_domain(pub_key: bytes, domain: str, payload: bytes, sig: bytes) -> bool:
    """Verify a domain-separated Ed25519 signature."""
    return verify_raw(pub_key, build_domain_signing_input(domain, payload), sig)


def canonical_sth_payload(
    cluster_id: str,
    tree_size: int,
    root_hash: bytes,
    timestamp_unix_ms: int,
    raft_term: int,
) -> bytes:
    """Encode SignedTreeHead signing fields identically across Go, Rust, and Python."""
    if len(root_hash) != ROOT_HASH_SIZE:
        raise ValueError(
            f"merkle root hash must be {ROOT_HASH_SIZE} bytes, got {len(root_hash)}"
        )
    cid = cluster_id.encode("utf-8")
    return b"".join(
        (
            struct.pack(">I", len(cid)),
            cid,
            struct.pack(">Q", tree_size),
            root_hash,
            struct.pack(">q", timestamp_unix_ms),
            struct.pack(">Q", raft_term),
        )
    )


def canonical_commit_ack_payload(
    round_id: int,
    peer_id: str,
    shard_id: str,
    fencing_token: int,
    tokens_processed: int,
) -> bytes:
    """Encode CommitAck signing fields identically across Go, Rust, and Python."""
    p_bytes = peer_id.encode("utf-8")
    s_bytes = shard_id.encode("utf-8")
    return b"".join(
        (
            struct.pack(">Q", round_id),
            struct.pack(">I", len(p_bytes)),
            p_bytes,
            struct.pack(">I", len(s_bytes)),
            s_bytes,
            struct.pack(">Q", fencing_token),
            struct.pack(">I", tokens_processed),
        )
    )
