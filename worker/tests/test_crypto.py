"""Golden Ed25519 and Protobuf unit tests for the Python worker."""

from __future__ import annotations

import json
import pathlib

from crypto import (
    DOMAIN_COMMIT_ACK,
    DOMAIN_STH,
    KeyPair,
    build_domain_signing_input,
    canonical_commit_ack_payload,
    canonical_sth_payload,
    verify_domain,
    verify_raw,
)
from proto import control_pb2, dataplane_pb2, transparency_pb2

GOLDEN_PATH = (
    pathlib.Path(__file__).resolve().parents[2]
    / "testdata"
    / "crypto_golden_vectors.json"
)


def _load_golden() -> dict:
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


def test_golden_raw_vectors() -> None:
    doc = _load_golden()
    for v in doc["raw_vectors"]:
        seed = bytes.fromhex(v["seed_hex"])
        msg = bytes.fromhex(v["message_hex"])
        expected_pub = bytes.fromhex(v["public_key_hex"])
        expected_sig = bytes.fromhex(v["signature_hex"])

        kp = KeyPair.from_seed(seed)
        assert kp.public_key() == expected_pub
        assert kp.peer_id() == v["peer_id"]

        sig = kp.sign_raw(msg)
        assert sig == expected_sig
        assert verify_raw(expected_pub, msg, expected_sig)

        bad_sig = bytes([expected_sig[0] ^ 0x01]) + expected_sig[1:]
        assert not verify_raw(expected_pub, msg, bad_sig)


def test_golden_domain_vectors() -> None:
    doc = _load_golden()
    for v in doc["domain_vectors"]:
        seed = bytes.fromhex(v["seed_hex"])
        payload = bytes.fromhex(v["payload_hex"])
        expected_pub = bytes.fromhex(v["public_key_hex"])
        expected_input = bytes.fromhex(v["signing_input_hex"])
        expected_sig = bytes.fromhex(v["signature_hex"])

        assert build_domain_signing_input(v["domain"], payload) == expected_input

        kp = KeyPair.from_seed(seed)
        assert kp.peer_id() == v["peer_id"]

        sig = kp.sign_domain(v["domain"], payload)
        assert sig == expected_sig
        assert verify_domain(expected_pub, v["domain"], payload, expected_sig)

        # Domain separation check
        assert not verify_domain(
            expected_pub, v["domain"] + ".tampered", payload, expected_sig
        )

        # Payload tampering check
        bad_payload = (
            payload[:-1] + bytes([payload[-1] ^ 0x80]) if payload else b"\x01"
        )
        assert not verify_domain(expected_pub, v["domain"], bad_payload, expected_sig)


def test_canonical_protocol_payloads_and_proto_stubs() -> None:
    doc = _load_golden()

    sc = doc["canonical_sth_case"]
    root = bytes.fromhex(sc["root_hash_hex"])
    sth_payload = canonical_sth_payload(
        cluster_id=sc["cluster_id"],
        tree_size=sc["tree_size"],
        root_hash=root,
        timestamp_unix_ms=sc["timestamp_unix_ms"],
        raft_term=sc["raft_term"],
    )
    assert sth_payload.hex() == sc["expected_payload_hex"]

    sth_kp = KeyPair.from_seed(bytes.fromhex(sc["seed_hex"]))
    sth_sig = sth_kp.sign_domain(DOMAIN_STH, sth_payload)
    assert sth_sig.hex() == sc["expected_signature_hex"]

    sth_proto = transparency_pb2.SignedTreeHead(
        tree_size=sc["tree_size"],
        root_hash=root,
        timestamp_unix_ms=sc["timestamp_unix_ms"],
        raft_term=sc["raft_term"],
        coordinator_pub_key=sth_kp.public_key(),
        coordinator_sig=sth_sig,
        cluster_id=sc["cluster_id"],
    )
    wire = sth_proto.SerializeToString()
    decoded_sth = transparency_pb2.SignedTreeHead()
    decoded_sth.ParseFromString(wire)

    rebuilt = canonical_sth_payload(
        cluster_id=decoded_sth.cluster_id,
        tree_size=decoded_sth.tree_size,
        root_hash=decoded_sth.root_hash,
        timestamp_unix_ms=decoded_sth.timestamp_unix_ms,
        raft_term=decoded_sth.raft_term,
    )
    assert verify_domain(
        decoded_sth.coordinator_pub_key,
        DOMAIN_STH,
        rebuilt,
        decoded_sth.coordinator_sig,
    )

    cc = doc["canonical_commit_ack_case"]
    ack_payload = canonical_commit_ack_payload(
        round_id=cc["round_id"],
        peer_id=cc["peer_id"],
        shard_id=cc["shard_id"],
        fencing_token=cc["fencing_token"],
        tokens_processed=cc["tokens_processed"],
    )
    assert ack_payload.hex() == cc["expected_payload_hex"]

    commit_kp = KeyPair.from_seed(bytes.fromhex(cc["seed_hex"]))
    ack_sig = commit_kp.sign_domain(DOMAIN_COMMIT_ACK, ack_payload)
    assert ack_sig.hex() == cc["expected_signature_hex"]

    ack_proto = control_pb2.CommitAck(
        status=control_pb2.COMMIT_STATUS_ACCEPTED,
        round_id=cc["round_id"],
        peer_id=cc["peer_id"],
        shard_id=cc["shard_id"],
        fencing_token=cc["fencing_token"],
        tokens_processed=cc["tokens_processed"],
        coordinator_sig=ack_sig,
        latest_sth=decoded_sth,
    )
    env_proto = dataplane_pb2.SparseLoCoEnvelope(
        round_id=cc["round_id"],
        expert_group_id=1,
        sender_peer_id=cc["peer_id"],
        sender_pub_key=sth_kp.public_key(),
        total_tokens_processed=cc["tokens_processed"],
        acked_manifest=[
            dataplane_pb2.AckedShardManifestEntry(
                shard_id=ack_proto.shard_id,
                fencing_token=ack_proto.fencing_token,
                tokens_processed=ack_proto.tokens_processed,
                coordinator_sig=ack_proto.coordinator_sig,
            )
        ],
        latest_sth=ack_proto.latest_sth,
    )
    assert len(env_proto.SerializeToString()) > 0
