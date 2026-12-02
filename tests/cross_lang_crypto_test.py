"""Live cross-language Ed25519 + Protobuf interoperability test across Python, Go, and Rust.

Exercises all 6 directed signer -> verifier pairs:
  Python -> Go, Python -> Rust
  Go     -> Python, Go     -> Rust
  Rust   -> Go, Rust   -> Python
for both domain-separated Ed25519 signatures and wire-serialized SignedTreeHead Protobufs,
plus tampered-signature rejection across all three languages.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "worker" / "src"))

from crypto import (  # noqa: E402
    DOMAIN_SPARSELOCO_ENVELOPE,
    DOMAIN_STH,
    KeyPair,
    canonical_sth_payload,
    peer_id_from_public_key,
    verify_domain,
)
from proto import transparency_pb2  # noqa: E402


def _run_json_tool(cmd: list[str], req: dict, cwd: pathlib.Path) -> dict:
    proc = subprocess.run(
        cmd,
        input=json.dumps(req),
        text=True,
        capture_output=True,
        cwd=cwd,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command {cmd} failed (rc={proc.returncode}):\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return json.loads(proc.stdout)


def _build_native_tools() -> tuple[pathlib.Path, pathlib.Path]:
    go_bin = ROOT / "control-plane" / "bin" / "crypto-tool"
    go_bin.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["mise", "exec", "--", "go", "build", "-o", str(go_bin), "./cmd/crypto-tool"],
        cwd=ROOT / "control-plane",
        check=True,
    )

    subprocess.run(
        [
            "mise",
            "exec",
            "--",
            "cargo",
            "build",
            "--offline",
            "-p",
            "dmoe-common",
            "--bin",
            "crypto-tool",
        ],
        cwd=ROOT / "data-plane",
        check=True,
    )
    rust_bin = ROOT / "data-plane" / "target" / "debug" / "crypto-tool"
    return go_bin, rust_bin


def _python_sign(domain: str, payload: bytes) -> dict:
    kp = KeyPair.generate()
    sig = kp.sign_domain(domain, payload)
    return {
        "public_key_hex": kp.public_key().hex(),
        "peer_id": kp.peer_id(),
        "signature_hex": sig.hex(),
        "valid": True,
    }


def _python_verify(pub_hex: str, domain: str, payload: bytes, sig_hex: str) -> dict:
    pub = bytes.fromhex(pub_hex)
    sig = bytes.fromhex(sig_hex)
    return {
        "peer_id": peer_id_from_public_key(pub),
        "valid": verify_domain(pub, domain, payload, sig),
    }


def _python_sign_sth_proto(
    cluster_id: str, tree_size: int, root_hash: bytes, ts_ms: int, raft_term: int
) -> dict:
    kp = KeyPair.generate()
    payload = canonical_sth_payload(cluster_id, tree_size, root_hash, ts_ms, raft_term)
    sig = kp.sign_domain(DOMAIN_STH, payload)
    sth = transparency_pb2.SignedTreeHead(
        cluster_id=cluster_id,
        tree_size=tree_size,
        root_hash=root_hash,
        timestamp_unix_ms=ts_ms,
        raft_term=raft_term,
        coordinator_pub_key=kp.public_key(),
        coordinator_sig=sig,
    )
    return {
        "public_key_hex": kp.public_key().hex(),
        "peer_id": kp.peer_id(),
        "signature_hex": sig.hex(),
        "sth_proto_hex": sth.SerializeToString().hex(),
        "valid": True,
    }


def _python_verify_sth_proto(sth_proto_hex: str) -> dict:
    sth = transparency_pb2.SignedTreeHead()
    sth.ParseFromString(bytes.fromhex(sth_proto_hex))
    payload = canonical_sth_payload(
        sth.cluster_id,
        sth.tree_size,
        sth.root_hash,
        sth.timestamp_unix_ms,
        sth.raft_term,
    )
    return {
        "public_key_hex": sth.coordinator_pub_key.hex(),
        "peer_id": peer_id_from_public_key(sth.coordinator_pub_key),
        "valid": verify_domain(
            sth.coordinator_pub_key, DOMAIN_STH, payload, sth.coordinator_sig
        ),
    }


def main() -> None:
    go_bin, rust_bin = _build_native_tools()

    def sign(lang: str, domain: str, payload: bytes) -> dict:
        if lang == "python":
            return _python_sign(domain, payload)
        tool = go_bin if lang == "go" else rust_bin
        return _run_json_tool(
            [str(tool)],
            {"op": "sign", "domain": domain, "payload_hex": payload.hex()},
            ROOT,
        )

    def verify(lang: str, pub_hex: str, domain: str, payload: bytes, sig_hex: str) -> dict:
        if lang == "python":
            return _python_verify(pub_hex, domain, payload, sig_hex)
        tool = go_bin if lang == "go" else rust_bin
        return _run_json_tool(
            [str(tool)],
            {
                "op": "verify",
                "public_key_hex": pub_hex,
                "domain": domain,
                "payload_hex": payload.hex(),
                "signature_hex": sig_hex,
            },
            ROOT,
        )

    def sign_sth(lang: str, cluster_id: str, tree_size: int, root: bytes, ts: int, term: int) -> dict:
        if lang == "python":
            return _python_sign_sth_proto(cluster_id, tree_size, root, ts, term)
        tool = go_bin if lang == "go" else rust_bin
        return _run_json_tool(
            [str(tool)],
            {
                "op": "sign_sth_proto",
                "cluster_id": cluster_id,
                "tree_size": tree_size,
                "root_hash_hex": root.hex(),
                "timestamp_unix_ms": ts,
                "raft_term": term,
            },
            ROOT,
        )

    def verify_sth(lang: str, sth_proto_hex: str) -> dict:
        if lang == "python":
            return _python_verify_sth_proto(sth_proto_hex)
        tool = go_bin if lang == "go" else rust_bin
        return _run_json_tool(
            [str(tool)],
            {"op": "verify_sth_proto", "sth_proto_hex": sth_proto_hex},
            ROOT,
        )

    languages = ("python", "go", "rust")
    print("=== Cross-Language Ed25519 + Protobuf Interoperability Matrix ===")

    for signer in languages:
        payload = f"dmoe-ephemeral-envelope-from-{signer}-".encode() + os.urandom(32)
        signed = sign(signer, DOMAIN_SPARSELOCO_ENVELOPE, payload)
        assert signed["valid"], f"{signer} sign failed"

        # Flip 1 bit of signature for negative test
        sig_bytes = bytearray.fromhex(signed["signature_hex"])
        sig_bytes[17] ^= 0x40
        tampered_sig_hex = sig_bytes.hex()

        root_hash = os.urandom(32)
        sth_signed = sign_sth(
            signer,
            cluster_id=f"dmoe-interop-{signer}",
            tree_size=2048,
            root=root_hash,
            ts=1796242800000,
            term=11,
        )
        assert sth_signed["valid"], f"{signer} sign_sth_proto failed"

        for verifier in languages:
            res = verify(
                verifier,
                signed["public_key_hex"],
                DOMAIN_SPARSELOCO_ENVELOPE,
                payload,
                signed["signature_hex"],
            )
            assert res["valid"], f"{signer} -> {verifier} domain verify FAILED"
            assert res["peer_id"] == signed["peer_id"], "peer_id mismatch"

            bad_res = verify(
                verifier,
                signed["public_key_hex"],
                DOMAIN_SPARSELOCO_ENVELOPE,
                payload,
                tampered_sig_hex,
            )
            assert not bad_res["valid"], f"{signer} -> {verifier} accepted tampered signature!"

            wrong_dom = verify(
                verifier,
                signed["public_key_hex"],
                DOMAIN_STH,
                payload,
                signed["signature_hex"],
            )
            assert not wrong_dom["valid"], f"{signer} -> {verifier} accepted wrong domain!"

            sth_res = verify_sth(verifier, sth_signed["sth_proto_hex"])
            assert sth_res["valid"], f"{signer} -> {verifier} SignedTreeHead proto verify FAILED"
            assert sth_res["peer_id"] == sth_signed["peer_id"], "STH peer_id mismatch"

            print(
                f"  [PASS] {signer:6s} -> {verifier:6s} "
                f"(domain Ed25519 + tampered reject + wrong-domain reject + SignedTreeHead protobuf)"
            )

    print("All 9 cross-language pairs (including all 6 cross-runtime directions) PASSED.")


if __name__ == "__main__":
    main()
