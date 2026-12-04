#!/usr/bin/env python3
"""Independent witness co-signatures and checkpoint gossip verification for DIO."""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from checkpoint import verify_checkpoint


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def witness_body(checkpoint: dict[str, Any], *, witness_id: str, observed_at: str) -> dict[str, Any]:
    return {
        "contract_version": "dio.witness-attestation.v1",
        "witness_id": witness_id,
        "observed_at": observed_at,
        "checkpoint_key_id": checkpoint["key_id"],
        "tree_size": checkpoint["tree_size"],
        "merkle_root": checkpoint["merkle_root"],
        "log_sha256": checkpoint["log_sha256"],
    }


def sign_witness(checkpoint: dict[str, Any], private_key: Ed25519PrivateKey, *, witness_id: str, observed_at: str) -> dict[str, Any]:
    body = witness_body(checkpoint, witness_id=witness_id, observed_at=observed_at)
    signature = private_key.sign(_canonical(body))
    return {**body, "algorithm": "Ed25519", "signature": base64.b64encode(signature).decode()}


def verify_witness(attestation: Any, checkpoint: dict[str, Any], public_key: Ed25519PublicKey) -> list[str]:
    required = {"contract_version", "witness_id", "observed_at", "checkpoint_key_id", "tree_size", "merkle_root", "log_sha256", "algorithm", "signature"}
    if not isinstance(attestation, dict) or set(attestation) != required:
        return ["witness fields must match canonical contract"]
    if attestation["contract_version"] != "dio.witness-attestation.v1" or attestation["algorithm"] != "Ed25519":
        return ["unsupported witness contract or algorithm"]
    body = {k: attestation[k] for k in required - {"algorithm", "signature"}}
    expected = witness_body(checkpoint, witness_id=attestation["witness_id"], observed_at=attestation["observed_at"])
    if body != expected:
        return ["witness does not match checkpoint"]
    try:
        public_key.verify(base64.b64decode(attestation["signature"], validate=True), _canonical(body))
    except Exception:
        return ["invalid witness signature"]
    return []


def verify_gossip(checkpoints: list[dict[str, Any]]) -> list[str]:
    seen: dict[tuple[str, int], tuple[str, str]] = {}
    errors: list[str] = []
    for checkpoint in checkpoints:
        key = (checkpoint.get("key_id", ""), checkpoint.get("tree_size", -1))
        view = (checkpoint.get("merkle_root", ""), checkpoint.get("log_sha256", ""))
        if key in seen and seen[key] != view:
            errors.append(f"split-view detected for key {key[0]} at tree size {key[1]}")
        else:
            seen[key] = view
    return errors


def verify_quorum(checkpoint: dict[str, Any], attestations: list[dict[str, Any]], witness_keys: dict[str, Ed25519PublicKey], threshold: int) -> list[str]:
    if threshold < 1:
        return ["threshold must be at least 1"]
    valid: set[str] = set()
    errors: list[str] = []
    for attestation in attestations:
        witness_id = attestation.get("witness_id") if isinstance(attestation, dict) else None
        if witness_id not in witness_keys:
            errors.append(f"unknown witness: {witness_id}")
            continue
        witness_errors = verify_witness(attestation, checkpoint, witness_keys[witness_id])
        if witness_errors:
            errors.extend(f"{witness_id}: {error}" for error in witness_errors)
        elif witness_id in valid:
            errors.append(f"duplicate witness: {witness_id}")
        else:
            valid.add(witness_id)
    if len(valid) < threshold:
        errors.append(f"witness quorum not met: {len(valid)}/{threshold}")
    return errors


def _load_private(path: str) -> Ed25519PrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def _load_public(path: str) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(Path(path).read_bytes())


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sign = sub.add_parser("sign"); sign.add_argument("checkpoint"); sign.add_argument("private_key"); sign.add_argument("output"); sign.add_argument("--witness-id", required=True); sign.add_argument("--observed-at", required=True)
    verify = sub.add_parser("verify"); verify.add_argument("checkpoint"); verify.add_argument("attestation"); verify.add_argument("public_key")
    gossip = sub.add_parser("gossip"); gossip.add_argument("checkpoints", nargs="+")
    args = parser.parse_args()
    if args.command == "sign":
        checkpoint = json.loads(Path(args.checkpoint).read_text()); result = sign_witness(checkpoint, _load_private(args.private_key), witness_id=args.witness_id, observed_at=args.observed_at)
        Path(args.output).write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"); return 0
    if args.command == "verify":
        checkpoint = json.loads(Path(args.checkpoint).read_text()); attestation = json.loads(Path(args.attestation).read_text())
        errors = verify_witness(attestation, checkpoint, _load_public(args.public_key)); print("\n".join(errors) if errors else "valid DIO witness attestation"); return 1 if errors else 0
    checkpoints = [json.loads(Path(path).read_text()) for path in args.checkpoints]
    errors = verify_gossip(checkpoints); print("\n".join(errors) if errors else "no checkpoint split-view detected"); return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
