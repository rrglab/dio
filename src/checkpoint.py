#!/usr/bin/env python3
"""Signed DIO transparency-log checkpoints and append-only consistency proofs."""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from transparency import build_log, verify_log


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def checkpoint_body(log: dict[str, Any], *, key_id: str, issued_at: str) -> dict[str, Any]:
    errors = verify_log(log)
    if errors:
        raise ValueError("; ".join(errors))
    return {
        "contract_version": "dio.log-checkpoint.v1",
        "key_id": key_id,
        "issued_at": issued_at,
        "tree_size": log["size"],
        "merkle_root": log["merkle_root"],
        "log_sha256": log["log_sha256"],
    }


def sign_checkpoint(log: dict[str, Any], private_key: Ed25519PrivateKey, *, key_id: str, issued_at: str) -> dict[str, Any]:
    body = checkpoint_body(log, key_id=key_id, issued_at=issued_at)
    signature = private_key.sign(_canonical(body))
    return {**body, "algorithm": "Ed25519", "signature": base64.b64encode(signature).decode()}


def verify_checkpoint(checkpoint: Any, public_key: Ed25519PublicKey, log: dict[str, Any] | None = None) -> list[str]:
    required = {"contract_version", "key_id", "issued_at", "tree_size", "merkle_root", "log_sha256", "algorithm", "signature"}
    if not isinstance(checkpoint, dict) or set(checkpoint) != required:
        return ["checkpoint fields must match canonical contract"]
    if checkpoint["contract_version"] != "dio.log-checkpoint.v1" or checkpoint["algorithm"] != "Ed25519":
        return ["unsupported checkpoint contract or algorithm"]
    body = {k: checkpoint[k] for k in required - {"algorithm", "signature"}}
    try:
        public_key.verify(base64.b64decode(checkpoint["signature"], validate=True), _canonical(body))
    except Exception:
        return ["invalid checkpoint signature"]
    if log is not None:
        errors = verify_log(log)
        if errors:
            return errors
        expected = checkpoint_body(log, key_id=checkpoint["key_id"], issued_at=checkpoint["issued_at"])
        if body != expected:
            return ["checkpoint does not match transparency log"]
    return []


def consistency_proof(old_log: dict[str, Any], new_log: dict[str, Any]) -> dict[str, Any]:
    if verify_log(old_log) or verify_log(new_log):
        raise ValueError("invalid transparency log")
    if old_log["size"] > new_log["size"]:
        raise ValueError("old log cannot be larger than new log")
    old_entries = old_log["entries"]
    if new_log["entries"][: old_log["size"]] != old_entries:
        raise ValueError("new log is not an append-only extension")
    suffix = [{k: v for k, v in item.items() if k != "index"} for item in new_log["entries"][old_log["size"] :]]
    return {
        "contract_version": "dio.log-consistency.v1",
        "old_size": old_log["size"],
        "old_root": old_log["merkle_root"],
        "new_size": new_log["size"],
        "new_root": new_log["merkle_root"],
        "appended_entries": suffix,
    }


def verify_consistency(old_log: dict[str, Any], proof: Any) -> list[str]:
    required = {"contract_version", "old_size", "old_root", "new_size", "new_root", "appended_entries"}
    if not isinstance(proof, dict) or set(proof) != required:
        return ["consistency proof fields must match canonical contract"]
    if proof["contract_version"] != "dio.log-consistency.v1":
        return ["unsupported consistency contract"]
    if verify_log(old_log):
        return ["invalid old transparency log"]
    if proof["old_size"] != old_log["size"] or proof["old_root"] != old_log["merkle_root"]:
        return ["old checkpoint mismatch"]
    base = [{k: v for k, v in item.items() if k != "index"} for item in old_log["entries"]]
    try:
        rebuilt = build_log(base + proof["appended_entries"])
    except (ValueError, TypeError):
        return ["invalid appended entries"]
    if rebuilt["size"] != proof["new_size"] or rebuilt["merkle_root"] != proof["new_root"]:
        return ["consistency proof mismatch"]
    return []


def _load_private(path: str) -> Ed25519PrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def _load_public(path: str) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(Path(path).read_bytes())


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sign = sub.add_parser("sign"); sign.add_argument("log"); sign.add_argument("private_key"); sign.add_argument("output"); sign.add_argument("--key-id", required=True); sign.add_argument("--issued-at", required=True)
    verify = sub.add_parser("verify"); verify.add_argument("checkpoint"); verify.add_argument("public_key"); verify.add_argument("--log")
    cons = sub.add_parser("consistency"); cons.add_argument("old_log"); cons.add_argument("new_log"); cons.add_argument("output")
    check = sub.add_parser("verify-consistency"); check.add_argument("old_log"); check.add_argument("proof")
    args = parser.parse_args()
    if args.command == "sign":
        log = json.loads(Path(args.log).read_text()); result = sign_checkpoint(log, _load_private(args.private_key), key_id=args.key_id, issued_at=args.issued_at)
        Path(args.output).write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"); return 0
    if args.command == "verify":
        checkpoint = json.loads(Path(args.checkpoint).read_text()); log = json.loads(Path(args.log).read_text()) if args.log else None
        errors = verify_checkpoint(checkpoint, _load_public(args.public_key), log); print("\n".join(errors) if errors else "valid signed DIO checkpoint"); return 1 if errors else 0
    if args.command == "consistency":
        old = json.loads(Path(args.old_log).read_text()); new = json.loads(Path(args.new_log).read_text()); result = consistency_proof(old, new)
        Path(args.output).write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"); return 0
    old = json.loads(Path(args.old_log).read_text()); proof = json.loads(Path(args.proof).read_text()); errors = verify_consistency(old, proof)
    print("\n".join(errors) if errors else "valid append-only consistency proof"); return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
