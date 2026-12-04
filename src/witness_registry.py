#!/usr/bin/env python3
"""Versioned witness registry, quorum policy, rotation and revocation for DIO."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from witness import verify_quorum


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return parsed.astimezone(timezone.utc)


def verify_registry(registry: Any) -> list[str]:
    required = {"contract_version", "epoch", "effective_at", "threshold", "witnesses", "previous_registry_sha256", "registry_sha256"}
    if not isinstance(registry, dict) or set(registry) != required:
        return ["witness registry fields must match canonical contract"]
    if registry["contract_version"] != "dio.witness-registry.v1":
        return ["unsupported witness registry contract"]
    if not isinstance(registry["epoch"], int) or registry["epoch"] < 1:
        return ["epoch must be a positive integer"]
    if not isinstance(registry["threshold"], int) or registry["threshold"] < 1:
        return ["threshold must be at least 1"]
    try:
        _parse_time(registry["effective_at"])
    except Exception:
        return ["invalid effective_at timestamp"]
    witnesses = registry["witnesses"]
    if not isinstance(witnesses, list) or not witnesses:
        return ["witnesses must be a non-empty list"]
    seen: set[str] = set()
    active = 0
    for item in witnesses:
        fields = {"witness_id", "public_key_pem_b64", "status", "valid_from", "revoked_at", "supersedes"}
        if not isinstance(item, dict) or set(item) != fields:
            return ["witness entry fields must match canonical contract"]
        if item["witness_id"] in seen:
            return ["duplicate witness_id"]
        seen.add(item["witness_id"])
        if item["status"] not in {"active", "revoked", "retired"}:
            return ["invalid witness status"]
        try:
            _parse_time(item["valid_from"])
            serialization.load_pem_public_key(base64.b64decode(item["public_key_pem_b64"], validate=True))
            if item["revoked_at"] is not None:
                _parse_time(item["revoked_at"])
        except Exception:
            return [f"invalid witness entry: {item.get('witness_id')}"]
        if item["status"] == "active":
            active += 1
            if item["revoked_at"] is not None:
                return ["active witness cannot have revoked_at"]
        elif item["status"] == "revoked" and item["revoked_at"] is None:
            return ["revoked witness requires revoked_at"]
    if registry["threshold"] > active:
        return ["threshold exceeds active witness count"]
    body = {k: registry[k] for k in required - {"registry_sha256"}}
    import hashlib
    expected = hashlib.sha256(_canonical(body)).hexdigest()
    return [] if expected == registry["registry_sha256"] else ["witness registry hash mismatch"]


def registry_keys_at(registry: dict[str, Any], observed_at: str) -> dict[str, Ed25519PublicKey]:
    errors = verify_registry(registry)
    if errors:
        raise ValueError("; ".join(errors))
    when = _parse_time(observed_at)
    result: dict[str, Ed25519PublicKey] = {}
    for item in registry["witnesses"]:
        if _parse_time(item["valid_from"]) > when:
            continue
        if item["status"] == "revoked" and item["revoked_at"] is not None and when >= _parse_time(item["revoked_at"]):
            continue
        if item["status"] == "retired":
            continue
        result[item["witness_id"]] = serialization.load_pem_public_key(base64.b64decode(item["public_key_pem_b64"]))
    return result


def verify_registry_transition(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    old_errors, new_errors = verify_registry(old), verify_registry(new)
    if old_errors or new_errors:
        return old_errors + new_errors
    if new["epoch"] != old["epoch"] + 1:
        return ["registry epoch must increment by exactly one"]
    if new["previous_registry_sha256"] != old["registry_sha256"]:
        return ["registry lineage mismatch"]
    if _parse_time(new["effective_at"]) <= _parse_time(old["effective_at"]):
        return ["new registry must become effective later"]
    old_ids = {item["witness_id"] for item in old["witnesses"]}
    for item in new["witnesses"]:
        if item["supersedes"] is not None and item["supersedes"] not in old_ids:
            return [f"unknown superseded witness: {item['supersedes']}"]
    return []


def verify_governed_quorum(checkpoint: dict[str, Any], attestations: list[dict[str, Any]], registry: dict[str, Any]) -> list[str]:
    errors = verify_registry(registry)
    if errors:
        return errors
    if not attestations:
        return ["no witness attestations supplied"]
    observed = max(attestation.get("observed_at", "") for attestation in attestations)
    try:
        keys = registry_keys_at(registry, observed)
    except ValueError as exc:
        return [str(exc)]
    return verify_quorum(checkpoint, attestations, keys, registry["threshold"])


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify"); check.add_argument("registry")
    transition = sub.add_parser("transition"); transition.add_argument("old"); transition.add_argument("new")
    args = parser.parse_args()
    if args.command == "verify":
        errors = verify_registry(json.loads(Path(args.registry).read_text()))
    else:
        errors = verify_registry_transition(json.loads(Path(args.old).read_text()), json.loads(Path(args.new).read_text()))
    print("\n".join(errors) if errors else "valid DIO witness registry")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
