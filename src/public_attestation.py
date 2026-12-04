#!/usr/bin/env python3
"""Create and verify public Ed25519 attestations for DIO case packages."""
from __future__ import annotations

import argparse
import base64
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from canonical import sha256_hex
from case_package import verify_package

FIELDS = {"contract_version", "package_sha256", "key_id", "algorithm", "purpose", "signed_at", "signature"}
REGISTRY_FIELDS = {"contract_version", "keys", "revocations"}
KEY_FIELDS = {"key_id", "algorithm", "public_key", "status"}
REVOCATION_FIELDS = {"key_id", "revoked_at", "reason"}


def _canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _body(attestation: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in attestation.items() if key != "signature"}


def sign_package(package: dict[str, Any], private_key_pem: bytes, key_id: str, purpose: str, signed_at: str) -> dict[str, Any]:
    errors = verify_package(package)
    if errors:
        raise ValueError("; ".join(errors))
    datetime.fromisoformat(signed_at.replace("Z", "+00:00"))
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("private key must be Ed25519")
    body = {
        "contract_version": "dio.public-attestation.v1",
        "package_sha256": package["package_sha256"],
        "key_id": key_id,
        "algorithm": "Ed25519",
        "purpose": purpose,
        "signed_at": signed_at,
    }
    signature = private_key.sign(_canonical(body))
    return {**body, "signature": base64.b64encode(signature).decode("ascii")}


def validate_registry(registry: Any) -> list[str]:
    if not isinstance(registry, dict) or set(registry) != REGISTRY_FIELDS:
        return ["trust registry fields must match the canonical contract"]
    errors: list[str] = []
    if registry["contract_version"] != "dio.trust-registry.v1":
        errors.append("invalid trust registry contract_version")
    seen: set[str] = set()
    for item in registry["keys"]:
        if not isinstance(item, dict) or set(item) != KEY_FIELDS:
            errors.append("key fields must match the canonical contract")
            continue
        if item["key_id"] in seen:
            errors.append("duplicate key_id")
        seen.add(item["key_id"])
        if item["algorithm"] != "Ed25519" or item["status"] not in {"ACTIVE", "RETIRED"}:
            errors.append("unsupported key configuration")
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(item["public_key"], validate=True))
        except Exception:
            errors.append("invalid Ed25519 public key")
    for item in registry["revocations"]:
        if not isinstance(item, dict) or set(item) != REVOCATION_FIELDS:
            errors.append("revocation fields must match the canonical contract")
        elif item["key_id"] not in seen:
            errors.append("revocation references unknown key")
    return errors


def verify_attestation(package: Any, attestation: Any, registry: Any) -> list[str]:
    errors = verify_package(package)
    if errors:
        return [f"package: {e}" for e in errors]
    if not isinstance(attestation, dict) or set(attestation) != FIELDS:
        return ["attestation fields must match the canonical contract"]
    errors = validate_registry(registry)
    if errors:
        return errors
    if attestation["contract_version"] != "dio.public-attestation.v1" or attestation["algorithm"] != "Ed25519":
        errors.append("unsupported attestation contract or algorithm")
    if attestation["package_sha256"] != package["package_sha256"]:
        errors.append("package hash mismatch")
    keys = {item["key_id"]: item for item in registry["keys"]}
    key = keys.get(attestation["key_id"])
    if key is None:
        errors.append("unknown key_id")
        return errors
    if key["status"] != "ACTIVE":
        errors.append("key is not active")
    signed_at = datetime.fromisoformat(attestation["signed_at"].replace("Z", "+00:00"))
    for revocation in registry["revocations"]:
        if revocation["key_id"] == attestation["key_id"]:
            revoked_at = datetime.fromisoformat(revocation["revoked_at"].replace("Z", "+00:00"))
            if signed_at >= revoked_at:
                errors.append("signature was created after key revocation")
    try:
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(key["public_key"], validate=True))
        public_key.verify(base64.b64decode(attestation["signature"], validate=True), _canonical(_body(attestation)))
    except (InvalidSignature, ValueError):
        errors.append("invalid Ed25519 signature")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sign = sub.add_parser("sign")
    sign.add_argument("package"); sign.add_argument("private_key"); sign.add_argument("key_id"); sign.add_argument("purpose"); sign.add_argument("output")
    sign.add_argument("--signed-at", default=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    verify = sub.add_parser("verify")
    verify.add_argument("package"); verify.add_argument("attestation"); verify.add_argument("registry")
    args = parser.parse_args()
    if args.command == "sign":
        package = json.loads(Path(args.package).read_text(encoding="utf-8"))
        attestation = sign_package(package, Path(args.private_key).read_bytes(), args.key_id, args.purpose, args.signed_at)
        Path(args.output).write_text(json.dumps(attestation, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        return 0
    values = [json.loads(Path(path).read_text(encoding="utf-8")) for path in (args.package, args.attestation, args.registry)]
    errors = verify_attestation(*values)
    if errors:
        print("\n".join(errors))
        return 1
    print("valid public DIO attestation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
