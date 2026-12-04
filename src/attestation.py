#!/usr/bin/env python3
"""Create and verify deterministic HMAC-SHA256 attestations for DIO case packages."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from canonical import sha256_hex
from case_package import verify_package

CONTRACT = "dio.attestation.v1"
ALGORITHM = "HMAC-SHA256"
PURPOSE = "dio-case-package-attestation"
FIELDS = {"contract_version", "algorithm", "key_id", "purpose", "package_sha256", "signature", "attestation_sha256"}


def _signing_body(package_sha256: str, key_id: str) -> dict[str, str]:
    return {
        "contract_version": CONTRACT,
        "algorithm": ALGORITHM,
        "key_id": key_id,
        "purpose": PURPOSE,
        "package_sha256": package_sha256,
    }


def create_attestation(package: Any, *, key: bytes, key_id: str) -> dict[str, str]:
    errors = verify_package(package)
    if errors:
        raise ValueError("; ".join(errors))
    if not key:
        raise ValueError("signing key must not be empty")
    if not key_id or any(char.isspace() for char in key_id):
        raise ValueError("key_id must be a non-empty token")
    body = _signing_body(package["package_sha256"], key_id)
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(key, payload, hashlib.sha256).hexdigest()
    signed = {**body, "signature": signature}
    return {**signed, "attestation_sha256": sha256_hex(signed)}


def verify_attestation(package: Any, attestation: Any, *, key: bytes, expected_key_id: str | None = None) -> list[str]:
    errors = verify_package(package)
    if errors:
        return [f"package: {error}" for error in errors]
    if not isinstance(attestation, dict) or set(attestation) != FIELDS:
        return ["attestation fields must match the canonical contract"]
    if attestation["contract_version"] != CONTRACT:
        errors.append(f"contract_version must be {CONTRACT}")
    if attestation["algorithm"] != ALGORITHM:
        errors.append(f"algorithm must be {ALGORITHM}")
    if attestation["purpose"] != PURPOSE:
        errors.append(f"purpose must be {PURPOSE}")
    if expected_key_id is not None and attestation["key_id"] != expected_key_id:
        errors.append("key_id mismatch")
    if attestation["package_sha256"] != package["package_sha256"]:
        errors.append("package_sha256 mismatch")
    signed = {key: attestation[key] for key in ("contract_version", "algorithm", "key_id", "purpose", "package_sha256", "signature")}
    if attestation["attestation_sha256"] != sha256_hex(signed):
        errors.append("attestation_sha256 mismatch")
    body = _signing_body(attestation["package_sha256"], attestation["key_id"])
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(attestation["signature"]), expected):
        errors.append("signature mismatch")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sign = sub.add_parser("sign")
    sign.add_argument("package")
    sign.add_argument("output")
    sign.add_argument("--key-file", required=True)
    sign.add_argument("--key-id", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("package")
    verify.add_argument("attestation")
    verify.add_argument("--key-file", required=True)
    verify.add_argument("--key-id")
    args = parser.parse_args()
    package = json.loads(Path(args.package).read_text(encoding="utf-8"))
    key = Path(args.key_file).read_bytes()
    if args.command == "sign":
        result = create_attestation(package, key=key, key_id=args.key_id)
        Path(args.output).write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        print(result["attestation_sha256"])
        return 0
    attestation = json.loads(Path(args.attestation).read_text(encoding="utf-8"))
    errors = verify_attestation(package, attestation, key=key, expected_key_id=args.key_id)
    if errors:
        print("\n".join(errors))
        return 1
    print("valid signed DIO case-package attestation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
