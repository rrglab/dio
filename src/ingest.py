#!/usr/bin/env python3
"""Verify and normalize DIO ingest envelopes using only the standard library."""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from canonical import normalize, sha256_hex

SOURCE_TYPES = {
    "public_record", "meeting_record", "media", "conference",
    "social", "financial_record", "other",
}
TOP_KEYS = {
    "contract_version", "source", "captured_at", "payload",
    "payload_sha256", "collector_receipt",
}
SOURCE_KEYS = {"adapter", "source_type", "locator"}


def validate_envelope(envelope: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return ["envelope must be an object"]
    unknown = set(envelope) - TOP_KEYS
    if unknown:
        errors.append(f"unknown envelope fields: {sorted(unknown)}")
    required = {"contract_version", "source", "captured_at", "payload", "payload_sha256"}
    missing = required - set(envelope)
    if missing:
        errors.append(f"missing envelope fields: {sorted(missing)}")
        return errors
    if envelope["contract_version"] != "dio.ingest.v1":
        errors.append("contract_version must be dio.ingest.v1")
    source = envelope["source"]
    if not isinstance(source, dict):
        errors.append("source must be an object")
    else:
        if set(source) - SOURCE_KEYS:
            errors.append("source contains unknown fields")
        if set(source) != SOURCE_KEYS:
            errors.append("source must contain adapter, source_type and locator")
        elif source["source_type"] not in SOURCE_TYPES:
            errors.append("unsupported source_type")
        elif not all(isinstance(source[key], str) and source[key].strip() for key in SOURCE_KEYS):
            errors.append("source fields must be non-empty strings")
    try:
        captured = str(envelope["captured_at"]).replace("Z", "+00:00")
        parsed = datetime.fromisoformat(captured)
        if parsed.tzinfo is None:
            errors.append("captured_at must include timezone")
    except ValueError:
        errors.append("captured_at must be ISO 8601 date-time")
    if not isinstance(envelope["payload"], dict):
        errors.append("payload must be an object")
    elif envelope["payload_sha256"] != sha256_hex(envelope["payload"]):
        errors.append("payload_sha256 does not match canonical payload")
    receipt = envelope.get("collector_receipt")
    if receipt is not None and not (
        isinstance(receipt, str) and receipt.startswith("receipt_") and len(receipt) == 72
    ):
        errors.append("collector_receipt must be a receipt_ content ID")
    return errors


def verified_normalized(envelope: dict[str, Any]) -> dict[str, Any]:
    errors = validate_envelope(envelope)
    if errors:
        raise ValueError("; ".join(errors))
    return normalize(envelope)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python src/ingest.py <envelope.json>", file=sys.stderr)
        return 2
    envelope = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    errors = validate_envelope(envelope)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(json.dumps(verified_normalized(envelope), ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
