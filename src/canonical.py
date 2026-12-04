#!/usr/bin/env python3
"""Deterministic canonicalization and content-addressed identifiers for DIO."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from typing import Any


def normalize_text(value: str) -> str:
    """Normalize Unicode and collapse insignificant whitespace."""
    return " ".join(unicodedata.normalize("NFC", value).strip().split())


def normalize(value: Any) -> Any:
    """Recursively normalize values without changing list order."""
    if isinstance(value, str):
        return normalize_text(value)
    if isinstance(value, list):
        return [normalize(item) for item in value]
    if isinstance(value, dict):
        return {key: normalize(value[key]) for key in sorted(value)}
    return value


def canonical_bytes(value: Any) -> bytes:
    normalized = normalize(value)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def content_id(kind: str, value: Any) -> str:
    allowed = {"actor", "evidence", "edge", "assessment", "receipt"}
    if kind not in allowed:
        raise ValueError(f"unsupported DIO identifier kind: {kind}")
    return f"{kind}_{sha256_hex(value)}"
