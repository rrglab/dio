#!/usr/bin/env python3
"""Deterministic append-only transparency log with Merkle inclusion proofs."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def _h(prefix: bytes, value: bytes) -> str:
    return hashlib.sha256(prefix + value).hexdigest()


def leaf_hash(package_sha256: str) -> str:
    return _h(b"\x00", bytes.fromhex(package_sha256))


def node_hash(left: str, right: str) -> str:
    return _h(b"\x01", bytes.fromhex(left) + bytes.fromhex(right))


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def inclusion_proof(leaves: list[str], index: int) -> list[dict[str, str]]:
    if index < 0 or index >= len(leaves):
        raise IndexError("leaf index out of range")
    proof: list[dict[str, str]] = []
    level, pos = list(leaves), index
    while len(level) > 1:
        original_len = len(level)
        if original_len % 2:
            level.append(level[-1])
        sibling = pos - 1 if pos % 2 else pos + 1
        proof.append({"side": "left" if sibling < pos else "right", "hash": level[sibling]})
        level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        pos //= 2
    return proof


def verify_proof(package_sha256: str, index: int, size: int, proof: Any, root: str) -> bool:
    if not isinstance(proof, list) or not (0 <= index < size):
        return False
    current = leaf_hash(package_sha256)
    for item in proof:
        if not isinstance(item, dict) or set(item) != {"side", "hash"} or item["side"] not in {"left", "right"}:
            return False
        try:
            current = node_hash(item["hash"], current) if item["side"] == "left" else node_hash(current, item["hash"])
        except (ValueError, TypeError):
            return False
    return current == root


def build_log(entries: list[dict[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    canonical = []
    for position, item in enumerate(entries):
        if not isinstance(item, dict) or set(item) != {"package_sha256", "attestation_sha256", "published_at"}:
            raise ValueError("entry fields must match canonical contract")
        package_hash = item["package_sha256"]
        if package_hash in seen:
            raise ValueError("duplicate package_sha256")
        bytes.fromhex(package_hash); bytes.fromhex(item["attestation_sha256"])
        if len(package_hash) != 64 or len(item["attestation_sha256"]) != 64:
            raise ValueError("hashes must be SHA-256 hex")
        seen.add(package_hash)
        canonical.append({"index": position, **item})
    leaves = [leaf_hash(item["package_sha256"]) for item in canonical]
    body = {"contract_version": "dio.transparency-log.v1", "size": len(canonical), "entries": canonical, "merkle_root": merkle_root(leaves)}
    body["log_sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return body


def verify_log(log: Any) -> list[str]:
    if not isinstance(log, dict) or set(log) != {"contract_version", "size", "entries", "merkle_root", "log_sha256"}:
        return ["transparency log fields must match canonical contract"]
    try:
        rebuilt = build_log([{k: v for k, v in item.items() if k != "index"} for item in log["entries"]])
    except (ValueError, TypeError, KeyError):
        return ["invalid transparency log entries"]
    return [] if rebuilt == log else ["transparency log mismatch"]


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build"); build.add_argument("entries"); build.add_argument("output")
    proof = sub.add_parser("proof"); proof.add_argument("log"); proof.add_argument("index", type=int)
    verify = sub.add_parser("verify"); verify.add_argument("log")
    args = parser.parse_args()
    if args.command == "build":
        result = build_log(json.loads(Path(args.entries).read_text()))
        Path(args.output).write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    log = json.loads(Path(args.log).read_text())
    if args.command == "verify":
        errors = verify_log(log); print("\n".join(errors) if errors else "valid DIO transparency log"); return 1 if errors else 0
    leaves = [leaf_hash(item["package_sha256"]) for item in log["entries"]]
    print(json.dumps({"index": args.index, "size": log["size"], "root": log["merkle_root"], "proof": inclusion_proof(leaves, args.index)}, sort_keys=True, separators=(",", ":")))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
