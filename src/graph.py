#!/usr/bin/env python3
"""Validate canonical DIO graph bundles and enforce reference integrity."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from canonical import content_id

ID_RE = re.compile(r"^(actor|evidence|edge)_[a-f0-9]{64}$")
ACTOR_TYPES = {"person", "organisation", "media", "event", "public_body", "company", "other"}
EDGE_TYPES = {"funds", "sponsors", "employs", "owns", "attended", "met", "published", "cited", "advised", "lobbied", "other"}
TOP_KEYS = {"contract_version", "actors", "evidence", "edges"}
ACTOR_KEYS = {"id", "type", "name", "aliases"}
EVIDENCE_KEYS = {"id", "source_locator", "grade", "summary", "payload_sha256"}
EDGE_KEYS = {"id", "type", "from_actor", "to_actor", "evidence_refs", "observed_at"}


def _unknown(obj: dict[str, Any], allowed: set[str], where: str) -> list[str]:
    extra = set(obj) - allowed
    return [f"{where} contains unknown fields: {sorted(extra)}"] if extra else []


def validate_graph(bundle: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return ["graph bundle must be an object"]
    errors.extend(_unknown(bundle, TOP_KEYS, "graph bundle"))
    required = TOP_KEYS
    missing = required - set(bundle)
    if missing:
        errors.append(f"graph bundle missing fields: {sorted(missing)}")
        return errors
    if bundle["contract_version"] != "dio.graph.v1":
        errors.append("contract_version must be dio.graph.v1")

    actors = bundle["actors"]
    evidence = bundle["evidence"]
    edges = bundle["edges"]
    if not all(isinstance(items, list) for items in (actors, evidence, edges)):
        return errors + ["actors, evidence and edges must be arrays"]

    actor_ids: set[str] = set()
    evidence_ids: set[str] = set()
    edge_ids: set[str] = set()

    for index, actor in enumerate(actors):
        where = f"actors[{index}]"
        if not isinstance(actor, dict):
            errors.append(f"{where} must be an object")
            continue
        errors.extend(_unknown(actor, ACTOR_KEYS, where))
        if not {"id", "type", "name"}.issubset(actor):
            errors.append(f"{where} missing required fields")
            continue
        canonical = {"type": actor["type"], "name": actor["name"], "aliases": actor.get("aliases", [])}
        if actor["id"] != content_id("actor", canonical):
            errors.append(f"{where}.id does not match canonical actor content")
        if actor["id"] in actor_ids:
            errors.append(f"duplicate actor id: {actor['id']}")
        actor_ids.add(actor["id"])
        if actor["type"] not in ACTOR_TYPES:
            errors.append(f"{where}.type is unsupported")
        if not isinstance(actor["name"], str) or not actor["name"].strip():
            errors.append(f"{where}.name must be non-empty")
        aliases = actor.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(alias, str) and alias.strip() for alias in aliases):
            errors.append(f"{where}.aliases must be non-empty strings")

    for index, item in enumerate(evidence):
        where = f"evidence[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{where} must be an object")
            continue
        errors.extend(_unknown(item, EVIDENCE_KEYS, where))
        if not EVIDENCE_KEYS.issubset(item):
            errors.append(f"{where} missing required fields")
            continue
        canonical = {key: item[key] for key in ("source_locator", "grade", "summary", "payload_sha256")}
        if item["id"] != content_id("evidence", canonical):
            errors.append(f"{where}.id does not match canonical evidence content")
        if item["id"] in evidence_ids:
            errors.append(f"duplicate evidence id: {item['id']}")
        evidence_ids.add(item["id"])
        if item["grade"] not in {"A", "B", "C", "D", "E"}:
            errors.append(f"{where}.grade is unsupported")
        if not re.fullmatch(r"[a-f0-9]{64}", str(item["payload_sha256"])):
            errors.append(f"{where}.payload_sha256 must be SHA-256")

    for index, edge in enumerate(edges):
        where = f"edges[{index}]"
        if not isinstance(edge, dict):
            errors.append(f"{where} must be an object")
            continue
        errors.extend(_unknown(edge, EDGE_KEYS, where))
        if not {"id", "type", "from_actor", "to_actor", "evidence_refs"}.issubset(edge):
            errors.append(f"{where} missing required fields")
            continue
        canonical = {
            "type": edge["type"],
            "from_actor": edge["from_actor"],
            "to_actor": edge["to_actor"],
            "evidence_refs": sorted(edge["evidence_refs"]),
            "observed_at": edge.get("observed_at"),
        }
        if edge["id"] != content_id("edge", canonical):
            errors.append(f"{where}.id does not match canonical edge content")
        if edge["id"] in edge_ids:
            errors.append(f"duplicate edge id: {edge['id']}")
        edge_ids.add(edge["id"])
        if edge["type"] not in EDGE_TYPES:
            errors.append(f"{where}.type is unsupported")
        if edge["from_actor"] not in actor_ids or edge["to_actor"] not in actor_ids:
            errors.append(f"{where} references unknown actor")
        refs = edge["evidence_refs"]
        if not isinstance(refs, list) or not refs:
            errors.append(f"{where}.evidence_refs must be non-empty")
        elif len(refs) != len(set(refs)):
            errors.append(f"{where}.evidence_refs contains duplicates")
        elif any(ref not in evidence_ids for ref in refs):
            errors.append(f"{where} references unknown evidence")
    return errors


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python src/graph.py <graph.json>", file=sys.stderr)
        return 2
    bundle = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    errors = validate_graph(bundle)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print("valid dio.graph.v1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
