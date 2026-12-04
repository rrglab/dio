#!/usr/bin/env python3
"""Deterministic DIO P0.1 contract validator using only the Python standard library."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ID_RE = re.compile(r"^(actor|evidence|edge|assessment|receipt)_[a-f0-9]{64}$")
GRADES = {"A", "B", "C", "D", "E"}
PUBLIC_GRADES = {"A", "B", "C", "D"}
SERIOUS = {"causation", "hidden_funding", "improper_influence", "misconduct"}
TOP_KEYS = {"contract_version", "actors", "evidence", "edges", "assessments", "publication_receipts"}


def _require_keys(obj: dict[str, Any], required: set[str], allowed: set[str], where: str) -> list[str]:
    errors: list[str] = []
    missing = required - obj.keys()
    unknown = obj.keys() - allowed
    if missing:
        errors.append(f"{where}: missing keys: {', '.join(sorted(missing))}")
    if unknown:
        errors.append(f"{where}: unknown keys: {', '.join(sorted(unknown))}")
    return errors


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and bool(ID_RE.fullmatch(value))


def validate_document(doc: Any) -> list[str]:
    if not isinstance(doc, dict):
        return ["root: expected object"]

    errors = _require_keys(doc, TOP_KEYS, TOP_KEYS, "root")
    if doc.get("contract_version") != "dio-contracts-0.1.0":
        errors.append("root.contract_version: unsupported version")

    for key in TOP_KEYS - {"contract_version"}:
        if not isinstance(doc.get(key), list):
            errors.append(f"root.{key}: expected array")

    evidence_ids: set[str] = set()
    actor_ids: set[str] = set()
    assessment_ids: set[str] = set()

    for i, actor in enumerate(doc.get("actors", [])):
        where = f"actors[{i}]"
        if not isinstance(actor, dict):
            errors.append(f"{where}: expected object")
            continue
        allowed = {"actor_id", "actor_type", "display_name", "aliases", "source_refs", "legal_name", "organization_number"}
        errors += _require_keys(actor, {"actor_id", "actor_type", "display_name", "aliases", "source_refs"}, allowed, where)
        if not _valid_id(actor.get("actor_id")) or not str(actor.get("actor_id", "")).startswith("actor_"):
            errors.append(f"{where}.actor_id: invalid")
        else:
            actor_ids.add(actor["actor_id"])
        if not actor.get("source_refs"):
            errors.append(f"{where}.source_refs: at least one source required")

    for i, evidence in enumerate(doc.get("evidence", [])):
        where = f"evidence[{i}]"
        if not isinstance(evidence, dict):
            errors.append(f"{where}: expected object")
            continue
        allowed = {"evidence_id", "source_ref", "source_type", "retrieved_at", "effective_at", "content_hash", "grade", "supports", "limitations"}
        errors += _require_keys(evidence, {"evidence_id", "source_ref", "source_type", "retrieved_at", "content_hash", "grade", "supports"}, allowed, where)
        eid = evidence.get("evidence_id")
        if not _valid_id(eid) or not str(eid).startswith("evidence_"):
            errors.append(f"{where}.evidence_id: invalid")
        else:
            evidence_ids.add(eid)
        if evidence.get("grade") not in GRADES:
            errors.append(f"{where}.grade: invalid")
        if not evidence.get("supports"):
            errors.append(f"{where}.supports: at least one statement required")

    for i, edge in enumerate(doc.get("edges", [])):
        where = f"edges[{i}]"
        if not isinstance(edge, dict):
            errors.append(f"{where}: expected object")
            continue
        allowed = {"edge_id", "from_actor_id", "to_actor_id", "edge_type", "observed_at", "evidence_refs", "evidence_grade", "causal_claim"}
        errors += _require_keys(edge, {"edge_id", "from_actor_id", "to_actor_id", "edge_type", "observed_at", "evidence_refs", "evidence_grade"}, allowed, where)
        refs = edge.get("evidence_refs")
        if not isinstance(refs, list) or not refs:
            errors.append(f"{where}.evidence_refs: at least one evidence reference required")
        elif any(ref not in evidence_ids for ref in refs):
            errors.append(f"{where}.evidence_refs: contains unknown evidence reference")
        if edge.get("from_actor_id") not in actor_ids or edge.get("to_actor_id") not in actor_ids:
            errors.append(f"{where}: actor reference not found")
        if edge.get("evidence_grade") not in GRADES:
            errors.append(f"{where}.evidence_grade: invalid")

    for i, assessment in enumerate(doc.get("assessments", [])):
        where = f"assessments[{i}]"
        if not isinstance(assessment, dict):
            errors.append(f"{where}: expected object")
            continue
        allowed = {"assessment_id", "subject_refs", "statement_type", "statement", "evidence_refs", "evidence_grade", "uncertainty", "source_coverage", "gate_status", "correction_path", "supersedes_assessment_id"}
        required = allowed - {"supersedes_assessment_id"}
        errors += _require_keys(assessment, required, allowed, where)
        aid = assessment.get("assessment_id")
        if _valid_id(aid) and str(aid).startswith("assessment_"):
            assessment_ids.add(aid)
        else:
            errors.append(f"{where}.assessment_id: invalid")
        if assessment.get("evidence_grade") not in PUBLIC_GRADES:
            errors.append(f"{where}.evidence_grade: Grade E is not admissible for publication")
        refs = assessment.get("evidence_refs")
        if not isinstance(refs, list) or not refs or any(ref not in evidence_ids for ref in refs):
            errors.append(f"{where}.evidence_refs: missing or unknown evidence")
        gates = assessment.get("gate_status", {})
        if assessment.get("statement_type") in SERIOUS:
            expected = {"vaig": "pass", "reht": "cleared", "human_review": "approved", "legal_editorial_review": "approved"}
            if any(gates.get(k) != v for k, v in expected.items()):
                errors.append(f"{where}.gate_status: serious claim lacks mandatory approvals")
        uncertainty = assessment.get("uncertainty", {})
        values = [uncertainty.get(k) for k in ("low", "point", "high")]
        if not all(isinstance(v, (int, float)) and 0 <= v <= 1 for v in values):
            errors.append(f"{where}.uncertainty: values must be within [0,1]")
        elif not (values[0] <= values[1] <= values[2]):
            errors.append(f"{where}.uncertainty: require low <= point <= high")

    for i, receipt in enumerate(doc.get("publication_receipts", [])):
        where = f"publication_receipts[{i}]"
        if not isinstance(receipt, dict):
            errors.append(f"{where}: expected object")
            continue
        allowed = {"receipt_id", "assessment_id", "published_at", "decision", "constraints", "evidence_grade", "chain_hash", "supersedes_receipt_id"}
        required = allowed - {"supersedes_receipt_id"}
        errors += _require_keys(receipt, required, allowed, where)
        if receipt.get("assessment_id") not in assessment_ids:
            errors.append(f"{where}.assessment_id: unknown assessment")
        if receipt.get("evidence_grade") not in PUBLIC_GRADES:
            errors.append(f"{where}.evidence_grade: invalid public grade")
        if receipt.get("decision") not in {"ALLOW", "MODIFY", "DEFER", "DENY", "STEP_UP", "HALT"}:
            errors.append(f"{where}.decision: invalid")

    return errors


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: validate.py <document.json>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    errors = validate_document(doc)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print("VALID")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
