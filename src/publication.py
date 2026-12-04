#!/usr/bin/env python3
"""Validate DIO assessments, publication clearance and correction lineage."""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from canonical import content_id

GRADES = {"A", "B", "C", "D", "E"}
DECISIONS = {"ALLOW", "MODIFY", "DEFER", "DENY", "STEP_UP", "HALT"}
CLAIM_TYPES = {"association", "funding", "access", "coordination", "causation", "hidden_funding", "improper_influence", "misconduct"}
SERIOUS = {"causation", "hidden_funding", "improper_influence", "misconduct"}
TOP_KEYS = {"contract_version", "graph_id", "assessments", "receipts"}
ASSESSMENT_KEYS = {"id", "edge_id", "claim_type", "statement", "evidence_grade", "uncertainty", "source_coverage", "serious", "supersedes"}
RECEIPT_KEYS = {"id", "assessment_id", "decision", "vaig", "reht", "human_approved", "legal_editorial_approved", "published_at", "correction_path"}


def _body(item: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in item.items() if key != "id"}


def validate_publication(bundle: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return ["publication bundle must be an object"]
    unknown = set(bundle) - TOP_KEYS
    if unknown:
        errors.append(f"unknown publication fields: {sorted(unknown)}")
    required = TOP_KEYS - set(bundle)
    if required:
        errors.append(f"missing publication fields: {sorted(required)}")
        return errors
    if bundle["contract_version"] != "dio.publication.v1":
        errors.append("contract_version must be dio.publication.v1")
    if not isinstance(bundle["graph_id"], str) or not bundle["graph_id"].startswith("graph_"):
        errors.append("graph_id must be a graph content ID")

    assessments = bundle["assessments"]
    receipts = bundle["receipts"]
    if not isinstance(assessments, list) or not isinstance(receipts, list):
        return errors + ["assessments and receipts must be arrays"]

    assessment_ids: set[str] = set()
    for item in assessments:
        if not isinstance(item, dict):
            errors.append("assessment must be an object")
            continue
        if set(item) != ASSESSMENT_KEYS:
            errors.append("assessment fields must match the canonical contract")
            continue
        expected = content_id("assessment", _body(item))
        if item["id"] != expected:
            errors.append(f"assessment id mismatch: {item['id']}")
        if item["id"] in assessment_ids:
            errors.append(f"duplicate assessment id: {item['id']}")
        assessment_ids.add(item["id"])
        if item["claim_type"] not in CLAIM_TYPES:
            errors.append("unsupported claim_type")
        if item["evidence_grade"] not in GRADES:
            errors.append("unsupported evidence_grade")
        interval = item["uncertainty"]
        if not isinstance(interval, dict) or set(interval) != {"lower", "upper"}:
            errors.append("uncertainty must contain lower and upper")
        elif not (0 <= interval["lower"] <= interval["upper"] <= 1):
            errors.append("uncertainty interval must be within 0..1")
        if not isinstance(item["source_coverage"], (int, float)) or not 0 <= item["source_coverage"] <= 1:
            errors.append("source_coverage must be within 0..1")
        if item["serious"] != (item["claim_type"] in SERIOUS):
            errors.append("serious flag must follow claim_type")
        if item["supersedes"] is not None and item["supersedes"] == item["id"]:
            errors.append("assessment cannot supersede itself")

    receipt_assessments: set[str] = set()
    for item in receipts:
        if not isinstance(item, dict):
            errors.append("receipt must be an object")
            continue
        if set(item) != RECEIPT_KEYS:
            errors.append("receipt fields must match the canonical contract")
            continue
        expected = content_id("receipt", _body(item))
        if item["id"] != expected:
            errors.append(f"receipt id mismatch: {item['id']}")
        if item["assessment_id"] not in assessment_ids:
            errors.append(f"receipt references unknown assessment: {item['assessment_id']}")
            continue
        if item["assessment_id"] in receipt_assessments:
            errors.append(f"duplicate publication receipt for assessment: {item['assessment_id']}")
        receipt_assessments.add(item["assessment_id"])
        if item["decision"] not in DECISIONS:
            errors.append("unsupported RACS decision")
        try:
            parsed = datetime.fromisoformat(str(item["published_at"]).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                errors.append("published_at must include timezone")
        except ValueError:
            errors.append("published_at must be ISO 8601 date-time")
        assessment = next(a for a in assessments if isinstance(a, dict) and a.get("id") == item["assessment_id"])
        public = item["decision"] == "ALLOW"
        if public and assessment["evidence_grade"] == "E":
            errors.append("Grade E evidence cannot be published")
        if public and not item["correction_path"]:
            errors.append("published assessments require a correction_path")
        if public and not (item["vaig"] == "PASS" and item["reht"] == "CLEARED" and item["human_approved"]):
            errors.append("ALLOW requires VAIG pass, REHT clearance and human approval")
        if public and assessment["serious"] and not item["legal_editorial_approved"]:
            errors.append("serious public claims require legal/editorial approval")

    for item in assessments:
        if isinstance(item, dict) and item.get("supersedes") is not None and item["supersedes"] not in assessment_ids:
            errors.append(f"supersedes references unknown assessment: {item['supersedes']}")
    return errors


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python src/publication.py <bundle.json>", file=sys.stderr)
        return 2
    bundle = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    errors = validate_publication(bundle)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print("valid DIO publication bundle")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
