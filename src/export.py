#!/usr/bin/env python3
"""Deterministic public export for governed DIO publication bundles."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from canonical import sha256_hex
from publication import validate_publication

PUBLIC_FIELDS = {
    "assessment_id", "edge_id", "claim_type", "statement", "evidence_grade",
    "uncertainty", "source_coverage", "published_at", "correction_path", "receipt_id",
}


def export_public(
    bundle: dict[str, Any],
    *,
    grades: set[str] | None = None,
    claim_types: set[str] | None = None,
) -> dict[str, Any]:
    errors = validate_publication(bundle)
    if errors:
        raise ValueError("; ".join(errors))

    assessments = {item["id"]: item for item in bundle["assessments"]}
    superseded = {
        item["supersedes"] for item in bundle["assessments"]
        if item["supersedes"] is not None
    }
    records: list[dict[str, Any]] = []
    for receipt in bundle["receipts"]:
        if receipt["decision"] != "ALLOW":
            continue
        assessment = assessments[receipt["assessment_id"]]
        if assessment["id"] in superseded:
            continue
        if grades is not None and assessment["evidence_grade"] not in grades:
            continue
        if claim_types is not None and assessment["claim_type"] not in claim_types:
            continue
        record = {
            "assessment_id": assessment["id"],
            "edge_id": assessment["edge_id"],
            "claim_type": assessment["claim_type"],
            "statement": assessment["statement"],
            "evidence_grade": assessment["evidence_grade"],
            "uncertainty": assessment["uncertainty"],
            "source_coverage": assessment["source_coverage"],
            "published_at": receipt["published_at"],
            "correction_path": receipt["correction_path"],
            "receipt_id": receipt["id"],
        }
        if set(record) != PUBLIC_FIELDS:
            raise AssertionError("public export field contract drift")
        records.append(record)

    records.sort(key=lambda item: (item["published_at"], item["assessment_id"]))
    body = {
        "contract_version": "dio.public-export.v1",
        "graph_id": bundle["graph_id"],
        "records": records,
    }
    return {**body, "export_sha256": sha256_hex(body)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle")
    parser.add_argument("--grade", action="append", dest="grades")
    parser.add_argument("--claim-type", action="append", dest="claim_types")
    args = parser.parse_args()
    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    try:
        result = export_public(
            bundle,
            grades=set(args.grades) if args.grades else None,
            claim_types=set(args.claim_types) if args.claim_types else None,
        )
    except ValueError as exc:
        print(str(exc))
        return 1
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
