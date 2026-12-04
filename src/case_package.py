#!/usr/bin/env python3
"""Build and verify portable, self-contained DIO case packages."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from canonical import sha256_hex
from export import export_public
from graph import validate_graph
from ingest import validate_envelope
from publication import validate_publication

ARTIFACTS = ("ingest", "graph", "publication")


def build_package(ingest: Any, graph: Any, publication: Any) -> dict[str, Any]:
    errors = []
    errors += [f"ingest: {e}" for e in validate_envelope(ingest)]
    errors += [f"graph: {e}" for e in validate_graph(graph)]
    errors += [f"publication: {e}" for e in validate_publication(publication)]
    if errors:
        raise ValueError("; ".join(errors))
    public_export = export_public(publication)
    artifacts = {"ingest": ingest, "graph": graph, "publication": publication}
    hashes = {name: sha256_hex(value) for name, value in artifacts.items()}
    report = {
        "status": "VERIFIED",
        "graph_id": publication["graph_id"],
        "public_record_count": len(public_export["records"]),
        "artifact_hashes": hashes,
        "export_sha256": public_export["export_sha256"],
    }
    body = {
        "contract_version": "dio.case-package.v1",
        "artifacts": artifacts,
        "public_export": public_export,
        "verification_report": report,
    }
    return {**body, "package_sha256": sha256_hex(body)}


def verify_package(package: Any) -> list[str]:
    if not isinstance(package, dict):
        return ["case package must be an object"]
    required = {"contract_version", "artifacts", "public_export", "verification_report", "package_sha256"}
    if set(package) != required:
        return ["case package fields must match the canonical contract"]
    errors: list[str] = []
    if package["contract_version"] != "dio.case-package.v1":
        errors.append("contract_version must be dio.case-package.v1")
    artifacts = package["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != set(ARTIFACTS):
        return errors + ["artifacts must contain ingest, graph and publication"]
    try:
        rebuilt = build_package(artifacts["ingest"], artifacts["graph"], artifacts["publication"])
    except ValueError as exc:
        return errors + [str(exc)]
    for field in ("public_export", "verification_report", "package_sha256"):
        if package[field] != rebuilt[field]:
            errors.append(f"{field} mismatch")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build")
    build.add_argument("ingest")
    build.add_argument("graph")
    build.add_argument("publication")
    build.add_argument("output")
    verify = sub.add_parser("verify")
    verify.add_argument("package")
    args = parser.parse_args()
    if args.command == "build":
        values = [json.loads(Path(p).read_text(encoding="utf-8")) for p in (args.ingest, args.graph, args.publication)]
        package = build_package(*values)
        Path(args.output).write_text(json.dumps(package, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        print(package["package_sha256"])
        return 0
    package = json.loads(Path(args.package).read_text(encoding="utf-8"))
    errors = verify_package(package)
    if errors:
        print("\n".join(errors))
        return 1
    print("valid portable DIO case package")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
