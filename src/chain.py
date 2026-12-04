#!/usr/bin/env python3
"""Verify a complete DIO ingest→graph→publication→export chain."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from canonical import sha256_hex
from export import export_public
from graph import validate_graph
from ingest import validate_envelope
from publication import validate_publication

REQUIRED = {"contract_version", "artifacts", "expected_export_sha256"}
ARTIFACTS = {"ingest", "graph", "publication"}


def _load(root: Path, relative: str) -> Any:
    path = (root / relative).resolve()
    if root.resolve() not in path.parents:
        raise ValueError("artifact path escapes manifest root")
    return json.loads(path.read_text(encoding="utf-8"))


def verify_chain(manifest: Any, *, root: Path) -> list[str]:
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["chain manifest must be an object"]
    if set(manifest) != REQUIRED:
        return ["chain manifest fields must match the canonical contract"]
    if manifest["contract_version"] != "dio.chain.v1":
        errors.append("contract_version must be dio.chain.v1")
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != ARTIFACTS:
        return errors + ["artifacts must contain ingest, graph and publication"]

    loaded: dict[str, Any] = {}
    for name in sorted(ARTIFACTS):
        item = artifacts[name]
        if not isinstance(item, dict) or set(item) != {"path", "sha256"}:
            errors.append(f"{name} artifact must contain path and sha256")
            continue
        try:
            value = _load(root, item["path"])
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"cannot load {name}: {exc}")
            continue
        loaded[name] = value
        if sha256_hex(value) != item["sha256"]:
            errors.append(f"{name} artifact hash mismatch")

    if "ingest" in loaded:
        errors.extend(f"ingest: {error}" for error in validate_envelope(loaded["ingest"]))
    if "graph" in loaded:
        errors.extend(f"graph: {error}" for error in validate_graph(loaded["graph"]))
    if "publication" in loaded:
        errors.extend(f"publication: {error}" for error in validate_publication(loaded["publication"]))

    if "publication" in loaded and not any(error.startswith("publication:") for error in errors):
        export = export_public(loaded["publication"])
        if export["export_sha256"] != manifest["expected_export_sha256"]:
            errors.append("public export hash mismatch")
    return errors


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python src/chain.py <manifest.json>", file=sys.stderr)
        return 2
    manifest_path = Path(sys.argv[1]).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    errors = verify_chain(manifest, root=manifest_path.parent)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print("valid DIO end-to-end chain")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
