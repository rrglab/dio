#!/usr/bin/env python3
"""Threshold-authorized witness-registry envelopes and transitions for DIO."""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from witness_registry import verify_registry, verify_registry_transition


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def authority_body(registry: dict[str, Any], *, authority_epoch: int, approved_at: str) -> dict[str, Any]:
    errors = verify_registry(registry)
    if errors:
        raise ValueError("; ".join(errors))
    if authority_epoch < 1:
        raise ValueError("authority_epoch must be positive")
    return {
        "contract_version": "dio.registry-authority.v1",
        "authority_epoch": authority_epoch,
        "approved_at": approved_at,
        "registry_epoch": registry["epoch"],
        "registry_sha256": registry["registry_sha256"],
    }


def sign_approval(registry: dict[str, Any], private_key: Ed25519PrivateKey, *, authority_id: str, authority_epoch: int, approved_at: str) -> dict[str, Any]:
    body = authority_body(registry, authority_epoch=authority_epoch, approved_at=approved_at)
    signed = {**body, "authority_id": authority_id}
    signature = private_key.sign(_canonical(signed))
    return {**signed, "algorithm": "Ed25519", "signature": base64.b64encode(signature).decode()}


def verify_approval(approval: Any, registry: dict[str, Any], public_key: Ed25519PublicKey) -> list[str]:
    required = {"contract_version", "authority_epoch", "approved_at", "registry_epoch", "registry_sha256", "authority_id", "algorithm", "signature"}
    if not isinstance(approval, dict) or set(approval) != required:
        return ["registry approval fields must match canonical contract"]
    if approval["contract_version"] != "dio.registry-authority.v1" or approval["algorithm"] != "Ed25519":
        return ["unsupported registry authority contract or algorithm"]
    errors = verify_registry(registry)
    if errors:
        return errors
    if approval["registry_epoch"] != registry["epoch"] or approval["registry_sha256"] != registry["registry_sha256"]:
        return ["registry approval does not match registry"]
    signed = {k: approval[k] for k in required - {"algorithm", "signature"}}
    try:
        public_key.verify(base64.b64decode(approval["signature"], validate=True), _canonical(signed))
    except Exception:
        return ["invalid registry authority signature"]
    return []


def build_envelope(registry: dict[str, Any], approvals: list[dict[str, Any]], *, threshold: int) -> dict[str, Any]:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    body = {
        "contract_version": "dio.authorized-witness-registry.v1",
        "registry": registry,
        "authority_threshold": threshold,
        "approvals": approvals,
    }
    body["envelope_sha256"] = hashlib.sha256(_canonical(body)).hexdigest()
    return body


def verify_envelope(envelope: Any, authority_keys: dict[str, Ed25519PublicKey]) -> list[str]:
    required = {"contract_version", "registry", "authority_threshold", "approvals", "envelope_sha256"}
    if not isinstance(envelope, dict) or set(envelope) != required:
        return ["authorized registry envelope fields must match canonical contract"]
    if envelope["contract_version"] != "dio.authorized-witness-registry.v1":
        return ["unsupported authorized registry contract"]
    threshold = envelope["authority_threshold"]
    if not isinstance(threshold, int) or threshold < 1:
        return ["authority threshold must be at least 1"]
    body = {k: envelope[k] for k in required - {"envelope_sha256"}}
    if hashlib.sha256(_canonical(body)).hexdigest() != envelope["envelope_sha256"]:
        return ["authorized registry envelope hash mismatch"]
    valid: set[str] = set()
    errors: list[str] = []
    for approval in envelope["approvals"]:
        authority_id = approval.get("authority_id") if isinstance(approval, dict) else None
        if authority_id not in authority_keys:
            errors.append(f"unknown registry authority: {authority_id}")
            continue
        approval_errors = verify_approval(approval, envelope["registry"], authority_keys[authority_id])
        if approval_errors:
            errors.extend(f"{authority_id}: {error}" for error in approval_errors)
        elif authority_id in valid:
            errors.append(f"duplicate registry authority: {authority_id}")
        else:
            valid.add(authority_id)
    if len(valid) < threshold:
        errors.append(f"registry authority quorum not met: {len(valid)}/{threshold}")
    return errors


def verify_authorized_transition(old_envelope: dict[str, Any], new_envelope: dict[str, Any], authority_keys: dict[str, Ed25519PublicKey]) -> list[str]:
    errors = verify_envelope(old_envelope, authority_keys) + verify_envelope(new_envelope, authority_keys)
    if errors:
        return errors
    transition_errors = verify_registry_transition(old_envelope["registry"], new_envelope["registry"])
    if transition_errors:
        return transition_errors
    old_epochs = {a["authority_epoch"] for a in old_envelope["approvals"]}
    new_epochs = {a["authority_epoch"] for a in new_envelope["approvals"]}
    if len(old_epochs) != 1 or len(new_epochs) != 1:
        return ["authority approvals must use one epoch per envelope"]
    if next(iter(new_epochs)) < next(iter(old_epochs)):
        return ["authority epoch cannot move backwards"]
    return []
