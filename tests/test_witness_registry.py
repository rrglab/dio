import base64
import hashlib
import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witness_registry import registry_keys_at, verify_registry, verify_registry_transition


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def pem_b64(key):
    raw = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(raw).decode()


def make_registry(epoch=1, previous=None, threshold=1, effective="2026-07-26T14:00:00Z"):
    key1 = Ed25519PrivateKey.generate()
    key2 = Ed25519PrivateKey.generate()
    body = {
        "contract_version": "dio.witness-registry.v1",
        "epoch": epoch,
        "effective_at": effective,
        "threshold": threshold,
        "witnesses": [
            {"witness_id": "w1", "public_key_pem_b64": pem_b64(key1), "status": "active", "valid_from": "2026-07-26T13:00:00Z", "revoked_at": None, "supersedes": None},
            {"witness_id": "w2", "public_key_pem_b64": pem_b64(key2), "status": "active", "valid_from": "2026-07-26T13:00:00Z", "revoked_at": None, "supersedes": None},
        ],
        "previous_registry_sha256": previous,
    }
    body["registry_sha256"] = hashlib.sha256(canonical(body)).hexdigest()
    return body


class WitnessRegistryTests(unittest.TestCase):
    def test_valid_registry(self):
        self.assertEqual(verify_registry(make_registry(threshold=2)), [])

    def test_hash_tampering_rejected(self):
        registry = make_registry()
        registry["threshold"] = 2
        self.assertIn("hash mismatch", verify_registry(registry)[0])

    def test_threshold_above_active_rejected(self):
        registry = make_registry(threshold=2)
        registry["witnesses"][1]["status"] = "retired"
        body = {k: v for k, v in registry.items() if k != "registry_sha256"}
        registry["registry_sha256"] = hashlib.sha256(canonical(body)).hexdigest()
        self.assertIn("threshold exceeds", verify_registry(registry)[0])

    def test_revoked_key_excluded_after_revocation(self):
        registry = make_registry()
        registry["witnesses"][0]["status"] = "revoked"
        registry["witnesses"][0]["revoked_at"] = "2026-07-26T15:00:00Z"
        body = {k: v for k, v in registry.items() if k != "registry_sha256"}
        registry["registry_sha256"] = hashlib.sha256(canonical(body)).hexdigest()
        self.assertIn("w1", registry_keys_at(registry, "2026-07-26T14:30:00Z"))
        self.assertNotIn("w1", registry_keys_at(registry, "2026-07-26T15:00:00Z"))

    def test_valid_transition(self):
        old = make_registry()
        new = make_registry(epoch=2, previous=old["registry_sha256"], effective="2026-07-27T14:00:00Z")
        self.assertEqual(verify_registry_transition(old, new), [])

    def test_broken_lineage_rejected(self):
        old = make_registry()
        new = make_registry(epoch=2, previous="0" * 64, effective="2026-07-27T14:00:00Z")
        self.assertIn("lineage", verify_registry_transition(old, new)[0])


if __name__ == "__main__":
    unittest.main()
