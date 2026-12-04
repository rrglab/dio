import base64
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from registry_authority import build_envelope, sign_approval, verify_authorized_transition, verify_envelope


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def registry(epoch, previous, key):
    body = {
        "contract_version": "dio.witness-registry.v1",
        "epoch": epoch,
        "effective_at": f"2026-07-{25 + epoch:02d}T12:00:00Z",
        "threshold": 1,
        "witnesses": [{
            "witness_id": f"w-{epoch}",
            "public_key_pem_b64": base64.b64encode(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)).decode(),
            "status": "active",
            "valid_from": f"2026-07-{25 + epoch:02d}T12:00:00Z",
            "revoked_at": None,
            "supersedes": None,
        }],
        "previous_registry_sha256": previous,
    }
    body["registry_sha256"] = hashlib.sha256(canonical(body)).hexdigest()
    return body


class RegistryAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.a = Ed25519PrivateKey.generate()
        self.b = Ed25519PrivateKey.generate()
        self.w = Ed25519PrivateKey.generate()
        self.keys = {"a": self.a.public_key(), "b": self.b.public_key()}
        self.r1 = registry(1, None, self.w)
        self.approvals = [
            sign_approval(self.r1, self.a, authority_id="a", authority_epoch=1, approved_at="2026-07-26T18:00:00Z"),
            sign_approval(self.r1, self.b, authority_id="b", authority_epoch=1, approved_at="2026-07-26T18:00:01Z"),
        ]
        self.env = build_envelope(self.r1, self.approvals, threshold=2)

    def test_valid_threshold_envelope(self):
        self.assertEqual([], verify_envelope(self.env, self.keys))

    def test_tampered_registry_rejected(self):
        bad = copy.deepcopy(self.env)
        bad["registry"]["threshold"] = 2
        bad["envelope_sha256"] = hashlib.sha256(canonical({k: bad[k] for k in bad if k != "envelope_sha256"})).hexdigest()
        self.assertTrue(verify_envelope(bad, self.keys))

    def test_duplicate_authority_not_counted(self):
        env = build_envelope(self.r1, [self.approvals[0], self.approvals[0]], threshold=2)
        self.assertIn("duplicate registry authority: a", verify_envelope(env, self.keys))

    def test_unknown_authority_rejected(self):
        approval = sign_approval(self.r1, self.a, authority_id="unknown", authority_epoch=1, approved_at="2026-07-26T18:00:00Z")
        env = build_envelope(self.r1, [approval], threshold=1)
        self.assertIn("unknown registry authority: unknown", verify_envelope(env, self.keys))

    def test_insufficient_quorum_rejected(self):
        env = build_envelope(self.r1, [self.approvals[0]], threshold=2)
        self.assertIn("registry authority quorum not met: 1/2", verify_envelope(env, self.keys))

    def test_authorized_transition(self):
        r2 = registry(2, self.r1["registry_sha256"], self.w)
        approvals = [
            sign_approval(r2, self.a, authority_id="a", authority_epoch=1, approved_at="2026-07-27T18:00:00Z"),
            sign_approval(r2, self.b, authority_id="b", authority_epoch=1, approved_at="2026-07-27T18:00:01Z"),
        ]
        env2 = build_envelope(r2, approvals, threshold=2)
        self.assertEqual([], verify_authorized_transition(self.env, env2, self.keys))


if __name__ == "__main__":
    unittest.main()
