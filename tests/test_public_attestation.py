import base64
import copy
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from case_package import build_package
from public_attestation import sign_package, verify_attestation


class PublicAttestationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures = ROOT / "fixtures"
        cls.package = build_package(*[
            json.loads((fixtures / name).read_text(encoding="utf-8"))
            for name in ("valid-ingest-envelope.json", "valid-graph.json", "valid-publication-bundle.json")
        ])
        cls.private = Ed25519PrivateKey.generate()
        cls.private_pem = cls.private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public = cls.private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        cls.registry = {
            "contract_version": "dio.trust-registry.v1",
            "keys": [{"key_id": "dio-test-2026", "algorithm": "Ed25519", "public_key": base64.b64encode(public).decode(), "status": "ACTIVE"}],
            "revocations": [],
        }
        cls.attestation = sign_package(cls.package, cls.private_pem, "dio-test-2026", "public verification", "2026-07-26T14:20:00Z")

    def test_valid_signature(self):
        self.assertEqual([], verify_attestation(self.package, self.attestation, self.registry))

    def test_package_substitution_rejected(self):
        package = copy.deepcopy(self.package); package["package_sha256"] = "0" * 64
        self.assertTrue(verify_attestation(package, self.attestation, self.registry))

    def test_signature_tampering_rejected(self):
        attestation = copy.deepcopy(self.attestation); attestation["purpose"] = "changed"
        self.assertIn("invalid Ed25519 signature", verify_attestation(self.package, attestation, self.registry))

    def test_unknown_key_rejected(self):
        attestation = copy.deepcopy(self.attestation); attestation["key_id"] = "missing"
        self.assertIn("unknown key_id", verify_attestation(self.package, attestation, self.registry))

    def test_revoked_key_rejected_after_revocation(self):
        registry = copy.deepcopy(self.registry)
        registry["revocations"] = [{"key_id": "dio-test-2026", "revoked_at": "2026-07-26T14:00:00Z", "reason": "test"}]
        self.assertIn("signature was created after key revocation", verify_attestation(self.package, self.attestation, registry))

    def test_pre_revocation_signature_remains_valid(self):
        registry = copy.deepcopy(self.registry)
        registry["revocations"] = [{"key_id": "dio-test-2026", "revoked_at": "2026-07-27T00:00:00Z", "reason": "rotation"}]
        self.assertEqual([], verify_attestation(self.package, self.attestation, registry))


if __name__ == "__main__":
    unittest.main()
