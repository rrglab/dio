import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from attestation import create_attestation, verify_attestation
from case_package import build_package


class AttestationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        load = lambda name: json.loads((ROOT / "fixtures" / name).read_text(encoding="utf-8"))
        cls.package = build_package(
            load("valid-ingest-envelope.json"),
            load("valid-graph.json"),
            load("valid-publication-bundle.json"),
        )
        cls.key = b"dio-ci-attestation-key-v1"

    def test_sign_and_verify(self):
        attestation = create_attestation(self.package, key=self.key, key_id="ci-key-v1")
        self.assertEqual([], verify_attestation(self.package, attestation, key=self.key, expected_key_id="ci-key-v1"))

    def test_deterministic_signature(self):
        first = create_attestation(self.package, key=self.key, key_id="ci-key-v1")
        second = create_attestation(self.package, key=self.key, key_id="ci-key-v1")
        self.assertEqual(first, second)

    def test_wrong_key_rejected(self):
        attestation = create_attestation(self.package, key=self.key, key_id="ci-key-v1")
        self.assertIn("signature mismatch", verify_attestation(self.package, attestation, key=b"wrong-key"))

    def test_tampered_package_binding_rejected(self):
        attestation = create_attestation(self.package, key=self.key, key_id="ci-key-v1")
        changed = copy.deepcopy(attestation)
        changed["package_sha256"] = "0" * 64
        errors = verify_attestation(self.package, changed, key=self.key)
        self.assertIn("package_sha256 mismatch", errors)
        self.assertIn("signature mismatch", errors)

    def test_key_rotation_identifier_enforced(self):
        attestation = create_attestation(self.package, key=self.key, key_id="ci-key-v1")
        self.assertIn("key_id mismatch", verify_attestation(self.package, attestation, key=self.key, expected_key_id="ci-key-v2"))

    def test_unknown_fields_rejected(self):
        attestation = create_attestation(self.package, key=self.key, key_id="ci-key-v1")
        attestation["extra"] = True
        self.assertEqual(["attestation fields must match the canonical contract"], verify_attestation(self.package, attestation, key=self.key))


if __name__ == "__main__":
    unittest.main()
