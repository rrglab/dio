import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from chain import verify_chain


class ChainVerificationTests(unittest.TestCase):
    def load(self):
        return json.loads((ROOT / "fixtures" / "valid-chain-manifest.json").read_text(encoding="utf-8"))

    def test_valid_chain_passes(self):
        self.assertEqual([], verify_chain(self.load(), root=ROOT / "fixtures"))

    def test_artifact_hash_tampering_is_rejected(self):
        manifest = self.load()
        manifest["artifacts"]["graph"]["sha256"] = "0" * 64
        self.assertIn("graph artifact hash mismatch", verify_chain(manifest, root=ROOT / "fixtures"))

    def test_export_hash_tampering_is_rejected(self):
        manifest = self.load()
        manifest["expected_export_sha256"] = "0" * 64
        self.assertIn("public export hash mismatch", verify_chain(manifest, root=ROOT / "fixtures"))

    def test_path_escape_is_rejected(self):
        manifest = self.load()
        manifest["artifacts"]["ingest"]["path"] = "../README.md"
        errors = verify_chain(manifest, root=ROOT / "fixtures")
        self.assertTrue(any("path escapes manifest root" in error for error in errors))

    def test_contract_drift_is_rejected(self):
        manifest = copy.deepcopy(self.load())
        manifest["unexpected"] = True
        self.assertEqual(["chain manifest fields must match the canonical contract"], verify_chain(manifest, root=ROOT / "fixtures"))


if __name__ == "__main__":
    unittest.main()
