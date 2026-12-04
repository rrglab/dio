import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from case_package import build_package, verify_package

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    return json.loads((ROOT / "fixtures" / name).read_text(encoding="utf-8"))


class CasePackageTests(unittest.TestCase):
    def setUp(self):
        self.package = build_package(
            load("valid-ingest-envelope.json"),
            load("valid-graph.json"),
            load("valid-publication-bundle.json"),
        )

    def test_package_is_valid(self):
        self.assertEqual([], verify_package(self.package))

    def test_build_is_deterministic(self):
        rebuilt = build_package(
            load("valid-ingest-envelope.json"),
            load("valid-graph.json"),
            load("valid-publication-bundle.json"),
        )
        self.assertEqual(self.package, rebuilt)

    def test_artifact_tampering_is_detected(self):
        changed = copy.deepcopy(self.package)
        changed["artifacts"]["graph"]["actors"][0]["name"] = "Changed"
        self.assertTrue(verify_package(changed))

    def test_report_tampering_is_detected(self):
        changed = copy.deepcopy(self.package)
        changed["verification_report"]["status"] = "UNVERIFIED"
        self.assertIn("verification_report mismatch", verify_package(changed))

    def test_unknown_fields_are_rejected(self):
        changed = copy.deepcopy(self.package)
        changed["extra"] = True
        self.assertTrue(verify_package(changed))


if __name__ == "__main__":
    unittest.main()
