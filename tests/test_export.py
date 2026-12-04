import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from canonical import sha256_hex
from export import export_public


class PublicExportTests(unittest.TestCase):
    def load(self):
        return json.loads((ROOT / "fixtures" / "valid-publication-bundle.json").read_text(encoding="utf-8"))

    def test_allow_record_is_exported_with_provenance(self):
        result = export_public(self.load())
        self.assertEqual("dio.public-export.v1", result["contract_version"])
        self.assertEqual(1, len(result["records"]))
        record = result["records"][0]
        self.assertTrue(record["receipt_id"].startswith("receipt_"))
        self.assertTrue(record["assessment_id"].startswith("assessment_"))
        body = {key: value for key, value in result.items() if key != "export_sha256"}
        self.assertEqual(sha256_hex(body), result["export_sha256"])

    def test_grade_filter_is_deterministic(self):
        self.assertEqual([], export_public(self.load(), grades={"A"})["records"])
        self.assertEqual(1, len(export_public(self.load(), grades={"B"})["records"]))

    def test_claim_type_filter_is_deterministic(self):
        self.assertEqual([], export_public(self.load(), claim_types={"funding"})["records"])
        self.assertEqual(1, len(export_public(self.load(), claim_types={"association"})["records"]))

    def test_non_allow_receipts_are_not_exported(self):
        bundle = self.load()
        receipt = bundle["receipts"][0]
        receipt["decision"] = "DENY"
        from canonical import content_id
        receipt["id"] = content_id("receipt", {k: v for k, v in receipt.items() if k != "id"})
        self.assertEqual([], export_public(bundle)["records"])

    def test_invalid_bundle_cannot_be_exported(self):
        bundle = self.load()
        bundle["assessments"][0]["evidence_grade"] = "E"
        with self.assertRaises(ValueError):
            export_public(bundle)


if __name__ == "__main__":
    unittest.main()
