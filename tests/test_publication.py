import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from canonical import content_id
from publication import validate_publication


class PublicationTests(unittest.TestCase):
    def load(self):
        return json.loads((ROOT / "fixtures" / "valid-publication-bundle.json").read_text(encoding="utf-8"))

    def rehash_assessment(self, item):
        item["id"] = content_id("assessment", {k: v for k, v in item.items() if k != "id"})

    def rehash_receipt(self, item):
        item["id"] = content_id("receipt", {k: v for k, v in item.items() if k != "id"})

    def test_valid_bundle_passes(self):
        self.assertEqual([], validate_publication(self.load()))

    def test_grade_e_cannot_be_published(self):
        bundle = self.load()
        assessment = bundle["assessments"][0]
        assessment["evidence_grade"] = "E"
        self.rehash_assessment(assessment)
        receipt = bundle["receipts"][0]
        receipt["assessment_id"] = assessment["id"]
        self.rehash_receipt(receipt)
        self.assertIn("Grade E evidence cannot be published", validate_publication(bundle))

    def test_allow_requires_governance_chain(self):
        bundle = self.load()
        receipt = bundle["receipts"][0]
        receipt["reht"] = "DENIED"
        self.rehash_receipt(receipt)
        self.assertIn("ALLOW requires VAIG pass, REHT clearance and human approval", validate_publication(bundle))

    def test_serious_claim_requires_legal_editorial_approval(self):
        bundle = self.load()
        assessment = bundle["assessments"][0]
        assessment["claim_type"] = "improper_influence"
        assessment["serious"] = True
        self.rehash_assessment(assessment)
        receipt = bundle["receipts"][0]
        receipt["assessment_id"] = assessment["id"]
        receipt["legal_editorial_approved"] = False
        self.rehash_receipt(receipt)
        self.assertIn("serious public claims require legal/editorial approval", validate_publication(bundle))

    def test_unknown_superseded_assessment_is_rejected(self):
        bundle = self.load()
        assessment = bundle["assessments"][0]
        assessment["supersedes"] = "assessment_" + "f" * 64
        self.rehash_assessment(assessment)
        receipt = bundle["receipts"][0]
        receipt["assessment_id"] = assessment["id"]
        self.rehash_receipt(receipt)
        self.assertTrue(any("supersedes references unknown assessment" in error for error in validate_publication(bundle)))

    def test_tampered_assessment_id_is_rejected(self):
        bundle = self.load()
        bundle["assessments"][0]["statement"] = "Changed after approval"
        self.assertTrue(any("assessment id mismatch" in error for error in validate_publication(bundle)))

    def test_duplicate_receipt_is_rejected(self):
        bundle = self.load()
        bundle["receipts"].append(copy.deepcopy(bundle["receipts"][0]))
        self.assertTrue(any("duplicate publication receipt" in error for error in validate_publication(bundle)))


if __name__ == "__main__":
    unittest.main()
