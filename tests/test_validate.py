import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from validate import validate_document  # noqa: E402


class ValidateDocumentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.valid = json.loads((ROOT / "fixtures" / "valid-case.json").read_text(encoding="utf-8"))
        cls.invalid_grade_e = json.loads((ROOT / "fixtures" / "invalid-grade-e-publication.json").read_text(encoding="utf-8"))

    def test_valid_fixture_passes(self):
        self.assertEqual(validate_document(self.valid), [])

    def test_grade_e_publication_fails(self):
        errors = validate_document(self.invalid_grade_e)
        self.assertTrue(any("Grade E" in error for error in errors))

    def test_unknown_root_field_fails(self):
        case = deepcopy(self.valid)
        case["unexpected"] = True
        self.assertTrue(any("unknown keys" in error for error in validate_document(case)))

    def test_edge_without_evidence_fails(self):
        case = deepcopy(self.valid)
        case["edges"][0]["evidence_refs"] = []
        self.assertTrue(any("at least one evidence reference" in error for error in validate_document(case)))

    def test_serious_claim_without_approvals_fails(self):
        case = deepcopy(self.valid)
        assessment = case["assessments"][0]
        assessment["statement_type"] = "misconduct"
        assessment["evidence_grade"] = "A"
        self.assertTrue(any("mandatory approvals" in error for error in validate_document(case)))

    def test_uncertainty_order_is_enforced(self):
        case = deepcopy(self.valid)
        case["assessments"][0]["uncertainty"] = {"method": "bad", "low": 0.8, "point": 0.3, "high": 0.5}
        self.assertTrue(any("low <= point <= high" in error for error in validate_document(case)))


if __name__ == "__main__":
    unittest.main()
