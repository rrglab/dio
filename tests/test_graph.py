import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from graph import validate_graph


class GraphValidationTests(unittest.TestCase):
    def load(self, name):
        return json.loads((ROOT / "fixtures" / name).read_text(encoding="utf-8"))

    def test_valid_graph_passes(self):
        self.assertEqual([], validate_graph(self.load("valid-graph.json")))

    def test_unknown_evidence_reference_is_rejected(self):
        errors = validate_graph(self.load("invalid-graph-missing-evidence.json"))
        self.assertIn("edges[0] references unknown evidence", errors)

    def test_duplicate_actor_is_rejected(self):
        bundle = self.load("valid-graph.json")
        bundle["actors"].append(bundle["actors"][0].copy())
        self.assertTrue(any(error.startswith("duplicate actor id:") for error in validate_graph(bundle)))

    def test_actor_content_tampering_is_rejected(self):
        bundle = self.load("valid-graph.json")
        bundle["actors"][0]["name"] = "Changed Foundation"
        self.assertIn("actors[0].id does not match canonical actor content", validate_graph(bundle))

    def test_edge_requires_evidence(self):
        bundle = self.load("valid-graph.json")
        bundle["edges"][0]["evidence_refs"] = []
        errors = validate_graph(bundle)
        self.assertIn("edges[0].evidence_refs must be non-empty", errors)

    def test_unknown_fields_are_rejected(self):
        bundle = self.load("valid-graph.json")
        bundle["edges"][0]["inferred_causation"] = True
        self.assertTrue(any("edges[0] contains unknown fields" in error for error in validate_graph(bundle)))


if __name__ == "__main__":
    unittest.main()
