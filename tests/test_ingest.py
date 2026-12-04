import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from canonical import canonical_bytes, content_id, sha256_hex
from ingest import validate_envelope, verified_normalized


class CanonicalizationTests(unittest.TestCase):
    def test_key_order_and_whitespace_are_deterministic(self):
        left = {"b": "  two   words ", "a": 1}
        right = {"a": 1, "b": "two words"}
        self.assertEqual(canonical_bytes(left), canonical_bytes(right))
        self.assertEqual(sha256_hex(left), sha256_hex(right))

    def test_content_id_is_prefixed_sha256(self):
        identifier = content_id("evidence", {"source": "journal", "record": 1})
        self.assertRegex(identifier, r"^evidence_[a-f0-9]{64}$")

    def test_unknown_identifier_kind_is_rejected(self):
        with self.assertRaises(ValueError):
            content_id("claim", {})


class IngestTests(unittest.TestCase):
    def load(self, name):
        return json.loads((ROOT / "fixtures" / name).read_text(encoding="utf-8"))

    def test_valid_envelope_passes(self):
        envelope = self.load("valid-ingest-envelope.json")
        self.assertEqual([], validate_envelope(envelope))
        normalized = verified_normalized(envelope)
        self.assertEqual("Meeting with ministry", normalized["payload"]["text"])

    def test_hash_mismatch_is_rejected(self):
        envelope = self.load("invalid-ingest-hash.json")
        self.assertIn("payload_sha256 does not match canonical payload", validate_envelope(envelope))

    def test_unknown_fields_are_rejected(self):
        envelope = self.load("valid-ingest-envelope.json")
        envelope["trust_me"] = True
        self.assertTrue(any("unknown envelope fields" in item for item in validate_envelope(envelope)))

    def test_timezone_is_required(self):
        envelope = self.load("valid-ingest-envelope.json")
        envelope["captured_at"] = "2026-07-26T11:35:00"
        self.assertIn("captured_at must include timezone", validate_envelope(envelope))


if __name__ == "__main__":
    unittest.main()
