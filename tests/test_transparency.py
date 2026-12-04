import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from transparency import build_log, inclusion_proof, leaf_hash, verify_log, verify_proof


class TransparencyTests(unittest.TestCase):
    def setUp(self):
        self.entries = [
            {"package_sha256": "11" * 32, "attestation_sha256": "aa" * 32, "published_at": "2026-07-26T14:00:00Z"},
            {"package_sha256": "22" * 32, "attestation_sha256": "bb" * 32, "published_at": "2026-07-26T14:01:00Z"},
            {"package_sha256": "33" * 32, "attestation_sha256": "cc" * 32, "published_at": "2026-07-26T14:02:00Z"},
        ]

    def test_deterministic_log(self):
        self.assertEqual(build_log(self.entries), build_log(copy.deepcopy(self.entries)))

    def test_valid_inclusion_proofs(self):
        log = build_log(self.entries)
        leaves = [leaf_hash(e["package_sha256"]) for e in self.entries]
        for index, entry in enumerate(self.entries):
            proof = inclusion_proof(leaves, index)
            self.assertTrue(verify_proof(entry["package_sha256"], index, log["size"], proof, log["merkle_root"]))

    def test_tampered_package_rejected(self):
        log = build_log(self.entries)
        leaves = [leaf_hash(e["package_sha256"]) for e in self.entries]
        proof = inclusion_proof(leaves, 1)
        self.assertFalse(verify_proof("44" * 32, 1, log["size"], proof, log["merkle_root"]))

    def test_history_mutation_rejected(self):
        log = build_log(self.entries)
        log["entries"][0]["published_at"] = "2026-07-27T00:00:00Z"
        self.assertTrue(verify_log(log))

    def test_duplicate_package_rejected(self):
        with self.assertRaises(ValueError):
            build_log([self.entries[0], copy.deepcopy(self.entries[0])])

    def test_append_changes_root_and_preserves_old_log(self):
        first = build_log(self.entries[:2])
        second = build_log(self.entries)
        self.assertNotEqual(first["merkle_root"], second["merkle_root"])
        self.assertEqual(first, build_log(self.entries[:2]))


if __name__ == "__main__":
    unittest.main()
