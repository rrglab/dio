import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from checkpoint import sign_checkpoint
from transparency import build_log
from witness import sign_witness, verify_gossip, verify_quorum, verify_witness


class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.log_key = Ed25519PrivateKey.generate()
        self.w1 = Ed25519PrivateKey.generate()
        self.w2 = Ed25519PrivateKey.generate()
        entries = [{"package_sha256": "00" * 32, "attestation_sha256": "11" * 32, "published_at": "2026-07-26T14:00:00Z"}]
        self.log = build_log(entries)
        self.checkpoint = sign_checkpoint(self.log, self.log_key, key_id="log-key-v1", issued_at="2026-07-26T14:01:00Z")

    def test_valid_witness(self):
        att = sign_witness(self.checkpoint, self.w1, witness_id="w1", observed_at="2026-07-26T14:02:00Z")
        self.assertEqual([], verify_witness(att, self.checkpoint, self.w1.public_key()))

    def test_tampered_checkpoint_rejected(self):
        att = sign_witness(self.checkpoint, self.w1, witness_id="w1", observed_at="2026-07-26T14:02:00Z")
        changed = copy.deepcopy(self.checkpoint); changed["merkle_root"] = "ff" * 32
        self.assertTrue(verify_witness(att, changed, self.w1.public_key()))

    def test_signature_tampering_rejected(self):
        att = sign_witness(self.checkpoint, self.w1, witness_id="w1", observed_at="2026-07-26T14:02:00Z")
        att["signature"] = "AAAA"
        self.assertTrue(verify_witness(att, self.checkpoint, self.w1.public_key()))

    def test_split_view_detected(self):
        other = copy.deepcopy(self.checkpoint); other["merkle_root"] = "aa" * 32
        self.assertTrue(verify_gossip([self.checkpoint, other]))

    def test_quorum(self):
        a1 = sign_witness(self.checkpoint, self.w1, witness_id="w1", observed_at="2026-07-26T14:02:00Z")
        a2 = sign_witness(self.checkpoint, self.w2, witness_id="w2", observed_at="2026-07-26T14:02:01Z")
        keys = {"w1": self.w1.public_key(), "w2": self.w2.public_key()}
        self.assertEqual([], verify_quorum(self.checkpoint, [a1, a2], keys, 2))

    def test_duplicate_witness_does_not_meet_quorum(self):
        a1 = sign_witness(self.checkpoint, self.w1, witness_id="w1", observed_at="2026-07-26T14:02:00Z")
        errors = verify_quorum(self.checkpoint, [a1, a1], {"w1": self.w1.public_key()}, 2)
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
