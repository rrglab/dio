import copy
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from checkpoint import consistency_proof, sign_checkpoint, verify_checkpoint, verify_consistency
from transparency import build_log


def entry(n: int) -> dict[str, str]:
    return {
        "package_sha256": f"{n:064x}",
        "attestation_sha256": f"{n + 100:064x}",
        "published_at": f"2026-07-26T14:{n:02d}:00Z",
    }


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.old = build_log([entry(1), entry(2)])
        self.new = build_log([entry(1), entry(2), entry(3), entry(4)])

    def test_signed_checkpoint_verifies(self):
        cp = sign_checkpoint(self.old, self.key, key_id="log-key-v1", issued_at="2026-07-26T14:40:00Z")
        self.assertEqual([], verify_checkpoint(cp, self.key.public_key(), self.old))

    def test_checkpoint_signature_tampering_rejected(self):
        cp = sign_checkpoint(self.old, self.key, key_id="log-key-v1", issued_at="2026-07-26T14:40:00Z")
        cp["tree_size"] += 1
        self.assertIn("invalid checkpoint signature", verify_checkpoint(cp, self.key.public_key()))

    def test_checkpoint_log_substitution_rejected(self):
        cp = sign_checkpoint(self.old, self.key, key_id="log-key-v1", issued_at="2026-07-26T14:40:00Z")
        self.assertIn("checkpoint does not match transparency log", verify_checkpoint(cp, self.key.public_key(), self.new))

    def test_append_only_consistency_verifies(self):
        proof = consistency_proof(self.old, self.new)
        self.assertEqual([], verify_consistency(self.old, proof))

    def test_rewritten_history_rejected(self):
        rewritten = build_log([entry(9), entry(2), entry(3)])
        with self.assertRaisesRegex(ValueError, "not an append-only extension"):
            consistency_proof(self.old, rewritten)

    def test_consistency_proof_tampering_rejected(self):
        proof = consistency_proof(self.old, self.new)
        proof = copy.deepcopy(proof)
        proof["new_root"] = "0" * 64
        self.assertIn("consistency proof mismatch", verify_consistency(self.old, proof))


if __name__ == "__main__":
    unittest.main()
