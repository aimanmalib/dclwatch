"""D10 helpers: entropy, block sampling, signatures and thresholds read from the policy."""

import io
import os
import unittest

from dclwatch import config, payload


class Entropy(unittest.TestCase):
    def test_bounds(self):
        self.assertEqual(payload.entropy(b""), 0.0)
        self.assertEqual(payload.entropy(b"\0" * 100), 0.0)
        self.assertAlmostEqual(payload.entropy(bytes(range(256))), 8.0)

    def test_sampling_is_even_and_bounded(self):
        self.assertEqual(payload.sample_offsets(0, 4096, 4), [])
        self.assertEqual(payload.sample_offsets(100, 4096, 4), [0])
        self.assertEqual(payload.sample_offsets(3 * 4096, 4096, 4), [0, 4096, 8192])
        offsets = payload.sample_offsets(1000 * 4096, 4096, 4)
        self.assertEqual(offsets, [0, 250 * 4096, 500 * 4096, 750 * 4096])

    def test_thresholds_come_from_the_policy(self):
        cfg = dict(config.policy()["payload"])
        data = os.urandom(32 * 4096)
        self.assertEqual(payload.classify(io.BytesIO(data), 0, len(data))["class"], "encrypted")
        cfg["encrypted_random_share_min"] = 1.01  # unreachable share: nothing can be called encrypted
        self.assertEqual(payload.classify(io.BytesIO(data), 0, len(data), cfg)["class"], "plaintext")

    def test_signature_at_payload_offset(self):
        data = b"HDR!" + bytes.fromhex("1f8b08") + os.urandom(8192)
        info = payload.classify(io.BytesIO(data), 4, len(data) - 4)
        self.assertEqual((info["class"], info["format"]), ("compressed", "gzip"))


if __name__ == "__main__":
    unittest.main()
