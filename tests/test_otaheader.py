import importlib
import io
import struct
import unittest
from unittest import mock

from dclwatch import config, otaheader
from tests import otabuild


def inspect(data):
    return otaheader.inspect_file(io.BytesIO(data), len(data))


class Header(unittest.TestCase):
    def test_valid_image(self):
        data = otabuild.image(vid=0xFFF1, pid=0x8001, version=5, version_str="1.5", min_version=1, max_version=4,
                              notes="https://example.invalid/notes")
        out = inspect(data)
        self.assertTrue(out["ok"])
        h = out["header"]
        self.assertEqual((h["vendor_id"], h["product_id"], h["software_version"]), (0xFFF1, 0x8001, 5))
        self.assertEqual((h["software_version_string"], h["min_applicable_version"], h["max_applicable_version"]),
                         ("1.5", 1, 4))
        self.assertEqual(h["release_notes_url"], "https://example.invalid/notes")
        self.assertTrue(out["payload_digest_ok"] and out["payload_size_ok"] and out["total_size_ok"])

    def test_bad_magic(self):
        out = inspect(otabuild.image(magic=0xDEADBEEF))
        self.assertEqual((out["ok"], out["reason"]), (False, "bad_magic"))

    def test_too_short(self):
        self.assertEqual(inspect(b"\x1e\xf1")["reason"], "too_short")

    def test_truncated_tlv(self):
        data = otabuild.image()
        self.assertEqual(inspect(data[:24])["reason"], "tlv_truncated")

    def test_missing_required_field(self):
        out = inspect(otabuild.image(drop=(3,)))
        self.assertEqual(out["reason"], "missing_field")
        self.assertIn("software_version_string", out["detail"])

    def test_wrong_digest_is_reported_not_raised(self):
        out = inspect(otabuild.image(digest=b"\x00" * 32))
        self.assertTrue(out["ok"])
        self.assertFalse(out["payload_digest_ok"])

    def test_payload_size_and_total_size_mismatch(self):
        data = otabuild.image(total_delta=7)
        out = inspect(data)
        self.assertFalse(out["total_size_ok"])
        out = inspect(data + b"extra")
        self.assertFalse(out["payload_size_ok"])

    def test_unknown_digest_type(self):
        self.assertEqual(inspect(otabuild.image(digest_type=99))["reason"], "unknown_digest_type")

    def test_truncated_digest_type(self):
        import hashlib
        payload = b"abc" * 10
        data = otabuild.image(payload=payload, digest_type=2, digest=hashlib.sha256(payload).digest()[:16])
        self.assertTrue(inspect(data)["payload_digest_ok"])

    def test_unknown_tags_and_nested_containers_are_skipped(self):
        nested = b"\x35\x0f" + otabuild.tlv_uint(1, 7) + b"\x18"  # context-tagged structure, tag 15
        out = inspect(otabuild.image(extra=otabuild.tlv_uint(12, 3) + nested))
        self.assertTrue(out["ok"])
        self.assertEqual(out["header"]["unknown_tags"], [12, 15])

    def test_bad_element_type(self):
        out = inspect(otabuild.image(extra=b"\x3f\x0d"))
        self.assertEqual(out["reason"], "tlv_bad_type")

    def test_header_size_out_of_range(self):
        import struct
        data = struct.pack("<IQI", otaheader.MAGIC, 16, 0)
        self.assertEqual(inspect(data)["reason"], "header_size_out_of_range")


class PolicyValues(unittest.TestCase):
    """The identifier and the TLV size cap come from data/policy.json, not from literals in the parser."""

    def tearDown(self):
        importlib.reload(otaheader)

    def test_identifier_and_cap_are_read_from_policy(self):
        with mock.patch.dict(config.policy()["ota_header"], {"file_identifier": "0x0A0B0C0D", "max_header_tlv_bytes": 100}):
            mod = importlib.reload(otaheader)
            self.assertEqual(mod.parse(otabuild.image(magic=0x0A0B0C0D)).fields["vendor_id"], 0xFFF1)
            with self.assertRaises(mod.HeaderError) as err:
                mod.parse(otabuild.image())
            self.assertEqual(err.exception.reason, "bad_magic")
            big = otabuild.image(magic=0x0A0B0C0D, notes="n" * 64)
            self.assertGreater(struct.unpack_from("<I", big, 12)[0], 100)
            with self.assertRaises(mod.HeaderError) as err:
                mod.parse(big)
            self.assertEqual(err.exception.reason, "header_size_out_of_range")


if __name__ == "__main__":
    unittest.main()
