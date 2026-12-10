"""D11-D13 on synthetic payloads, and the shape of the committed test-credential catalogue."""

import base64
import hashlib
import os
import re
import tempfile
import unittest
from pathlib import Path

from dclwatch import config, payloadscan, testcreds

PASSCODE, DISCRIMINATOR = 20202021, 3840


def synthetic_checkout(root: Path) -> dict[str, bytes]:
    """A fake connectedhomeip tree: one certificate (DER + PEM copy), one SEC1 P-256 key, one declaration, one PEM-only cert."""
    att = root / testcreds.DIRECTORIES[0]
    cd = root / testcreds.DIRECTORIES[2]
    att.mkdir(parents=True)
    cd.mkdir(parents=True)
    cert = bytes.fromhex("3082") + os.urandom(300)
    scalar = os.urandom(32)
    curve = bytes((0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07))  # [0] OID prime256v1
    sec1 = testcreds.SEC1_P256_PREFIX + scalar + curve + os.urandom(20)
    decl = bytes.fromhex("3082") + os.urandom(200)
    pem_only = bytes.fromhex("3082") + os.urandom(250)
    (att / "Test-DAC-Cert.der").write_bytes(cert)
    (att / "Test-DAC-Cert.pem").write_bytes(b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(cert) + b"-----END CERTIFICATE-----\n")
    (att / "Test-DAC-Key.der").write_bytes(sec1)
    (cd / "Chip-Test-CD-Example.der").write_bytes(decl)
    (cd / "Chip-Test-CD-Signing-Cert.pem").write_bytes(
        b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(pem_only) + b"-----END CERTIFICATE-----\n")
    return {"cert": cert, "scalar": scalar, "decl": decl, "pem_only": pem_only}


class Catalogue(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parts = synthetic_checkout(Path(tmp.name))
        self.cat = testcreds.build(Path(tmp.name), "0" * 40)

    def test_entries(self):
        by_name = {f["name"].rsplit("/", 1)[-1]: f for f in self.cat["files"]}
        self.assertEqual(sorted(by_name), ["Chip-Test-CD-Example.der", "Chip-Test-CD-Signing-Cert.pem",
                                           "Test-DAC-Cert.der", "Test-DAC-Key.der"])  # PEM copy of a DER is dropped
        key = by_name["Test-DAC-Key.der"]
        self.assertEqual((key["kind"], key["needle"], key["needle_len"]), ("key", "ec_private_scalar", 32))
        self.assertEqual(key["needle_sha256"], hashlib.sha256(self.parts["scalar"]).hexdigest())
        self.assertEqual(by_name["Chip-Test-CD-Example.der"]["kind"], "certification_declaration")
        self.assertEqual(by_name["Chip-Test-CD-Signing-Cert.pem"]["file_sha256"],
                         hashlib.sha256(self.parts["pem_only"]).hexdigest())
        self.assertNotIn(self.parts["scalar"].hex(), str(self.cat))  # only an 8-byte prefix of key material is stored

    def test_matcher_finds_each_needle_and_nothing_else(self):
        m = testcreds.Matcher(self.cat["files"])
        data = os.urandom(5000) + self.parts["scalar"] + b"\0" * 7 + self.parts["cert"] + os.urandom(100)
        self.assertEqual([h["kind"] for h in m.find(data)], ["key", "certificate"])
        truncated = self.parts["cert"][:-1] + bytes([self.parts["cert"][-1] ^ 1])
        self.assertEqual(m.find(os.urandom(1000) + truncated), [])

    def test_d11_labels(self):
        m = testcreds.Matcher(self.cat["files"])
        label, reason, detail = payloadscan.d11_credentials(b"xx" + self.parts["scalar"], m)
        self.assertEqual((label, reason), ("CONFIRMED", "test_private_key"))
        self.assertEqual(detail["matches"], [{"name": "Test-DAC-Key.der", "kind": "key"}])
        self.assertEqual(payloadscan.d11_credentials(b"yy" + self.parts["decl"], m)[:2],
                         ("CONFIRMED", "test_certification_declaration"))
        self.assertEqual(payloadscan.d11_credentials(os.urandom(4096), m), ("NONE-FOUND", "no_test_credential", {}))

    def test_committed_catalogue_shape(self):
        data = testcreds.load()
        self.assertRegex(data["commit"], r"^[0-9a-f]{40}$")
        self.assertIn(data["commit"], config.policy()["payload_scan"]["credentials_source"])
        self.assertTrue(data["files"])
        for f in data["files"]:
            self.assertIn(f["kind"], {"certificate", "key", "certification_declaration"})
            self.assertRegex(f["needle_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(len(f["needle_prefix"]), 2 * testcreds.PREFIX_BYTES)
            if f["needle"] == "ec_private_scalar":
                self.assertEqual(f["needle_len"], 32)
        self.assertEqual(len({f["name"] for f in data["files"]}), len(data["files"]))


class DefaultPasscode(unittest.TestCase):
    cfg = {"default_passcode": PASSCODE, "default_discriminator": DISCRIMINATOR, "max_distance_bytes": 64}

    def test_manual_code_matches_the_sdk_default(self):
        self.assertEqual(payloadscan.manual_code(PASSCODE, DISCRIMINATOR), "34970112332")

    def test_binary_pair(self):
        data = os.urandom(100) + DISCRIMINATOR.to_bytes(2, "little") + b"\0" * 10 + PASSCODE.to_bytes(4, "little")
        self.assertEqual(payloadscan.d12_default_passcode(data, self.cfg),
                         ("NEEDS-REVIEW", "passcode_near_discriminator", {"distance_bytes": 10}))

    def test_text_pair_and_manual_code(self):
        self.assertEqual(payloadscan.d12_default_passcode(b"pin=20202021 disc=3840", self.cfg)[:2],
                         ("NEEDS-REVIEW", "passcode_near_discriminator"))
        self.assertEqual(payloadscan.d12_default_passcode(b"code: 34970112332\0", self.cfg)[:2],
                         ("NEEDS-REVIEW", "default_manual_code"))
        self.assertEqual(payloadscan.d12_default_passcode(b"code: 134970112332\0", self.cfg)[1], "no_default_passcode")

    def test_far_or_missing(self):
        far = PASSCODE.to_bytes(4, "little") + b"\x11" * 65 + DISCRIMINATOR.to_bytes(2, "little")
        self.assertEqual(payloadscan.d12_default_passcode(far, self.cfg), ("NONE-FOUND", "passcode_only", {}))
        self.assertEqual(payloadscan.d12_default_passcode(far, {**self.cfg, "max_distance_bytes": 65})[1],
                         "passcode_near_discriminator")
        self.assertEqual(payloadscan.d12_default_passcode(b"\x11" * 512, self.cfg), ("NONE-FOUND", "no_default_passcode", {}))


class Versions(unittest.TestCase):
    cfg = {"version_rules": [{"library": "libx", "pattern": r"libx v(\d+\.\d+\.\d+)",
                              "cves": [{"id": "CVE-0000-0001", "affected": [[None, "1.2.0"], ["2.0.0", "2.0.5"]]},
                                       {"id": "CVE-0000-0002", "affected": [["2.0.3", "2.1.0"]]}]}]}

    def test_ranges(self):
        self.assertTrue(payloadscan.in_range("1.1.9", None, "1.2.0"))
        self.assertFalse(payloadscan.in_range("1.2.0", None, "1.2.0"))
        self.assertTrue(payloadscan.in_range("1.10.0", "1.2.0", "1.11"))  # numeric, not text, order

    def test_labels(self):
        label, reason, detail = payloadscan.d13_versions(b"\0libx v2.0.4\0libx v1.0.0\0", self.cfg)
        self.assertEqual((label, reason), ("NEEDS-REVIEW", "version_with_cve"))
        self.assertEqual(detail["versions"], [{"library": "libx", "version": "1.0.0", "cves": ["CVE-0000-0001"]},
                                              {"library": "libx", "version": "2.0.4",
                                               "cves": ["CVE-0000-0001", "CVE-0000-0002"]}])
        self.assertEqual(payloadscan.d13_versions(b"libx v2.1.0", self.cfg)[:2], ("NONE-FOUND", "version_without_listed_cve"))
        self.assertEqual(payloadscan.d13_versions(b"nothing", self.cfg), ("NONE-FOUND", "no_version_string", {}))

    def test_policy_rules_are_well_formed(self):
        for rule in config.policy()["payload_scan"]["version_rules"]:
            self.assertEqual(re.compile(rule["pattern"].encode()).groups, 1)
            for cve in rule["cves"]:
                self.assertRegex(cve["id"], r"^CVE-\d{4}-\d+$")
                self.assertTrue(cve["url"].endswith(cve["id"]))
                for start, end in cve["affected"]:
                    self.assertTrue(start is None or payloadscan.version_tuple(start) < payloadscan.version_tuple(end))

    def test_policy_mbedtls_rule_reads_the_library_string(self):
        rules = {r["library"]: r for r in config.policy()["payload_scan"]["version_rules"]}
        out = payloadscan.d13_versions(b"\0Mbed TLS 2.16.0\0", {"version_rules": [rules["mbedtls"]]})
        self.assertEqual(out[2]["versions"][0]["version"], "2.16.0")


if __name__ == "__main__":
    unittest.main()
