"""D1-D13 on synthetic entries: each check has a positive case, a negative case and the label it must give."""

import base64
import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path

from dclwatch import checks, otaheader
from tests import otabuild

VID, PID, SV = 0x1234, 0x5678, 3  # not real identifiers


def version(**kw):
    rec = {"vid": VID, "pid": PID, "softwareVersion": SV, "softwareVersionString": "3.0", "otaUrl": "https://fw.test/a.ota",
           "softwareVersionValid": True, "otaChecksumType": 1, "minApplicableSoftwareVersion": 1,
           "maxApplicableSoftwareVersion": 2}
    rec.update(kw)
    return rec


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def served(self, body, ledger=None, outcome="ok", hops=None, keep=True, compliance=(2,), **vkw):
        """An entry whose URL served ``body``; the ledger checksum/size match it unless ``vkw`` overrides them."""
        digest = hashlib.sha256(body)
        v = version(**{"otaFileSize": str(len(body)), "otaChecksum": base64.b64encode(digest.digest()).decode(), **vkw})
        rec = {"url": v["otaUrl"], "scheme": "https", "hops": hops or [{"scheme": "https", "status": 200}],
               "outcome": outcome}
        image = None
        if outcome == "ok":
            rec.update(status=200, size=len(body), sha256=digest.hexdigest(),
                       sha256_b64=base64.b64encode(digest.digest()).decode(),
                       ota=otaheader.inspect_file(io.BytesIO(body), len(body)))
            if keep:
                image = Path(self.tmp.name, digest.hexdigest())
                image.write_bytes(body)
        records = [{"softwareVersionCertificationStatus": s} for s in compliance]
        return checks.Entry(v, rec, records, image, True, bool(records))

    def good(self, **kw):
        return otabuild.image(vid=VID, pid=PID, version=SV, version_str="3.0", **kw)


class D1Transport(Base):
    def test_reachable_https_is_none_found(self):
        self.assertEqual(checks.d1_transport(self.served(self.good())), ("NONE-FOUND", "reachable"))

    def test_plain_http_is_confirmed(self):
        e = self.served(self.good())
        e.fetch["scheme"] = "http"
        self.assertEqual(checks.d1_transport(e), ("CONFIRMED", "plain_http"))

    def test_redirect_to_http_is_confirmed(self):
        e = self.served(self.good(), hops=[{"scheme": "https", "status": 302}, {"scheme": "http", "status": 200}])
        self.assertEqual(checks.d1_transport(e), ("CONFIRMED", "redirect_to_http"))

    def test_status_classes(self):
        e = self.served(b"", outcome="http_error")
        e.fetch["status"] = 404
        self.assertEqual(checks.d1_transport(e), ("CONFIRMED", "http_gone"))
        e.fetch["status"] = 403
        self.assertEqual(checks.d1_transport(e), ("NEEDS-REVIEW", "http_4xx_refused"))
        e.fetch["status"] = 502
        self.assertEqual(checks.d1_transport(e), ("NEEDS-REVIEW", "http_5xx"))

    def test_too_large_is_reachable(self):
        # the server answered with the file; only the download was stopped at the size limit
        self.assertEqual(checks.d1_transport(self.served(b"", outcome="too_large")), ("NONE-FOUND", "reachable"))

    def test_robots_and_unfetched_are_unverifiable(self):
        self.assertEqual(checks.d1_transport(self.served(b"", outcome="robots_disallowed"))[0], "UNVERIFIABLE")
        e = self.served(b"")
        e.fetch = None
        self.assertEqual(checks.d1_transport(e), ("UNVERIFIABLE", "not_fetched"))

    def test_tls_error_is_confirmed(self):
        self.assertEqual(checks.d1_transport(self.served(b"", outcome="tls")), ("CONFIRMED", "tls_error"))


class D2D3Ledger(Base):
    def test_equal_size_and_checksum(self):
        e = self.served(self.good())
        self.assertEqual(checks.d2_size(e), ("NONE-FOUND", "size_equal"))
        self.assertEqual(checks.d3_checksum(e), ("NONE-FOUND", "checksum_equal"))

    def test_wrong_size_field_with_matching_checksum(self):
        body = self.good()
        e = self.served(body)
        e.version["otaFileSize"] = str(len(body) + 1)
        self.assertEqual(checks.d2_size(e), ("CONFIRMED", "size_field_wrong"))

    def test_different_file_served(self):
        e = self.served(self.good())
        e.version.update(otaFileSize="7", otaChecksum=base64.b64encode(b"\0" * 32).decode())
        self.assertEqual(checks.d2_size(e), ("CONFIRMED", "size_mismatch"))
        self.assertEqual(checks.d3_checksum(e), ("CONFIRMED", "checksum_mismatch"))

    def test_missing_fields_are_confirmed_without_download(self):
        e = self.served(b"", outcome="robots_disallowed", otaFileSize="", otaChecksum="")
        self.assertEqual(checks.d2_size(e), ("CONFIRMED", "size_missing"))
        self.assertEqual(checks.d3_checksum(e), ("CONFIRMED", "checksum_missing"))

    def test_not_downloaded_is_unverifiable(self):
        e = self.served(b"", outcome="too_large", otaFileSize="9", otaChecksum="AA==")
        self.assertEqual(checks.d2_size(e), ("UNVERIFIABLE", "not_downloaded_too_large"))
        self.assertEqual(checks.d3_checksum(e)[0], "UNVERIFIABLE")

    def test_hex_encoded_checksum(self):
        body = self.good()
        e = self.served(body, otaChecksum=hashlib.sha256(body).hexdigest().upper())
        self.assertEqual(checks.d3_checksum(e), ("CONFIRMED", "checksum_hex_not_base64"))
        self.assertTrue(checks.published_artifact(e))

    def test_checksum_type(self):
        body = self.good()
        e = self.served(body, otaChecksumType=0)
        self.assertEqual(checks.d3_checksum(e), ("CONFIRMED", "checksum_type_missing"))
        e = self.served(body, otaChecksumType=99)
        self.assertEqual(checks.d3_checksum(e), ("UNVERIFIABLE", "checksum_type_unknown"))

    def test_other_digest_type_is_recomputed_from_the_image(self):
        body = self.good()
        e = self.served(body, otaChecksumType=7, otaChecksum=base64.b64encode(hashlib.sha384(body).digest()).decode())
        self.assertEqual(checks.d3_checksum(e), ("NONE-FOUND", "checksum_equal"))
        e = self.served(body, keep=False, otaChecksumType=7, otaChecksum="AA==")
        self.assertEqual(checks.d3_checksum(e), ("UNVERIFIABLE", "image_not_kept"))


class D4Header(Base):
    def test_valid(self):
        self.assertEqual(checks.d4_header(self.served(self.good())), ("NONE-FOUND", "header_valid"))

    def test_published_file_without_identifier_is_confirmed(self):
        body = b"PK\x03\x04" + b"zip-bytes" * 10
        self.assertEqual(checks.d4_header(self.served(body)), ("CONFIRMED", "not_ota_image_zip"))

    def test_other_content_served_is_unverifiable(self):
        e = self.served(b"<!DOCTYPE html><p>moved</p>", otaChecksum=base64.b64encode(b"\1" * 32).decode())
        self.assertEqual(checks.d4_header(e), ("UNVERIFIABLE", "served_other_content_html"))

    def test_broken_structure_and_sizes(self):
        self.assertEqual(checks.d4_header(self.served(self.good(drop=(4,)))), ("CONFIRMED", "missing_field"))
        self.assertEqual(checks.d4_header(self.served(self.good(total_delta=5))), ("CONFIRMED", "total_size_mismatch"))


class D5D6D7Header(Base):
    def test_identity(self):
        self.assertEqual(checks.d5_identity(self.served(self.good())), ("NONE-FOUND", "identity_equal"))
        self.assertEqual(checks.d5_identity(self.served(otabuild.image(vid=VID, pid=PID + 1, version=SV, version_str="3.0"))),
                         ("CONFIRMED", "pid_mismatch"))
        self.assertEqual(checks.d5_identity(self.served(otabuild.image(vid=VID, pid=PID, version=SV, version_str="3"))),
                         ("CONFIRMED", "version_string_mismatch"))
        self.assertEqual(checks.d5_identity(self.served(otabuild.image(vid=VID + 1, pid=PID, version=SV, version_str="3.0"))),
                         ("CONFIRMED", "vid_mismatch"))

    def test_test_vendor_id_in_header(self):
        e = self.served(otabuild.image(vid=0xFFF1, pid=PID, version=SV, version_str="3.0"))
        self.assertEqual(checks.d5_identity(e), ("CONFIRMED", "vid_is_test_vendor"))

    def test_digest(self):
        self.assertEqual(checks.d6_digest(self.served(self.good())), ("NONE-FOUND", "digest_equal"))
        self.assertEqual(checks.d6_digest(self.served(self.good(digest=b"\0" * 32))), ("CONFIRMED", "digest_mismatch"))

    def test_range(self):
        self.assertEqual(checks.d7_range(self.served(self.good())), ("NONE-FOUND", "header_range_absent"))
        self.assertEqual(checks.d7_range(self.served(self.good(min_version=1, max_version=2))), ("NONE-FOUND", "range_equal"))
        self.assertEqual(checks.d7_range(self.served(self.good(min_version=0, max_version=2))), ("CONFIRMED", "min_mismatch"))
        self.assertEqual(checks.d7_range(self.served(self.good(min_version=1, max_version=9))), ("CONFIRMED", "max_mismatch"))

    def test_without_header_all_unverifiable(self):
        e = self.served(b"PK\x03\x04data")
        for fn in (checks.d5_identity, checks.d6_digest, checks.d7_range):
            self.assertEqual(fn(e), ("UNVERIFIABLE", "no_valid_header"))
        e = self.served(b"", outcome="http_error")
        self.assertEqual(checks.d5_identity(e), ("UNVERIFIABLE", "not_downloaded_http_error"))


class D8D9Status(Base):
    def test_invalid_version_still_served(self):
        self.assertEqual(checks.d8_invalid_served(self.served(self.good())), ("NONE-FOUND", "version_valid"))
        self.assertEqual(checks.d8_invalid_served(self.served(self.good(), softwareVersionValid=False)),
                         ("CONFIRMED", "invalid_served_same_artifact"))
        e = self.served(self.good(), softwareVersionValid=False, otaChecksum=base64.b64encode(b"\2" * 32).decode())
        self.assertEqual(checks.d8_invalid_served(e), ("NEEDS-REVIEW", "invalid_served_other_artifact"))
        e = self.served(b"", outcome="http_error", softwareVersionValid=False)
        self.assertEqual(checks.d8_invalid_served(e), ("NONE-FOUND", "invalid_not_served"))
        e = self.served(b"", outcome="robots_disallowed", softwareVersionValid=False)
        self.assertEqual(checks.d8_invalid_served(e)[0], "UNVERIFIABLE")

    def test_compliance(self):
        self.assertEqual(checks.d9_compliance(self.served(self.good())), ("NONE-FOUND", "compliance_record_present"))
        self.assertEqual(checks.d9_compliance(self.served(self.good(), compliance=(3,))), ("CONFIRMED", "served_revoked"))
        e = self.served(self.good(), compliance=())
        self.assertEqual(checks.d9_compliance(e), ("CONFIRMED", "served_product_not_certified"))
        e.product_certified = True
        self.assertEqual(checks.d9_compliance(e), ("CONFIRMED", "served_version_not_certified"))
        e.compliance_complete = False
        self.assertEqual(checks.d9_compliance(e), ("UNVERIFIABLE", "compliance_snapshot_incomplete"))
        e = self.served(b"", outcome="http_error", compliance=())
        self.assertEqual(checks.d9_compliance(e), ("NONE-FOUND", "not_served"))


class D10Payload(Base):
    def test_classes(self):
        plain = b"firmware string table\0" * 3000
        self.assertEqual(checks.d10_payload(self.served(self.good(payload=plain)))[0], ("NONE-FOUND", "plaintext"))
        random = os.urandom(64 * 1024)
        self.assertEqual(checks.d10_payload(self.served(self.good(payload=random)))[0], ("UNVERIFIABLE", "encrypted"))
        xz = bytes.fromhex("fd377a585a00") + random
        self.assertEqual(checks.d10_payload(self.served(self.good(payload=xz)))[0], ("UNVERIFIABLE", "compressed_xz"))

    def test_without_image(self):
        self.assertEqual(checks.d10_payload(self.served(self.good(), keep=False))[0], ("UNVERIFIABLE", "image_not_kept"))

    def test_evaluate_covers_d1_to_d13(self):
        out = checks.evaluate(self.served(self.good()))
        self.assertEqual(sorted(k for k in out if k != "payload"), sorted(f"D{i}" for i in range(1, 14)))
        labels = {"CONFIRMED", "NEEDS-REVIEW", "UNVERIFIABLE", "NONE-FOUND"}
        self.assertTrue(all(out[k]["label"] in labels for k in out if k != "payload"))

    def test_payload_scans_follow_d10(self):
        plain = b"firmware string table\0" * 3000 + (20202021).to_bytes(4, "little") + b"\0\0" + (3840).to_bytes(2, "little")
        out = checks.evaluate(self.served(self.good(payload=plain)))
        self.assertEqual(out["D12"], {"label": "NEEDS-REVIEW", "reason": "passcode_near_discriminator"})
        self.assertEqual(out["D11"]["label"], "NONE-FOUND")
        self.assertEqual(out["payload"]["scan"]["D12"], {"distance_bytes": 2})
        out = checks.evaluate(self.served(self.good(payload=os.urandom(64 * 1024))))
        self.assertEqual({out[c]["reason"] for c in ("D11", "D12", "D13")}, {"encrypted"})
        self.assertEqual({out[c]["label"] for c in ("D11", "D12", "D13")}, {"UNVERIFIABLE"})


if __name__ == "__main__":
    unittest.main()
