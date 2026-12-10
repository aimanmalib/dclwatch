"""`dclwatch check` and `dclwatch report` over a synthetic cached run (no network)."""

import base64
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from dclwatch import cli, config, findings, otaheader, summary
from dclwatch.anon import AliasMap
from dclwatch.dcl import write_json
from dclwatch.fetch import url_key
from tests import otabuild

VID, PID = 0x1234, 0x5678
SECRET_HOST = "fw.secret-vendor.test"


class CachedRun(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = Path(self.tmp.name, "cache")
        self.run_dir = self.cache / "runs" / "1"
        ledger = self.run_dir / "ledger"
        good = otabuild.image(vid=VID, pid=PID, version=2, version_str="2.0")
        bad = otabuild.image(vid=0xFFF1, pid=PID, version=3, version_str="3.0")
        for sv, body, valid in ((2, good, True), (3, bad, False)):
            url = f"https://{SECRET_HOST}/v{sv}.ota"
            digest = hashlib.sha256(body)
            write_json(ledger / "version" / f"{VID}-{PID}-{sv}.json", {"modelVersion": {
                "vid": VID, "pid": PID, "softwareVersion": sv, "softwareVersionString": f"{sv}.0", "otaUrl": url,
                "otaFileSize": str(len(body)), "otaChecksum": base64.b64encode(digest.digest()).decode(),
                "otaChecksumType": 1, "softwareVersionValid": valid}})
            (self.cache / "ota").mkdir(parents=True, exist_ok=True)
            (self.cache / "ota" / digest.hexdigest()).write_bytes(body)
            write_json(self.run_dir / "fetch" / f"{url_key(url)}.json", {
                "url": url, "scheme": "https", "hops": [{"scheme": "https", "status": 200}], "outcome": "ok",
                "status": 200, "size": len(body), "sha256": digest.hexdigest(),
                "sha256_b64": base64.b64encode(digest.digest()).decode(),
                "ota": otaheader.inspect_file(io.BytesIO(body), len(body)), "image_kept": True})
        write_json(ledger / "version" / f"{VID}-{PID}-1.json", {"modelVersion": {"vid": VID, "pid": PID, "softwareVersion": 1}})
        write_json(ledger / "compliance" / "page-0000.json", {"complianceInfo": [
            {"vid": VID, "pid": PID, "softwareVersion": 2, "certificationType": "matter",
             "softwareVersionCertificationStatus": 2}]})
        write_json(self.run_dir / "meta.json", {"started_at": "2026-12-10T00:00:00Z", "crawl": {"complete": True}})
        aliases = AliasMap(self.cache / "anon.json")
        aliases.vendor(VID, "Secret Vendor Inc")
        aliases.host(VID, SECRET_HOST)
        aliases.save()
        self.out = Path(self.tmp.name, "results", "run1_findings.json")

    def cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cache", str(self.cache), *argv])
        return rc, buf.getvalue()

    def test_check_writes_counts_and_aliases_only(self):
        rc, _ = self.cli("check", "--run", "1", "-o", str(self.out))
        self.assertEqual(rc, 0)
        data = json.loads(self.out.read_text())
        self.assertEqual(data["entries"], 2)
        self.assertEqual(sorted(data["checks"], key=lambda c: int(c[1:])), [f"D{i}" for i in range(1, 14)])
        d5, d8, d9 = (data["checks"][k] for k in ("D5", "D8", "D9"))
        self.assertEqual(d5["by_reason"], {"CONFIRMED:vid_is_test_vendor": 1, "NONE-FOUND:identity_equal": 1})
        self.assertEqual(d8["by_label"]["CONFIRMED"], 1)
        self.assertEqual(d8["risk_label"], "NEEDS-REVIEW")
        self.assertEqual(d9["by_reason"]["CONFIRMED:served_version_not_certified"], 1)
        self.assertEqual(d5["examples"], {"CONFIRMED": ["V001-P01/s3"]})  # 3rd of versions 1, 2, 3
        text = self.out.read_text()
        for private in (SECRET_HOST, "Secret Vendor", str(VID), str(PID), "https://"):
            self.assertNotIn(private, text)

    def test_trace_stays_in_the_cache(self):
        self.cli("check", "--run", "1", "-o", str(self.out))
        trace = json.loads((self.run_dir / "findings-trace.json").read_text())
        self.assertEqual({t["alias"] for t in trace}, {"V001-P01/s2", "V001-P01/s3"})
        self.assertTrue(all(t["otaUrl"].startswith(f"https://{SECRET_HOST}/") for t in trace))

    def test_findings_refused_when_a_private_string_would_leak(self):
        public, _, aliases = findings.build(self.run_dir, 1, self.cache)
        public["note"] = f"served by {SECRET_HOST}"
        self.assertEqual(summary.leaks(public, aliases.secrets(), findings.vocabulary(), keys=True), [SECRET_HOST])

    def test_write_refuses_and_writes_nothing_when_a_private_string_would_leak(self):
        real_build = findings.build

        def leaky_build(*args):
            public, trace, aliases = real_build(*args)
            public["note"] = "image from Secret Vendor Inc"
            return public, trace, aliases

        findings.build = leaky_build
        self.addCleanup(setattr, findings, "build", real_build)
        with self.assertRaises(ValueError):
            findings.write(self.run_dir, 1, self.cache, self.out)
        self.assertFalse(self.out.exists())
        self.assertFalse((self.run_dir / "findings-trace.json").exists())

    def test_payload_share_range_per_class(self):
        public, trace, _ = findings.build(self.run_dir, 1, self.cache)
        rng = public["payload_share_range"]
        threshold = float(config.policy()["payload"]["encrypted_random_share_min"])
        self.assertEqual(rng["encrypted_random_share_min"], threshold)
        shares = [t["payload"]["random_block_share"] for t in trace if t["payload"]]
        row = rng["classes"]["plaintext"]
        self.assertEqual((row["entries"], row["min"], row["max"]), (len(shares), round(min(shares), 4), round(max(shares), 4)))
        self.assertEqual(row["margin_to_threshold"], round(threshold - max(shares), 4))
        ranges = findings.share_ranges({"plaintext": [0.0, 0.8281], "encrypted": [0.9272, 1.0], "compressed_gzip": [0.99]}, 0.9)
        self.assertEqual(ranges["classes"]["plaintext"]["margin_to_threshold"], 0.0719)
        self.assertEqual(ranges["classes"]["encrypted"], {"entries": 2, "min": 0.9272, "max": 1.0, "margin_to_threshold": 0.0272})
        self.assertNotIn("margin_to_threshold", ranges["classes"]["compressed_gzip"])

    def test_concentration_counts_entries_and_vendors_without_naming_them(self):
        conf, none = {"label": "CONFIRMED", "reason": "x"}, {"label": "NONE-FOUND", "reason": "y"}
        trace = [{"alias": "V001-P01/s1", "results": {"D2": conf, "D3": conf}},
                 {"alias": "V001-P02/s1", "results": {"D2": conf, "D3": none}},
                 {"alias": "V002-P01/s1", "results": {"D2": conf, "D3": none}},
                 {"alias": "V003-P01/s1", "results": {"D2": none, "D3": none}}]
        c = findings.concentration(trace)
        self.assertEqual((c["entries_any_confirmed"], c["vendors_any_confirmed"], c["vendors_with_entries"]), (3, 2, 3))
        self.assertEqual(c["by_check"]["D2"], {"confirmed": 3, "vendors": 2, "top_vendor_share": 0.6667})
        self.assertEqual(c["by_check"]["D3"], {"confirmed": 1, "vendors": 1, "top_vendor_share": 1.0})
        self.assertNotIn("V001", json.dumps(c))
        public, _, _ = findings.build(self.run_dir, 1, self.cache)
        self.assertEqual(set(public["concentration"]["by_check"]), set(public["checks"]))

    def test_short_vendor_name_inside_tool_vocabulary_is_not_a_leak(self):
        # regression: a 4-letter vendor name that is part of "NONE-FOUND" or a check title refused every findings file
        data = {"labels": ["NONE-FOUND"], "checks": {"D1": {"title": "OTA URL reachability and transport"}},
                "by_reason": {"NONE-FOUND:reachable": 1}}
        self.assertEqual(summary.leaks(data, {"None", "ilit"}), ["None", "ilit"])
        self.assertEqual(summary.leaks(data, {"None", "ilit"}, findings.vocabulary(), keys=True), [])
        self.assertEqual(summary.leaks({"x": "debilitate"}, {"ilit"}, findings.vocabulary()), ["ilit"])

    def test_report_markdown_in_both_languages(self):
        self.cli("check", "--run", "1", "-o", str(self.out))
        rc, en = self.cli("report", str(self.out))
        self.assertEqual(rc, 0)
        self.assertIn("| D1 OTA URL reachability and transport |", en)
        self.assertLess(en.index("## D2 "), en.index("## D10 "))  # catalogue order, not JSON key order
        self.assertIn("`vid_is_test_vendor`", en)
        share = json.loads(self.out.read_text())["payload_share_range"]["classes"]["plaintext"]
        self.assertIn(f"| `plaintext` | {share['entries']} | {share['min']:.2f}–{share['max']:.2f} |", en)
        rc, ms = self.cli("--lang", "ms", "report", str(self.out))
        self.assertEqual(rc, 0)
        self.assertIn("Dapatan DCLWatch", ms)
        rc, js = self.cli("report", str(self.out), "--format", "json")
        self.assertEqual(json.loads(js), json.loads(self.out.read_text()))

    def test_errors(self):
        rc, _ = self.cli("check", "--run", "9", "-o", str(self.out))
        self.assertEqual(rc, 2)
        rc, _ = self.cli("report", str(Path(self.tmp.name, "missing.json")))
        self.assertEqual(rc, 2)


class Documented(unittest.TestCase):
    FAMILIES = ("not_downloaded_", "not_fetched_", "not_ota_image_", "served_other_content_", "compressed_", "outcome_")

    def test_every_published_reason_is_in_the_rules_document(self):
        root = Path(__file__).resolve().parent.parent
        doc = (root / "docs" / "CHECKS.md").read_text(encoding="utf-8")
        for path in sorted((root / "results").glob("run*_findings.json")):
            for cid, c in json.loads(path.read_text(encoding="utf-8"))["checks"].items():
                for key in c["by_reason"]:
                    reason = key.partition(":")[2]
                    with self.subTest(file=path.name, check=cid, reason=reason):
                        family = next((f for f in self.FAMILIES if reason.startswith(f)), None)
                        self.assertTrue((f"`{family}<" if family else f"`{reason}`") in doc, reason)


if __name__ == "__main__":
    unittest.main()


class PayloadScanSummary(unittest.TestCase):
    @staticmethod
    def row(alias, image, d11):
        scan = {"D11": {"matches": []}, "D12": {}, "D13": {"versions": []}}
        results = {"D11": {"label": d11}, "D12": {"label": "NONE-FOUND"}, "D13": {"label": "NONE-FOUND"}}
        return {"alias": alias, "image": image, "payload": {"scan": scan}, "results": results}

    def test_entries_sharing_one_file_count_once_as_images(self):
        trace = [self.row("V001-P01/s1", "a" * 64, "CONFIRMED"), self.row("V001-P02/s1", "a" * 64, "CONFIRMED"),
                 self.row("V002-P01/s1", "b" * 64, "CONFIRMED"), self.row("V003-P01/s1", "c" * 64, "NONE-FOUND"),
                 {"alias": "V004-P01/s1", "image": "d" * 64, "payload": {"scan": None}, "results": {}}]
        scan = findings.payload_scan(trace)
        self.assertEqual(scan["labels_on_scanned"]["D11"], {"CONFIRMED": 3, "NONE-FOUND": 1})
        self.assertEqual(scan["images_by_label"]["D11"], {"CONFIRMED": 2, "NONE-FOUND": 1})
        self.assertEqual((scan["entries_scanned"], scan["images_scanned"]), (4, 3))
