import json
import tempfile
import unittest
from pathlib import Path

from dclwatch import commands, summary
from tests import otabuild
from tests.test_commands import BASE, OTA, RecordingLimiter, RecordingTransport, routes, run

DEAD = "http://dead.test/fw.ota"


class Summary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cache, self.out = Path(self.tmp.name, "cache"), Path(self.tmp.name, "results")
        r = routes()
        v = f"{BASE}/dcl/model/versions/65521/32769"
        r[v] = otabuild.ok(json.dumps({"modelVersions": {"softwareVersions": [2, 3, 4]}}).encode())
        r[f"{v}/3"] = otabuild.ok(json.dumps({"modelVersion": {
            "vid": 65521, "pid": 32769, "softwareVersion": 3, "otaUrl": DEAD, "otaChecksum": "x",
            "softwareVersionValid": False}}).encode())
        r[f"{v}/4"] = otabuild.ok(json.dumps({"modelVersion": {"vid": 65521, "pid": 32769, "softwareVersion": 4,
                                                               "otaUrl": OTA}}).encode())
        first = next(k for k in r if "/dcl/model/models?" in k)
        r[first] = otabuild.ok(json.dumps({"model": [{"vid": 65521, "pid": 32769}, {"vid": 65521, "pid": 32770}],
                                           "pagination": {"total": "2"}}).encode())
        r[f"{BASE}/dcl/model/versions/65521/32770"] = otabuild.ok(status=404)
        r["http://dead.test/robots.txt"] = otabuild.ok(status=404)
        r[DEAD] = otabuild.ok(status=404)
        self.fake = RecordingTransport(r)
        self._factory, self._limiter = commands.transport_factory, commands.limiter_factory
        commands.transport_factory = lambda ua: self.fake
        commands.limiter_factory = lambda: RecordingLimiter([])

    def tearDown(self):
        commands.transport_factory, commands.limiter_factory = self._factory, self._limiter
        self.tmp.cleanup()

    def summarise(self):
        for cmd in ("crawl", "fetch"):
            self.assertEqual(run("--cache", str(self.cache), cmd, "--run", "1")[0], 0)
        rc, out, err = run("--cache", str(self.cache), "summary", "--run", "1", "-o", str(self.out))
        self.assertEqual(rc, 0, err)
        return (json.loads((self.out / "run1_meta.json").read_text()),
                json.loads((self.out / "run1_coverage.json").read_text()))

    def test_coverage_counts_and_ratios(self):
        meta, cov = self.summarise()
        self.assertEqual((cov["models_total"], cov["models_crawled"], cov["versions"]), (2, 2, 3))
        self.assertEqual(cov["models_without_versions"], 1)
        self.assertEqual(meta["crawl"]["by_status"].get("404"), 1)
        self.assertEqual(meta["crawl"]["errors"], sum(n for k, n in meta["crawl"]["by_status"].items()
                                                      if not k.isdigit() or int(k) >= 400))
        self.assertEqual((cov["ota_entries"], cov["ota_urls_unique"], cov["ota_downloaded"]), (3, 2, 1))
        self.assertEqual(cov["ota_live_ratio"], 0.5)
        self.assertEqual(cov["ota_entries_live_ratio"], round(2 / 3, 4))
        self.assertEqual(cov["fetch_outcomes"], {"http_error": 1, "ok": 1})
        self.assertEqual(cov["ota_url_schemes"], {"http": 1, "https": 1})
        self.assertEqual((cov["versions_valid_false"], cov["ota_entries_with_checksum"]), (1, 1))
        self.assertEqual(cov["downloaded_header"], {"valid_header": 1})
        self.assertTrue(cov["crawl_complete"])
        self.assertTrue(meta["started_at"].endswith("Z"))
        self.assertGreaterEqual(meta["finished_at"], meta["started_at"])
        self.assertEqual(meta["requests_total"], meta["crawl"]["requests"] + meta["fetch"]["requests"])

    def test_output_is_anonymous(self):
        self.summarise()
        text = (self.out / "run1_meta.json").read_text() + (self.out / "run1_coverage.json").read_text()
        for private in ("Test Vendor", "ota.test", "dead.test", "65521", "32769", "fw.ota"):
            self.assertNotIn(private, text)

    def test_leak_check_refuses_private_strings(self):
        self.assertEqual(summary.leaks({"a": ["see ota.test/x"], "b": 3}, {"ota.test", "Zorvex"}), ["ota.test"])
        self.assertEqual(summary.leaks({"note": "ZORVEX inc"}, {"Zorvex"}), ["Zorvex"])
        self.assertEqual(summary.leaks({"k": "ab"}, {"ab"}), [])  # too short to be meaningful

    def test_summary_refused_when_a_secret_would_leak(self):
        for cmd in ("crawl", "fetch"):
            run("--cache", str(self.cache), cmd, "--run", "1")
        anon = json.loads((self.cache / "anon.json").read_text())
        anon["vendors"]["V001"]["hosts"].append("research")  # a string that IS in a summary value
        (self.cache / "anon.json").write_text(json.dumps(anon))
        rc, _, err = run("--cache", str(self.cache), "summary", "--run", "1", "-o", str(self.out))
        self.assertEqual(rc, 1, err)
        self.assertFalse(self.out.exists())

    def test_missing_run_is_an_input_error(self):
        self.assertEqual(run("--cache", str(self.cache), "summary", "--run", "9", "-o", str(self.out))[0], 2)


if __name__ == "__main__":
    unittest.main()
