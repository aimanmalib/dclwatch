import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from dclwatch import cli, commands, config
from dclwatch.transport import RateLimiter
from tests import otabuild
from tests.otabuild import FakeTransport, ok
from tests.test_dcl import j

BASE = config.policy()["dcl"]["base_url"]
LIM = config.policy()["dcl"]["page_limit"]
OTA = "https://ota.test/fw.ota"


def routes():
    v = f"{BASE}/dcl/model/versions"
    first = f"pagination.limit={LIM}&pagination.count_total=true"
    return {
        f"{BASE}/robots.txt": ok(status=501),
        f"{BASE}/dcl/vendorinfo/vendors?{first}": j({"vendorInfo": [{"vendorID": 65521, "vendorName": "Test Vendor"}],
                                                     "pagination": {}}),
        f"{BASE}/dcl/model/models?{first}": j({"model": [{"vid": 65521, "pid": 32769}], "pagination": {"total": "1"}}),
        f"{v}/65521/32769": j({"modelVersions": {"softwareVersions": [2]}}),
        f"{v}/65521/32769/2": j({"modelVersion": {"vid": 65521, "pid": 32769, "softwareVersion": 2, "otaUrl": OTA}}),
        f"{BASE}/dcl/compliance/compliance-info?{first}": j({"complianceInfo": [], "pagination": {}}),
        "https://ota.test/robots.txt": ok(status=404),
        OTA: ok(otabuild.image()),
    }


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class Commands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fake = FakeTransport(routes())
        self._factory = commands.transport_factory
        commands.transport_factory = lambda ua: self.fake
        self._limiter = commands.limiter_factory
        clock = otabuild.FakeClock()
        commands.limiter_factory = lambda: RateLimiter(clock, clock.sleep)

    def tearDown(self):
        commands.transport_factory = self._factory
        commands.limiter_factory = self._limiter
        self.tmp.cleanup()

    def test_crawl_then_fetch(self):
        rc, out, _ = run("--cache", self.tmp.name, "crawl", "--run", "1")
        self.assertEqual(rc, 0, out)
        meta_path = Path(self.tmp.name, "runs/1/meta.json")
        meta = json.loads(meta_path.read_text())
        started = meta["started_at"]
        self.assertEqual((meta["crawl"]["models_total"], meta["crawl"]["models_crawled"]), (1, 1))
        self.assertTrue(meta["crawl"]["complete"])
        rc, out, _ = run("--cache", self.tmp.name, "fetch", "--run", "1")
        self.assertEqual(rc, 0, out)
        meta = json.loads(meta_path.read_text())
        self.assertEqual(meta["started_at"], started)  # never rewritten
        self.assertEqual(meta["fetch"]["outcomes"], {"ok": 1})
        anon = json.loads(Path(self.tmp.name, "anon.json").read_text())
        self.assertEqual(anon["vendors"]["V001"]["name"], "Test Vendor")
        self.assertEqual(anon["vendors"]["V001"]["hosts"], ["ota.test"])
        # resume: a second crawl uses the cache only and keeps started_at
        self.fake.routes.clear()
        self.assertEqual(run("--cache", self.tmp.name, "crawl", "--run", "1")[0], 0)
        self.assertEqual(json.loads(meta_path.read_text())["started_at"], started)

    def test_dry_run_sends_nothing(self):
        rc, out, _ = run("--cache", self.tmp.name, "crawl", "--run", "1", "--limit", "20", "--kering")
        self.assertEqual(rc, 0)
        self.assertIn("/dcl/model/models", out)
        self.assertEqual(self.fake.calls, [])

    def test_fetch_without_ledger(self):
        rc, _, err = run("--lang", "ms", "--cache", self.tmp.name, "fetch", "--run", "3")
        self.assertEqual(rc, 2)
        self.assertIn("crawl --run 3", err)


if __name__ == "__main__":
    unittest.main()
