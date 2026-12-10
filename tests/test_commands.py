import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dclwatch import cli, commands, config
from dclwatch.fetch import url_key
from dclwatch.transport import RateLimiter, Response, host_of
from tests import otabuild
from tests.otabuild import FakeTransport, ok
from tests.test_dcl import j

POL = config.policy()
BASE = POL["dcl"]["base_url"]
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


class RecordingTransport(FakeTransport):
    """Fake transport that also records the size limit and timeout each request was made with."""

    def __init__(self, routes):
        super().__init__(routes)
        self.limits = []

    def get(self, url, *, max_bytes, timeout):
        self.limits.append((url, max_bytes, timeout))
        return super().get(url, max_bytes=max_bytes, timeout=timeout)


class RecordingLimiter(RateLimiter):
    def __init__(self, log):
        clock = otabuild.FakeClock()
        super().__init__(clock, clock.sleep)
        self.log = log

    def wait(self, host, rate):
        self.log.append((host, rate))
        super().wait(host, rate)


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class Commands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fake = RecordingTransport(routes())
        self._factory = commands.transport_factory
        commands.transport_factory = lambda ua: self.fake
        self._limiter = commands.limiter_factory
        self.waits = []
        commands.limiter_factory = lambda: RecordingLimiter(self.waits)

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

    def crawl_fetch(self):
        self.assertEqual(run("--cache", self.tmp.name, "crawl", "--run", "1")[0], 0)
        self.assertEqual(run("--cache", self.tmp.name, "fetch", "--run", "1")[0], 0)
        return json.loads(Path(self.tmp.name, "runs/1/fetch", f"{url_key(OTA)}.json").read_text())

    def test_policy_rates_limits_and_timeouts_are_used(self):
        self.crawl_fetch()
        dcl_host, vh = host_of(BASE), POL["vendor_hosts"]
        rates = {(h, r) for h, r in self.waits}
        self.assertEqual({r for h, r in rates if h == dcl_host}, {POL["dcl"]["max_requests_per_second"]})
        self.assertEqual({r for h, r in rates if h == "ota.test"}, {vh["max_requests_per_second_per_host"]})
        limits = {url: (size, timeout) for url, size, timeout in self.fake.limits}
        self.assertEqual(limits[OTA], (vh["max_image_bytes"], vh["timeout_seconds"]))
        self.assertEqual(limits["https://ota.test/robots.txt"], (POL["robots_max_bytes"], vh["timeout_seconds"]))
        self.assertEqual(limits[f"{BASE}/robots.txt"][0], POL["robots_max_bytes"])
        dcl_calls = [v for k, v in limits.items() if k.startswith(BASE + "/dcl/")]
        self.assertTrue(dcl_calls)
        self.assertEqual(set(dcl_calls), {(POL["dcl"]["max_json_bytes"], POL["dcl"]["timeout_seconds"])})

    def test_image_over_policy_size_is_refused(self):
        self.fake.routes[OTA] = ok(b"\0" * (POL["vendor_hosts"]["max_image_bytes"] + 1))
        self.assertEqual(self.crawl_fetch()["outcome"], "too_large")

    def redirect_chain(self, hops):
        self.fake.routes[OTA] = ok(status=302, location="/h1")
        for i in range(1, hops):
            self.fake.routes[f"https://ota.test/h{i}"] = ok(status=302, location=f"/h{i + 1}")
        self.fake.routes[f"https://ota.test/h{hops}"] = ok(otabuild.image())
        return self.crawl_fetch()

    def test_policy_max_redirects_is_allowed(self):
        rec = self.redirect_chain(POL["vendor_hosts"]["max_redirects"])
        self.assertEqual(rec["outcome"], "ok")

    def test_one_redirect_past_policy_is_refused(self):
        hops = POL["vendor_hosts"]["max_redirects"] + 1
        rec = self.redirect_chain(hops)
        self.assertEqual(rec["outcome"], "too_many_redirects")
        self.assertNotIn(f"https://ota.test/h{hops}", self.fake.calls)

    def test_cache_limit_from_policy(self):
        with mock.patch.dict(POL["cache"], {"max_bytes": 1}):
            rec = self.crawl_fetch()
        self.assertEqual((rec["outcome"], rec["image_kept"], rec["not_kept_reason"]), ("ok", False, "cache_limit"))
        self.assertFalse(Path(self.tmp.name, "ota", rec["sha256"]).exists())

    def test_robots_redirect_limit_from_policy(self):
        self.fake.routes["https://ota.test/robots.txt"] = ok(status=301, location="/r2")
        self.fake.routes["https://ota.test/r2"] = ok(b"User-agent: *\nDisallow: /\n")
        with mock.patch.dict(POL, {"robots_max_redirects": 0}):
            self.assertEqual(self.crawl_fetch()["outcome"], "ok")  # redirect not followed: no rules
        self.assertNotIn("https://ota.test/r2", self.fake.calls)

    def test_transient_outcome_retried_per_policy(self):
        self.assertIn("timeout", POL["vendor_hosts"]["retry_outcomes"])
        self.fake.routes[OTA] = [Response("", 0, error="timeout", detail="timed out"), ok(otabuild.image())]
        self.assertEqual(self.crawl_fetch()["outcome"], "timeout")
        self.assertEqual(run("--cache", self.tmp.name, "fetch", "--run", "1")[0], 0)
        rec = json.loads(Path(self.tmp.name, "runs/1/fetch", f"{url_key(OTA)}.json").read_text())
        self.assertEqual(rec["outcome"], "ok")

    def test_anon_map_is_private(self):
        self.crawl_fetch()
        self.assertEqual(os.stat(Path(self.tmp.name, "anon.json")).st_mode & 0o777, 0o600)

    def test_interrupted_crawl_keeps_true_start(self):
        # timeout's SIGTERM becomes KeyboardInterrupt mid-crawl: started_at is already on disk and the stop is partial.
        def stop(url, *, max_bytes, timeout):
            raise KeyboardInterrupt
        self.fake.get = stop
        with mock.patch.object(commands, "utcnow", side_effect=["2026-12-01T00:00:00Z", "2026-12-01T01:00:00Z"]):
            rc, _, err = run("--cache", self.tmp.name, "crawl", "--run", "1")
        self.assertEqual(rc, commands.EXIT_PARTIAL, err)
        meta = json.loads(Path(self.tmp.name, "runs/1/meta.json").read_text())
        self.assertEqual(meta["started_at"], "2026-12-01T00:00:00Z")
        self.assertFalse(meta["crawl"]["complete"])
        del self.fake.get
        with mock.patch.object(commands, "utcnow", return_value="2026-12-02T00:00:00Z"):
            self.assertEqual(run("--cache", self.tmp.name, "crawl", "--run", "1")[0], 0)
        self.assertEqual(json.loads(Path(self.tmp.name, "runs/1/meta.json").read_text())["started_at"],
                         "2026-12-01T00:00:00Z")

    def test_interrupted_fetch_records_partial_counters(self):
        self.assertEqual(run("--cache", self.tmp.name, "crawl", "--run", "1")[0], 0)
        real_get = self.fake.get

        def stop(url, *, max_bytes, timeout):
            if url == OTA:
                raise KeyboardInterrupt
            return real_get(url, max_bytes=max_bytes, timeout=timeout)
        self.fake.get = stop
        rc, _, err = run("--cache", self.tmp.name, "fetch", "--run", "1")
        self.assertEqual(rc, commands.EXIT_PARTIAL, err)
        meta = json.loads(Path(self.tmp.name, "runs/1/meta.json").read_text())
        self.assertFalse(meta["fetch"]["complete"])
        self.assertGreaterEqual(meta["fetch"]["requests"], 1)  # the robots.txt GET before the stop is counted
        del self.fake.get
        self.assertEqual(run("--cache", self.tmp.name, "fetch", "--run", "1")[0], 0)
        meta = json.loads(Path(self.tmp.name, "runs/1/meta.json").read_text())
        self.assertTrue(meta["fetch"]["complete"])
        self.assertEqual(meta["fetch"]["invocations"], 2)

    def test_sigterm_becomes_keyboard_interrupt(self):
        with self.assertRaises(KeyboardInterrupt):
            cli._stop(15, None)

    def test_update_meta_keeps_first_started_at(self):
        path = Path(self.tmp.name, "meta.json")
        commands.update_meta(path, "crawl", {"requests": 2}, {"started_at": "2026-12-01T00:00:00Z", "complete": False})
        meta = commands.update_meta(path, "crawl", {"requests": 3},
                                    {"started_at": "2026-12-02T00:00:00Z", "complete": True})
        self.assertEqual(meta["started_at"], "2026-12-01T00:00:00Z")
        self.assertEqual(json.loads(path.read_text())["started_at"], "2026-12-01T00:00:00Z")
        self.assertEqual((meta["crawl"]["requests"], meta["crawl"]["invocations"], meta["crawl"]["complete"]), (5, 2, True))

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
