import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from dclwatch.fetch import Fetcher, ota_urls, url_key
from dclwatch.polite import PoliteGetter
from dclwatch.transport import RateLimiter, Response
from tests import otabuild
from tests.otabuild import FakeClock, FakeTransport, ok

NO_ROBOTS = {"https://ota.test/robots.txt": ok(status=404), "http://ota.test/robots.txt": ok(status=404),
             "https://cdn.test/robots.txt": ok(status=404)}


class Fetch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cache = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def fetcher(self, routes, free=10**12, max_bytes=10_000, cache_max=10**9):
        clock = FakeClock()
        t = FakeTransport({**NO_ROBOTS, **routes})
        g = PoliteGetter(t, RateLimiter(clock, clock.sleep), user_agent="ua", rate=1, timeout=5)
        return Fetcher(g, self.cache, max_bytes=max_bytes, max_redirects=2, min_free_bytes=100, cache_max_bytes=cache_max,
                       retry_outcomes=("timeout", "network"),
                       disk_free=lambda p: free), t

    def test_download_hash_and_header(self):
        img = otabuild.image()
        f, _ = self.fetcher({"https://ota.test/a.ota": ok(img, content_length=str(len(img)))})
        rec = f.fetch("https://ota.test/a.ota")
        self.assertEqual(rec["outcome"], "ok")
        self.assertEqual(rec["sha256"], hashlib.sha256(img).hexdigest())
        self.assertEqual(rec["sha256_b64"], base64.b64encode(hashlib.sha256(img).digest()).decode())
        self.assertEqual((rec["size"], rec["content_length"]), (len(img), len(img)))
        self.assertTrue(rec["ota"]["ok"] and rec["ota"]["payload_digest_ok"])
        self.assertTrue((self.cache / "ota" / rec["sha256"]).is_file())
        self.assertTrue(rec["image_kept"])

    def test_low_disk_keeps_record_only(self):
        f, _ = self.fetcher({"https://ota.test/a.ota": ok(otabuild.image())}, free=10)
        rec = f.fetch("https://ota.test/a.ota")
        self.assertFalse(rec["image_kept"])
        self.assertFalse((self.cache / "ota" / rec["sha256"]).exists())
        self.assertTrue(rec["ota"]["ok"])

    def test_redirect_chain_and_plain_http(self):
        f, _ = self.fetcher({
            "http://ota.test/a": ok(status=301, location="https://cdn.test/b"),
            "https://cdn.test/b": ok(b"not an ota image"),
        })
        rec = f.fetch("http://ota.test/a")
        self.assertEqual(rec["scheme"], "http")
        self.assertEqual([h["status"] for h in rec["hops"]], [301, 200])
        self.assertEqual(rec["final_scheme"], "https")
        self.assertEqual(rec["ota"]["reason"], "bad_magic")

    def test_too_many_redirects(self):
        f, _ = self.fetcher({"https://ota.test/loop": ok(status=302, location="/loop")})
        self.assertEqual(f.fetch("https://ota.test/loop")["outcome"], "too_many_redirects")

    def test_http_error_tls_error_and_size_limit(self):
        f, _ = self.fetcher({
            "https://ota.test/gone": ok(status=404),
            "https://ota.test/tls": Response("", 0, error="tls", detail="certificate verify failed"),
            "https://ota.test/big": ok(b"x" * 20_000, content_length="20000"),
        })
        self.assertEqual(f.fetch("https://ota.test/gone")["outcome"], "http_error")
        self.assertEqual(f.fetch("https://ota.test/tls")["outcome"], "tls")
        big = f.fetch("https://ota.test/big")
        self.assertEqual(big["outcome"], "too_large")
        self.assertNotIn("sha256", big)

    def test_robots_disallow_and_unsupported_scheme(self):
        f, t = self.fetcher({"https://ota.test/robots.txt": ok(b"User-agent: *\nDisallow: /\n")})
        self.assertEqual(f.fetch("https://ota.test/a")["outcome"], "robots_disallowed")
        self.assertEqual(f.fetch("ftp://ota.test/a")["outcome"], "unsupported_scheme")
        self.assertNotIn("https://ota.test/a", t.calls)

    def test_run_resumes_and_counts(self):
        f, t = self.fetcher({"https://ota.test/a": ok(otabuild.image()), "https://ota.test/b": ok(status=404)})
        run = self.cache / "runs" / "1"
        out = f.run(run, ["https://ota.test/a", "https://ota.test/b"])
        self.assertEqual(out["outcomes"], {"ok": 1, "http_error": 1})
        self.assertTrue((run / "fetch" / f"{url_key('https://ota.test/a')}.json").is_file())
        before = len(t.calls)
        f.run(run, ["https://ota.test/a", "https://ota.test/b"])
        self.assertEqual(len(t.calls), before)

    def test_tls_failure_on_robots_is_reported_as_tls(self):
        f, _ = self.fetcher({"https://bad.test/robots.txt": Response("", 0, error="tls", detail="expired"),
                             "https://down.test/robots.txt": ok(status=503)})
        rec = f.fetch("https://bad.test/a.ota")
        self.assertEqual((rec["outcome"], rec["detail"]), ("tls", "expired"))
        self.assertEqual(f.fetch("https://down.test/a.ota")["outcome"], "robots_unreachable")

    def test_cache_limit_keeps_records_only(self):
        a, b = otabuild.image(b"a" * 50), otabuild.image(b"b" * 50)
        (self.cache / "tools").mkdir()
        (self.cache / "tools" / "existing.bin").write_bytes(b"x" * 100)  # files already in the cache count too
        f, _ = self.fetcher({"https://ota.test/a": ok(a), "https://ota.test/b": ok(b)}, cache_max=100 + len(a) + 10)
        ra, rb = f.fetch("https://ota.test/a"), f.fetch("https://ota.test/b")
        self.assertTrue(ra["image_kept"])
        self.assertEqual((rb["outcome"], rb["image_kept"], rb["not_kept_reason"]), ("ok", False, "cache_limit"))
        self.assertTrue(rb["ota"]["payload_digest_ok"])  # still hashed and parsed
        self.assertFalse((self.cache / "ota" / rb["sha256"]).exists())

    def test_transient_outcomes_are_retried_on_resume(self):
        url = "https://ota.test/a"
        f, t = self.fetcher({url: [Response("", 0, error="timeout", detail="timed out"), ok(otabuild.image())]})
        run = self.cache / "runs" / "1"
        self.assertEqual(f.run(run, [url])["outcomes"], {"timeout": 1})
        self.assertEqual(f.run(run, [url])["outcomes"], {"ok": 1})
        self.assertEqual(f.run(run, [url])["outcomes"], {"ok": 1})
        self.assertEqual(t.calls.count(url), 2)  # an ok record is not fetched again

    def test_ota_urls_unique_in_order(self):
        recs = [{"otaUrl": "https://a"}, {"otaUrl": ""}, {"otaUrl": " https://b "}, {"otaUrl": "https://a"}, {}]
        self.assertEqual(ota_urls(recs), ["https://a", "https://b"])


if __name__ == "__main__":
    unittest.main()
