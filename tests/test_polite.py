import unittest
from unittest import mock

from dclwatch import config

from dclwatch.polite import PoliteGetter
from dclwatch.transport import RateLimiter
from tests.otabuild import FakeClock, FakeTransport, ok

UA = "DCLWatch/0.1 (research)"


def getter(routes, rate=1.0, absent=(501,), clock=None):
    clock = clock or FakeClock()
    t = FakeTransport(routes)
    return PoliteGetter(t, RateLimiter(clock, clock.sleep), user_agent=UA, rate=rate, timeout=5,
                        absent_statuses=absent), t, clock


class Robots(unittest.TestCase):
    def test_rules_disallow_path(self):
        g, t, _ = getter({"https://h.test/robots.txt": ok(b"User-agent: *\nDisallow: /private/\n"),
                          "https://h.test/ok.bin": ok(b"x")})
        resp, verdict = g.get("https://h.test/private/a.bin", 100)
        self.assertIsNone(resp)
        self.assertFalse(verdict.allowed)
        resp, verdict = g.get("https://h.test/ok.bin", 100)
        self.assertEqual(resp.status, 200)
        self.assertEqual(t.calls.count("https://h.test/robots.txt"), 1)  # fetched once per origin

    def test_404_means_no_rules(self):
        g, _, _ = getter({"https://h.test/robots.txt": ok(status=404), "https://h.test/a": ok(b"x")})
        self.assertEqual(g.get("https://h.test/a", 100)[1].reason, "no-robots")

    def test_configured_absent_status(self):
        g, _, _ = getter({"https://h.test/robots.txt": ok(status=501), "https://h.test/a": ok(b"x")})
        self.assertTrue(g.get("https://h.test/a", 100)[1].allowed)

    def test_server_error_means_disallow(self):
        g, t, _ = getter({"https://h.test/robots.txt": ok(status=503)})
        resp, verdict = g.get("https://h.test/a", 100)
        self.assertIsNone(resp)
        self.assertEqual(verdict.reason, "robots-unreachable")
        self.assertNotIn("https://h.test/a", t.calls)

    def test_counters(self):
        g, _, _ = getter({"https://h.test/robots.txt": ok(status=404), "https://h.test/a": ok(b"abc")})
        g.get("https://h.test/a", 100)
        self.assertEqual(g.counters.requests, 2)
        self.assertEqual(g.counters.bytes, 3)
        self.assertEqual(g.counters.by_status, {"404": 1, "200": 1})


    def test_redirected_robots_is_followed(self):
        g, t, _ = getter({"https://h.test/robots.txt": ok(status=301, location="https://www.h.test/robots.txt"),
                          "https://www.h.test/robots.txt": ok(b"User-agent: *\nDisallow: /\n")})
        resp, verdict = g.get("https://h.test/fw.ota", 100)
        self.assertIsNone(resp)
        self.assertEqual(verdict.reason, "rules")
        self.assertNotIn("https://h.test/fw.ota", t.calls)

    def test_robots_redirect_hop_limit(self):
        hops = {f"https://h.test/r{i}": ok(status=302, location=f"/r{i + 1}") for i in range(6)}
        hops["https://h.test/r6"] = ok(b"User-agent: *\nDisallow: /\n")
        routes = {"https://h.test/robots.txt": ok(status=302, location="/r1"), **hops, "https://h.test/a": ok(b"x")}
        clock = FakeClock()
        t = FakeTransport(routes)
        g = PoliteGetter(t, RateLimiter(clock, clock.sleep), user_agent=UA, rate=1, timeout=5, robots_max_redirects=5)
        self.assertEqual(g.get("https://h.test/a", 100)[1].reason, "no-robots")  # 6th hop not followed
        self.assertNotIn("https://h.test/r6", t.calls)
        self.assertIn("https://h.test/r5", t.calls)

    def test_robots_size_cap_is_passed(self):
        clock = FakeClock()
        t = FakeTransport({"https://h.test/robots.txt": ok(b"User-agent: *\nDisallow: /\n" + b"#" * 64)})
        g = PoliteGetter(t, RateLimiter(clock, clock.sleep), user_agent=UA, rate=1, timeout=5, robots_max_bytes=32)
        self.assertEqual(g.get("https://h.test/a", 100)[1].reason, "robots-unreachable")


    def test_robots_limits_default_to_policy(self):
        pol = config.policy()
        with mock.patch.dict(pol, {"robots_max_bytes": 32, "robots_max_redirects": 0}):
            g, _, _ = getter({"https://h.test/robots.txt": ok(b"#" * 64)})
            self.assertEqual((g.robots_max_bytes, g.robots_max_redirects), (32, 0))
            self.assertEqual(g.robots("https://h.test/a").reason, "robots-unreachable")
        g, _, _ = getter({})
        self.assertEqual((g.robots_max_bytes, g.robots_max_redirects), (pol["robots_max_bytes"], pol["robots_max_redirects"]))


class Rate(unittest.TestCase):
    def test_spacing_per_host(self):
        clock = FakeClock()
        limiter = RateLimiter(clock, clock.sleep)
        for _ in range(3):
            limiter.wait("a", 2.0)
        limiter.wait("b", 2.0)  # a different host is not delayed
        self.assertEqual(clock.slept, [0.5, 0.5])

    def test_requests_are_spaced(self):
        g, _, clock = getter({"https://h.test/robots.txt": ok(status=404), "https://h.test/a": ok(b"x")}, rate=1.0)
        g.get("https://h.test/a", 100)
        g.get("https://h.test/a", 100)
        self.assertEqual(sum(clock.slept), 2.0)  # robots + 2 GETs at 1 req/s


if __name__ == "__main__":
    unittest.main()
