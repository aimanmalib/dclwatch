import unittest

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
