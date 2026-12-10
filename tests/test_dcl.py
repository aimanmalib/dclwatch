import json
import tempfile
import unittest
from pathlib import Path

from dclwatch import dcl
from dclwatch.polite import PoliteGetter
from dclwatch.transport import RateLimiter
from tests.otabuild import FakeClock, FakeTransport, ok

B = "https://dcl.test"


def j(obj, status=200):
    return ok(json.dumps(obj).encode(), status=status)


def ledger_routes():
    v = f"{B}/dcl/model/versions"
    return {
        f"{B}/robots.txt": ok(status=501),
        f"{B}/dcl/vendorinfo/vendors?pagination.limit=2&pagination.count_total=true":
            j({"vendorInfo": [{"vendorID": 65521, "vendorName": "Test Vendor"}], "pagination": {"next_key": None}}),
        f"{B}/dcl/model/models?pagination.limit=2&pagination.count_total=true":
            j({"model": [{"vid": 65521, "pid": 1}, {"vid": 65521, "pid": 2}], "pagination": {"next_key": "K1", "total": "3"}}),
        f"{B}/dcl/model/models?pagination.limit=2&pagination.key=K1":
            j({"model": [{"vid": 65522, "pid": 9}], "pagination": {"next_key": None}}),
        f"{v}/65521/1": j({"modelVersions": {"vid": 65521, "pid": 1, "softwareVersions": [1, 2]}}),
        f"{v}/65521/2": j({"code": 5, "message": "not found"}, status=404),
        f"{v}/65522/9": j({"modelVersions": {"vid": 65522, "pid": 9, "softwareVersions": [7]}}),
        f"{v}/65521/1/1": j({"modelVersion": {"vid": 65521, "pid": 1, "softwareVersion": 1, "otaUrl": ""}}),
        f"{v}/65521/1/2": j({"modelVersion": {"vid": 65521, "pid": 1, "softwareVersion": 2, "otaUrl": "https://ota.test/a.ota"}}),
        f"{v}/65522/9/7": j({"code": 5}, status=404),
        f"{B}/dcl/compliance/compliance-info?pagination.limit=2&pagination.count_total=true":
            j({"complianceInfo": [{"vid": 65521, "pid": 1, "softwareVersion": 2}], "pagination": {"next_key": ""}}),
    }


def client(routes, ledger, retries=2):
    clock = FakeClock()
    t = FakeTransport(routes)
    g = PoliteGetter(t, RateLimiter(clock, clock.sleep), user_agent="ua", rate=2, timeout=5, absent_statuses=(501,))
    return dcl.DclClient(g, ledger, base_url=B, page_limit=2, retries=retries, backoff=1, max_bytes=10**6, sleep=clock.sleep), t, clock


class Crawl(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = Path(self.tmp.name) / "ledger"

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_crawl_and_totals(self):
        c, _, _ = client(ledger_routes(), self.ledger)
        names = {}
        stats = c.crawl(on_vendor=lambda v: names.__setitem__(v["vendorID"], v["vendorName"]))
        self.assertEqual((stats.models, stats.versions, stats.with_ota_url, stats.missing), (3, 2, 1, 1))
        self.assertEqual(c.total("models"), 3)
        self.assertEqual(names, {65521: "Test Vendor"})
        self.assertEqual(json.loads((self.ledger / "versions/65521-2.json").read_text()), {"_http_status": 404})
        self.assertEqual(len(list(dcl.iter_versions(self.ledger))), 2)

    def test_resume_uses_cache_only(self):
        client(ledger_routes(), self.ledger)[0].crawl()
        c, t, _ = client({}, self.ledger)  # any request would fail the test
        stats = c.crawl()
        self.assertEqual(stats.versions, 2)
        self.assertEqual(t.calls, [])

    def test_limit_stops_early(self):
        c, t, _ = client(ledger_routes(), self.ledger)
        self.assertEqual(c.crawl(limit=1).models, 1)
        self.assertNotIn(f"{B}/dcl/model/versions/65521/2", t.calls)

    def test_retry_with_backoff_then_success(self):
        routes = ledger_routes()
        key = f"{B}/dcl/model/versions/65521/1"
        routes[key] = [ok(status=503), ok(status=429), routes[key]]
        c, _, clock = client(routes, self.ledger)
        self.assertEqual(c.crawl().versions, 2)
        self.assertIn(1, clock.slept)
        self.assertIn(2, clock.slept)

    def test_persistent_failure_is_not_cached(self):
        routes = ledger_routes()
        routes[f"{B}/dcl/model/versions/65522/9"] = ok(status=502)
        c, _, _ = client(routes, self.ledger, retries=1)
        stats = c.crawl()
        self.assertEqual(len(stats.failed), 1)
        self.assertFalse((self.ledger / "versions/65522-9.json").exists())

    def test_plan_uses_no_network(self):
        lines = dcl.plan(B, 1000, self.ledger, 20)
        self.assertTrue(any("/dcl/model/models" in line for line in lines))
        self.assertTrue(any("20 models" in line for line in lines))
        client(ledger_routes(), self.ledger)[0].crawl()
        lines = dcl.plan(B, 1000, self.ledger, 2)
        self.assertEqual(sum("/dcl/model/versions/" in line for line in lines), 2)


if __name__ == "__main__":
    unittest.main()
