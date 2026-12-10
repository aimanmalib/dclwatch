"""UrllibTransport with fake http.client connections (no socket is ever opened)."""

import http.client
import unittest

from dclwatch.transport import UrllibTransport


class FakeResponse:
    def __init__(self, status, body, headers=None, will_close=False):
        self.status, self._body, self.will_close = status, body, will_close
        self._headers = headers or {}

    def getheaders(self):
        return list(self._headers.items())

    def read(self, n):
        block, self._body = self._body[:n], self._body[n:]
        return block


class FakeConnection:
    def __init__(self, script):
        self.script, self.sock, self.timeout, self.closed, self.requests = script, None, None, False, []

    def request(self, method, target, headers):
        self.requests.append((method, target, headers))
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        self.pending = item

    def getresponse(self):
        return self.pending

    def close(self):
        self.closed = True


class KeepAlive(unittest.TestCase):
    def setUp(self):
        self.opened = []
        self.scripts = []

    def connect(self, scheme, host, port, timeout):
        conn = FakeConnection(self.scripts.pop(0))
        self.opened.append((scheme, host, port, conn))
        return conn

    def transport(self, *scripts):
        self.scripts = list(scripts)
        return UrllibTransport("UA/1", chunk=4, connect=self.connect)

    def test_same_host_reuses_one_connection(self):
        t = self.transport([FakeResponse(200, b"one"), FakeResponse(200, b"two")])
        a = t.get("https://dcl.test/a?x=1", max_bytes=100, timeout=5)
        b = t.get("https://dcl.test/b", max_bytes=100, timeout=5)
        self.assertEqual((a.body, b.body), (b"one", b"two"))
        self.assertEqual(len(self.opened), 1)
        conn = self.opened[0][3]
        self.assertEqual([r[1] for r in conn.requests], ["/a?x=1", "/b"])
        self.assertEqual({r[0] for r in conn.requests}, {"GET"})
        self.assertEqual(conn.requests[0][2]["User-Agent"], "UA/1")

    def test_different_hosts_get_their_own_connection(self):
        t = self.transport([FakeResponse(200, b"a")], [FakeResponse(200, b"b")])
        t.get("https://one.test/", max_bytes=10, timeout=5)
        t.get("http://two.test:8080/", max_bytes=10, timeout=5)
        self.assertEqual([(s, h, p) for s, h, p, _ in self.opened], [("https", "one.test", None), ("http", "two.test", 8080)])

    def test_stale_reused_connection_is_retried_once_on_a_fresh_one(self):
        t = self.transport([FakeResponse(200, b"a"), http.client.RemoteDisconnected("closed")], [FakeResponse(200, b"b")])
        t.get("https://dcl.test/a", max_bytes=10, timeout=5)
        r = t.get("https://dcl.test/b", max_bytes=10, timeout=5)
        self.assertEqual((r.status, r.body), (200, b"b"))
        self.assertEqual(len(self.opened), 2)
        self.assertTrue(self.opened[0][3].closed)

    def test_failure_on_a_new_connection_is_not_retried(self):
        t = self.transport([ConnectionRefusedError("refused")])
        r = t.get("https://dcl.test/a", max_bytes=10, timeout=5)
        self.assertEqual((r.status, r.error), (0, "network"))
        self.assertEqual(len(self.opened), 1)

    def test_timeout_on_reused_connection_is_not_retried(self):
        t = self.transport([FakeResponse(200, b"a"), TimeoutError("timed out")])
        t.get("https://dcl.test/a", max_bytes=10, timeout=5)
        self.assertEqual(t.get("https://dcl.test/b", max_bytes=10, timeout=5).error, "timeout")
        self.assertEqual(len(self.opened), 1)

    def test_too_large_body_drops_the_connection(self):
        t = self.transport([FakeResponse(200, b"0123456789")], [FakeResponse(200, b"ok")])
        r = t.get("https://ota.test/big", max_bytes=5, timeout=5)
        self.assertEqual((r.error, r.body, r.truncated), ("too_large", b"", True))
        self.assertTrue(self.opened[0][3].closed)
        self.assertEqual(t.get("https://ota.test/small", max_bytes=5, timeout=5).body, b"ok")
        self.assertEqual(len(self.opened), 2)

    def test_error_status_body_is_truncated_not_failed(self):
        t = self.transport([FakeResponse(404, b"0123456789")])
        r = t.get("https://ota.test/x", max_bytes=5, timeout=5)
        self.assertEqual((r.status, r.error, r.body), (404, "", b"01234"))

    def test_redirect_is_returned_not_followed(self):
        t = self.transport([FakeResponse(302, b"", {"Location": "/next"})])
        r = t.get("https://ota.test/x", max_bytes=5, timeout=5)
        self.assertEqual((r.status, r.location), (302, "/next"))
        self.assertEqual(len(self.opened[0][3].requests), 1)

    def test_server_close_header_drops_connection(self):
        t = self.transport([FakeResponse(200, b"a", will_close=True)], [FakeResponse(200, b"b")])
        t.get("https://dcl.test/a", max_bytes=10, timeout=5)
        t.get("https://dcl.test/b", max_bytes=10, timeout=5)
        self.assertEqual(len(self.opened), 2)

    def test_non_http_scheme_is_refused_without_connecting(self):
        t = self.transport()
        self.assertEqual(t.get("ftp://ota.test/x", max_bytes=5, timeout=5).error, "network")
        self.assertEqual(self.opened, [])


if __name__ == "__main__":
    unittest.main()
