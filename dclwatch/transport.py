"""Minimal HTTP GET transport with per-host rate limiting.

Only GET is implemented. Redirects are NOT followed here: callers follow them one hop at a time so that every hop is
recorded, rate-limited and checked against robots.txt. Tests replace :class:`UrllibTransport` with a fake.
"""

from __future__ import annotations

import http.client
import ssl
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol
from urllib.parse import urlsplit


@dataclass
class Response:
    url: str
    status: int  # 0 = no HTTP response (network / TLS error)
    headers: dict[str, str] = field(default_factory=dict)  # lower-case names
    body: bytes = b""
    error: str = ""  # "", "tls", "network", "too_large", "timeout"
    detail: str = ""
    truncated: bool = False

    @property
    def location(self) -> str:
        return self.headers.get("location", "")


class Transport(Protocol):
    def get(self, url: str, *, max_bytes: int, timeout: float) -> Response: ...


class RateLimiter:
    """At most ``rate`` requests per second for each host (wall-clock spacing, not bursts)."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> None:
        self._clock, self._sleep = clock, sleep
        self._next: dict[str, float] = {}

    def wait(self, host: str, rate: float) -> None:
        now = self._clock()
        due = self._next.get(host, now)
        if due > now:
            self._sleep(due - now)
            now = due
        self._next[host] = now + 1.0 / rate


class UrllibTransport:
    """Real transport (standard library ``http.client``) with one kept-alive connection per scheme/host/port.

    Reusing the connection matters: the DCL REST gateway takes seconds to answer the first request on a new TLS
    connection and well under a second on a reused one. TLS certificates are always verified (no insecure fallback).
    A request that fails on a REUSED connection (the server closed it while idle) is retried once on a fresh one.
    """

    def __init__(self, user_agent: str, chunk: int = 64 * 1024,
                 connect: Callable[[str, str, int | None, float], http.client.HTTPConnection] | None = None) -> None:
        self.user_agent = user_agent
        self.chunk = chunk
        self._ctx = ssl.create_default_context()
        self._connect = connect or self._open
        self._pool: dict[tuple[str, str, int | None], http.client.HTTPConnection] = {}

    def _open(self, scheme: str, host: str, port: int | None, timeout: float) -> http.client.HTTPConnection:
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=self._ctx)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _drop(self, key: tuple[str, str, int | None]) -> None:
        conn = self._pool.pop(key, None)
        if conn is not None:
            conn.close()

    def close(self) -> None:
        for key in list(self._pool):
            self._drop(key)

    def get(self, url: str, *, max_bytes: int, timeout: float) -> Response:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not parts.hostname:
            return Response(url, 0, error="network", detail=f"unsupported URL scheme {scheme!r}")
        try:
            port = parts.port
        except ValueError as exc:
            return _failed(url, exc)
        key = (scheme, parts.hostname.lower(), port)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        headers = {"User-Agent": self.user_agent, "Accept": "*/*"}
        for attempt in (0, 1):
            reused = key in self._pool
            conn = self._pool.get(key) or self._connect(scheme, parts.hostname, port, timeout)
            self._pool[key] = conn
            conn.timeout = timeout
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            try:
                conn.request("GET", target, headers=headers)
                resp = conn.getresponse()
            except (http.client.HTTPException, OSError) as exc:
                self._drop(key)
                if reused and attempt == 0 and not isinstance(exc, (TimeoutError, ssl.SSLError)):
                    continue
                return _failed(url, exc)
            return self._read(key, url, resp, max_bytes)
        raise AssertionError("unreachable")

    def _read(self, key: tuple[str, str, int | None], url: str, resp: http.client.HTTPResponse,
              max_bytes: int) -> Response:
        headers = {k.lower(): v for k, v in resp.getheaders()}
        parts, size = [], 0
        try:
            while True:
                block = resp.read(self.chunk)
                if not block:
                    break
                size += len(block)
                parts.append(block)
                if size > max_bytes:
                    self._drop(key)  # the rest of the body is never read, so the connection cannot be reused
                    if resp.status < 300:
                        return Response(url, resp.status, headers, b"", "too_large", f">{max_bytes} bytes", True)
                    return Response(url, resp.status, headers, b"".join(parts)[:max_bytes], truncated=True)
        except (http.client.HTTPException, OSError) as exc:
            self._drop(key)
            failed = _failed(url, exc)
            return Response(url, resp.status, headers, b"".join(parts), failed.error, failed.detail, True)
        if resp.will_close:
            self._drop(key)
        return Response(url, resp.status, headers, b"".join(parts))


def _failed(url: str, reason: object) -> Response:
    if isinstance(reason, ssl.SSLCertVerificationError) or isinstance(reason, ssl.SSLError):
        return Response(url, 0, error="tls", detail=str(reason)[:200])
    if isinstance(reason, TimeoutError) or "timed out" in str(reason):
        return Response(url, 0, error="timeout", detail=str(reason)[:200])
    return Response(url, 0, error="network", detail=str(reason)[:200])


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()
