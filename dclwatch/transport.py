"""Minimal HTTP GET transport with per-host rate limiting.

Only GET is implemented. Redirects are NOT followed here: callers follow them one hop at a time so that every hop is
recorded, rate-limited and checked against robots.txt. Tests replace :class:`UrllibTransport` with a fake.
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib hook
        return None


class UrllibTransport:
    """Real transport (standard library). TLS certificates are always verified; there is no insecure fallback."""

    def __init__(self, user_agent: str, chunk: int = 64 * 1024) -> None:
        self.user_agent = user_agent
        self.chunk = chunk
        ctx = ssl.create_default_context()
        self._opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))

    def get(self, url: str, *, max_bytes: int, timeout: float) -> Response:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": self.user_agent, "Accept": "*/*"})
        try:
            resp = self._opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:  # non-2xx, including unfollowed 3xx
            body = exc.read(max_bytes) if exc.fp else b""
            return Response(url, exc.code, {k.lower(): v for k, v in exc.headers.items()}, body)
        except urllib.error.URLError as exc:
            return _failed(url, exc.reason)
        except (TimeoutError, OSError) as exc:
            return _failed(url, exc)
        with resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            parts, size = [], 0
            try:
                while True:
                    block = resp.read(self.chunk)
                    if not block:
                        break
                    size += len(block)
                    if size > max_bytes:
                        return Response(url, resp.status, headers, b"", "too_large", f">{max_bytes} bytes", True)
                    parts.append(block)
            except (TimeoutError, OSError) as exc:
                failed = _failed(url, exc)
                return Response(url, resp.status, headers, b"".join(parts), failed.error, failed.detail, True)
        return Response(url, resp.status, headers, b"".join(parts))


def _failed(url: str, reason: object) -> Response:
    if isinstance(reason, ssl.SSLCertVerificationError) or isinstance(reason, ssl.SSLError):
        return Response(url, 0, error="tls", detail=str(reason)[:200])
    if isinstance(reason, TimeoutError) or "timed out" in str(reason):
        return Response(url, 0, error="timeout", detail=str(reason)[:200])
    return Response(url, 0, error="network", detail=str(reason)[:200])


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()
