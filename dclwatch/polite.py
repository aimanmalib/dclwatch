"""Polite GET: robots.txt per origin, per-host rate limit, request/byte counters.

robots.txt handling follows RFC 9309: a 4xx answer means "no rules" (allow all); a server or network error means
"assume complete disallow". Status codes listed in ``robots_absent_statuses`` (policy) are treated like 4xx; the DCL
REST gateway answers ``/robots.txt`` with 501 Not Implemented, i.e. it has no robots file (docs/NOTES.md). Redirects on
robots.txt are followed up to ``robots_max_redirects`` hops; beyond that the file counts as unavailable (no rules).
"""

from __future__ import annotations

import urllib.robotparser
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from dclwatch import config
from dclwatch.transport import RateLimiter, Response, Transport, host_of


@dataclass
class Counters:
    requests: int = 0
    bytes: int = 0
    errors: int = 0
    by_status: dict[str, int] = field(default_factory=dict)

    def add(self, resp: Response) -> None:
        self.requests += 1
        self.bytes += len(resp.body)
        key = str(resp.status) if resp.status else resp.error or "error"
        self.by_status[key] = self.by_status.get(key, 0) + 1
        if resp.status == 0 or resp.status >= 400:
            self.errors += 1

    def as_dict(self) -> dict:
        return {"requests": self.requests, "bytes": self.bytes, "errors": self.errors, "by_status": dict(self.by_status)}


@dataclass
class RobotsVerdict:
    allowed: bool
    reason: str  # "rules", "no-robots", "robots-unreachable"
    status: int
    error: str = ""  # transport error while reading robots.txt ("tls", "network", "timeout")
    detail: str = ""


class PoliteGetter:
    def __init__(self, transport: Transport, limiter: RateLimiter, *, user_agent: str, rate: float,
                 timeout: float, respect_robots: bool = True, absent_statuses: tuple[int, ...] = (),
                 robots_max_bytes: int | None = None, robots_max_redirects: int | None = None) -> None:
        self.transport, self.limiter = transport, limiter
        self.user_agent, self.rate, self.timeout = user_agent, rate, timeout
        self.respect_robots = respect_robots
        self.absent_statuses = set(absent_statuses)
        pol = config.policy()
        self.robots_max_bytes = pol["robots_max_bytes"] if robots_max_bytes is None else robots_max_bytes
        self.robots_max_redirects = pol["robots_max_redirects"] if robots_max_redirects is None else robots_max_redirects
        self.counters = Counters()
        self._robots: dict[str, tuple[urllib.robotparser.RobotFileParser | None, RobotsVerdict]] = {}

    def _raw_get(self, url: str, max_bytes: int) -> Response:
        self.limiter.wait(host_of(url), self.rate)
        resp = self.transport.get(url, max_bytes=max_bytes, timeout=self.timeout)
        self.counters.add(resp)
        return resp

    def robots(self, url: str) -> RobotsVerdict:
        """Whether ``url`` may be fetched under its origin's robots.txt (fetched once per origin)."""
        if not self.respect_robots:
            return RobotsVerdict(True, "not-checked", 0)
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin not in self._robots:
            resp = self._robots_response(origin + "/robots.txt")
            parser = None
            if 200 <= resp.status < 300 and not resp.error:  # truncated / oversized = unreachable below
                parser = urllib.robotparser.RobotFileParser()
                parser.parse(resp.body.decode("utf-8", "replace").splitlines())
                verdict = RobotsVerdict(True, "rules", resp.status)
            elif 400 <= resp.status < 500 or resp.status in self.absent_statuses:
                verdict = RobotsVerdict(True, "no-robots", resp.status)
            elif 300 <= resp.status < 400:  # more redirects than allowed: RFC 9309 2.3.1.2 "unavailable"
                verdict = RobotsVerdict(True, "no-robots", resp.status)
            else:
                verdict = RobotsVerdict(False, "robots-unreachable", resp.status, resp.error, resp.detail)
            self._robots[origin] = (parser, verdict)
        parser, verdict = self._robots[origin]
        if parser is None:
            return verdict
        ok = parser.can_fetch(self.user_agent, url)
        return RobotsVerdict(ok, "rules", verdict.status)

    def _robots_response(self, url: str) -> Response:
        """GET robots.txt following up to ``robots_max_redirects`` redirects (RFC 9309 2.3.1.2)."""
        resp = self._raw_get(url, self.robots_max_bytes)
        for _ in range(self.robots_max_redirects):
            if not (300 <= resp.status < 400 and resp.location):
                break
            nxt = urljoin(resp.url or url, resp.location)
            if urlsplit(nxt).scheme.lower() not in ("http", "https"):
                break
            url = nxt
            resp = self._raw_get(url, self.robots_max_bytes)
        return resp

    def get(self, url: str, max_bytes: int) -> tuple[Response | None, RobotsVerdict]:
        """GET ``url`` if robots.txt allows it; ``(None, verdict)`` when disallowed."""
        verdict = self.robots(url)
        if not verdict.allowed:
            return None, verdict
        return self._raw_get(url, max_bytes), verdict
