"""Read the public DCL REST API into a resumable on-disk cache (GET only, rate-limited).

Cache layout for run ``n`` (``<cache>/runs/<n>/ledger/``)::

    vendors/page-0000.json      /dcl/vendorinfo/vendors            (paged; names feed the local alias map only)
    models/page-0000.json       /dcl/model/models                  (paged by pagination.key)
    versions/<vid>-<pid>.json   /dcl/model/versions/{vid}/{pid}
    version/<vid>-<pid>-<sv>.json  /dcl/model/versions/{vid}/{pid}/{sv}
    compliance/page-0000.json   /dcl/compliance/compliance-info    (paged)

A file in the cache is never fetched again, so an interrupted crawl resumes where it stopped. A 404 is cached as
``{"_http_status": 404}``; transient failures (network, 429, 5xx) are retried with backoff and, if they persist, left
uncached so that the next invocation retries them.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator
from urllib.parse import urlencode

from dclwatch.polite import PoliteGetter

PAGED = {  # kind -> (path, list key in the response)
    "vendors": ("/dcl/vendorinfo/vendors", "vendorInfo"),
    "models": ("/dcl/model/models", "model"),
    "compliance": ("/dcl/compliance/compliance-info", "complianceInfo"),
}


class TransientError(RuntimeError):
    pass


def write_json(path: Path, data: object) -> None:
    """Atomic JSON write (temporary file in the same directory + rename)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, separators=(",", ":"), sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


@dataclass
class CrawlStats:
    models: int = 0
    versions: int = 0
    with_ota_url: int = 0
    missing: int = 0  # 404 answers
    failed: list[str] = field(default_factory=list)  # paths still uncached after retries


class DclClient:
    def __init__(self, getter: PoliteGetter, ledger_dir: Path, *, base_url: str, page_limit: int, retries: int,
                 backoff: float, max_bytes: int, sleep: Callable[[float], None] = time.sleep) -> None:
        self.getter, self.dir = getter, Path(ledger_dir)
        self.max_bytes = max_bytes
        self.base_url = base_url.rstrip("/")
        self.page_limit, self.retries, self.backoff, self.sleep = page_limit, retries, backoff, sleep

    def url(self, path: str, params: dict | None = None) -> str:
        return self.base_url + path + (("?" + urlencode(params)) if params else "")

    def fetch_json(self, path: str, params: dict | None = None) -> dict:
        """GET with retries. Returns parsed JSON, or ``{"_http_status": code}`` for a 4xx answer."""
        url = self.url(path, params)
        last = ""
        for attempt in range(self.retries + 1):
            if attempt:
                self.sleep(self.backoff * 2 ** (attempt - 1))
            resp, verdict = self.getter.get(url, self.max_bytes)
            if resp is None:
                raise TransientError(f"robots.txt: {verdict.reason} ({verdict.status})")
            if resp.status == 200:
                try:
                    return json.loads(resp.body)
                except ValueError:
                    last = "invalid JSON"
                    continue
            if 400 <= resp.status < 500 and resp.status != 429:
                return {"_http_status": resp.status}
            last = f"{resp.status or resp.error} {resp.detail}".strip()
        raise TransientError(f"{path}: {last}")

    def cached(self, rel: str, path: str, params: dict | None = None) -> dict:
        target = self.dir / rel
        if target.is_file():
            return json.loads(target.read_text(encoding="utf-8"))
        data = self.fetch_json(path, params)
        write_json(target, data)
        return data

    def pages(self, kind: str, stop_after: int | None = None) -> Iterator[dict]:
        """Items of a paged collection; pages are cached one by one and resumed from the last cached cursor."""
        path, key = PAGED[kind]
        n, cursor, seen = 0, None, 0
        while True:
            params = {"pagination.limit": self.page_limit, "pagination.count_total": "true"} if n == 0 else \
                {"pagination.limit": self.page_limit, "pagination.key": cursor}
            page = self.cached(f"{kind}/page-{n:04d}.json", path, params)
            for item in page.get(key, []) or []:
                yield item
                seen += 1
                if stop_after is not None and seen >= stop_after:
                    return
            cursor = (page.get("pagination") or {}).get("next_key")
            if not cursor:
                return
            n += 1

    def total(self, kind: str) -> int | None:
        first = self.dir / kind / "page-0000.json"
        if not first.is_file():
            return None
        raw = (json.loads(first.read_text(encoding="utf-8")).get("pagination") or {}).get("total")
        return int(raw) if raw not in (None, "") else None

    def model_versions(self, vid: int, pid: int) -> list[int]:
        data = self.cached(f"versions/{vid}-{pid}.json", f"/dcl/model/versions/{vid}/{pid}")
        return [int(v) for v in (data.get("modelVersions") or {}).get("softwareVersions", []) or []]

    def version(self, vid: int, pid: int, sv: int) -> dict:
        data = self.cached(f"version/{vid}-{pid}-{sv}.json", f"/dcl/model/versions/{vid}/{pid}/{sv}")
        return data.get("modelVersion") or data

    def crawl(self, limit: int | None = None, on_vendor: Callable[[dict], None] | None = None,
              progress: Callable[[CrawlStats], None] | None = None) -> CrawlStats:
        stats = CrawlStats()
        for vendor in self.pages("vendors"):
            if on_vendor:
                on_vendor(vendor)
        for model in self.pages("models", stop_after=limit):
            stats.models += 1
            vid, pid = int(model["vid"]), int(model["pid"])
            try:
                versions = self.model_versions(vid, pid)
                for sv in versions:
                    record = self.version(vid, pid, sv)
                    if "_http_status" in record:
                        stats.missing += 1
                        continue
                    stats.versions += 1
                    stats.with_ota_url += bool(record.get("otaUrl"))
            except TransientError as exc:
                stats.failed.append(str(exc))
            if progress and stats.models % 100 == 0:
                progress(stats)
        for _ in self.pages("compliance"):
            pass
        return stats


def plan(base_url: str, page_limit: int, ledger_dir: Path, limit: int | None) -> list[str]:
    """Requests a crawl would make, without using the network (concrete per-model URLs when model pages are cached)."""
    client = DclClient(None, ledger_dir, base_url=base_url, page_limit=page_limit, retries=0, backoff=0, max_bytes=0)  # type: ignore[arg-type]
    lines = []
    for kind in PAGED:
        cached = sorted((Path(ledger_dir) / kind).glob("page-*.json")) if Path(ledger_dir).is_dir() else []
        lines.append(f"GET {client.url(PAGED[kind][0], {'pagination.limit': page_limit})} (+ next pages; {len(cached)} cached)")
    models_dir = Path(ledger_dir) / "models"
    shown = 0
    for page in sorted(models_dir.glob("page-*.json")) if models_dir.is_dir() else []:
        for model in json.loads(page.read_text(encoding="utf-8")).get("model", []):
            if limit is not None and shown >= limit:
                return lines
            vid, pid = model["vid"], model["pid"]
            state = "cached" if (Path(ledger_dir) / f"versions/{vid}-{pid}.json").is_file() else "to fetch"
            lines.append(f"GET {client.url(f'/dcl/model/versions/{vid}/{pid}')} ({state}) + one GET per listed version")
            shown += 1
    if not shown:
        lines.append(f"GET {client.url('/dcl/model/versions/{vid}/{pid}')} for each of "
                     f"{limit if limit is not None else 'all'} models, then {client.url('/dcl/model/versions/{vid}/{pid}/{sv}')}"
                     " for each listed software version")
    return lines


def iter_versions(ledger_dir: Path) -> Iterator[dict]:
    """Every cached model-version record (the ``modelVersion`` object) in a run's ledger."""
    folder = Path(ledger_dir) / "version"
    if not folder.is_dir():
        return
    for path in sorted(folder.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if "_http_status" not in data:
            yield data.get("modelVersion") or data
