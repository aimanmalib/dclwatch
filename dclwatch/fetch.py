"""Download the OTA images a ledger snapshot lists (GET only, robots.txt, per-host rate, size limit).

Each unique ``otaUrl`` gets one record in ``<cache>/runs/<n>/fetch/<sha256(url)>.json``: every redirect hop (status,
scheme), the robots verdict, TLS/network errors, the final status, size, SHA-256 (hex and base64, the encoding the
DCL uses for ``otaChecksum``) and the parsed OTA header with a payload verdict. Image bytes are stored once under
``<cache>/ota/<sha256>``; when free disk is below the policy minimum, or keeping the image would take the whole cache
directory past ``cache.max_bytes``, the image is deleted after hashing and only the record is kept. Records whose
outcome is transient (``retry_outcomes``, e.g. timeout) are fetched again on the next invocation. Image content is only ever read and hashed, never executed.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import urljoin, urlsplit

from dclwatch import otaheader
from dclwatch.dcl import write_json
from dclwatch.polite import PoliteGetter


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def url_key(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def ota_urls(versions: Iterable[dict]) -> list[str]:
    """Unique, non-empty ``otaUrl`` values in first-seen order."""
    seen: dict[str, None] = {}
    for record in versions:
        url = (record.get("otaUrl") or "").strip()
        if url:
            seen.setdefault(url, None)
    return list(seen)


class Fetcher:
    def __init__(self, getter: PoliteGetter, cache: Path, *, max_bytes: int, max_redirects: int, min_free_bytes: int,
                 cache_max_bytes: int, retry_outcomes: Iterable[str] = (),
                 disk_free: Callable[[Path], int] = lambda p: shutil.disk_usage(p).free) -> None:
        self.getter, self.cache = getter, Path(cache)
        self.max_bytes, self.max_redirects, self.min_free = max_bytes, max_redirects, min_free_bytes
        self.cache_max, self.retry_outcomes = cache_max_bytes, frozenset(retry_outcomes)
        self.disk_free = disk_free
        self.cache_used = dir_size(self.cache)

    def record_path(self, run_dir: Path, url: str) -> Path:
        return Path(run_dir) / "fetch" / f"{url_key(url)}.json"

    def fetch(self, url: str) -> dict:
        rec: dict = {"url": url, "scheme": urlsplit(url).scheme.lower(), "hops": [], "fetched_at": utcnow()}
        current = url
        for _ in range(self.max_redirects + 1):
            scheme = urlsplit(current).scheme.lower()
            if scheme not in ("http", "https"):
                rec["outcome"] = "unsupported_scheme"
                return rec
            resp, verdict = self.getter.get(current, self.max_bytes)
            hop = {"scheme": scheme, "robots": verdict.reason}
            rec["hops"].append(hop)
            if resp is None:
                if verdict.error:  # the host itself failed (TLS / network) while robots.txt was read
                    hop.update(status=0, error=verdict.error)
                    rec.update(outcome=verdict.error, detail=verdict.detail)
                else:
                    rec["outcome"] = "robots_disallowed" if verdict.reason == "rules" else "robots_unreachable"
                return rec
            hop.update(status=resp.status, error=resp.error)
            if resp.error:
                rec.update(outcome=resp.error, detail=resp.detail)
                if resp.error == "too_large":
                    rec["content_length"] = _int(resp.headers.get("content-length"))
                return rec
            if 300 <= resp.status < 400 and resp.location:
                current = urljoin(current, resp.location)
                continue
            rec["status"] = resp.status
            rec["final_scheme"] = scheme
            if resp.status != 200:
                rec["outcome"] = "http_error"
                return rec
            rec["outcome"] = "ok"
            rec["content_length"] = _int(resp.headers.get("content-length"))
            rec["content_type"] = resp.headers.get("content-type", "")
            self._store(rec, resp.body)
            return rec
        rec["outcome"] = "too_many_redirects"
        return rec

    def _store(self, rec: dict, body: bytes) -> None:
        digest = hashlib.sha256(body)
        rec.update(size=len(body), sha256=digest.hexdigest(), sha256_b64=base64.b64encode(digest.digest()).decode())
        ota_dir = self.cache / "ota"
        ota_dir.mkdir(parents=True, exist_ok=True)
        path = ota_dir / rec["sha256"]
        rec["ota"] = otaheader.inspect_file(io.BytesIO(body), len(body))
        if path.exists():
            rec["image_kept"] = True
        elif self.cache_used + len(body) > self.cache_max:
            rec.update(image_kept=False, not_kept_reason="cache_limit")
        elif self.disk_free(self.cache) < self.min_free:
            rec.update(image_kept=False, not_kept_reason="low_disk")
        else:
            tmp = path.with_suffix(".part")
            tmp.write_bytes(body)
            tmp.replace(path)
            self.cache_used += len(body)
            rec["image_kept"] = True

    def run(self, run_dir: Path, urls: list[str], limit: int | None = None,
            progress: Callable[[int, int], None] | None = None) -> dict:
        """Fetch every URL without a record yet; returns counts by outcome over ALL records of the run."""
        todo = urls if limit is None else urls[:limit]
        for i, url in enumerate(todo, 1):
            target = self.record_path(run_dir, url)
            if not target.is_file() or self._transient(target):
                write_json(target, self.fetch(url))
            if progress:
                progress(i, len(todo))
        outcomes: dict[str, int] = {}
        for url in todo:
            path = self.record_path(run_dir, url)
            if path.is_file():
                outcome = json.loads(path.read_text(encoding="utf-8")).get("outcome", "?")
                outcomes[outcome] = outcomes.get(outcome, 0) + 1
        return {"urls": len(todo), "outcomes": outcomes}


    def _transient(self, path: Path) -> bool:
        return json.loads(path.read_text(encoding="utf-8")).get("outcome") in self.retry_outcomes


def dir_size(root: Path) -> int:
    """Bytes used by regular files under ``root`` (0 when it does not exist yet)."""
    root = Path(root)
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file()) if root.is_dir() else 0


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None
