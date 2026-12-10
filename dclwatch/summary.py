"""Anonymised run summary: ``results/run<n>_meta.json`` and ``results/run<n>_coverage.json`` from a cached run.

Only counts leave the cache. No VID, PID, vendor name, product name, URL or host name is written; ``leaks`` refuses to
write a summary in which any string from the private alias map (vendor names, OTA hosts) appears.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from dclwatch import __version__, config, dcl
from dclwatch.anon import AliasMap
from dclwatch.fetch import dir_size, url_key

DEFINITIONS = {
    "models_total": "pagination total reported by the DCL for /dcl/model/models",
    "models_crawled": "models whose software-version list was read in this run",
    "models_without_versions": "models whose software-version list answered 404 (no version published)",
    "versions": "software-version records read (one GET each)",
    "ota_entries": "software-version records with a non-empty otaUrl",
    "ota_urls_unique": "distinct otaUrl values (each fetched once)",
    "ota_downloaded": "distinct otaUrl values that returned HTTP 200 with a body within the size limit",
    "ota_live_ratio": "ota_downloaded / ota_urls_unique",
    "ota_entries_live_ratio": "ota_entries whose otaUrl was downloaded / ota_entries",
}


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def _not_found(folder: Path) -> int:
    return sum(1 for p in folder.glob("*.json") if "_http_status" in json.loads(p.read_text(encoding="utf-8")))


def _stage(meta: dict, name: str) -> dict:
    stage = meta.get(name, {})
    return {k: stage.get(k, 0) for k in ("requests", "bytes", "errors", "invocations")} | {
        "finished_at": stage.get("finished_at"), "complete": stage.get("complete"), "by_status": stage.get("by_status", {})}


def build(run_dir: Path, run: int, cache: Path) -> tuple[dict, dict]:
    run_dir = Path(run_dir)
    meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
    crawl, fetch = meta.get("crawl", {}), meta.get("fetch", {})
    versions = list(dcl.iter_versions(run_dir / "ledger"))
    with_url = [v for v in versions if (v.get("otaUrl") or "").strip()]
    urls = {v["otaUrl"].strip() for v in with_url}
    records: dict[str, dict] = {}
    for url in urls:
        path = run_dir / "fetch" / f"{url_key(url)}.json"
        if path.is_file():
            records[url] = json.loads(path.read_text(encoding="utf-8"))
    outcomes = Counter(r.get("outcome", "?") for r in records.values())
    live = {u for u, r in records.items() if r.get("outcome") == "ok"}
    headers = Counter("valid_header" if r.get("ota", {}).get("ok") else f"header_{r.get('ota', {}).get('reason', 'unknown')}"
                      for u, r in records.items() if u in live)
    pol = config.policy()
    finished = [t for t in (crawl.get("finished_at"), fetch.get("finished_at")) if t]
    run_meta = {
        "run": run, "tool_version": __version__, "started_at": meta.get("started_at"),
        "finished_at": max(finished) if finished else None,
        "crawl": _stage(meta, "crawl"), "fetch": _stage(meta, "fetch"),
        "requests_total": crawl.get("requests", 0) + fetch.get("requests", 0),
        "bytes_total": crawl.get("bytes", 0) + fetch.get("bytes", 0),
        "errors_total": crawl.get("errors", 0) + fetch.get("errors", 0),
        "policy": {"user_agent": pol["user_agent"], "dcl_max_rps": pol["dcl"]["max_requests_per_second"],
                   "vendor_max_rps_per_host": pol["vendor_hosts"]["max_requests_per_second_per_host"],
                   "max_image_bytes": pol["vendor_hosts"]["max_image_bytes"]},
        "cache_bytes": dir_size(Path(cache)),
    }
    coverage = {
        "run": run, "definitions": DEFINITIONS,
        "models_total": crawl.get("models_total"), "models_crawled": crawl.get("models_crawled"),
        "crawl_complete": bool(crawl.get("complete")),
        "models_without_versions": _not_found(run_dir / "ledger" / "versions"),
        "vendors_with_models": len({int(v["vid"]) for v in versions}),
        "versions": len(versions), "versions_missing": crawl.get("versions_missing", 0),
        "versions_valid_false": sum(1 for v in versions if v.get("softwareVersionValid") is False),
        "ota_entries": len(with_url),
        "ota_entries_with_checksum": sum(1 for v in with_url if v.get("otaChecksum")),
        "ota_entries_with_size": sum(1 for v in with_url if v.get("otaFileSize")),
        "vendors_with_ota": len({int(v["vid"]) for v in with_url}),
        "ota_urls_unique": len(urls),
        "ota_url_schemes": dict(Counter(urlsplit(u).scheme.lower() or "none" for u in urls)),
        "ota_hosts_distinct": len({(urlsplit(u).hostname or "") for u in urls}),
        "ota_urls_fetched": len(records),
        "fetch_outcomes": dict(sorted(outcomes.items())),
        "ota_downloaded": len(live),
        "ota_live_ratio": _ratio(len(live), len(urls)),
        "ota_entries_live_ratio": _ratio(sum(1 for v in with_url if v["otaUrl"].strip() in live), len(with_url)),
        "downloaded_header": dict(sorted(headers.items())),
        "images_kept": sum(1 for u in live if records[u].get("image_kept")),
    }
    return run_meta, coverage


def leaks(data: object, secrets: set[str], vocabulary: tuple[str, ...] = (), keys: bool = False) -> list[str]:
    """Private strings (vendor names, hosts) found in any string value of ``data`` (and dict keys when ``keys``).

    ``vocabulary`` lists the tool's own fixed phrases (labels, check titles); they are cut out of a string before it is
    searched, so that a short vendor name that happens to be an ordinary word inside them is not a false alarm.
    """
    found: set[str] = set()
    vocab = sorted({v.lower() for v in vocabulary if v}, key=len, reverse=True)

    def scan(text: str) -> None:
        low = text.lower()
        for phrase in vocab:
            low = low.replace(phrase, "\x00")
        found.update(s for s in secrets if len(s) >= 3 and s.lower() in low)

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if keys and isinstance(key, str):
                    scan(key)
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, str):
            scan(node)

    walk(data)
    return sorted(found)


def write(run_dir: Path, run: int, cache: Path, out_dir: Path) -> list[Path]:
    run_meta, coverage = build(run_dir, run, cache)
    secrets = AliasMap(Path(cache) / "anon.json").secrets()
    bad = leaks([run_meta, coverage], secrets)
    if bad:
        raise ValueError(f"{len(bad)} private string(s) would be written; summary refused")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, data in ((f"run{run}_meta.json", run_meta), (f"run{run}_coverage.json", coverage)):
        path = out_dir / name
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths.append(path)
    return paths
