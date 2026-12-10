"""Handlers for the sub-commands: ``crawl`` and ``fetch`` use the network and resume from the cache; ``summary``,
``check`` and ``report`` read the cache or a results file only."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

from dclwatch import config, dcl, diff as run_diff, findings as run_findings, report as run_report, summary as run_summary
from dclwatch.anon import AliasMap
from dclwatch.fetch import Fetcher, ota_urls, utcnow
from dclwatch.i18n import Messages
from dclwatch.polite import PoliteGetter
from dclwatch.transport import RateLimiter, Transport, UrllibTransport

EXIT_OK, EXIT_PARTIAL = 0, 4

# Tests replace this factory with one that returns a fake transport; nothing else opens sockets.
transport_factory = lambda user_agent: UrllibTransport(user_agent)  # noqa: E731
limiter_factory = RateLimiter


def run_dir(args: argparse.Namespace) -> Path:
    return config.cache_dir(args.cache) / "runs" / str(args.run)


def update_meta(path: Path, stage: str, counters: dict, extra: dict) -> dict:
    """Merge a stage's numbers into ``meta.json``; ``started_at`` is written once and never replaced."""
    meta = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    meta.setdefault("started_at", extra.pop("started_at"))
    extra.pop("started_at", None)
    old = meta.get(stage, {})
    merged = {k: old.get(k, 0) + counters.get(k, 0) for k in ("requests", "bytes", "errors")}
    statuses = dict(old.get("by_status", {}))
    for key, n in counters.get("by_status", {}).items():
        statuses[key] = statuses.get(key, 0) + n
    meta[stage] = {**old, **extra, **merged, "by_status": statuses, "invocations": old.get("invocations", 0) + 1}
    dcl.write_json(path, meta)
    return meta


def mark_started(path: Path, started: str) -> None:
    """Record ``started_at`` before any request, so a run killed by ``timeout`` still has its true start time."""
    meta = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    if "started_at" not in meta:
        meta["started_at"] = started
        dcl.write_json(path, meta)


def _getter(transport: Transport, limiter: RateLimiter, rate: float, timeout: float, robots: bool) -> PoliteGetter:
    pol = config.policy()
    return PoliteGetter(transport, limiter, user_agent=pol["user_agent"], rate=rate, timeout=timeout,
                        respect_robots=robots, absent_statuses=tuple(pol.get("robots_absent_statuses", [])),
                        robots_max_bytes=pol["robots_max_bytes"], robots_max_redirects=pol["robots_max_redirects"])


def crawl(args: argparse.Namespace, msg: Messages) -> int:
    pol = config.policy()["dcl"]
    ledger = run_dir(args) / "ledger"
    if args.dry_run:
        for line in dcl.plan(pol["base_url"], pol["page_limit"], ledger, args.limit):
            print(line)
        print(msg("crawl.dry_run_rate", rate=pol["max_requests_per_second"]))
        return EXIT_OK
    started = utcnow()
    mark_started(run_dir(args) / "meta.json", started)
    getter = _getter(transport_factory(config.policy()["user_agent"]), limiter_factory(), pol["max_requests_per_second"],
                     pol["timeout_seconds"], True)
    client = dcl.DclClient(getter, ledger, base_url=pol["base_url"], page_limit=pol["page_limit"],
                           retries=pol["retries"], backoff=pol["backoff_seconds"], max_bytes=pol["max_json_bytes"])
    names: dict[int, str] = {}
    aliases = AliasMap(config.cache_dir(args.cache) / "anon.json")

    def progress(stats: dcl.CrawlStats) -> None:
        print(msg("crawl.progress", models=stats.models, versions=stats.versions, ota=stats.with_ota_url), file=sys.stderr)

    try:
        stats = client.crawl(args.limit, on_vendor=lambda v: names.__setitem__(int(v["vendorID"]), v.get("vendorName", "")),
                             progress=progress)
    except (dcl.TransientError, KeyboardInterrupt) as exc:  # stopped early; everything fetched so far stays cached
        print(msg("crawl.interrupted", error=str(exc) or type(exc).__name__), file=sys.stderr)
        update_meta(run_dir(args) / "meta.json", "crawl", getter.counters.as_dict(), {"started_at": started, "complete": False})
        return EXIT_PARTIAL
    for record in dcl.iter_versions(ledger):
        aliases.product(record["vid"], record["pid"])
        aliases.vendor(record["vid"], names.get(int(record["vid"])))
    aliases.save()
    complete = not stats.failed and (args.limit is None)
    update_meta(run_dir(args) / "meta.json", "crawl", getter.counters.as_dict(), {
        "started_at": started, "finished_at": utcnow(), "complete": complete, "limit": args.limit,
        "models_total": client.total("models"), "models_crawled": stats.models, "versions": stats.versions,
        "versions_with_ota_url": stats.with_ota_url, "versions_missing": stats.missing, "failed": len(stats.failed)})
    print(msg("crawl.done", models=stats.models, versions=stats.versions, ota=stats.with_ota_url, failed=len(stats.failed)))
    return EXIT_OK if not stats.failed else EXIT_PARTIAL


def fetch(args: argparse.Namespace, msg: Messages) -> int:
    pol = config.policy()
    vh = pol["vendor_hosts"]
    rdir = run_dir(args)
    versions = list(dcl.iter_versions(rdir / "ledger"))
    if not versions:
        print(msg("fetch.no_ledger", run=args.run), file=sys.stderr)
        return 2
    aliases = AliasMap(config.cache_dir(args.cache) / "anon.json")
    for record in versions:
        host = urlsplit((record.get("otaUrl") or "").strip()).hostname
        if host:
            aliases.host(record["vid"], host)
    aliases.save()
    started = utcnow()
    getter = _getter(transport_factory(pol["user_agent"]), limiter_factory(), vh["max_requests_per_second_per_host"],
                     vh["timeout_seconds"], vh["respect_robots_txt"])
    fetcher = Fetcher(getter, config.cache_dir(args.cache), max_bytes=vh["max_image_bytes"],
                      max_redirects=vh["max_redirects"], min_free_bytes=pol["cache"]["min_free_disk_bytes"],
                      cache_max_bytes=pol["cache"]["max_bytes"], retry_outcomes=vh["retry_outcomes"])
    urls = ota_urls(versions)
    try:
        summary = fetcher.run(rdir, urls, args.limit, progress=lambda i, n: print(
            msg("fetch.progress", done=i, total=n), file=sys.stderr) if i % 25 == 0 else None)
    except KeyboardInterrupt:  # timeout's SIGTERM: records written so far stay; the next fetch resumes
        print(msg("fetch.interrupted"), file=sys.stderr)
        update_meta(rdir / "meta.json", "fetch", getter.counters.as_dict(), {"started_at": started, "complete": False})
        return EXIT_PARTIAL
    update_meta(rdir / "meta.json", "fetch", getter.counters.as_dict(), {
        "started_at": started, "finished_at": utcnow(), "complete": args.limit is None, "urls": summary["urls"],
        "outcomes": summary["outcomes"]})
    print(msg("fetch.done", urls=summary["urls"], ok=summary["outcomes"].get("ok", 0)))
    return EXIT_OK


def summary(args: argparse.Namespace, msg: Messages) -> int:
    rdir = run_dir(args)
    if not (rdir / "meta.json").is_file():
        print(msg("fetch.no_ledger", run=args.run), file=sys.stderr)
        return 2
    try:
        paths = run_summary.write(rdir, args.run, config.cache_dir(args.cache), Path(args.output))
    except ValueError as exc:
        print(msg("summary.refused", error=str(exc)), file=sys.stderr)
        return 1
    for path in paths:
        print(msg("summary.wrote", path=str(path)))
    return EXIT_OK


def check(args: argparse.Namespace, msg: Messages) -> int:
    rdir = run_dir(args)
    if not (rdir / "ledger" / "version").is_dir():
        print(msg("fetch.no_ledger", run=args.run), file=sys.stderr)
        return 2
    output = Path(args.output or f"results/run{args.run}_findings.json")
    try:
        path = run_findings.write(rdir, args.run, config.cache_dir(args.cache), output, args.payload_output)
    except ValueError as exc:
        print(msg("summary.refused", error=str(exc)), file=sys.stderr)
        return 1
    print(msg("summary.wrote", path=str(path)))
    return EXIT_OK


def report(args: argparse.Namespace, msg: Messages) -> int:
    try:
        findings = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(msg("report.bad_input", path=args.input, error=str(exc)), file=sys.stderr)
        return 2
    text = run_report.render(findings, args.format, msg)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(msg("summary.wrote", path=args.output))
    else:
        sys.stdout.write(text)
    return EXIT_OK


def diff(args: argparse.Namespace, msg: Messages) -> int:
    output = Path(args.output or f"results/run{args.new}_diff.json")
    try:
        path = run_diff.write(config.cache_dir(args.cache), args.old, args.new, output)
    except FileNotFoundError as exc:
        print(msg("diff.missing", old=args.old, new=args.new, error=str(exc)), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(msg("summary.refused", error=str(exc)), file=sys.stderr)
        return 1
    result = json.loads(path.read_text(encoding="utf-8"))
    seconds = result["interval_seconds"]
    print(msg("diff.done", total=result["changes_total"], old=args.old, new=args.new,
              hours="?" if seconds is None else round(seconds / 3600, 1)))
    print(msg("summary.wrote", path=str(path)))
    return EXIT_OK
