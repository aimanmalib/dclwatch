"""Run the synthetic benchmark: precision/recall of D1-D9 per operator and per check, control false-positive rate,
D10 class accuracy, and the same cases seen by the reference-tool baseline.

    python -m bench.run [--writer auto|tool|builtin] [--no-baseline] [--out results/bench.json]

Every case goes through the real code path: the image is served by an in-memory HTTP transport (no socket is
opened), downloaded by ``dclwatch.fetch.Fetcher`` and judged by ``dclwatch.checks.evaluate``.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bench import baseline as base
from bench.mkota import Writer, bench_config
from bench.mutate import Case, all_cases
from dclwatch import checks, config
from dclwatch.fetch import Fetcher
from dclwatch.polite import PoliteGetter
from dclwatch.transport import RateLimiter, Response


class MemoryTransport:
    """Answers GETs from a dict; robots.txt and unknown URLs get 404. No network."""

    def __init__(self) -> None:
        self.routes: dict[str, tuple[int, bytes]] = {}

    def get(self, url: str, *, max_bytes: int, timeout: float) -> Response:
        status, body = self.routes.get(url, (404, b""))
        if len(body) > max_bytes:
            return Response(url, status, {}, b"", "too_large", f">{max_bytes}", True)
        return Response(url, status, {"content-length": str(len(body))}, body)


def judge(cases: list[Case], cache: Path) -> list[dict]:
    """Labels of every check for every case, through Fetcher + checks.evaluate."""
    pol = config.policy()
    vh = pol["vendor_hosts"]
    transport = MemoryTransport()
    getter = PoliteGetter(transport, RateLimiter(lambda: 0.0, lambda s: None), user_agent=pol["user_agent"],
                          rate=float(vh["max_requests_per_second_per_host"]), timeout=1)
    fetcher = Fetcher(getter, cache, max_bytes=int(vh["max_image_bytes"]), max_redirects=int(vh["max_redirects"]),
                      min_free_bytes=0, cache_max_bytes=1 << 40, disk_free=lambda p: 1 << 40)
    out = []
    for case in cases:
        url = case.ledger["otaUrl"]
        transport.routes[url] = (case.status, case.image if case.status == 200 else b"")
        rec = fetcher.fetch(url)
        image = cache / "ota" / rec["sha256"] if rec.get("sha256") else None
        entry = checks.Entry(case.ledger, rec, case.compliance, image, True, case.product_certified)
        out.append(checks.evaluate(entry))
    return out


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def score(cases: list[Case], verdicts: list[dict], baseline: list[list[str]] | None, cfg: dict) -> dict:
    positive, scored = set(cfg["positive_labels"]), cfg["scored_checks"]
    sig_map = cfg["baseline"]["signal_to_check"]
    per_check = {c: {"tp": 0, "fp": 0, "fn": 0} for c in scored}
    base_check = {c: {"tp": 0, "fp": 0, "fn": 0} for c in scored}
    ops: dict[str, dict] = {}
    d10: dict[str, dict] = {}
    controls = {"cases": 0, "any_positive": 0, "baseline_any_signal": 0}
    for i, (case, v) in enumerate(zip(cases, verdicts)):
        fired = {c for c in scored if v[c]["label"] in positive}
        base_fired = {sig_map[s] for s in baseline[i]} if baseline is not None else set()
        for c in scored:
            for table, got in ((per_check, fired), (base_check, base_fired)):
                hit, want = c in got, c in case.expected
                key = "tp" if hit and want else "fp" if hit else "fn" if want else None
                if key:
                    table[c][key] += 1
        kind = d10.setdefault(case.payload_kind, {"expected": cfg["d10_expected"][case.payload_kind], "cases": 0,
                                                  "correct": 0, "not_classified": 0})
        if v["payload"] is None:  # no download or no valid header: D10 has nothing to classify (UNVERIFIABLE)
            kind["not_classified"] += 1
        else:
            kind["cases"] += 1
            kind["correct"] += int(v["D10"]["reason"] == kind["expected"])
        if case.operator == "control":
            controls["cases"] += 1
            controls["any_positive"] += int(bool(fired))
            controls["baseline_any_signal"] += int(bool(baseline and baseline[i]))
            continue
        op = ops.setdefault(case.operator, {"what": cfg["operators"][case.operator]["what"],
                                            "expected": sorted(case.expected), "cases": 0, "detected": 0,
                                            "other_checks_fired": 0, "baseline_detected": 0})
        op["cases"] += 1
        op["detected"] += int(case.expected <= fired)
        op["other_checks_fired"] += int(bool(fired - case.expected))
        op["baseline_detected"] += int(bool(case.expected & base_fired))
    for op in ops.values():
        op["recall"] = _ratio(op["detected"], op["cases"])
        op["baseline_recall"] = _ratio(op["baseline_detected"], op["cases"]) if baseline is not None else None
    for table in (per_check, base_check):
        for row in table.values():
            row["precision"] = _ratio(row["tp"], row["tp"] + row["fp"])
            row["recall"] = _ratio(row["tp"], row["tp"] + row["fn"])
    controls["fpr"] = _ratio(controls["any_positive"], controls["cases"])
    controls["baseline_fpr"] = _ratio(controls["baseline_any_signal"], controls["cases"]) if baseline is not None else None
    for kind in d10.values():
        kind["accuracy"] = _ratio(kind["correct"], kind["cases"])
    covered = set(sig_map.values())
    return {"operators": ops, "checks": per_check, "controls": controls, "d10": d10,
            "baseline_checks": {c: {**row, "covered": c in covered} for c, row in base_check.items()},
            "not_seen_by_baseline": sorted(n for n, op in ops.items() if baseline is not None and not op["baseline_detected"])}


def run(writer_kind: str = "auto", with_baseline: bool = True, cache: Path | None = None) -> dict:
    cfg = bench_config()
    writer = Writer(writer_kind, cache)
    cases = all_cases(writer, cfg)
    with tempfile.TemporaryDirectory(prefix="dclwatch-bench-") as tmp:
        verdicts = judge(cases, Path(tmp))
    timeout = float(cfg["baseline"]["timeout_seconds"])
    use_baseline = with_baseline and writer.status["available"]
    signals = None
    if use_baseline:  # each case runs the tool twice in a subprocess; threads only wait on those processes
        with ThreadPoolExecutor(max_workers=int(cfg["workers"])) as pool:
            signals = list(pool.map(lambda c: base.signals(writer.status["path"], c.image, timeout), cases))
    result = score(cases, verdicts, signals, cfg)
    mutated = sum(1 for c in cases if c.operator != "control")
    # None when the pinned tool is not present: the result then says so instead of reporting an empty baseline
    result["baseline"] = {"name": cfg["baseline"]["name"], "tool_commit": writer.status["commit"],
                          "signal_to_check": cfg["baseline"]["signal_to_check"]} if use_baseline else None
    return {"schema": 1, "generated_by": "bench/run.py", "config": "data/bench.json",
            "writer": {"kind": writer.kind, "tool_commit": writer.status["commit"],
                       "tool_verified": writer.status["available"]},
            "cases": len(cases), "mutated_cases": mutated, "control_cases": len(cases) - mutated,
            "seeds": [cases[0].seed, cases[-1].seed] if cases else [], **result}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench.run", description=__doc__.splitlines()[0])
    ap.add_argument("--writer", choices=("auto", "tool", "builtin"), default="auto")
    ap.add_argument("--no-baseline", action="store_true")
    ap.add_argument("--cache", help="dclwatch cache directory holding tools/ (default from data/policy.json)")
    ap.add_argument("--out", default="results/bench.json")
    args = ap.parse_args(argv)
    result = run(args.writer, not args.no_baseline, Path(args.cache) if args.cache else None)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    c = result["controls"]
    print(f"{result['cases']} cases ({result['writer']['kind']} writer), control FPR {c['fpr']}, "
          f"baseline {'ran' if result['baseline'] else 'not run'} -> {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
