"""Run D1-D13 over a cached run and write the anonymised findings file (``results/run<n>_findings.json``).

The public file holds counts per check, label and reason, plus a few example entries per label named by alias only
(``V001-P01/s2`` = vendor V001, its product P01, the 2nd software version of that product in the run's ledger, in
ascending order). The private trace with real identifiers and URLs is written to the cache
(``<cache>/runs/<n>/findings-trace.json``) so that any example can be followed back to its ledger and fetch records;
it never enters git.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from dclwatch import __version__, checks, config, dcl, testcreds
from dclwatch.anon import AliasMap
from dclwatch.fetch import url_key
from dclwatch.summary import leaks

LABELS = ("CONFIRMED", "NEEDS-REVIEW", "UNVERIFIABLE", "NONE-FOUND")


def version_ordinals(ledger_dir: Path) -> dict[tuple[int, int, int], int]:
    """(vid, pid, softwareVersion) -> 1-based position of that version among its product's versions."""
    by_product: dict[tuple[int, int], set[int]] = defaultdict(set)
    for v in dcl.iter_versions(ledger_dir):
        by_product[(int(v["vid"]), int(v["pid"]))].add(int(v["softwareVersion"]))
    return {(vid, pid, sv): i for (vid, pid), svs in by_product.items() for i, sv in enumerate(sorted(svs), 1)}


def build(run_dir: Path, run: int, cache: Path) -> tuple[dict, list[dict], AliasMap]:
    run_dir, cache = Path(run_dir), Path(cache)
    aliases = AliasMap(cache / "anon.json")
    ordinals = version_ordinals(run_dir / "ledger")
    catalogue = {c["id"]: c for c in config.checks()}
    per_label = int(config.policy()["checks"]["examples_per_label"])
    entries = checks.load_entries(run_dir, cache)
    trace: list[dict] = []
    labels: dict[str, Counter] = defaultdict(Counter)
    reasons: dict[str, Counter] = defaultdict(Counter)
    examples: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    payload_classes: Counter = Counter()
    shares: dict[str, list[float]] = defaultdict(list)
    for e in entries:
        v = e.version
        key = (int(v["vid"]), int(v["pid"]), int(v["softwareVersion"]))
        alias = f"{aliases.product(key[0], key[1])}/s{ordinals[key]}"
        result = checks.evaluate(e)
        info = result.pop("payload")
        if info:
            name = info["class"] if info["class"] != "compressed" else f"compressed_{info['format']}"
            payload_classes[name] += 1
            shares[name].append(float(info["random_block_share"]))
        for cid, res in result.items():
            labels[cid][res["label"]] += 1
            reasons[cid][f"{res['label']}:{res['reason']}"] += 1
            if res["label"] != "NONE-FOUND":
                examples[cid][res["label"]].append(alias)
        trace.append({"alias": alias, "vid": key[0], "pid": key[1], "softwareVersion": key[2],
                      "otaUrl": v["otaUrl"].strip(), "fetch_record": f"fetch/{url_key(v['otaUrl'].strip())}.json",
                      "image": e.image.name if e.image else None, "payload": info, "results": result})
    by_check = {}
    for cid in sorted(catalogue, key=lambda c: int(c[1:])):
        if cid not in labels:
            continue
        c = catalogue[cid]
        by_check[cid] = {
            "title": c["title"], "class": c["class"], "catalogue_label": c["label"],
            **({"risk_label": c["risk_label"]} if "risk_label" in c else {}),
            "by_label": {lab: labels[cid].get(lab, 0) for lab in LABELS},
            "by_reason": dict(sorted(reasons[cid].items())),
            "examples": {lab: sorted(set(names), key=_alias_order)[:per_label]
                         for lab, names in sorted(examples[cid].items())},
        }
    public = {
        "run": run, "tool_version": __version__,
        "unit": "OTA entry: a software-version record with a non-empty otaUrl",
        "entries": len(entries),
        "entries_downloaded": sum(1 for e in entries if e.downloaded),
        "labels": list(LABELS),
        "checks": by_check,
        "payload_classes": dict(sorted(payload_classes.items())),
        "payload_share_range": share_ranges(shares, float(config.policy()["payload"]["encrypted_random_share_min"])),
        "alias_format": "V<vendor>-P<product>/s<n>: n-th software version of that product in this run's ledger",
        "concentration": concentration(trace),
        "payload_scan": payload_scan(trace),
    }
    return public, trace, aliases


def payload_scan(trace: list[dict]) -> dict:
    """What D11-D13 saw inside plaintext payloads: entries and distinct images scanned (and per label: several entries
    can serve one file), which public test credentials
    matched (catalogue file names), D12 distances and D13 library versions. Public facts only; no aliases."""
    rows = [row for row in trace if (row.get("payload") or {}).get("scan") is not None]
    images = {row["image"] for row in rows}
    creds: Counter = Counter()
    kinds: Counter = Counter()
    distances: list[int] = []
    versions: dict[tuple, dict] = {}
    for row in rows:
        scan = row["payload"]["scan"]
        for m in scan["D11"].get("matches", []):
            creds[m["name"]] += 1
            kinds[m["kind"]] += 1
        if "distance_bytes" in scan["D12"]:
            distances.append(int(scan["D12"]["distance_bytes"]))
        for v in scan["D13"].get("versions", []):
            rec = versions.setdefault((v["library"], v["version"]), {**v, "entries": 0})
            rec["entries"] += 1
    labels = {cid: dict(Counter(row["results"][cid]["label"] for row in rows)) for cid in ("D11", "D12", "D13")}
    images_by_label = {cid: {label: len({row["image"] for row in rows if row["results"][cid]["label"] == label})
                             for label in labels[cid]} for cid in labels}
    return {
        "scope": "OTA entries whose payload D10 classed as plaintext; other entries are UNVERIFIABLE for D11-D13",
        "entries_scanned": len(rows), "images_scanned": len(images),
        "credential_catalogue_files": len(testcreds.load()["files"]),
        "max_distance_bytes": int(config.policy()["payload_scan"]["max_distance_bytes"]),
        "labels_on_scanned": labels,
        "images_by_label": images_by_label,
        "D11_credentials": dict(sorted(creds.items())), "D11_kinds": dict(sorted(kinds.items())),
        "D12_distance_bytes": {"entries": len(distances), "min": min(distances), "max": max(distances)} if distances else
                              {"entries": 0},
        "D13_versions": sorted(versions.values(), key=lambda v: (v["library"], v["version"])),
    }


def concentration(trace: list[dict]) -> dict:
    """How CONFIRMED findings spread over entries and vendors: a count driven by one vendor reads differently from the
    same count spread over many. Only counts and shares; vendor aliases are not listed."""
    vendor = lambda row: row["alias"].split("-", 1)[0]  # noqa: E731
    confirmed = [row for row in trace if any(r["label"] == "CONFIRMED" for r in row["results"].values())]
    per_check: dict[str, dict] = {}
    for cid in sorted({c for row in trace for c in row["results"]}, key=lambda c: int(c[1:])):
        hits = Counter(vendor(row) for row in trace if row["results"].get(cid, {}).get("label") == "CONFIRMED")
        total = sum(hits.values())
        per_check[cid] = {"confirmed": total, "vendors": len(hits),
                          "top_vendor_share": round(max(hits.values()) / total, 4) if total else None}
    return {
        "definitions": {
            "entries_any_confirmed": "OTA entries with at least one CONFIRMED label in any check",
            "vendors": "distinct vendors whose entries carry that CONFIRMED label",
            "top_vendor_share": "share of the check's CONFIRMED entries that belong to its most frequent vendor",
        },
        "entries_any_confirmed": len(confirmed),
        "vendors_any_confirmed": len({vendor(row) for row in confirmed}),
        "vendors_with_entries": len({vendor(row) for row in trace}),
        "by_check": per_check,
    }


def share_ranges(shares: dict[str, list[float]], threshold: float) -> dict:
    """Measured share of random blocks per payload class; for plaintext and encrypted also the margin of the class to
    the encrypted threshold (compressed classes are decided by their signature, not by the share)."""
    out: dict = {"encrypted_random_share_min": threshold, "classes": {}}
    for name, values in sorted(shares.items()):
        lo, hi = min(values), max(values)
        row = {"entries": len(values), "min": round(lo, 4), "max": round(hi, 4)}
        if name in ("plaintext", "encrypted"):
            row["margin_to_threshold"] = round(threshold - hi if name == "plaintext" else lo - threshold, 4)
        out["classes"][name] = row
    return out


def _alias_order(alias: str) -> tuple:
    product, _, ordinal = alias.partition("/s")
    return product, int(ordinal or 0)


def vocabulary() -> tuple[str, ...]:
    """The tool's own fixed phrases that appear in a findings file (labels, check titles and classes, and the file names
    of the public test credentials D11 reports)."""
    cat = config.load("checks")
    creds = tuple(f["name"].rsplit("/", 1)[-1] for f in testcreds.load()["files"])
    return (*LABELS, *(c["title"] for c in cat["checks"]), *cat["classes"].values(), *cat["classes"], *creds)


def write(run_dir: Path, run: int, cache: Path, output: Path, payload_output: Path | None = None) -> Path:
    public, trace, aliases = build(run_dir, run, cache)
    bad = leaks(public, aliases.secrets(), vocabulary=vocabulary(), keys=True)
    if bad:
        raise ValueError(f"{len(bad)} private string(s) would be written; findings refused")
    aliases.save()
    dcl.write_json(Path(run_dir) / "findings-trace.json", trace)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(public, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if payload_output:
        Path(payload_output).write_text(json.dumps({"run": run, **public["payload_scan"], "checks": {
            cid: public["checks"][cid] for cid in ("D10", "D11", "D12", "D13") if cid in public["checks"]}},
            indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return output
