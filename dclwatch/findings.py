"""Run D1-D10 over a cached run and write the anonymised findings file (``results/run<n>_findings.json``).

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

from dclwatch import __version__, checks, config, dcl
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
    }
    return public, trace, aliases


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
    """The tool's own fixed phrases that appear in a findings file (labels, check titles and classes)."""
    cat = config.load("checks")
    return (*LABELS, *(c["title"] for c in cat["checks"]), *cat["classes"].values(), *cat["classes"])


def write(run_dir: Path, run: int, cache: Path, output: Path) -> Path:
    public, trace, aliases = build(run_dir, run, cache)
    bad = leaks(public, aliases.secrets(), vocabulary=vocabulary(), keys=True)
    if bad:
        raise ValueError(f"{len(bad)} private string(s) would be written; findings refused")
    aliases.save()
    dcl.write_json(Path(run_dir) / "findings-trace.json", trace)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(public, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return output
