"""Generate paper/numbers.tex from results/*.json and data/checks.json.

Every number and table row the paper prints comes from this file, so the PDF cannot drift from the measured results.

    python3 paper/gen_numbers.py [--results results] [--data data] [--out paper/numbers.tex]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DIGITS = ["Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten",
          "Eleven", "Twelve", "Thirteen"]
LABELS = {"CONFIRMED": "Conf", "NEEDS-REVIEW": "Rev", "UNVERIFIABLE": "Unv", "NONE-FOUND": "None"}
CLASS_SHORT = {"insecure-update": "IU", "spec-impl": "SI", "default-creds": "DC", "vulnerable-deps": "VD"}


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def num(value) -> str:
    """Integer with a LaTeX thousands separator; floats are left to the caller."""
    return f"{int(value):,}".replace(",", "{,}")


def pct(ratio: float, digits: int = 1) -> str:
    return f"{100 * ratio:.{digits}f}"


def check_name(check_id: str) -> str:
    """D10 -> DTen (macro names take letters only)."""
    return "D" + DIGITS[int(check_id[1:])]


def camel(text: str) -> str:
    """http_4xx_refused -> HttpFourxxRefused (digits spelled out: macro names take letters only)."""
    text = re.sub(r"[0-9]", lambda m: "_" + DIGITS[int(m.group())] + "_", text)
    return "".join(part[:1].upper() + part[1:] for part in re.split(r"[^A-Za-z]+", text) if part)


def tex_escape(text: str) -> str:
    return text.replace("\\", r"\textbackslash{}").replace("_", r"\_").replace("&", r"\&").replace("%", r"\%")


def iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def run_macros(meta: dict, cov: dict) -> dict[str, str]:
    start, end = iso(meta["started_at"]), iso(meta["finished_at"])
    outcomes = cov["fetch_outcomes"]
    policy = meta["policy"]
    return {
        "RunStart": start.strftime("%Y-%m-%d %H:%M") + " UTC",
        "RunDate": start.strftime("%-d~%B %Y"),
        "RunMinutes": num(round((end - start).total_seconds() / 60)),
        "Requests": num(meta["requests_total"]),
        "CrawlRequests": num(meta["crawl"]["requests"]),
        "FetchRequests": num(meta["fetch"]["requests"]),
        "DownloadMB": num(round(meta["fetch"]["bytes"] / 1e6)),
        "LedgerMB": num(round(meta["crawl"]["bytes"] / 1e6)),
        "DclRps": num(policy["dcl_max_rps"]),
        "VendorRps": num(policy["vendor_max_rps_per_host"]),
        "MaxImageMiB": num(policy["max_image_bytes"] // (1024 * 1024)),
        "UserAgent": policy["user_agent"],
        "Models": num(cov["models_total"]),
        "ModelsCrawled": num(cov["models_crawled"]),
        "ModelsNoVersions": num(cov["models_without_versions"]),
        "Versions": num(cov["versions"]),
        "VersionsInvalid": num(cov["versions_valid_false"]),
        "VendorsModels": num(cov["vendors_with_models"]),
        "VendorsOta": num(cov["vendors_with_ota"]),
        "OtaEntries": num(cov["ota_entries"]),
        "OtaUrls": num(cov["ota_urls_unique"]),
        "OtaHosts": num(cov["ota_hosts_distinct"]),
        "OtaHttps": num(cov["ota_url_schemes"].get("https", 0)),
        "OtaHttp": num(cov["ota_url_schemes"].get("http", 0)),
        "OtaDownloaded": num(cov["ota_downloaded"]),
        "OtaLivePct": pct(cov["ota_live_ratio"]),
        "OtaEntriesLivePct": pct(cov["ota_entries_live_ratio"]),
        "FetchHttpError": num(outcomes.get("http_error", 0)),
        "FetchRobots": num(outcomes.get("robots_disallowed", 0)),
        "FetchTooLarge": num(outcomes.get("too_large", 0)),
        "ValidHeader": num(cov["downloaded_header"]["valid_header"]),
        "BadMagic": num(cov["downloaded_header"]["header_bad_magic"]),
    }


def diff_macros(diff: dict, kinds: list[str]) -> dict[str, str]:
    """Second-run comparison (results/run2_diff.json) -> RunTwo* macros; every unit is in the macro name.

    Kinds are counted per matched software version; FindingsNew/Gone count (version, check) pairs; FieldChanges
    counts (version, ledger field) pairs. changes_total adds all of these up and is only a presence flag.
    """
    changes = diff["changes"]
    count = lambda k: changes.get(k, {}).get("count", 0)  # noqa: E731
    out = {
        "RunTwoStart": iso(diff["started_at"]["new"]).strftime("%Y-%m-%d %H:%M") + " UTC",
        "RunTwoGapHours": num(round(diff["interval_seconds"] / 3600)),
        "RunTwoChanges": num(diff["changes_total"]),
        "RunTwoVersions": num(diff["versions"]["new"]),
        "RunTwoOtaEntries": num(diff["ota_entries"]["new"]),
        "RunTwoFindingsNew": num(sum(v["count"] for k, v in changes.items() if k.startswith("finding_new:"))),
        "RunTwoFindingsGone": num(sum(v["count"] for k, v in changes.items() if k.startswith("finding_gone:"))),
        "RunTwoFieldChanges": num(sum(v["count"] for k, v in changes.items() if k.startswith("field:"))),
    }
    out.update({"RunTwo" + camel(k): num(count(k)) for k in kinds})
    return out


def findings_macros(fnd: dict) -> dict[str, str]:
    out = {"Entries": num(fnd["entries"]), "EntriesDownloaded": num(fnd["entries_downloaded"])}
    for cid, check in fnd["checks"].items():
        name = check_name(cid)
        for label, short in LABELS.items():
            out[f"{name}{short}"] = num(check["by_label"].get(label, 0))
        for reason, count in check["by_reason"].items():
            out[f"{name}{camel(reason.lower())}"] = num(count)
    conc = fnd["concentration"]
    out["EntriesAnyConf"] = num(conc["entries_any_confirmed"])
    out["EntriesAnyConfPct"] = pct(conc["entries_any_confirmed"] / fnd["entries"], 0)
    out["VendorsAnyConf"] = num(conc["vendors_any_confirmed"])
    out["VendorsWithEntries"] = num(conc["vendors_with_entries"])
    for cid, row in conc["by_check"].items():
        out[f"{check_name(cid)}Vendors"] = num(row["vendors"])
        if row["top_vendor_share"] is not None:
            out[f"{check_name(cid)}TopVendorPct"] = pct(row["top_vendor_share"], 0)
    classes = fnd["payload_classes"]
    out["PayloadPlain"] = num(classes.get("plaintext", 0))
    out["PayloadEncrypted"] = num(classes.get("encrypted", 0))
    out["PayloadCompressed"] = num(sum(v for k, v in classes.items() if k.startswith("compressed")))
    out["PayloadClassified"] = num(sum(classes.values()))
    out["PayloadPlainPct"] = pct(classes.get("plaintext", 0) / sum(classes.values()), 0)
    rng = fnd["payload_share_range"]
    out["ShareThreshold"] = f"{rng['encrypted_random_share_min']:.2f}"
    out["SharePlainMax"] = f"{rng['classes']['plaintext']['max']:.2f}"
    out["ShareEncMin"] = f"{rng['classes']['encrypted']['min']:.2f}"
    out["ShareEncMargin"] = f"{rng['classes']['encrypted']['margin_to_threshold']:.2f}"
    out["SharePlainMargin"] = f"{rng['classes']['plaintext']['margin_to_threshold']:.2f}"
    scan = fnd["payload_scan"]
    out["ScanEntries"] = num(scan["entries_scanned"])
    out["ScanImages"] = num(scan["images_scanned"])
    for cid, by_label in scan["images_by_label"].items():
        for label, short in LABELS.items():
            out[f"{check_name(cid)}{short}Images"] = num(by_label.get(label, 0))
    out["ScanCredentialFiles"] = num(len(scan["D11_credentials"]))
    out["CredFiles"] = num(scan["credential_catalogue_files"])
    out["ScanMaxDistance"] = num(scan["max_distance_bytes"])
    out["ScanDistanceMax"] = num(scan["D12_distance_bytes"].get("max", 0))
    out["ScanDistanceMin"] = num(scan["D12_distance_bytes"].get("min", 0))
    out["ScanVersionStrings"] = num(len(scan["D13_versions"]))
    out["ScanVersionsWithCve"] = num(sum(1 for v in scan["D13_versions"] if v["cves"]))
    return out


def bench_macros(bench: dict) -> dict[str, str]:
    ops = bench["operators"]
    seen = [k for k, v in ops.items() if v["baseline_detected"] > 0]
    covered = [k for k, v in bench["baseline_checks"].items() if v["covered"]]
    d10 = bench["d10"]
    perfect = all(v["precision"] == 1.0 and v["recall"] == 1.0 for v in bench["checks"].values())
    return {
        "BenchCases": num(bench["cases"]),
        "BenchMutated": num(bench["mutated_cases"]),
        "BenchControls": num(bench["control_cases"]),
        "BenchOperators": num(len(ops)),
        "BenchSeeds": num(bench["seeds"][1] - bench["seeds"][0] + 1) if len(bench["seeds"]) == 2 else num(len(bench["seeds"])),
        "BenchChecks": num(len(bench["checks"])),
        "BenchAllPerfect": "1.0" if perfect else "below 1.0",
        "BenchFpr": f"{bench['controls']['fpr']:.1f}",
        "BaselineFpr": f"{bench['controls']['baseline_fpr']:.1f}",
        "BaselineOperators": num(len(seen)),
        "BaselineChecksCovered": num(len(covered)),
        "BaselineMissedOperators": num(len(bench["not_seen_by_baseline"])),
        "BaselineCommit": bench["baseline"]["tool_commit"][:10],
        "DTenBenchCases": num(sum(v["cases"] for v in d10.values())),
        "DTenBenchCorrect": num(sum(v["correct"] for v in d10.values())),
        "DTenBenchUnclassified": num(sum(v["not_classified"] for v in d10.values())),
    }


def harness_macros(h: dict) -> dict[str, str]:
    return {
        "QuickSeconds": f"{h['quick_seconds']:.1f}",
        "QuickCases": num(h["quick"]["cases_total"]),
        "QuickOk": num(h["quick"]["cases_ok"]),
    }


def findings_rows(fnd: dict, catalogue: dict) -> str:
    """Table rows: check, class, the four label counts, and the confirmed reasons."""
    rows = []
    titles = {c["id"]: c for c in catalogue["checks"]}
    for cid in sorted(fnd["checks"], key=lambda c: int(c[1:])):
        check = fnd["checks"][cid]
        cls = CLASS_SHORT.get(titles[cid]["class"] or "", "--")
        counts = " & ".join(num(check["by_label"].get(lab, 0)) for lab in LABELS)
        counts += " & " + num(fnd["concentration"]["by_check"][cid]["vendors"])
        reasons = [f"{tex_escape(r.split(':', 1)[1])}~{n}" for r, n in sorted(check["by_reason"].items(), key=lambda x: -x[1])
                   if r.startswith(("CONFIRMED:", "NEEDS-REVIEW:"))]
        rows.append(f"{cid} & {cls} & {counts} & \\scriptsize {', '.join(reasons) or '--'} \\\\")
    return "\n".join(rows)


def bench_rows(bench: dict) -> str:
    rows = []
    for name, op in sorted(bench["operators"].items(), key=lambda x: (int(x[1]["expected"][0][1:]), x[0])):
        rows.append(f"{tex_escape(name)} & {'/'.join(op['expected'])} & {num(op['cases'])} & "
                    f"{op['recall']:.1f} & {op['baseline_recall']:.1f} \\\\")
    return "\n".join(rows)


def taxonomy_rows(catalogue: dict, fnd: dict) -> str:
    rows = []
    for c in catalogue["checks"]:
        cls = catalogue["classes"].get(c["class"] or "", "payload class (gate for D11--D13)")
        status = "run~1" if c["id"] in fnd["checks"] else "catalogued"
        label = c["label"] + (f" (risk {c['risk_label']})" if c.get("risk_label") else "")
        rows.append(f"{c['id']} & {tex_escape(c['title'])} & {tex_escape(cls)} & \\scriptsize {label} & {status} \\\\")
    return "\n".join(rows)


def collect(results: Path) -> dict[str, str]:
    """Every scalar macro (name without the leading n) -> its LaTeX value; shared with slides/build_slides.py."""
    meta = load(results / "run1_meta.json")
    cov = load(results / "run1_coverage.json")
    fnd = load(results / "run1_findings.json")
    bench = load(results / "bench.json")
    harness = load(results / "harness.json")
    macros: dict[str, str] = {}
    for part in (run_macros(meta, cov), findings_macros(fnd), bench_macros(bench), harness_macros(harness)):
        macros.update(part)
    if (results / "run2_diff.json").exists():  # absent until the second run: the paper then prints its one-run text
        kinds = load(ROOT / "data" / "policy.json")["diff"]["kinds"]
        macros.update(diff_macros(load(results / "run2_diff.json"), kinds))
    return macros


def generate(results: Path, data: Path) -> str:
    fnd = load(results / "run1_findings.json")
    bench = load(results / "bench.json")
    catalogue = load(data / "checks.json")
    macros = collect(results)
    lines = ["% Generated by paper/gen_numbers.py from results/*.json and data/checks.json. Do not edit."]
    lines += [f"\\newcommand{{\\n{k}}}{{{v}}}" for k, v in macros.items()]
    lines.append("\\newcommand{\\tabFindingsRows}{%\n" + findings_rows(fnd, catalogue) + "}")
    lines.append("\\newcommand{\\tabBenchRows}{%\n" + bench_rows(bench) + "}")
    lines.append("\\newcommand{\\tabTaxonomyRows}{%\n" + taxonomy_rows(catalogue, fnd) + "}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", type=Path, default=ROOT / "results")
    ap.add_argument("--data", type=Path, default=ROOT / "data")
    ap.add_argument("--out", type=Path, default=HERE / "numbers.tex")
    args = ap.parse_args(argv)
    args.out.write_text(generate(args.results, args.data), encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
