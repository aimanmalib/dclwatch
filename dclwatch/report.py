"""Render a findings file (``dclwatch check`` output) as Markdown or canonical JSON, in any message language."""

from __future__ import annotations

import json

from dclwatch.i18n import Messages


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|")


def ordered(findings: dict) -> list[tuple[str, dict]]:
    """Checks in catalogue order (D1, D2, ..., D10), whatever the key order of the JSON file."""
    return sorted(findings["checks"].items(), key=lambda kv: int(kv[0][1:]))


def markdown(findings: dict, msg: Messages) -> str:
    labels = findings["labels"]
    lines = [f"# {msg('report.title', run=findings['run'])}", "",
             msg("report.intro", entries=findings["entries"], downloaded=findings["entries_downloaded"]), "",
             f"| {msg('report.col_check')} | {msg('report.col_class')} | " + " | ".join(labels) + " |",
             "|---|---|" + "---:|" * len(labels)]
    for cid, c in ordered(findings):
        klass = msg(f"class.{c['class']}") if c["class"] else "—"
        counts = " | ".join(str(c["by_label"].get(lab, 0)) for lab in labels)
        lines.append(f"| {cid} {_cell(msg(f'check.{cid}'))} | {_cell(klass)} | {counts} |")
    lines += ["", msg("report.labels_note"), ""]
    for lab in labels:
        lines.append(f"- **{lab}**: {msg('label.' + lab)}")
    for cid, c in ordered(findings):
        lines += ["", f"## {cid} — {msg(f'check.{cid}')}", ""]
        if "risk_label" in c:
            lines += [msg("report.risk_note", label=c["risk_label"]), ""]
        lines += [f"| {msg('report.col_label')} | {msg('report.col_reason')} | {msg('report.col_count')} |", "|---|---|---:|"]
        for key, n in c["by_reason"].items():
            label, _, reason = key.partition(":")
            lines.append(f"| {label} | `{_cell(reason)}` | {n} |")
        for label, names in c.get("examples", {}).items():
            lines += ["", f"{msg('report.examples', label=label)} " + ", ".join(f"`{n}`" for n in names)]
    if findings.get("payload_classes"):
        ranges = findings.get("payload_share_range", {}).get("classes", {})
        lines += ["", f"## {msg('report.payload_title')}", "",
                  f"| {msg('report.col_class')} | {msg('report.col_count')} | {msg('report.col_share')} |", "|---|---:|---|"]
        for k, n in findings["payload_classes"].items():
            r = ranges.get(k)
            span = f"{r['min']:.2f}–{r['max']:.2f}" if r else ""
            lines.append(f"| `{k}` | {n} | {span} |")
        if ranges:
            lines += ["", msg("report.share_note", threshold=findings["payload_share_range"]["encrypted_random_share_min"])]
    lines += ["", msg("report.alias_note", fmt=findings.get("alias_format", "")), ""]
    return "\n".join(lines)


def render(findings: dict, fmt: str, msg: Messages) -> str:
    if fmt == "json":
        return json.dumps(findings, indent=2, sort_keys=True) + "\n"
    return markdown(findings, msg)
