#!/usr/bin/env python3
"""Fill the official SafeIoT slide template from slides/content.json and write the narration script.

    uv run python slides/build_slides.py                 # slides/dclwatch.pptx + video/narration.{md,json}
    uv run python slides/build_slides.py --script-only   # only the narration script

Text lives in slides/content.json. Numbers are {nMacro} tokens with the same names as the paper's generated macros
(paper/gen_numbers.py), so every figure on a slide or in the narration comes from results/. {presenter} comes from
paper/authors.tex; other {name} tokens come from the "values" object. Only the template's own layouts are used; its
sample slides are removed. The findings chart is a native PowerPoint chart built from results/run1_findings.json.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOKEN = re.compile(r"\{([A-Za-z][A-Za-z0-9_]*)\}")


def _gen_numbers():
    spec = importlib.util.spec_from_file_location("paper_gen_numbers", ROOT / "paper" / "gen_numbers.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def presenter(authors_tex: Path) -> str:
    m = re.search(r"\\author\{([^}]*)\}", authors_tex.read_text(encoding="utf-8"))
    if not m:
        raise ValueError(f"no \\author{{...}} in {authors_tex}")
    return m.group(1).strip()


def plain(latex: str) -> str:
    """A generated macro value as slide text: thousands separator and non-breaking space made plain."""
    return latex.replace("{,}", ",").replace("~", " ")


def token_values(content: dict, results: Path, root: Path) -> dict[str, str]:
    values = {"n" + k: plain(v) for k, v in _gen_numbers().collect(results).items()}
    values["presenter"] = presenter(root / "paper" / "authors.tex")
    values.update(content.get("values", {}))
    return values


def fill(text: str, values: dict[str, str]) -> str:
    def sub(m: re.Match) -> str:
        if m.group(1) not in values:
            raise KeyError(f"unknown token {{{m.group(1)}}}")
        return values[m.group(1)]
    return TOKEN.sub(sub, text)


def words(text: str) -> int:
    return len(text.split())


def has_second_run(values: dict[str, str]) -> bool:
    """True once results/run2_diff.json exists (paper/gen_numbers.py then emits the RunTwo* macros)."""
    return "nRunTwoChanges" in values


def segments(content: dict, values: dict[str, str]) -> list[dict]:
    """The segments to show: a segment's "run2" object (text, say) replaces its one-run wording after the second run."""
    two = has_second_run(values)
    out = []
    for seg in content["segments"]:
        alt = seg.get("run2")
        merged = {k: v for k, v in seg.items() if k != "run2"}
        if two and alt:
            merged.update(alt)
        out.append(merged)
    return out


def timeline(content: dict, values: dict[str, str]) -> list[dict]:
    """Start time and estimated length of every segment from its narration."""
    wpm, pause = float(content["words_per_minute"]), float(content["pause_s"])
    out, t = [], 0.0
    for seg in segments(content, values):
        say = fill(seg["say"], values)
        dur = words(say) * 60.0 / wpm + pause
        visual = f"slide: {seg['layout']}" if "layout" in seg else f"screen: {fill(seg['screen'], values)}"
        out.append({"id": seg["id"], "start": round(t, 1), "seconds": round(dur, 1), "say": say, "visual": visual})
        t += dur
    return out


def total_seconds(rows: list[dict]) -> float:
    return rows[-1]["start"] + rows[-1]["seconds"] if rows else 0.0


def _mmss(s: float) -> str:
    s = int(round(s))
    return f"{s // 60}:{s % 60:02d}"


def render_script(content: dict, rows: list[dict]) -> str:
    lines = ["# DCLWatch pitch video: narration script",
             "",
             "Built by `slides/build_slides.py` from `slides/content.json`; numbers come from `results/`.",
             f"Estimated length at {content['words_per_minute']} words per minute: **{_mmss(total_seconds(rows))}** "
             f"(limit {_mmss(content['max_seconds'])}).",
             ""]
    slide_no = 0
    for row in rows:
        if row["visual"].startswith("slide:"):
            slide_no += 1
            head = f"Slide {slide_no}"
        else:
            head = "Screen recording"
        lines += [f"## {_mmss(row['start'])} {head}: {row['id']} (~{row['seconds']:.0f} s)", "",
                  f"*Visual: {row['visual']}*", "", row["say"], ""]
    return "\n".join(lines)


def confirmed_by_check(findings: dict, labels: dict[str, str]) -> list[tuple[str, int]]:
    """(chart label, entries labelled CONFIRMED) for every check named in the chart labels, in label order."""
    checks = findings["checks"]
    return [(label, int(checks[cid]["by_label"].get("CONFIRMED", 0))) for cid, label in labels.items()]


def _drop_sample_slides(prs) -> None:
    ids = prs.slides._sldIdLst
    for sld in list(ids):
        prs.part.drop_rel(sld.rId)
        ids.remove(sld)


def _set_text(placeholder, value, values: dict[str, str]) -> None:
    """One paragraph per list item; formatting is inherited from the template layout."""
    paras = value if isinstance(value, list) else [value]
    tf = placeholder.text_frame
    tf.text = "\n".join(fill(p, values) for p in paras)
    if not isinstance(value, list):
        # a single line of text is not a list item: no hanging indent when it wraps
        for p in tf.paragraphs:
            p._p.get_or_add_pPr().set("marL", "0")
            p._p.get_or_add_pPr().set("indent", "0")


def _set_size(placeholder, size_pt: float) -> None:
    """Raise a template text size that is too small to read in a 1080p video (the divider kicker is 9.5 pt)."""
    from pptx.util import Pt

    for para in placeholder.text_frame.paragraphs:
        for run in para.runs:
            run.font.size = Pt(size_pt)


def _add_chart(slide, body, rows: list[tuple[str, int]], style: dict) -> None:
    """Horizontal bar chart on the right of the slide; the body text keeps the left third."""
    from pptx.chart.data import CategoryChartData
    from pptx.dml.color import RGBColor
    from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION
    from pptx.util import Emu, Pt

    data = CategoryChartData()
    data.categories = [label for label, _ in reversed(rows)]  # bar charts draw bottom-up
    data.add_series("Entries with a confirmed defect", [n for _, n in reversed(rows)])
    # read the inherited geometry first: setting one dimension on a layout placeholder zeroes the others
    left, top, full, height = body.left, body.top, body.width, body.height
    body.left, body.top, body.width, body.height = left, top, Emu(int(full * 0.34)), height
    frame = slide.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, left + Emu(int(full * 0.36)), top,
                                   Emu(int(full * 0.64)), height, data)
    chart = frame.chart
    chart.has_legend = False
    chart.font.size = Pt(style["font_pt"])
    plot = chart.plots[0]
    plot.gap_width = 40
    plot.has_data_labels = True
    plot.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
    plot.data_labels.font.size = Pt(style["font_pt"])
    fill_ = plot.series[0].format.fill
    fill_.solid()
    fill_.fore_color.rgb = RGBColor.from_string(style["bar"])
    chart.value_axis.visible = False
    chart.value_axis.has_major_gridlines = False


def build_pptx(content: dict, values: dict[str, str], template: Path, results: Path, out: Path) -> int:
    from pptx import Presentation

    prs = Presentation(str(template))
    layouts = {layout.name: layout for layout in prs.slide_layouts}
    _drop_sample_slides(prs)
    findings = json.loads((results / "run1_findings.json").read_text(encoding="utf-8"))
    count = 0
    for seg in segments(content, values):
        if "layout" not in seg:
            continue
        slide = prs.slides.add_slide(layouts[seg["layout"]])
        by_idx = {ph.placeholder_format.idx: ph for ph in slide.placeholders}
        for idx, value in seg["text"].items():
            _set_text(by_idx[int(idx)], value, values)
        for idx, size in seg.get("size_pt", {}).items():
            _set_size(by_idx[int(idx)], size)
        for idx, ph in by_idx.items():
            if str(idx) not in seg["text"]:
                ph._element.getparent().remove(ph._element)
        if seg.get("chart") == "confirmed_by_check":
            _add_chart(slide, by_idx[1], confirmed_by_check(findings, content["chart"]["labels"]), content["chart"])
        elif seg.get("chart"):
            raise KeyError(f"unknown chart {seg['chart']}")
        slide.notes_slide.notes_text_frame.text = fill(seg["say"], values)
        count += 1
    props = prs.core_properties
    props.title = content.get("title", "DCLWatch")
    props.author = props.last_modified_by = content.get("author", "DCLWatch authors")
    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(out))
    return count


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--content", type=Path, default=HERE / "content.json")
    ap.add_argument("--results", type=Path, default=ROOT / "results")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--script-out", type=Path, default=None, help="narration Markdown; JSON is written beside it")
    ap.add_argument("--script-only", action="store_true")
    args = ap.parse_args(argv)
    content = json.loads(args.content.read_text(encoding="utf-8"))
    base = args.content.parent
    values = token_values(content, args.results, ROOT)
    rows = timeline(content, values)
    total = total_seconds(rows)
    script_md = args.script_out or (base / content["script"])
    script_json = script_md.with_suffix(".json") if args.script_out else base / content["script_json"]
    script_md.parent.mkdir(parents=True, exist_ok=True)
    script_md.write_text(render_script(content, rows), encoding="utf-8")
    script_json.write_text(json.dumps({"schema": "dclwatch.narration/1", "words_per_minute": content["words_per_minute"],
                                       "estimated_seconds": round(total, 1), "max_seconds": content["max_seconds"],
                                       "segments": rows}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"script {script_md.name}: {_mmss(total)} estimated", file=sys.stderr)
    if total > content["max_seconds"]:
        print(f"narration too long: {total:.0f} s > {content['max_seconds']} s", file=sys.stderr)
        return 1
    if args.script_only:
        return 0
    n = build_pptx(content, values, base / content["template"], args.results, args.out or (base / content["output"]))
    print(f"slides: {n}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
