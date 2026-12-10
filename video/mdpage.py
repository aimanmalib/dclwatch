"""Draw a DCLWatch Markdown report as one tall page image (the subset the report uses).

Supported: `#`/`##` headings, paragraphs, `- ` bullets, pipe tables with an alignment row, **bold** and `code`
spans. Anything else is drawn as a plain paragraph. `render` returns the page and the y position of every
heading line (keyed by its Markdown source, for example "## D8"), used to scroll the video to a section.
"""
from __future__ import annotations

import re

from PIL import Image, ImageDraw, ImageFont

SPAN = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`)")


def parse(text: str) -> list[dict]:
    """Markdown -> [{kind: h1|h2|p|li|table, text | rows, src}] (blank lines separate paragraphs)."""
    blocks: list[dict] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        if not line.strip():
            i += 1
            continue
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-+:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            blocks.append({"kind": "table", "rows": rows})
            continue
        m = re.match(r"(#{1,2}) (.*)", line)
        if m:
            blocks.append({"kind": f"h{len(m.group(1))}", "text": m.group(2), "src": line})
        elif line.startswith("- "):
            blocks.append({"kind": "li", "text": line[2:]})
        else:
            blocks.append({"kind": "p", "text": line})
        i += 1
    return blocks


def spans(text: str) -> list[tuple[str, str]]:
    """'a **b** `c`' -> [('a ', 'plain'), ('b', 'bold'), (' ', 'plain'), ('c', 'code')]."""
    out = []
    for part in SPAN.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            out.append((part[2:-2], "bold"))
        elif part.startswith("`") and part.endswith("`"):
            out.append((part[1:-1], "code"))
        else:
            out.append((part, "plain"))
    return out


class _Pen:
    def __init__(self, look: dict):
        r = look["report"]
        self.r = r
        self.body = ImageFont.truetype(look["sans_font"], r["body_px"])
        self.bold = ImageFont.truetype(look["sans_bold_font"], r["body_px"])
        self.code = ImageFont.truetype(look["mono_font"], r["body_px"] - 2)
        self.table = ImageFont.truetype(look["sans_font"], r["table_px"])
        self.table_bold = ImageFont.truetype(look["sans_bold_font"], r["table_px"])
        self.table_code = ImageFont.truetype(look["mono_font"], r["table_px"] - 2)
        self.h = {1: ImageFont.truetype(look["sans_bold_font"], r["h1_px"]),
                  2: ImageFont.truetype(look["sans_bold_font"], r["h2_px"])}

    def font(self, style: str, table: bool = False):
        if table:
            return {"bold": self.table_bold, "code": self.table_code}.get(style, self.table)
        return {"bold": self.bold, "code": self.code}.get(style, self.body)

    def width(self, text: str, table: bool = False) -> float:
        return sum(self.font(s, table).getlength(t) + (8 if s == "code" else 0) for t, s in spans(text))

    def runs(self, d: ImageDraw.ImageDraw, x: float, y: float, text: str, table: bool = False) -> None:
        for t, s in spans(text):
            f = self.font(s, table)
            if s == "code":
                w = f.getlength(t)
                d.rounded_rectangle([x, y - 2, x + w + 8, y + f.size + 6], radius=5, fill=self.r["code_bg"])
                d.text((x + 4, y + 1), t, font=f, fill=self.r["head"])
                x += w + 8
            else:
                d.text((x, y), t, font=f, fill=self.r["head"] if s == "bold" else self.r["fg"])
                x += f.getlength(t)


def _wrap(pen: _Pen, text: str, width: float) -> list[str]:
    words, lines, cur = text.split(" "), [], ""
    for w in words:
        trial = f"{cur} {w}".strip()
        if cur and pen.width(trial) > width:
            lines.append(cur)
            cur = w
        else:
            cur = trial
    return lines + [cur]


def _table_height(rows: list[list[str]], r: dict) -> int:
    return len(rows) * int(r["table_px"] * 2.0) + 2


def _table_fonts(pen: _Pen, look: dict, px: int) -> None:
    pen.table = ImageFont.truetype(look["sans_font"], px)
    pen.table_bold = ImageFont.truetype(look["sans_bold_font"], px)
    pen.table_code = ImageFont.truetype(look["mono_font"], px - 2)


def _fit_table(pen: _Pen, look: dict, rows: list[list[str]], width: float) -> list[float]:
    """Column widths; the table font shrinks (never below 70 %) until the table fits the page width."""
    px = look["report"]["table_px"]
    cols = max(len(row) for row in rows)
    while True:
        _table_fonts(pen, look, px)
        need = [max(pen.width(f"**{row[c]}**" if k == 0 else row[c], True) if c < len(row) else 0
                    for k, row in enumerate(rows)) + 28 for c in range(cols)]
        if sum(need) <= width or px <= look["report"]["table_px"] * 0.7:
            return need
        px -= 1


def _numeric(rows: list[list[str]], c: int) -> bool:
    body = [row[c] for row in rows[1:] if c < len(row)]
    return bool(body) and all(re.fullmatch(r"[\d.,%]+", cell) for cell in body)


def _draw_table(d, pen: _Pen, look: dict, rows: list[list[str]], x0: float, y: float, width: float) -> int:
    r = pen.r
    row_h = int(r["table_px"] * 2.0)
    widths = _fit_table(pen, look, rows, width)
    numeric = [_numeric(rows, c) for c in range(len(widths))]
    for k, row in enumerate(rows):
        top = y + k * row_h
        if k == 0:
            d.rectangle([x0, top, x0 + sum(widths), top + row_h], fill=r["table_head_bg"])
        d.line([x0, top + row_h, x0 + sum(widths), top + row_h], fill=r["rule"], width=1)
        x = x0
        for c, cell in enumerate(row):
            text = f"**{cell}**" if k == 0 and cell else cell
            cx = x + widths[c] - 14 - pen.width(text, True) if numeric[c] else x + 14
            pen.runs(d, cx, top + (row_h - pen.table.size) / 2 - 2, text, True)
            x += widths[c]
    return len(rows) * row_h + 2


def render(text: str, look: dict, bar_font, title: str) -> tuple[Image.Image, dict[str, int]]:
    """Markdown -> (page image with a title bar, {heading source line: y})."""
    pen, r = _Pen(look), look["report"]
    blocks = parse(text)
    x0, width = r["margin_px"], r["width_px"] - 2 * r["margin_px"]
    line_h = int(r["body_px"] * r["line_gap"])
    # first pass: heights
    height = r["bar_px"] + 60
    for b in blocks:
        if b["kind"] == "table":
            height += _table_height(b["rows"], r) + 28
        elif b["kind"] in ("h1", "h2"):
            height += r[f"{b['kind']}_px"] + 56
        else:
            height += len(_wrap(pen, b["text"], width - 40)) * line_h + 14
    img = Image.new("RGB", (r["width_px"], height + 400), r["bg"])
    d = ImageDraw.Draw(img)
    anchors: dict[str, int] = {}
    y = r["bar_px"] + 60
    for b in blocks:
        if b["kind"] in ("h1", "h2"):
            level = int(b["kind"][1])
            if level == 2:
                y += 18
                d.line([x0, y - 10, x0 + width, y - 10], fill=r["rule"], width=2)
            anchors[b["src"]] = y
            for key in (b["src"].split(" —")[0], ):
                anchors.setdefault(key, y)
            d.text((x0, y), b["text"], font=pen.h[level], fill=r["head"])
            y += r[f"h{level}_px"] + (38 if level == 2 else 56) - (18 if level == 2 else 0)
        elif b["kind"] == "table":
            y += _draw_table(d, pen, look, b["rows"], x0, y, width) + 28
        else:
            indent = 40 if b["kind"] == "li" else 0
            if b["kind"] == "li":
                d.ellipse([x0 + 12, y + line_h / 2 - 8, x0 + 22, y + line_h / 2 + 2], fill=r["accent"])
            for ln in _wrap(pen, b["text"], width - indent):
                pen.runs(d, x0 + indent, y, ln)
                y += line_h
            y += 14
    d.rectangle([0, 0, r["width_px"], r["bar_px"]], fill=r["bar"])
    for i, c in enumerate(("#e8603c", "#f0b429", "#4fb36a")):
        cx = 36 + i * 30
        d.ellipse([cx - 8, r["bar_px"] / 2 - 8, cx + 8, r["bar_px"] / 2 + 8], fill=c)
    d.text((140, r["bar_px"] / 2), title, font=bar_font, fill="#ffffff", anchor="lm")
    return img.crop((0, 0, r["width_px"], y + 400)), anchors
