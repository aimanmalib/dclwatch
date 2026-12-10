"""Draw the screen segments of the pitch video as numbered JPEG frames (Pillow; no browser, no network).

  uv run python video/frames.py --run RUN.json --voice VOICE_DIR --durations WORK/durations.json --out FRAMES

* terminal: a recorded `run.sh quick` (RUN.json from video/record_run.py: {"cmd", "rc", "seconds",
  "lines": [[t, text], ...]}) replayed with its real line timings, sped up to fit the narration; the speed-up is
  printed on screen.
* report: the Markdown report written by that same run, drawn as a page and scrolled to a section, starting at
  the narration phrase edit.json `report_at`.
Frames are written as FRAMES/<segment>/f00001.jpg ... at edit.json `fps`, exactly `frames` per segment.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import mdpage  # noqa: E402
import timeline  # noqa: E402


def ease(x: float) -> float:
    x = min(1.0, max(0.0, x))
    return x * x * (3 - 2 * x)


def replay_speed(run: dict, spec: dict, window_s: float) -> float:
    """How much faster than real time the run is replayed so it ends `hold_s` before the window closes (>= 1)."""
    avail = window_s - spec["type_s"] - spec["hold_s"]
    if avail <= 0:
        raise ValueError(f"terminal window {window_s:.1f} s is shorter than typing + hold")
    return max(1.0, float(run["seconds"]) / avail)


def terminal_state(spec: dict, run: dict, t: float, speed: float) -> dict:
    """What the terminal shows `t` seconds into the segment: {typed, lines, done}."""
    cmd = spec["command"]
    if t < spec["type_s"]:
        return {"typed": cmd[: int(len(cmd) * t / spec["type_s"])], "lines": [], "done": False}
    clock = (t - spec["type_s"]) * speed
    lines = [text for at, text in run["lines"] if at <= clock]
    return {"typed": cmd, "lines": lines, "done": clock >= float(run["seconds"])}


def wrap(text: str, cols: int) -> list[str]:
    return [text[i:i + cols] for i in range(0, max(len(text), 1), cols)] or [""]


def line_colour(text: str, look: dict) -> str:
    s = text.strip()
    if s.startswith("[") and "/4]" in s[:6]:
        return look["accent"]
    if s.startswith("$ "):
        return look["dim"]
    if s.endswith(" yes"):
        return look["ok"]
    if s.endswith(" no") or s.lower().startswith(("error", "traceback")):
        return look["warn"]
    if "flagged as expected" in s:
        return look["ok"]
    return look["fg"]


class Fonts:
    def __init__(self, look: dict, term_px: int):
        self.mono = ImageFont.truetype(look["mono_font"], term_px)
        self.mono_bold = ImageFont.truetype(look["mono_bold_font"], term_px)
        self.small = ImageFont.truetype(look["sans_font"], 22)
        self.small_bold = ImageFont.truetype(look["sans_bold_font"], 22)


def window_bar(d: ImageDraw.ImageDraw, size: tuple[int, int], bar_px: int, colour: str, title: str, note: str,
               fonts: Fonts) -> None:
    w, _ = size
    d.rectangle([0, 0, w, bar_px], fill=colour)
    for i, c in enumerate(("#e8603c", "#f0b429", "#4fb36a")):
        cx = 36 + i * 30
        d.ellipse([cx - 8, bar_px / 2 - 8, cx + 8, bar_px / 2 + 8], fill=c)
    d.text((140, bar_px / 2), title, font=fonts.small_bold, fill="#ffffff", anchor="lm")
    if note:
        d.text((w - 36, bar_px / 2), note, font=fonts.small, fill="#cfe3ea", anchor="rm")


def draw_terminal(state: dict, spec: dict, rc: int, note: str, edit: dict, fonts: Fonts) -> Image.Image:
    look, size = edit["look"]["terminal"], tuple(edit["size"])
    img = Image.new("RGB", size, look["bg"])
    d = ImageDraw.Draw(img)
    window_bar(d, size, look["bar_px"], look["bar"], look["title"], note, fonts)
    char_w = fonts.mono.getlength("M")
    cols = int((size[0] - 2 * look["margin_px"]) // char_w)
    rows: list[tuple[str, str, bool]] = []
    for part in wrap(f"{spec['prompt']} {state['typed']}", cols):
        rows.append((part, look["fg"], True))
    for text in state["lines"]:
        colour = line_colour(text, look)
        for part in wrap(text, cols):
            rows.append((part, colour, "flagged as expected" in text))
    if state["done"]:
        rows.append((f"[exit {rc}]", look["ok"] if rc == 0 else look["warn"], False))
        rows.append((spec["prompt"], look["fg"], True))
    top = look["bar_px"] + 28
    fit = (size[1] - top - look["bottom_px"]) // look["line_px"]
    shown = rows[-fit:]
    for i, (text, colour, bold) in enumerate(shown):
        d.text((look["margin_px"], top + i * look["line_px"]), text, font=fonts.mono_bold if bold else fonts.mono,
               fill=colour)
    if state.get("cursor") and (state["done"] or not state["lines"]):
        x = look["margin_px"] + char_w * (len(shown[-1][0]) + 1)
        y = top + (len(shown) - 1) * look["line_px"]
        d.rectangle([x, y + 2, x + char_w - 2, y + look["line_px"] - 6], fill=look["fg"])
    return img


def report_offsets(n: int, fps: int, spec: dict, target_y: int) -> list[int]:
    """Scroll position of the report page for each of `n` frames: hold at the top, ease to the target, hold."""
    hold, move = spec["report_hold_s"] * fps, spec["report_scroll_s"] * fps
    return [round(target_y * ease((i - hold) / move)) if move else 0 for i in range(n)]


def write(img: Image.Image, path: Path, quality: int) -> None:
    img.save(path, "JPEG", quality=quality, subsampling=0)


def capture(seg: dict, spec: dict, run: dict, voice: dict, edit: dict, root: Path, out: Path) -> dict:
    fps, quality = edit["fps"], edit["jpeg_quality"]
    look = edit["look"]
    fonts = Fonts(look, look["terminal"]["font_px"])
    cut = round((seg["audio_at"] - seg["start"] + timeline.phrase_time(voice, spec["report_at"])) * fps)
    cut = max(1, min(seg["frames"] - 1, cut))
    speed = replay_speed(run, spec, cut / fps)
    note = spec["speed_note"].format(speed=f"{speed:.1f}") if speed > 1.05 else ""
    out.mkdir(parents=True, exist_ok=True)
    last_key, last_img = None, None
    for i in range(cut):
        state = terminal_state(spec, run, i / fps, speed)
        state["cursor"] = (i // (fps // 2)) % 2 == 0
        key = (state["typed"], len(state["lines"]), state["done"], state["cursor"])
        if key != last_key:
            last_img, last_key = draw_terminal(state, spec, run["rc"], note, edit, fonts), key
        write(last_img, out / f"f{i + 1:05d}.jpg", quality)
    page, anchors = mdpage.render((root / spec["report"]).read_text(encoding="utf-8"), look, fonts.small_bold,
                                  spec["report"])
    body_top = look["report"]["bar_px"]
    view_h = edit["size"][1] - body_top
    target = min(anchors[spec["report_scroll_to"]] - body_top - 40, page.height - view_h)
    bar = page.crop((0, 0, page.width, body_top))
    for j, y in enumerate(report_offsets(seg["frames"] - cut, fps, spec, max(0, target))):
        frame = Image.new("RGB", tuple(edit["size"]), look["report"]["bg"])
        frame.paste(page.crop((0, body_top + y, page.width, body_top + y + view_h)), (0, body_top))
        frame.paste(bar, (0, 0))
        write(frame, out / f"f{cut + j + 1:05d}.jpg", quality)
    return {"cut_frame": cut, "speed": round(speed, 2), "frames": seg["frames"]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--voice", type=Path, required=True)
    ap.add_argument("--durations", type=Path, required=True)
    ap.add_argument("--root", type=Path, default=ROOT, help="checkout the report is read from (the recorded clone)")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    edit = json.loads((HERE / "edit.json").read_text(encoding="utf-8"))
    narration = json.loads((HERE / "narration.json").read_text(encoding="utf-8"))
    durations = json.loads(args.durations.read_text(encoding="utf-8"))
    run = json.loads(args.run.read_text(encoding="utf-8"))
    for seg in timeline.segments(narration, durations, edit):
        if seg["kind"] != "screen":
            continue
        voice = json.loads((args.voice / f"{seg['id']}.json").read_text(encoding="utf-8"))
        info = capture(seg, edit["screens"][seg["id"]], run, voice, edit, args.root, args.out / seg["id"])
        print(f"{seg['id']}: {info}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
