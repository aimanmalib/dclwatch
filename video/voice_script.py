"""Write the voice tool's input (video/skrip.json, untracked) from video/narration.json.

One source of truth: video/narration.json is written by slides/build_slides.py from slides/content.json with
every {token} filled from results/. Each line keeps its written text (`sari`, used for the burned captions)
and gets a spoken text (`baca`) where edit.json `pronounce` lists a name a speech engine tends to misread.
The field names `baris`, `sari` and `baca` are the input format of the external voice tool.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VOICE_INPUT = "skrip.json"  # input name fixed by the external voice tool; ignored by git


def spoken(text: str, pronounce: dict[str, str]) -> str:
    """Replace every listed name that stands as a whole word (longest names first)."""
    for word in sorted(pronounce, key=len, reverse=True):
        text = re.sub(rf"(?<![\w.]){re.escape(word)}(?![\w])", pronounce[word], text)
    return text


def build(narration: dict, pronounce: dict[str, str]) -> dict:
    lines = []
    for seg in narration["segments"]:
        line = {"id": seg["id"], "sari": seg["say"]}
        said = spoken(seg["say"], pronounce)
        if said != seg["say"]:
            line["baca"] = said
        lines.append(line)
    return {"_note": "Written by video/voice_script.py from video/narration.json; do not edit by hand.",
            "sebut": pronounce, "baris": lines}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--narration", type=Path, default=HERE / "narration.json")
    ap.add_argument("--edit", type=Path, default=HERE / "edit.json")
    ap.add_argument("--out", type=Path, default=HERE / VOICE_INPUT)
    args = ap.parse_args(argv)
    narration = json.loads(args.narration.read_text(encoding="utf-8"))
    pronounce = json.loads(args.edit.read_text(encoding="utf-8"))["pronounce"]
    data = build(narration, pronounce)
    args.out.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{args.out.name}: {len(data['baris'])} lines", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
