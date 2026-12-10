"""Stage and render the pitch video: slides + drawn screens + narration + burned English captions.

  uv run python video/compose.py probe --voice VOICE_DIR --out WORK                 # WORK/durations.json (ffprobe)
  uv run python video/compose.py stage --voice VOICE_DIR --slides PNGDIR --frames FRAMES --out WORK
  (cd WORK && bash render.sh OUTDIR)                                              # one ffmpeg pass -> OUTDIR/raw.mp4

`stage` copies everything the render needs into WORK (slide PNGs, frame folders, narration MP3s, captions.ass,
a caption font) and writes render.sh, so the encode can run on any machine with ffmpeg and libass.
Loudness normalisation happens afterwards on raw.mp4. Slide PNGs are named <stem>-NN.png (LibreOffice export).
"""
from __future__ import annotations

import argparse
import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import timeline  # noqa: E402

OUT_TOKEN = "$OUT/raw.mp4"


def probe(voice_dir: Path, narration: dict) -> dict[str, float]:
    out = {}
    for seg in narration["segments"]:
        mp3 = voice_dir / f"{seg['id']}.mp3"
        r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(mp3)],
                           capture_output=True, text=True, check=True)
        out[seg["id"]] = round(float(r.stdout.strip()), 3)
    return out


def parts(segs: list[dict]) -> list[dict]:
    """Video inputs in order: {kind: slide|frames, src, frames}."""
    return [{"kind": "frames", "src": s["id"], "frames": s["frames"]} if s["kind"] == "screen"
            else {"kind": "slide", "src": f"s{s['slide']:02d}.png", "frames": s["frames"]} for s in segs]


def part_filter(p: dict, edit: dict) -> str:
    """Scale one input to the output size; slides get a slow push-in (edit.json `slide_motion`) on a supersampled
    copy so the crop moves in sub-pixel steps."""
    fps, (w, h) = edit["fps"], edit["size"]
    motion = edit.get("slide_motion")
    if p["kind"] != "slide" or not motion:
        return f"scale={w}:{h},setsar=1,fps={fps}"
    ss, dz, n = int(motion["supersample"]), float(motion["zoom_end"]) - 1, max(1, p["frames"] - 1)
    return (f"scale={w * ss}:{h * ss},setsar=1,zoompan=z='1+{dz:g}*min(on,{n})/{n}':x='iw/2-iw/zoom/2':y='ih/2-ih/zoom/2'"
            f":d=1:s={w}x{h}:fps={fps}")


def part_args(i: int, p: dict, edit: dict) -> list[str]:
    """One part -> parts/pNN.mp4 (video only, near-lossless). Parts are rendered one at a time so memory stays at one
    input (a single graph with every looped slide was killed on a 3 GB worker)."""
    fps = edit["fps"]
    src = (["-loop", "1", "-framerate", str(fps), "-i", f"slides/{p['src']}"] if p["kind"] == "slide"
           else ["-framerate", str(fps), "-start_number", "1", "-i", f"frames/{p['src']}/f%05d.jpg"])
    return (["ffmpeg", "-hide_banner", "-nostats", "-loglevel", "error", "-y"] + src +
            ["-vf", f"{part_filter(p, edit)},trim=end_frame={p['frames']},setpts=PTS-STARTPTS", "-frames:v",
             str(p["frames"]), "-an", "-c:v", "libx264", "-preset", "veryfast", "-crf", "10", "-pix_fmt", "yuv420p",
             f"parts/p{i:02d}.mp4"])


def concat_list(vparts: list[dict]) -> str:
    return "".join(f"file 'p{i:02d}.mp4'\n" for i in range(len(vparts)))


def audio_args(segs: list[dict]) -> list[str]:
    """Narration lines placed on the video clock -> parts/narration.wav. Mixed in its own pass: mixed in the same
    graph as the concatenated video, the audio stopped at the fifth line (non-monotonic timestamps)."""
    args, filt = ["ffmpeg", "-hide_banner", "-nostats", "-loglevel", "error", "-y"], []
    for j, s in enumerate(segs):
        args += ["-i", f"voice/{s['id']}.mp3"]
        ms = round(s["audio_at"] * 1000)
        filt.append(f"[{j}:a]aresample=48000,aformat=channel_layouts=stereo,adelay={ms}|{ms}[a{j}]")
    total = timeline.total_seconds(segs)
    filt.append("".join(f"[a{j}]" for j in range(len(segs))) +
                f"amix=inputs={len(segs)}:normalize=0:duration=longest,apad,atrim=end={total:.3f}[a]")
    return args + ["-filter_complex", ";".join(filt), "-map", "[a]", "-c:a", "pcm_s16le", "parts/narration.wav"]


def ffmpeg_args(segs: list[dict], edit: dict) -> list[str]:
    """Final pass: concatenated parts + burned captions + the narration track."""
    total = timeline.total_seconds(segs)
    return ["ffmpeg", "-hide_banner", "-nostats", "-loglevel", "warning", "-y",
            "-f", "concat", "-safe", "0", "-i", "parts/list.txt", "-i", "parts/narration.wav",
            "-filter_complex", "[0:v]subtitles=captions.ass:fontsdir=fonts,format=yuv420p[v]",
            "-map", "[v]", "-map", "1:a", "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-r", str(edit["fps"]),
            "-c:a", "aac", "-b:a", "192k", "-t", f"{total:.3f}", "-movflags", "+faststart", OUT_TOKEN]


def render_script(vparts: list[dict], segs: list[dict], edit: dict) -> str:
    def line(args):
        return " ".join('"$OUT/raw.mp4"' if a == OUT_TOKEN else shlex.quote(a) for a in args)
    body = ["#!/usr/bin/env bash", "set -eu", "OUT=${1:-.}", 'mkdir -p "$OUT" parts']
    body += [line(part_args(i, p, edit)) for i, p in enumerate(vparts)]
    body += [line(audio_args(segs)), line(ffmpeg_args(segs, edit))]
    return "\n".join(body) + "\n"


def stage(args, edit: dict, narration: dict) -> int:
    work: Path = args.out
    durations = json.loads((work / "durations.json").read_text(encoding="utf-8"))
    segs = timeline.segments(narration, durations, edit)
    voices = {s["id"]: json.loads((args.voice / f"{s['id']}.json").read_text(encoding="utf-8")) for s in segs}
    lines = {s["id"]: s["say"] for s in narration["segments"]}
    cards = timeline.captions(segs, lines, voices, edit["pronounce"], edit)
    (work / "captions.ass").write_text(timeline.ass(cards, edit), encoding="utf-8")
    (HERE / "narration.srt").write_text(timeline.srt(cards), encoding="utf-8")  # tracked, for players and uploads
    for sub in ("slides", "voice", "fonts"):
        (work / sub).mkdir(parents=True, exist_ok=True)
    pngs = sorted(args.slides.glob("*-[0-9][0-9].png"))
    for s in segs:
        shutil.copy2(args.voice / f"{s['id']}.mp3", work / "voice" / f"{s['id']}.mp3")
        if s["slide"]:
            shutil.copy2(pngs[s["slide"] - 1], work / "slides" / f"s{s['slide']:02d}.png")
    font = Path(edit["captions"]["font_file"])
    shutil.copy2(font, work / "fonts" / font.name)
    frames = work / "frames"
    if args.frames.resolve() != frames.resolve():
        shutil.copytree(args.frames, frames, dirs_exist_ok=True)
    vparts = parts(segs)
    for p in vparts:
        if p["kind"] == "frames" and not (frames / p["src"] / f"f{p['frames']:05d}.jpg").is_file():
            raise FileNotFoundError(f"frames/{p['src']} has fewer than {p['frames']} frames")
    (work / "parts").mkdir(exist_ok=True)
    (work / "parts" / "list.txt").write_text(concat_list(vparts), encoding="utf-8")
    (work / "render.sh").write_text(render_script(vparts, segs, edit), encoding="utf-8")
    plan = {"seconds": round(timeline.total_seconds(segs), 3), "segments": segs, "parts": vparts, "captions": len(cards)}
    (work / "plan.json").write_text(json.dumps(plan, indent=1) + "\n", encoding="utf-8")
    print(f"staged {len(vparts)} video parts, {len(cards)} captions, {plan['seconds']} s", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("step", choices=["probe", "stage"])
    ap.add_argument("--voice", type=Path, required=True)
    ap.add_argument("--slides", type=Path)
    ap.add_argument("--frames", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    edit = json.loads((HERE / "edit.json").read_text(encoding="utf-8"))
    narration = json.loads((HERE / "narration.json").read_text(encoding="utf-8"))
    args.out.mkdir(parents=True, exist_ok=True)
    if args.step == "probe":
        d = probe(args.voice, narration)
        (args.out / "durations.json").write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
        segs = timeline.segments(narration, d, edit)
        print(f"{len(d)} lines, video {timeline.total_seconds(segs):.1f} s", file=sys.stderr)
        return 0
    return stage(args, edit, narration)


if __name__ == "__main__":
    sys.exit(main())
