"""Red-team pass over everything a judge reads: paper, README, form, slides, captions, example output.

Each check returns items labelled ``material`` (must be fixed before submission), ``review`` (a person decided, see
``data/redteam.json``) or ``info``. The report goes to ``results/redteam.json``; the exit code is 1 when any
material item is open.

    uv run python docs/redteam.py                       # write results/redteam.json
    uv run python docs/redteam.py --anon <map.json>     # also check vendor anonymity against the private alias map
    uv run python docs/redteam.py --video <mp4> --captions <srt>   # also check the published video copy

Checks
  numbers    every number in the paper, README and form is generated from results/ (hand-typed literals are listed)
  fresh      built artifacts (paper PDF, slides PDF) are not older than their sources; generators report no drift
  anonymity  no vendor name or OTA host from the private alias map appears in any tracked file, PDF, slide or caption
  links      every relative link and anchor in the judge-facing Markdown resolves
  wording    no loaded wording about vendors (intent, blame) and no undisclosed-tool labels in the material
  limits     the paper states limits and ethics; the README has a Limitations section
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

PROSE = ("README.md",)  # docs/BORANG-HOTCRP.md is generated whole; its drift is caught by the generator check
TEX = ("paper/main.tex", "paper/sections/*.tex")
MARKDOWN = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", "docs/*.md", "safeiot/**/*.md")
PDFS = ("paper/main.pdf", "slides/dclwatch.pdf")
# Built artifact -> the tracked sources it is built from.
BUILT = {
    "paper/main.pdf": ("paper/main.tex", "paper/sections", "paper/refs.bib", "paper/numbers.tex", "paper/authors.tex"),
    "slides/dclwatch.pptx": ("slides/content.json", "slides/build_slides.py", "slides/template.pptx"),
    "slides/dclwatch.pdf": ("slides/dclwatch.pptx",),
}  # paper/numbers.tex is compared by content with a fresh generator run instead
# This check's own files quote the patterns it looks for.
SELF = ("docs/redteam.py", "data/redteam.json", "results/redteam.json")


def item(level: str, where: str, what: str, **extra) -> dict:
    return {"level": level, "where": where, "what": what, **extra}


def git(root: Path, *args: str) -> str | None:
    """Run git in ``root`` with any GIT_* variables removed (a hook sets GIT_DIR to another repository); None when
    ``root`` is not a git checkout (a `git archive` export)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=env)
    return proc.stdout if proc.returncode == 0 else None


def tracked(root: Path) -> list[str]:
    out = git(root, "ls-files")
    if out is None:
        return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts)
    return [p for p in out.splitlines() if p]


def expand(root: Path, patterns) -> list[Path]:
    files: list[Path] = []
    for pat in patterns:
        files.extend(sorted(root.glob(pat)) if any(c in pat for c in "*?") else [root / pat])
    return [f for f in files if f.is_file()]


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def pdf_text(path: Path) -> str:
    from pypdf import PdfReader

    text = "\n".join(page.extract_text() or "" for page in PdfReader(str(path)).pages)
    return re.sub(r"(?<=[a-z])-\n(?=[a-z])", "", text)  # undo end-of-line hyphenation ("signa-" + "ture")


def pptx_text(path: Path) -> str:
    from pptx import Presentation

    parts = []
    for slide in Presentation(str(path)).slides:
        for shape in slide.shapes:
            if shape.has_text_frame:
                parts.append(shape.text_frame.text)
        if slide.has_notes_slide:
            parts.append(slide.notes_slide.notes_text_frame.text)
    return "\n".join(parts)


def term_id(term: str) -> str:
    """Stable id of an alias-map term, so the report and the allow-list never carry the name itself."""
    return hashlib.sha256(term.lower().encode()).hexdigest()[:12]


def context(text: str, start: int, end: int, width: int = 40) -> str:
    return " ".join(text[max(0, start - width):end + width].split())


# --- numbers ---------------------------------------------------------------------------------------------------------

# Literals that are not measurements: check and requirement IDs, years, hex IDs, versions, section/figure refs.
NOT_A_MEASUREMENT = re.compile(
    r"\\[A-Za-z]+(\{[^{}]*\})?"            # any macro, with one argument (\nModels, \cite{x}, \ref{y})
    r"|\b[DKTV]\d+(--?[DKTV]?\d+)?\b"      # D11, D1--D13, K15
    r"|\b0x[0-9A-Fa-f]+\b"                 # 0xFFF1, 0x1BEEF11E
    r"|\b(19|20)\d\d\b"                    # years
    r"|\b\d+(\.\d+){2,}\b"                 # dotted versions 1.2.3
    r"|Track[~ ]\d|[Ss]ection[~ ]\d+|Table[~ ]\d+|Figure[~ ]\d+"
    r"|SHA-\d+|\bv\d+(\.\d+)?\b|\b\d+-(bit|byte)\b|TLS[~ ]?1\.\d|\bstage-\d\b|\bRun-\d\b"
    r"|\b[1-5]xx\b|\b(403|404|410)\b"     # HTTP status codes and classes
    r"|\b\d+(\.\d+)?(cm|mm|pt|em)\b|#\d|\[\d\]"  # LaTeX lengths, macro arguments and argument counts
    r"|^\s*\d+\.(?=\s)"                     # numbered list items
    r"|Python 3\.\d+|bash 3\.\d|License 2\.0|\bexits? \d\b",
    re.M,
)
LITERAL = re.compile(r"(?<![\w.])\d[\d,{}.]*%?")


def strip_tex(text: str) -> str:
    text = re.sub(r"(?<!\\)%.*", "", text)
    text = re.sub(r"\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}", " ", text, flags=re.S)
    return re.sub(r"\\(newcommand|label|ref|cite|input|includegraphics|url|href)\*?(\[[^]]*\])?\{[^}]*\}", " ", text)


def strip_markdown(text: str) -> str:
    text = re.sub(r"<!-- (\w+):start -->.*?<!-- \1:end -->", " ", text, flags=re.S)  # generated blocks
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"`[^`\n]*`", " ", text)
    return re.sub(r"\]\([^)]*\)|https?://\S+|<[^>]+>", " ", text)


def hand_typed(text: str) -> list[tuple[int, int, str]]:
    masked = NOT_A_MEASUREMENT.sub(lambda m: " " * len(m.group()), text)
    return [(m.start(), m.end(), m.group()) for m in LITERAL.finditer(masked)]


def check_numbers(root: Path, allow: dict) -> list[dict]:
    out = []
    allowed = {(a["where"], a["literal"]) for a in allow.get("numbers", [])}
    sources = [(p, strip_tex) for p in expand(root, TEX)] + [(p, strip_markdown) for p in expand(root, PROSE)]
    for path, strip in sources:
        rel = path.relative_to(root).as_posix()
        text = strip(path.read_text(encoding="utf-8"))
        for start, end, lit in hand_typed(text):
            level = "review" if (rel, lit) in allowed else "material"
            out.append(item(level, rel, f"hand-typed number {lit!r}", context=context(text, start, end)))
    return out


# --- freshness -------------------------------------------------------------------------------------------------------

def last_commit(root: Path, *paths: str) -> int:
    return int((git(root, "log", "-1", "--format=%ct", "--", *paths) or "").strip() or 0)


def check_fresh(root: Path, run_generators: bool = True) -> list[dict]:
    out = []
    in_git = git(root, "rev-parse", "HEAD") is not None
    if not in_git:
        out.append(item("info", "-", "not a git checkout; artifact commit order not checked"))
    for artifact, sources in BUILT.items() if in_git else ():
        built, src = last_commit(root, artifact), last_commit(root, *sources)
        if built < src:
            out.append(item("material", artifact, "built artifact is older than its sources",
                            built=built, sources=src))
    if run_generators:
        for cmd, where in ((["docs/gen_readme.py", "--check"], "README.md"),):
            rc = subprocess.run([sys.executable, *cmd], cwd=root, capture_output=True, text=True).returncode
            if rc:
                out.append(item("material", where, f"{' '.join(cmd)} reports drift (exit {rc})"))
        sys.path.insert(0, str(root / "paper"))
        import gen_numbers

        if gen_numbers.generate(root / "results", root / "data") != (root / "paper/numbers.tex").read_text("utf-8"):
            out.append(item("material", "paper/numbers.tex", "differs from paper/gen_numbers.py output"))
    check = json.loads((root / "results/paper_check.json").read_text("utf-8"))
    sha = hashlib.sha256((root / "paper/main.pdf").read_bytes()).hexdigest()
    if check.get("sha256") != sha or not check.get("ok"):
        out.append(item("material", "results/paper_check.json", "not the check of the committed PDF, or not ok"))
    return out


def check_video(root: Path, video: Path | None, captions: Path | None) -> list[dict]:
    out = []
    if video:
        want = json.loads((root / "data/video.json").read_text("utf-8")).get("sha256")
        got = hashlib.sha256(video.read_bytes()).hexdigest()
        if want != got:
            out.append(item("material", "data/video.json", "sha256 differs from the published video file"))
    if captions and captions.read_bytes() != (root / "video/narration.srt").read_bytes():
        out.append(item("material", "video/narration.srt", "differs from the published caption file"))
    return out


# --- anonymity -------------------------------------------------------------------------------------------------------

def alias_terms(anon: dict, min_len: int) -> set[str]:
    terms = set()
    for rec in (anon.get("vendors") or {}).values():
        name = str(rec.get("name") or "").strip()
        if len(name) >= min_len:
            terms.add(name)
        terms.update(h for h in rec.get("hosts") or [] if len(h) >= min_len)
    return terms


def corpus(root: Path, extra: list[Path]) -> list[tuple[str, str]]:
    docs = []
    for rel in tracked(root):
        path = root / rel
        if path.suffix == ".pdf":
            docs.append((rel, pdf_text(path)))
        elif path.suffix == ".pptx":
            docs.append((rel, pptx_text(path)))
        elif (text := read_text(path)) is not None:
            docs.append((rel, text))
    docs.extend((p.name, read_text(p) or "") for p in extra)
    return docs


def check_anonymity(docs: list[tuple[str, str]], anon: dict | None, allow: dict, min_len: int) -> list[dict]:
    if anon is None:
        return [item("info", "-", "alias map not given; anonymity checked only by the commit gate")]
    allowed = {a["term"] for a in allow.get("anonymity", [])}
    pattern = {t: re.compile(rf"(?<![\w.-]){re.escape(t)}(?![\w-])", re.I) for t in alias_terms(anon, min_len)}
    out, accepted = [], {}
    for where, text in docs:
        for term, rx in pattern.items():
            hits = len(rx.findall(text))
            tid = term_id(term)
            if hits and tid in allowed:
                accepted.setdefault(tid, set()).add(where)
            elif hits:
                out.append(item("material", where, "alias-map term in published material", term=tid, hits=hits))
    out.extend(item("review", f"{len(files)} files", "accepted alias-map term (data/redteam.json)", term=tid)
               for tid, files in sorted(accepted.items()))
    return out


# --- links -----------------------------------------------------------------------------------------------------------

def anchors(markdown: str) -> set[str]:
    out = set()
    for title in re.findall(r"^#+\s+(.+?)\s*$", markdown, flags=re.M):
        slug = re.sub(r"[^\w\- ]", "", title.lower()).strip().replace(" ", "-")
        out.add(slug)
    out.update(re.findall(r'<a (?:name|id)="([^"]+)"', markdown))
    return out


def check_links(root: Path) -> tuple[list[dict], list[str]]:
    out, external = [], set()
    files = set(tracked(root))
    for path in expand(root, MARKDOWN):
        rel = path.relative_to(root).as_posix()
        if rel not in files:
            continue
        text = path.read_text("utf-8")
        for target in re.findall(r"\]\(([^)\s]+)\)|(?:href|src)=\"([^\"]+)\"", text):
            target = target[0] or target[1]
            if re.match(r"[a-z]+:", target):
                if target.startswith("http"):
                    external.add(target)
                continue
            file_part, _, frag = target.partition("#")
            dest = (path.parent / file_part).resolve() if file_part else path
            dest_rel = dest.relative_to(root.resolve()).as_posix() if dest.is_relative_to(root.resolve()) else None
            if file_part and dest_rel not in files and not any(f.startswith(f"{dest_rel}/") for f in files):
                out.append(item("material", rel, f"broken relative link {target!r}"))
            elif frag and dest.suffix == ".md" and frag not in anchors(dest.read_text("utf-8")):
                out.append(item("material", rel, f"anchor not found {target!r}"))
    return out, sorted(external)


# --- wording and limits ----------------------------------------------------------------------------------------------

LOADED = re.compile(r"\b(negligen\w*|careless\w*|sloppy|incompeten\w*|irresponsib\w*|deliberate\w*|intentional\w*|"
                    r"malicious(ly)? vendors?|backdoor\w*|shameful|reckless\w*)\b", re.I)
DISCLOSURE = re.compile(r"\bAI[ _-]usage\b|\bgenerated (by|with) (AI|ChatGPT|Claude|an? LLM)\b|\bChatGPT\b|"
                        r"\bClaude\b|\bvoice clon\w*|\bsynthetic voice\b|\bElevenLabs\b", re.I)


def check_wording(docs: list[tuple[str, str]], allow: dict) -> list[dict]:
    allowed = {(a["where"], a["phrase"].lower()) for a in allow.get("wording", [])}
    out = []
    for where, text in docs:
        if where in SELF or where.startswith("tests/"):
            continue
        for rx, what in ((LOADED, "loaded wording about vendors"), (DISCLOSURE, "tool-use label")):
            for m in rx.finditer(text):
                level = "review" if (where, m.group().lower()) in allowed else "material"
                out.append(item(level, where, f"{what}: {m.group()!r}", context=context(text, m.start(), m.end())))
    return out


def check_limits(root: Path) -> list[dict]:
    out = []
    paper = "\n".join((p.read_text("utf-8") for p in expand(root, TEX)))
    for need in (r"\paragraph{Limits.}", r"\paragraph{Ethics.}"):
        if need not in paper:
            out.append(item("material", "paper", f"missing {need}"))
    if not re.search(r"^#+ .*Limitations", (root / "README.md").read_text("utf-8"), flags=re.M):
        out.append(item("material", "README.md", "missing a Limitations section"))
    return out


# --- report ----------------------------------------------------------------------------------------------------------

def summarise(items: list[dict]) -> dict:
    counts = {lvl: sum(1 for i in items if i["level"] == lvl) for lvl in ("material", "review", "info")}
    return {"status": "fail" if counts["material"] else "pass", **counts, "items": items}


def run(root: Path, anon: dict | None, video: Path | None, captions: Path | None, generators: bool = True) -> dict:
    allow = json.loads((root / "data/redteam.json").read_text("utf-8"))
    docs = corpus(root, [p for p in (captions,) if p])
    links, external = check_links(root)
    checks = {
        "numbers": summarise(check_numbers(root, allow)),
        "fresh": summarise(check_fresh(root, generators) + check_video(root, video, captions)),
        "anonymity": summarise(check_anonymity(docs, anon, allow, allow["min_term_length"])),
        "links": summarise(links),
        "wording": summarise(check_wording(docs, allow)),
        "limits": summarise(check_limits(root)),
    }
    return {
        "schema": "dclwatch.redteam/1",
        "anonymity_map_used": anon is not None,
        "video_checked": video is not None,
        "external_links": len(external),
        "external_links_checked": False,
        "checks": checks,
        "open_material": sum(c["material"] for c in checks.values()),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--anon", type=Path, help="private alias map (never committed)")
    ap.add_argument("--video", type=Path, help="published copy of the pitch video")
    ap.add_argument("--captions", type=Path, help="published copy of the captions")
    ap.add_argument("--out", type=Path, default=ROOT / "results/redteam.json")
    ap.add_argument("--show", action="store_true", help="print every material and review item")
    args = ap.parse_args(argv)
    anon = json.loads(args.anon.read_text("utf-8")) if args.anon else None
    report = run(ROOT, anon, args.video, args.captions)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for name, chk in report["checks"].items():
        print(f"{name:10} {chk['status']:4}  material {chk['material']:3}  review {chk['review']:3}")
        if args.show:
            for i in chk["items"]:
                if i["level"] != "info":
                    print(f"   [{i['level']}] {i['where']}: {i['what']}  {i.get('context', '')}")
    print(f"open material: {report['open_material']}  ->  {args.out.relative_to(ROOT)}")
    return 1 if report["open_material"] else 0


if __name__ == "__main__":
    sys.exit(main())
