"""SafeIoT pipeline harness for DCLWatch (``safeiot/pipeline_harness/dclwatch/run.sh`` calls this module).

    python -m bench.harness quick [--live N] [--record] [--lang ms]
    python -m bench.harness full [--dry-run]
    python -m bench.harness clean-clone

``quick`` builds the sample run listed in ``safeiot/1_analysis_object/dclwatch/sample.json`` (stages 1-2), runs
``dclwatch check`` on it (stage 3) and writes the findings, the Markdown report in English and Malay and the per-case
table to ``safeiot/4_analysis_output/dclwatch/latest/`` (stage 4, ignored by git). ``--live N`` also crawls the first N
models of the public ledger and fetches their images (network; polite limits from ``data/policy.json``). ``--record``
copies the sample outputs to the committed ``example/`` folder.

``full`` reruns what the paper numbers come from: the synthetic benchmark and a complete ledger run (hours).
``clean-clone`` clones the current commit into a temporary folder, runs ``run.sh quick`` there with a fresh environment,
checks that the clone's working tree is still clean and writes ``results/harness.json``.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from bench import sample as sample_run
from dclwatch import __version__, cli, config
from dclwatch.i18n import DEFAULT_LANG, Messages, available

ROOT = Path(__file__).resolve().parent.parent
TOOL = "dclwatch"
OUTPUTS = ("findings.json", "report.md", "report.ms.md", "cases.json", "harness.json")


def stage(pipeline: Path, number: int) -> Path:
    names = {1: "1_analysis_object", 2: "2_preprocess", 3: "3_security_analysis", 4: "4_analysis_output",
             5: "pipeline_harness"}
    return pipeline / names[number] / TOOL


def default_cache() -> Path:
    return Path(os.environ.get("DCLWATCH_HARNESS_CACHE") or config.cache_dir() / "harness").expanduser()


def shown(path: Path) -> str:
    """A path as printed in the log: relative to the working folder when it is inside it."""
    try:
        return str(Path(path).resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def dclwatch(args: list[str]) -> int:
    """Run one ``dclwatch`` command in this process, echoing it first like a shell transcript."""
    print("$ dclwatch " + " ".join(shown(Path(a)) if os.sep in a else a for a in args), flush=True)
    return cli.main(args)


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def quick(pipeline: Path, cache: Path, started: float, live: int, record: bool, msg: Messages) -> int:
    out = stage(pipeline, 4) / "latest"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    sample = sample_run.load_sample(stage(pipeline, 1) / "sample.json")
    scache = cache / "sample"
    print(msg("harness.stage1", cases=len(sample["cases"]), path=shown(stage(pipeline, 1) / "sample.json")), flush=True)
    print(msg("harness.stage2"), flush=True)
    index = sample_run.write_run(sample, scache)
    print(msg("harness.fetched", entries=index["entries"],
              outcomes=", ".join(f"{k} {v}" for k, v in sorted(index["fetch"].items()))), flush=True)
    print(msg("harness.stage3"), flush=True)
    run = str(sample["run"])
    rc = dclwatch(["--cache", str(scache), "check", "--run", run, "-o", str(out / "findings.json")])
    if rc:
        return rc
    print(msg("harness.stage4"), flush=True)
    for lang, name in (("en", "report.md"), ("ms", "report.ms.md")):
        rc = dclwatch(["--lang", lang, "report", str(out / "findings.json"), "-o", str(out / name)])
        if rc:
            return rc
    trace = json.loads((scache / "runs" / run / "findings-trace.json").read_text(encoding="utf-8"))
    rows = sample_run.score(index, trace)
    write_json(out / "cases.json", {"sample": f"1_analysis_object/{TOOL}/sample.json", "cases": rows})
    print_cases(rows, msg)
    ok = sum(r["ok"] for r in rows)
    result = {"mode": "quick", "rc": 0 if ok == len(rows) else 1, "cases_total": len(rows), "cases_ok": ok,
              "entries": index["entries"], "fetch_outcomes": index["fetch"], "tool_version": __version__,
              "python": platform.python_version(), "live": None}
    if live:
        result["live"] = live_run(cache / "live", out / "live", live, msg)
        if result["live"]["rc"]:
            result["rc"] = result["live"]["rc"]
    result["quick_seconds"] = round(time.time() - started, 1)
    write_json(out / "harness.json", result)
    if record and result["rc"] == 0:
        example = stage(pipeline, 4) / "example"
        example.mkdir(parents=True, exist_ok=True)
        for name in OUTPUTS:
            shutil.copyfile(out / name, example / name)
        print(msg("harness.recorded", path=shown(example)), flush=True)
    print(msg("harness.done", ok=ok, total=len(rows), seconds=result["quick_seconds"], path=shown(out)), flush=True)
    return result["rc"]


def print_cases(rows: list[dict], msg: Messages) -> None:
    print(f"{msg('harness.col_case'):<22} {msg('harness.col_expected'):<10} {msg('harness.col_flagged'):<10} "
          f"{msg('harness.col_payload'):<11} ok")
    for r in rows:
        print(f"{r['case']:<22} {','.join(r['expected']) or '-':<10} {','.join(r['flagged']) or '-':<10} "
              f"{r['d10'] or '-':<11} {'yes' if r['ok'] else 'NO'}")


def live_run(cache: Path, out: Path, models: int, msg: Messages) -> dict:
    """Crawl the first ``models`` models of the public ledger, fetch their images and check them (network)."""
    shutil.rmtree(cache / "runs" / "1", ignore_errors=True)
    print(msg("harness.live", models=models), flush=True)
    steps = (["--cache", str(cache), "crawl", "--run", "1", "--limit", str(models)],
             ["--cache", str(cache), "fetch", "--run", "1"],
             ["--cache", str(cache), "check", "--run", "1", "-o", str(out / "findings.json")],
             ["report", str(out / "findings.json"), "-o", str(out / "report.md")])
    for args in steps:
        rc = dclwatch(args)
        if rc:
            return {"models": models, "rc": rc, "failed": args[2] if args[0] == "--cache" else args[0]}
    findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    return {"models": models, "rc": 0, "entries": findings["entries"], "downloaded": findings["entries_downloaded"]}


def full_steps(pipeline: Path, cache: Path) -> list[list[str]]:
    out = stage(pipeline, 4) / "latest" / "full"
    c = str(cache / "full")
    return [[sys.executable, "-m", "bench.run", "--out", str(out / "bench.json")],
            ["dclwatch", "--cache", c, "crawl", "--run", "1"],
            ["dclwatch", "--cache", c, "fetch", "--run", "1"],
            ["dclwatch", "--cache", c, "summary", "--run", "1", "-o", str(out)],
            ["dclwatch", "--cache", c, "check", "--run", "1", "-o", str(out / "run1_findings.json")]]


def full(pipeline: Path, cache: Path, dry_run: bool, msg: Messages) -> int:
    print(msg("harness.full"), flush=True)
    for step in full_steps(pipeline, cache):
        if dry_run:
            print("  " + " ".join("python" if a == sys.executable else shown(Path(a)) if os.sep in a else a for a in step))
            continue
        rc = dclwatch(step[1:]) if step[0] == "dclwatch" else subprocess.run(step, cwd=ROOT).returncode
        if rc:
            return rc
    return 0


def clean_env() -> dict:
    """Environment for git and the cloned harness: no GIT_* variables (hooks set them to the real repository) and no
    virtual environment inherited from this process."""
    drop = ("VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "PYTHONPATH")
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k not in drop}


def clean_clone(repo: Path, results: Path, msg: Messages) -> int:
    env = clean_env()
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, env=env,
                            check=True).stdout.strip()
    tmp = Path(tempfile.mkdtemp(prefix="dclwatch-clone-"))
    try:
        clone = tmp / "dclwatch"
        subprocess.run(["git", "clone", "--quiet", str(repo), str(clone)], env=env, check=True)
        env["DCLWATCH_HARNESS_CACHE"] = str(tmp / "cache")
        started = time.time()
        proc = subprocess.run(["bash", "safeiot/pipeline_harness/dclwatch/run.sh", "quick"], cwd=clone, env=env)
        seconds = round(time.time() - started, 1)
        status = subprocess.run(["git", "status", "--porcelain"], cwd=clone, env=env, capture_output=True,
                                text=True, check=True).stdout.splitlines()
        inner = clone / "safeiot" / "4_analysis_output" / TOOL / "latest" / "harness.json"
        quick_result = json.loads(inner.read_text(encoding="utf-8")) if inner.is_file() else {}
        venv_in_clone = (clone / ".venv").is_dir()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    result = {"commit": commit, "rc": proc.returncode, "quick_seconds": seconds,
              "clean_clone": {"uv": shutil.which("uv", path=env.get("PATH")) is not None, "venv_created_in_clone": venv_in_clone,
                              "tree_clean_after": not status, "dirty_paths": len(status)},
              "quick": quick_result}
    write_json(results / "harness.json", result)
    print(msg("harness.clean_clone", rc=proc.returncode, seconds=seconds, clean=not status,
              path=shown(results / "harness.json")), flush=True)
    return 0 if proc.returncode == 0 and not status else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench.harness", description=__doc__.splitlines()[0])
    ap.add_argument("mode", choices=("quick", "full", "clean-clone"))
    ap.add_argument("--pipeline", default=str(ROOT / "safeiot"), help="folder holding the stage folders")
    ap.add_argument("--cache", help="harness cache (default: $DCLWATCH_HARNESS_CACHE or <dclwatch cache>/harness)")
    ap.add_argument("--started", type=float, help="epoch seconds when run.sh started (timing includes setup)")
    ap.add_argument("--live", type=int, default=0, metavar="N", help="quick: also check the first N ledger models")
    ap.add_argument("--record", action="store_true", help="quick: copy the sample outputs to example/")
    ap.add_argument("--dry-run", action="store_true", help="full: list the steps without running them")
    ap.add_argument("--lang", default=DEFAULT_LANG, choices=available())
    args = ap.parse_args(argv)
    msg = Messages(args.lang)
    pipeline = Path(args.pipeline)
    cache = Path(args.cache).expanduser() if args.cache else default_cache()
    if args.mode == "quick":
        return quick(pipeline, cache, args.started or time.time(), args.live, args.record, msg)
    if args.mode == "full":
        return full(pipeline, cache, args.dry_run, msg)
    return clean_clone(ROOT, ROOT / "results", msg)


if __name__ == "__main__":
    raise SystemExit(main())
