"""Quick harness (bench/sample.py, bench/harness.py, safeiot/): the sample run, its scoring, the stage folders.

No network: the sample images are served by the in-memory transport, and the live/full paths are checked by their
step lists only.
"""

import io
import json
import os
import shutil
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from bench import harness, sample
from dclwatch import findings
from dclwatch.i18n import Messages

ROOT = Path(__file__).resolve().parent.parent
PIPELINE = ROOT / "safeiot"
SAMPLE = PIPELINE / "1_analysis_object" / "dclwatch" / "sample.json"
STAGES = ("1_analysis_object", "2_preprocess", "3_security_analysis", "4_analysis_output", "pipeline_harness")


def copy_pipeline(tmp: Path) -> Path:
    """The stage folders without outputs, as a fresh checkout has them."""
    dst = tmp / "safeiot"
    shutil.copytree(PIPELINE, dst, ignore=shutil.ignore_patterns("latest"))
    return dst


class SampleRun(unittest.TestCase):
    def test_every_sample_case_is_flagged_as_its_operator_requires(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = sample.write_run(sample.load_sample(SAMPLE), Path(tmp))
            _, trace, _ = findings.build(Path(tmp) / "runs" / "1", 1, Path(tmp))
            rows = sample.score(index, trace)
        self.assertEqual(len(rows), len(sample.load_sample(SAMPLE)["cases"]))
        self.assertEqual([r["case"] for r in rows if not r["ok"]], [])
        self.assertTrue(any(r["operator"] == "control" for r in rows))

    def test_a_wrong_expectation_is_reported_not_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = sample.write_run(sample.load_sample(SAMPLE), Path(tmp))
            _, trace, _ = findings.build(Path(tmp) / "runs" / "1", 1, Path(tmp))
            index["cases"][0]["expected"] = ["D2"]  # a control flagged nothing, so this must fail
            rows = sample.score(index, trace)
        self.assertFalse(rows[0]["ok"])

    def test_rebuilding_gives_the_same_ledger_and_clears_earlier_runs(self):
        data = sample.load_sample(SAMPLE)
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            sample.write_run(data, cache)
            first = sorted(p.read_bytes() for p in (cache / "runs" / "1" / "ledger" / "version").glob("*.json"))
            stray = cache / "runs" / "1" / "fetch" / "stray.json"
            stray.write_text("{}")
            sample.write_run(data, cache)
            second = sorted(p.read_bytes() for p in (cache / "runs" / "1" / "ledger" / "version").glob("*.json"))
            self.assertEqual(first, second)
            self.assertFalse(stray.exists())

    def test_duplicate_ledger_keys_are_refused(self):
        data = sample.load_sample(SAMPLE)
        data = {**data, "cases": [data["cases"][0], dict(data["cases"][0])]}
        with self.assertRaises(ValueError):
            sample.cases(data)

    def test_sample_uses_test_vendor_ids_and_a_reserved_host_only(self):
        data = sample.load_sample(SAMPLE)
        self.assertTrue(data["url_base"].split("/")[2].endswith(".invalid"))
        for case in sample.cases(data):
            self.assertIn(case.ledger["vid"], range(0xFFF1, 0xFFF5))


class Quick(unittest.TestCase):
    def run_quick(self, tmp: Path, **kw) -> tuple[int, Path]:
        pipeline = copy_pipeline(tmp)
        with redirect_stdout(io.StringIO()):
            rc = harness.quick(pipeline, tmp / "cache", started=time.time(), live=0,
                               record=kw.get("record", False), msg=Messages("en"))
        return rc, pipeline

    def test_quick_writes_every_output_to_latest_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = sorted(p.name for p in (PIPELINE / "4_analysis_output" / "dclwatch" / "example").iterdir())
            rc, pipeline = self.run_quick(Path(tmp))
            latest = pipeline / "4_analysis_output" / "dclwatch" / "latest"
            self.assertEqual(rc, 0)
            self.assertEqual(sorted(p.name for p in latest.iterdir()), sorted(harness.OUTPUTS))
            result = json.loads((latest / "harness.json").read_text())
            self.assertEqual((result["rc"], result["cases_ok"]), (0, result["cases_total"]))
            self.assertIn("quick_seconds", result)
            self.assertIn(Messages("ms").template("report.col_check"), (latest / "report.ms.md").read_text())
            after = sorted(p.name for p in (pipeline / "4_analysis_output" / "dclwatch" / "example").iterdir())
            self.assertEqual(before, after)

    def test_record_copies_outputs_to_example(self):
        with tempfile.TemporaryDirectory() as tmp:
            pipeline = copy_pipeline(Path(tmp))
            shutil.rmtree(pipeline / "4_analysis_output" / "dclwatch" / "example")
            with redirect_stdout(io.StringIO()):
                rc = harness.quick(pipeline, Path(tmp) / "cache", 0.0, 0, True, Messages("en"))
            example = pipeline / "4_analysis_output" / "dclwatch" / "example"
            self.assertEqual(rc, 0)
            self.assertEqual(sorted(p.name for p in example.iterdir()), sorted(harness.OUTPUTS))

    def test_full_dry_run_lists_benchmark_and_ledger_steps_without_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with redirect_stdout(out):
                rc = harness.full(PIPELINE, Path(tmp), True, Messages("en"))
            self.assertEqual(rc, 0)
            text = out.getvalue()
            for word in ("bench.run", " crawl ", " fetch ", " summary ", " check "):
                self.assertIn(word, text)
            self.assertFalse((Path(tmp) / "full").exists())

    def test_clean_env_drops_git_and_venv_variables(self):
        old = dict(os.environ)
        try:
            os.environ.update(GIT_DIR="/x", GIT_INDEX_FILE="/y", VIRTUAL_ENV="/z", KEEP="1")
            env = harness.clean_env()
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertFalse({"GIT_DIR", "GIT_INDEX_FILE", "VIRTUAL_ENV"} & set(env))
        self.assertEqual(env["KEEP"], "1")


class Committed(unittest.TestCase):
    def test_every_stage_has_a_readme_and_the_harness_is_executable(self):
        for name in STAGES:
            self.assertTrue((PIPELINE / name / "dclwatch" / "README.md").is_file(), name)
        run = PIPELINE / "pipeline_harness" / "dclwatch" / "run.sh"
        self.assertTrue(run.stat().st_mode & 0o111)

    def test_committed_example_matches_a_fresh_quick_run(self):
        example = PIPELINE / "4_analysis_output" / "dclwatch" / "example"
        with tempfile.TemporaryDirectory() as tmp:
            _, pipeline = Quick().run_quick(Path(tmp))
            latest = pipeline / "4_analysis_output" / "dclwatch" / "latest"
            for name in ("findings.json", "report.md", "report.ms.md", "cases.json"):
                self.assertEqual((example / name).read_text(), (latest / name).read_text(), name)

    def test_recorded_clean_clone_result_has_the_measured_fields(self):
        data = json.loads((ROOT / "results" / "harness.json").read_text())
        self.assertEqual(set(data), {"commit", "rc", "quick_seconds", "clean_clone", "quick"})
        self.assertIsInstance(data["quick_seconds"], (int, float))
        self.assertEqual(set(data["clean_clone"]), {"uv", "venv_created_in_clone", "tree_clean_after", "dirty_paths"})
        self.assertEqual(data["clean_clone"]["dirty_paths"] == 0, data["clean_clone"]["tree_clean_after"])
        self.assertRegex(data["commit"], r"^[0-9a-f]{40}$")

    def test_outputs_name_no_numeric_vendor_or_product_id(self):
        example = PIPELINE / "4_analysis_output" / "dclwatch" / "example"

        def keys(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    yield k
                    yield from keys(v)
            elif isinstance(node, list):
                for v in node:
                    yield from keys(v)

        for name in ("findings.json", "cases.json", "harness.json"):
            text = (example / name).read_text()
            self.assertFalse({"vid", "pid", "softwareVersion", "otaUrl"} & set(keys(json.loads(text))), name)
            self.assertNotIn(".invalid", text, name)

if __name__ == "__main__":
    unittest.main()
