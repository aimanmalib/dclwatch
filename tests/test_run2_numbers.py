"""Second-run numbers: the paper and README switch to the two-run text as soon as results/run2_diff.json exists.

The diff here is synthetic (shape of dclwatch.diff.compare); the committed results are copied to a temporary folder,
so the test does not depend on whether the real second run has happened yet.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "docs"))
sys.path.insert(0, str(ROOT / "paper"))
import gen_numbers  # noqa: E402
import gen_readme  # noqa: E402

_spec = importlib.util.spec_from_file_location("slides_build_run2", ROOT / "slides" / "build_slides.py")
slides = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(slides)
CONTENT = json.loads((ROOT / "slides" / "content.json").read_text("utf-8"))

KINDS = json.loads((ROOT / "data" / "policy.json").read_text("utf-8"))["diff"]["kinds"]
SECTIONS = [ROOT / "paper" / "main.tex", *sorted((ROOT / "paper" / "sections").glob("*.tex"))]
BLOCK = re.compile(r"\\ifdefined\\nRunTwoChanges(.*?)(?=\\else|\\fi)", re.S)  # the two-run branch only


def synthetic_diff() -> dict:
    changes = {kind: {"count": i, "examples": []} for i, kind in enumerate(KINDS)}
    changes.update({"field:otaUrl": {"count": 4, "examples": []},
                    "field:softwareVersionValid": {"count": 2, "examples": []},
                    "finding_new:D1": {"count": 3, "examples": []},
                    "finding_new:D11": {"count": 2, "examples": []},
                    "finding_gone:D9": {"count": 7, "examples": []}})
    return {"old_run": 1, "new_run": 2,
            "started_at": {"old": "2026-01-01T00:00:00Z", "new": "2026-01-02T01:30:00Z"},
            "interval_seconds": 91800, "versions": {"old": 10, "new": 1200}, "ota_entries": {"old": 3, "new": 4},
            "changes": changes, "changes_total": sum(v["count"] for v in changes.values()),
            "label_transitions": {}}


class RunTwoNumbersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dclwatch-run2-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.results = self.tmp / "results"
        shutil.copytree(ROOT / "results", self.results)
        (self.results / "run2_diff.json").unlink(missing_ok=True)

    def with_diff(self) -> dict[str, str]:
        (self.results / "run2_diff.json").write_text(json.dumps(synthetic_diff()), encoding="utf-8")
        return gen_numbers.collect(self.results)

    def test_no_second_run_means_no_run_two_macros(self):
        self.assertFalse([k for k in gen_numbers.collect(self.results) if k.startswith("RunTwo")])

    def test_macros_carry_the_diff_counts(self):
        m = self.with_diff()
        self.assertEqual(m["RunTwoGapHours"], "26")
        self.assertEqual(m["RunTwoStart"], "2026-01-02 01:30 UTC")
        self.assertEqual(m["RunTwoVersions"], "1{,}200")
        self.assertEqual(m["RunTwoFindingsNew"], "5")
        self.assertEqual(m["RunTwoFindingsGone"], "7")
        self.assertEqual(m["RunTwoFieldChanges"], "6")
        for i, kind in enumerate(KINDS):
            self.assertEqual(m["RunTwo" + gen_numbers.camel(kind)], str(i), kind)

    def test_paper_uses_run_two_macros_only_inside_the_guard(self):
        defined = set(self.with_diff())
        for path in SECTIONS:
            text = path.read_text("utf-8")
            guarded = "".join(BLOCK.findall(text))
            outside = BLOCK.sub("", text)
            self.assertEqual(re.findall(r"\\nRunTwo[A-Za-z]*", outside), [], f"{path.name}: RunTwo macro outside guard")
            used = {name[2:] for name in re.findall(r"\\nRunTwo[A-Za-z]*", guarded)}
            self.assertFalse(used - defined, f"{path.name}: undefined {sorted(used - defined)}")

    def test_readme_row_appears_only_with_the_second_run(self):
        plain = gen_readme.macros(self.results)
        self.assertNotIn("Second full run", gen_readme.numbers_table(plain))
        (self.results / "run2_diff.json").write_text(json.dumps(synthetic_diff()), encoding="utf-8")
        table = gen_readme.numbers_table(gen_readme.macros(self.results))
        self.assertIn("| Second full run, 26 h later (2026-01-02 01:30 UTC) |", table)
        self.assertIn("findings new on 5 and gone on 7 (version, check) pairs", table)


    def continuous(self, values: dict[str, str]) -> dict:
        return next(row for row in slides.timeline(CONTENT, values) if row["id"] == "continuous")

    def test_slides_keep_the_one_run_wording_without_the_second_run(self):
        values = slides.token_values(CONTENT, self.results, ROOT)
        self.assertFalse(slides.has_second_run(values))
        base = next(seg for seg in CONTENT["segments"] if seg["id"] == "continuous")
        self.assertIn("run2", base)
        self.assertEqual(self.continuous(values)["say"], slides.fill(base["say"], values))

    def test_slides_and_narration_switch_to_the_diff_numbers(self):
        self.with_diff()
        values = slides.token_values(CONTENT, self.results, ROOT)
        self.assertTrue(slides.has_second_run(values))
        say = self.continuous(values)["say"]
        self.assertIn("26 hours later", say)
        self.assertIn("gained 2 versions and lost 3; 7 were newly marked invalid", say)
        self.assertIn("10 links stopped serving their file and 12 now serve a different one", say)
        self.assertIn("appeared on 5 version and check pairs and disappeared on 7", say)
        rows = slides.timeline(CONTENT, values)  # every token in every segment resolves
        self.assertLessEqual(slides.total_seconds(rows), CONTENT["max_seconds"])
        self.assertNotIn("run2", json.dumps(rows))

    @unittest.skipUnless(importlib.util.find_spec("pptx"), "python-pptx is a development dependency")
    def test_built_deck_shows_the_diff_numbers(self):
        from pptx import Presentation
        self.with_diff()
        values = slides.token_values(CONTENT, self.results, ROOT)
        out = self.tmp / "deck.pptx"
        slides.build_pptx(CONTENT, values, ROOT / "slides" / CONTENT["template"], self.results, out)
        text = "\n".join(sh.text_frame.text for slide in Presentation(str(out)).slides
                         for sh in slide.shapes if sh.has_text_frame)
        self.assertIn("Run 2 started 26 hours after run 1", text)
        self.assertIn("Findings: new on 5, gone on 7 (version, check) pairs", text)
        self.assertNotIn("Run 2 starts at least", text)


if __name__ == "__main__":
    unittest.main()
