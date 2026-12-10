"""Second-run numbers: the paper and README switch to the two-run text as soon as results/run2_diff.json exists.

The diff here is synthetic (shape of dclwatch.diff.compare); the committed results are copied to a temporary folder,
so the test does not depend on whether the real second run has happened yet.
"""

from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
