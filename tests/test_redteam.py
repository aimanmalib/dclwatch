"""Tests for docs/redteam.py: each check flags a synthetic defect and accepts the clean or allow-listed case."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docs"))
import redteam  # noqa: E402


class HandTypedNumbersTest(unittest.TestCase):
    def literals(self, text: str) -> list[str]:
        return [lit for _, _, lit in redteam.hand_typed(text)]

    def test_measurement_literal_is_flagged(self):
        self.assertEqual(self.literals("We downloaded 412 images."), ["412"])

    def test_macros_ids_codes_and_lengths_are_not_measurements(self):
        text = (r"\nModels{} models; D11 and D1--D13; 0xFFF1; in 2026; a 403 or 5xx answer; p{6.2cm}; "
                r"\cite{x1} \ref{sec:2}; an 8-byte prefix; SHA-256; Track~1")
        self.assertEqual(self.literals(redteam.strip_tex(text)), [])

    def test_generated_markdown_blocks_are_skipped(self):
        md = "Intro 7 apples.\n<!-- numbers:start -->\n| 5,687 | 449 |\n<!-- numbers:end -->\n"
        self.assertEqual(self.literals(redteam.strip_markdown(md)), ["7"])


class AnonymityTest(unittest.TestCase):
    ANON = {"vendors": {"V001": {"name": "Zorvex Labs", "hosts": ["fw.zorvex.test"]},
                        "V002": {"name": "Qy", "hosts": []}}}

    def test_vendor_name_and_host_are_material_without_the_name_in_the_report(self):
        docs = [("README.md", "Images on fw.zorvex.test from ZORVEX LABS."), ("x.md", "Qy is too short to match")]
        items = redteam.check_anonymity(docs, self.ANON, {"anonymity": []}, 4)
        self.assertEqual([i["level"] for i in items], ["material", "material"])
        self.assertNotIn("zorvex", json.dumps(items).lower())

    def test_allow_listed_term_is_reported_once_as_review(self):
        allow = {"anonymity": [{"term": redteam.term_id("fw.zorvex.test")}]}
        docs = [("a.md", "fw.zorvex.test"), ("b.md", "fw.zorvex.test twice fw.zorvex.test")]
        items = redteam.check_anonymity(docs, self.ANON, allow, 4)
        self.assertEqual([(i["level"], i["where"]) for i in items], [("review", "2 files")])

    def test_word_inside_a_longer_word_is_not_a_hit(self):
        anon = {"vendors": {"V001": {"name": "Zorlab", "hosts": []}}}
        self.assertEqual(redteam.check_anonymity([("p.pdf", "zorlabs and prezorlab")], anon, {}, 4), [])

    def test_without_the_map_the_check_says_so(self):
        self.assertEqual([i["level"] for i in redteam.check_anonymity([], None, {}, 4)], ["info"])


class WordingTest(unittest.TestCase):
    def test_loaded_wording_and_tool_labels_are_material(self):
        docs = [("paper.tex", "The vendor was negligent."), ("README.md", "## AI usage")]
        self.assertEqual([i["level"] for i in redteam.check_wording(docs, {})], ["material", "material"])

    def test_allow_listed_phrase_is_review(self):
        allow = {"wording": [{"where": "paper.tex", "phrase": "sloppy"}]}
        self.assertEqual([i["level"] for i in redteam.check_wording([("paper.tex", r"\sloppy")], allow)], ["review"])


class RepoTest(unittest.TestCase):
    def git_repo(self, files: dict[str, str]) -> Path:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", str(tmp)])
        for rel, text in files.items():
            (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            (tmp / rel).write_text(text, encoding="utf-8")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp), "GIT_CONFIG_NOSYSTEM": "1"}  # no GIT_* from a hook
        subprocess.run(["git", "init", "-q", str(tmp)], check=True, env=env)
        subprocess.run(["git", "-C", str(tmp), "add", "."], check=True, env=env)
        return tmp

    def test_broken_relative_link_and_anchor_are_material(self):
        repo = self.git_repo({"README.md": "# Top\n## Limitations\n[ok](docs/A.md) [bad](docs/B.md) [x](#nope) "
                                          "[y](#limitations) [ext](https://example.org/)\n",
                              "docs/A.md": "# A\n"})
        items, external = redteam.check_links(repo)
        self.assertEqual(sorted(i["what"] for i in items),
                         ["anchor not found '#nope'", "broken relative link 'docs/B.md'"])
        self.assertEqual(external, ["https://example.org/"])

    def test_missing_limits_sections_are_material(self):
        repo = self.git_repo({"README.md": "# Tool\n", "paper/main.tex": r"\paragraph{Limits.} x"})
        self.assertEqual([i["what"] for i in redteam.check_limits(repo)],
                         [r"missing \paragraph{Ethics.}", "missing a Limitations section"])


class CommittedReportTest(unittest.TestCase):
    def test_committed_report_has_no_open_material_item(self):
        report = json.loads((ROOT / "results/redteam.json").read_text("utf-8"))
        self.assertEqual(report["schema"], "dclwatch.redteam/1")
        self.assertEqual(report["open_material"], 0)
        self.assertTrue(report["anonymity_map_used"], "the committed report must come from a run with the alias map")
        self.assertEqual(set(report["checks"]), {"numbers", "fresh", "anonymity", "links", "wording", "limits"})

    def test_every_allow_list_entry_has_a_reason(self):
        allow = json.loads((ROOT / "data/redteam.json").read_text("utf-8"))
        for section in ("anonymity", "numbers", "wording"):
            for entry in allow[section]:
                self.assertTrue(entry.get("reason"), entry)

    def test_static_checks_pass_on_the_committed_tree(self):
        allow = json.loads((ROOT / "data/redteam.json").read_text("utf-8"))
        self.assertEqual([i for i in redteam.check_numbers(ROOT, allow) if i["level"] == "material"], [])
        self.assertEqual(redteam.check_links(ROOT)[0], [])
        self.assertEqual(redteam.check_limits(ROOT), [])


if __name__ == "__main__":
    unittest.main()
