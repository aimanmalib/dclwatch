"""README.md and docs/BORANG-HOTCRP.md stay in step with results/ and paper/, and their local links resolve."""

from __future__ import annotations

import contextlib
import io
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "docs"))
import gen_readme  # noqa: E402


def section(text: str, heading: str) -> str:
    m = re.search(rf"^{re.escape(heading)} *\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    return m.group(1).strip() if m else ""


class GeneratedFilesTest(unittest.TestCase):
    def test_readme_and_form_are_current(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = gen_readme.main(["--check"])
        self.assertEqual(rc, 0, out.getvalue())

    def test_form_abstract_within_limit(self):
        text = (ROOT / "docs" / "BORANG-HOTCRP.md").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^## Abstract$")
        words = len(section(text, "## Abstract").split())
        self.assertGreater(words, 100)
        self.assertLessEqual(words, gen_readme.ABSTRACT_LIMIT)
        self.assertIn(f"| Abstract length | {words} words", text)

    def test_latex_text_replaces_every_macro(self):
        m = {"Models": "5,687", "OtaLivePct": "90.3"}
        got = gen_readme.latex_text(r"all \nModels{} models, \nOtaLivePct\% live, \UNV for \tool", m)
        self.assertEqual(got, "all 5,687 models, 90.3% live, UNVERIFIABLE for DCLWatch")
        with self.assertRaises(KeyError):
            gen_readme.latex_text(r"\nMissing{} cases", m)
        with self.assertRaises(ValueError):
            gen_readme.latex_text(r"\cite{x} \unknown", m)

    def test_replace_block_needs_markers(self):
        self.assertEqual(gen_readme.replace_block("a <!-- x:start -->old<!-- x:end --> b", "x", "new"),
                         "a <!-- x:start -->\nnew\n<!-- x:end --> b")
        with self.assertRaises(ValueError):
            gen_readme.replace_block("no markers", "x", "new")


class ReadmeLinksTest(unittest.TestCase):
    def test_local_links_exist(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        targets = re.findall(r'(?:href|src)="([^"]+)"', text) + re.findall(r"\]\(([^)\s]+)\)", text)
        local = [t.split("#")[0] for t in targets if not re.match(r"[a-z]+:|#", t)]
        self.assertTrue(local)
        missing = [t for t in local if t and not (ROOT / t).exists()]
        self.assertEqual(missing, [])

    def test_anchor_links_have_headings(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        slugs = {re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-") for h in re.findall(r"(?m)^#+ (.+)$", text)}
        anchors = re.findall(r'href="#([^"]+)"', text)
        self.assertEqual([a for a in anchors if a not in slugs], [])


if __name__ == "__main__":
    unittest.main()
