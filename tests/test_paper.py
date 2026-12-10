"""The paper prints only generated numbers, and the committed PDF check matches the committed PDF."""

import hashlib
import importlib.util
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAPER = ROOT / "paper"
MACRO = re.compile(r"\\(n[A-Z][A-Za-z]*)")


def _module(name: str):
    spec = importlib.util.spec_from_file_location(f"paper_{name}", PAPER / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gen = _module("gen_numbers")
check = _module("check")


# The two-run branch (\ifdefined\nRunTwoChanges ... \else|\fi) is checked by tests/test_run2_numbers.py against a
# synthetic second run; here it is removed so the one-run text is checked against the committed results.
RUN_TWO = re.compile(r"\\ifdefined\\nRunTwoChanges.*?(?=\\else|\\fi)", re.S)


def _sources() -> dict[Path, str]:
    files = [PAPER / "main.tex", *sorted((PAPER / "sections").glob("*.tex"))]
    return {p: RUN_TWO.sub("", p.read_text(encoding="utf-8")) for p in files}


class PaperNumbersTest(unittest.TestCase):
    def test_committed_numbers_match_results(self):
        self.assertEqual((PAPER / "numbers.tex").read_text(encoding="utf-8"),
                         gen.generate(ROOT / "results", ROOT / "data"),
                         "paper/numbers.tex is stale: run python3 paper/gen_numbers.py")

    def test_every_number_macro_used_is_generated(self):
        defined = set(re.findall(r"\\newcommand\{\\(n[A-Z][A-Za-z]*)\}", gen.generate(ROOT / "results", ROOT / "data")))
        for path, text in _sources().items():
            missing = set(MACRO.findall(text)) - defined
            self.assertFalse(missing, f"{path.name}: undefined number macros {sorted(missing)}")

    def test_number_macro_before_a_space_keeps_the_space(self):
        # TeX swallows the space after a control word: "\nModels models" prints "5,687models"
        for path, text in _sources().items():
            self.assertEqual(re.findall(r"\\n[A-Z][A-Za-z]*(?=[ \n~])", text), [], path.name)

    def test_digits_in_reason_codes_become_letters(self):
        self.assertEqual(gen.camel("NEEDS-REVIEW:http_4xx_refused".lower()), "NeedsReviewHttpFourXxRefused")
        self.assertEqual(gen.check_name("D10"), "DTen")
        self.assertEqual(gen.num(12538), "12{,}538")


class PaperCheckTest(unittest.TestCase):
    def test_body_ends_on_the_page_where_references_start(self):
        head = "DCLWatch: Continuous Verification"
        pages = [f"{head}\nintro", f"{head}\nmore", f"{head}\nend of text\nREFERENCES\n[1] x", f"{head}\nappendix"]
        self.assertEqual(check.body_pages(pages), 3)
        pages[2] = f"{head}\nREFERENCES\n[1] x"  # references open a page: body ended on the page before
        self.assertEqual(check.body_pages(pages), 2)
        self.assertEqual(check.body_pages(["a", "b"]), 2)

    def test_recorded_check_is_for_the_committed_pdf_and_within_limits(self):
        result = json.loads((ROOT / "results" / "paper_check.json").read_text(encoding="utf-8"))
        self.assertEqual(result["sha256"], hashlib.sha256((PAPER / "main.pdf").read_bytes()).hexdigest(),
                         "results/paper_check.json is stale: run python3 paper/check.py after building")
        self.assertTrue(result["ok"])
        self.assertLessEqual(result["body_pages"], 5)
        self.assertLessEqual(result["total_pages"], 7)


if __name__ == "__main__":
    unittest.main()
