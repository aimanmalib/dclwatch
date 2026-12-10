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


class VideoLinkTest(unittest.TestCase):
    def test_video_link_leads_the_header_row(self):
        video = gen_readme.load_video(ROOT / "data")
        head = "\n".join((ROOT / "README.md").read_text(encoding="utf-8").splitlines()[:25])
        row = re.search(r"<!-- links:start -->\n(.*?)\n<!-- links:end -->", head, re.S).group(1)
        first = re.match(r'<a href="([^"]+)">([^<]+)</a>', row)
        self.assertEqual(first.group(1), video["url"])
        self.assertRegex(first.group(2), r"^▶︎ Demo video \(\d+ min \d+ s\)$")
        self.assertEqual(row.count("▶"), 1)
        form = (ROOT / "docs" / "BORANG-HOTCRP.md").read_text(encoding="utf-8")
        self.assertIn(f"| Pitch video | {video['url']} ", form)

    def test_duration_text(self):
        self.assertEqual(gen_readme.duration_text(228.0), "3 min 48 s")
        self.assertEqual(gen_readme.duration_text(59.6), "1 min 0 s")
        self.assertEqual(gen_readme.duration_text(42), "42 s")

    def test_without_url_the_report_link_keeps_the_play_mark(self):
        row = gen_readme.links_row({})
        self.assertTrue(row.startswith('<a href="safeiot/'))
        self.assertIn(">▶︎ Demo report<", row)

    def test_rejects_non_youtube_url(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "video.json").write_text('{"url": "https://example.org/v", "seconds": 1}', encoding="utf-8")
            with self.assertRaises(ValueError):
                gen_readme.load_video(Path(d))

    def test_recorded_duration_matches_local_render(self):
        # The render record is local only (ignored by git); on a clean clone this test has nothing to compare.
        video = gen_readme.load_video(ROOT / "data")
        self.assertRegex(video["sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(0 < video["seconds"] <= 270)
        record = ROOT / "video" / "JANA.json"
        if record.exists():
            import json
            jana = json.loads(record.read_text(encoding="utf-8"))
            self.assertEqual(video["sha256"], jana["sha256_mp4"])
            self.assertAlmostEqual(video["seconds"], jana["ukur"]["tempoh_video"], places=1)


if __name__ == "__main__":
    unittest.main()
