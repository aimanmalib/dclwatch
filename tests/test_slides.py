"""Slides and narration come from slides/content.json and results/, and the committed deck matches them."""

import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SLIDES = ROOT / "slides"

try:
    from pptx import Presentation
    from pypdf import PdfReader
except ImportError:  # python-pptx and pypdf are development dependencies only
    Presentation = PdfReader = None


def _module():
    spec = importlib.util.spec_from_file_location("slides_build", SLIDES / "build_slides.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


build = _module()
CONTENT = json.loads((SLIDES / "content.json").read_text(encoding="utf-8"))
# Digits allowed outside {tokens}: check IDs, algorithm names and run ordinals. Every other number is a token.
ALLOWED_DIGITS = re.compile(r"\bD\d{1,2}\b|SHA-256|base64|\b[Rr]un [12]\b")


def _texts(seg: dict) -> list[str]:
    out = [seg["say"], seg.get("screen", "")]
    for value in seg.get("text", {}).values():
        out += value if isinstance(value, list) else [value]
    if "run2" in seg:  # second-run wording; its tokens are checked against a synthetic diff in test_run2_numbers.py
        out += _texts({"say": "", **seg["run2"]})
    return out


def _slide_text(slide) -> str:
    return "\n".join(sh.text_frame.text for sh in slide.shapes if sh.has_text_frame)


class SlideContentTest(unittest.TestCase):
    def setUp(self):
        self.values = build.token_values(CONTENT, ROOT / "results", ROOT)

    def test_no_number_is_typed_by_hand(self):
        for seg in CONTENT["segments"]:
            for text in _texts(seg):
                bare = build.TOKEN.sub("", ALLOWED_DIGITS.sub("", text))
                self.assertNotRegex(bare, r"\d", f"{seg['id']}: number outside a token in {text!r}")

    def test_every_token_resolves(self):
        for seg in build.segments(CONTENT, self.values):
            for text in _texts(seg):
                build.fill(text, self.values)  # raises KeyError on an unknown token

    def test_unknown_token_is_an_error(self):
        with self.assertRaises(KeyError):
            build.fill("{nNoSuchMacro}", self.values)

    def test_slide_values_are_plain_text(self):
        for name, value in self.values.items():
            self.assertNotIn("{,}", value, name)
            self.assertNotIn("\\", value, name)

    def test_narration_fits_the_video_limit(self):
        rows = build.timeline(CONTENT, self.values)
        self.assertLessEqual(build.total_seconds(rows), CONTENT["max_seconds"])
        self.assertLessEqual(CONTENT["max_seconds"], 270)  # PRD: video B at most 4:30

    def test_committed_narration_is_current(self):
        rows = build.timeline(CONTENT, self.values)
        md = (SLIDES / CONTENT["script"]).resolve()
        self.assertEqual(md.read_text(encoding="utf-8"), build.render_script(CONTENT, rows),
                         "video/narration.md is stale: run uv run python slides/build_slides.py")
        committed = json.loads((SLIDES / CONTENT["script_json"]).read_text(encoding="utf-8"))
        self.assertEqual(committed["segments"], json.loads(json.dumps(rows)))

    def test_chart_reads_confirmed_counts_from_findings(self):
        findings = {"checks": {"D1": {"by_label": {"CONFIRMED": 4, "NONE-FOUND": 9}},
                               "D2": {"by_label": {"NONE-FOUND": 13}}}}
        self.assertEqual(build.confirmed_by_check(findings, {"D1": "a", "D2": "b"}), [("a", 4), ("b", 0)])


@unittest.skipIf(Presentation is None, "python-pptx or pypdf not installed")
class DeckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.values = build.token_values(CONTENT, ROOT / "results", ROOT)
        cls.layout_segments = [s for s in build.segments(CONTENT, cls.values) if "layout" in s]
        cls.tmp = tempfile.TemporaryDirectory()
        cls.built = Path(cls.tmp.name) / "deck.pptx"
        build.build_pptx(CONTENT, cls.values, SLIDES / CONTENT["template"], ROOT / "results", cls.built)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_built_deck_uses_only_template_layouts(self):
        deck = Presentation(str(self.built))
        self.assertEqual(len(deck.slides), len(self.layout_segments))
        for slide, seg in zip(deck.slides, self.layout_segments):
            self.assertEqual(slide.slide_layout.name, seg["layout"])
            self.assertTrue(slide.slide_layout.name.startswith("SAFE-IoT"))
            self.assertEqual(slide.notes_slide.notes_text_frame.text, build.fill(seg["say"], self.values))

    def test_chart_has_real_size_and_findings_values(self):
        deck = Presentation(str(self.built))
        charts = [sh for slide in deck.slides for sh in slide.shapes if sh.has_chart]
        self.assertEqual(len(charts), 1)
        frame = charts[0]
        self.assertGreater(frame.height, 0)
        self.assertGreater(frame.width, 0)
        findings = json.loads((ROOT / "results" / "run1_findings.json").read_text(encoding="utf-8"))
        expected = [n for _, n in build.confirmed_by_check(findings, CONTENT["chart"]["labels"])]
        self.assertEqual(list(reversed(list(frame.chart.plots[0].series[0].values))), expected)
        # regression: resizing an inherited placeholder used to zero its height (and the chart's)
        for slide in deck.slides:
            for sh in slide.placeholders:
                self.assertGreater(sh.height, 0, sh.name)

    def test_committed_deck_matches_content(self):
        built = Presentation(str(self.built))
        committed = Presentation(str(SLIDES / CONTENT["output"]))
        self.assertEqual([_slide_text(s) for s in committed.slides], [_slide_text(s) for s in built.slides],
                         "slides/dclwatch.pptx is stale: run uv run python slides/build_slides.py")

    def test_committed_pdf_is_a_render_of_the_deck(self):
        pdf = PdfReader(str(SLIDES / "dclwatch.pdf"))
        self.assertEqual(len(pdf.pages), len(self.layout_segments))
        for page, seg in zip(pdf.pages, self.layout_segments):
            title = build.fill(seg["text"]["0"], self.values)
            self.assertIn(" ".join(title.split()), " ".join(page.extract_text().split()), seg["id"])


if __name__ == "__main__":
    unittest.main()
