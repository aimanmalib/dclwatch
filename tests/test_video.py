"""Pitch video assembly: timing, captions, spoken forms, terminal replay, report page and the render script."""

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VIDEO = ROOT / "video"
sys.path.insert(0, str(VIDEO))

import compose  # noqa: E402
import timeline  # noqa: E402
import voice_script  # noqa: E402

try:
    import frames
    import mdpage
except ImportError:  # Pillow is a development dependency only
    frames = mdpage = None

EDIT = json.loads((VIDEO / "edit.json").read_text(encoding="utf-8"))
NARRATION = json.loads((VIDEO / "narration.json").read_text(encoding="utf-8"))


def voice_for(text: str, step: float = 0.05) -> dict:
    """Synthetic voice alignment: one character every `step` seconds."""
    n = len(text)
    return {"al": {"characters": list(text), "character_start_times_seconds": [i * step for i in range(n)],
                   "character_end_times_seconds": [(i + 1) * step for i in range(n)]}}


NARR = {"segments": [{"id": "a", "visual": "slide: X"}, {"id": "b", "visual": "screen: run"},
                     {"id": "c", "visual": "slide: Y"}]}
EDIT_T = {"fps": 30, "lead_s": 0.3, "tail_s": 0.5, "size": [1920, 1080],
          "captions": {"max_chars": 20, "font": "F", "font_px": 40, "box_alpha_hex": "30", "margin_bottom_px": 26}}


class TimelineTest(unittest.TestCase):
    def test_segments_are_whole_frames_and_number_slides(self):
        segs = timeline.segments(NARR, {"a": 2.0, "b": 1.01, "c": 3.0}, EDIT_T)
        self.assertEqual([s["kind"] for s in segs], ["slide", "screen", "slide"])
        self.assertEqual([s["slide"] for s in segs], [1, None, 2])
        self.assertEqual(segs[0]["frames"], 84)
        self.assertAlmostEqual(segs[1]["start"], 84 / 30)
        self.assertAlmostEqual(segs[1]["audio_at"], 84 / 30 + 0.3)
        self.assertAlmostEqual(timeline.total_seconds(segs), sum(s["frames"] for s in segs) / 30)

    def test_missing_audio_is_an_error(self):
        with self.assertRaises(KeyError):
            timeline.segments(NARR, {"a": 1.0}, EDIT_T)

    def test_word_times_follow_spoken_forms(self):
        spoken = "D C L Watch reads the ledger."
        words = timeline.word_times("DCLWatch reads the ledger.", voice_for(spoken), {"DCLWatch": "D C L Watch"})
        self.assertEqual(words[0]["w"], "DCLWatch")
        self.assertAlmostEqual(words[0]["a"], 0.0)
        self.assertAlmostEqual(words[0]["b"], len("D C L Watch") * 0.05)
        self.assertEqual([w["a"] for w in words], sorted(w["a"] for w in words))

    def test_unknown_word_never_goes_backwards(self):
        words = timeline.word_times("one zzz two", voice_for("one two"), {})
        self.assertEqual(words[1]["a"], words[0]["b"])

    def test_phrase_time(self):
        self.assertAlmostEqual(timeline.phrase_time(voice_for("Here. Its report says"), "its report"), 6 * 0.05)
        with self.assertRaises(ValueError):
            timeline.phrase_time(voice_for("abc"), "zzz")

    def test_chunks_respect_max_chars(self):
        text = "The quick brown fox jumps over the lazy dog. Then it rests."
        cards = timeline.chunks(timeline.word_times(text, voice_for(text), {}), 20)
        self.assertTrue(all(len(c["text"]) <= 20 for c in cards))
        self.assertEqual(" ".join(c["text"] for c in cards), text)

    def test_captions_do_not_overlap_and_srt_numbers_cards(self):
        segs = timeline.segments(NARR, {"a": 2.0, "b": 2.0, "c": 2.0}, EDIT_T)
        lines = {"a": "First line here.", "b": "Second one.", "c": "Third."}
        voices = {k: voice_for(v) for k, v in lines.items()}
        cards = timeline.captions(segs, lines, voices, {}, EDIT_T)
        for k, nxt in zip(cards, cards[1:]):
            self.assertLessEqual(k["b"], nxt["a"])
        srt = timeline.srt(cards)
        self.assertTrue(srt.startswith("1\n00:00:00,300 --> "))
        self.assertIn("Dialogue: 0,0:00:00.30,", timeline.ass(cards, EDIT_T))


class VoiceScriptTest(unittest.TestCase):
    def test_longest_name_first_and_whole_words_only(self):
        p = {"DCL": "D C L", "DCLWatch": "D C L Watch", "ID": "I D"}
        self.assertEqual(voice_script.spoken("DCLWatch reads the DCL. IDs stay.", p),
                         "D C L Watch reads the D C L. IDs stay.")

    def test_baca_only_when_spoken_text_differs(self):
        data = voice_script.build({"segments": [{"id": "x", "say": "Plain words."},
                                                {"id": "y", "say": "An OTA image."}]}, {"OTA": "O T A"})
        self.assertNotIn("baca", data["baris"][0])
        self.assertEqual(data["baris"][1]["baca"], "An O T A image.")


class CommittedVideoFilesTest(unittest.TestCase):
    def test_cut_phrase_is_in_the_screen_narration(self):
        says = {s["id"]: s["say"] for s in NARRATION["segments"]}
        for sid, spec in EDIT["screens"].items():
            self.assertIn(spec["report_at"].lower(), says[sid].lower())

    def test_every_screen_segment_has_an_edit_entry(self):
        screens = {s["id"] for s in NARRATION["segments"] if s["visual"].startswith("screen:")}
        self.assertEqual(screens, set(EDIT["screens"]))

    def test_report_section_exists_in_the_committed_example(self):
        report = (ROOT / "safeiot/4_analysis_output/dclwatch/example/report.md").read_text(encoding="utf-8")
        for spec in EDIT["screens"].values():
            self.assertRegex(report, rf"(?m)^{re.escape(spec['report_scroll_to'])}\b")

    def test_committed_captions_are_the_narration(self):
        srt = (VIDEO / "narration.srt").read_text(encoding="utf-8")
        cards = [b.split("\n", 2)[2].strip() for b in srt.strip().split("\n\n")]
        said = " ".join(s["say"] for s in NARRATION["segments"])
        self.assertEqual(" ".join(cards).split(), said.split())


class ComposeTest(unittest.TestCase):
    def test_render_script_renders_parts_one_at_a_time_then_mixes(self):
        segs = timeline.segments(NARR, {"a": 1.0, "b": 1.0, "c": 1.0}, EDIT)
        vparts = compose.parts(segs)
        self.assertEqual([p["src"] for p in vparts], ["s01.png", "b", "s02.png"])
        script = compose.render_script(vparts, segs, EDIT)
        self.assertEqual(script.count("parts/p0"), 3)
        self.assertIn("parts/narration.wav", script)
        self.assertTrue(script.rstrip().endswith('"$OUT/raw.mp4"'))
        self.assertEqual(compose.concat_list(vparts).splitlines()[1], "file 'p01.mp4'")


@unittest.skipIf(frames is None, "Pillow not installed")
class FramesTest(unittest.TestCase):
    SPEC = {"command": "bash run.sh quick", "type_s": 1.0, "hold_s": 1.0, "report_hold_s": 1.0, "report_scroll_s": 1.0}
    RUN = {"rc": 0, "seconds": 4.0, "lines": [[0.5, "[1/4] a"], [3.9, "done"]]}

    def test_replay_never_slower_than_real_time(self):
        self.assertEqual(frames.replay_speed(self.RUN, self.SPEC, 20.0), 1.0)
        self.assertAlmostEqual(frames.replay_speed(self.RUN, self.SPEC, 4.0), 2.0)
        with self.assertRaises(ValueError):
            frames.replay_speed(self.RUN, self.SPEC, 1.5)

    def test_terminal_types_then_prints_lines_in_order(self):
        self.assertEqual(frames.terminal_state(self.SPEC, self.RUN, 0.5, 1.0)["typed"], "bash run")
        mid = frames.terminal_state(self.SPEC, self.RUN, 2.0, 1.0)
        self.assertEqual((mid["lines"], mid["done"]), (["[1/4] a"], False))
        self.assertTrue(frames.terminal_state(self.SPEC, self.RUN, 5.0, 1.0)["done"])

    def test_report_scroll_holds_then_reaches_target(self):
        ys = frames.report_offsets(120, 30, self.SPEC, 500)
        self.assertEqual(ys[:30], [0] * 30)
        self.assertEqual(ys[-1], 500)
        self.assertEqual(ys, sorted(ys))

    def test_markdown_subset(self):
        blocks = mdpage.parse("# T\n\n| a | b |\n|---|--:|\n| x | 1 |\n\n- **B**: `c`\n## D8 — y\n")
        self.assertEqual([b["kind"] for b in blocks], ["h1", "table", "li", "h2"])
        self.assertEqual(blocks[1]["rows"], [["a", "b"], ["x", "1"]])
        self.assertEqual(mdpage.spans("**B**: `c`"), [("B", "bold"), (": ", "plain"), ("c", "code")])

    @unittest.skipUnless(Path(EDIT["look"]["sans_font"]).is_file() and Path(EDIT["look"]["mono_font"]).is_file(),
                         "fonts not installed")
    def test_report_page_anchors_headings_in_order(self):
        from PIL import ImageFont
        text = (ROOT / "safeiot/4_analysis_output/dclwatch/example/report.md").read_text(encoding="utf-8")
        page, anchors = mdpage.render(text, EDIT["look"], ImageFont.truetype(EDIT["look"]["sans_font"], 20), "r.md")
        self.assertEqual(page.width, EDIT["look"]["report"]["width_px"])
        self.assertLess(anchors["## D1"], anchors["## D8"])
        self.assertLess(anchors["## D8"], page.height)


if __name__ == "__main__":
    unittest.main()
