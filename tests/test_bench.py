"""Synthetic benchmark (bench/): writer layout, every operator, scoring arithmetic and the baseline wrapper.

The pinned reference tool is not needed: a stand-in script plays its ``show``/``extract`` commands, and the
tool-vs-builtin comparison runs only when the pinned tool is present in the cache.
"""

import io
import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from bench import baseline, mkota, mutate, run
from dclwatch import otaheader

SPEC = mkota.Spec(vendor_id=0xFFF2, product_id=0x8123, version=17, version_str="1.7.0", digest="sha384",
                  min_version=1, max_version=16)


def small_config(**over):
    cfg = json.loads(json.dumps(mkota.bench_config()))
    cfg.update(seeds_per_operator=2, controls=4, workers=1, **over)
    return cfg


class Writer(unittest.TestCase):
    def test_builtin_image_parses_to_the_spec(self):
        img = mkota.builtin_image(SPEC, b"payload" * 100)
        info = otaheader.inspect_file(io.BytesIO(img), len(img))
        self.assertTrue(info["ok"] and info["payload_digest_ok"] and info["total_size_ok"])
        h = info["header"]
        self.assertEqual((h["vendor_id"], h["product_id"], h["software_version"], h["software_version_string"]),
                         (0xFFF2, 0x8123, 17, "1.7.0"))
        self.assertEqual((h["min_applicable_version"], h["max_applicable_version"], h["digest_type"]), (1, 16, 7))

    def test_tool_status_names_missing_and_changed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("missing", mkota.tool_status(Path(tmp))["reason"])
            root = mkota.tool_root(Path(tmp))
            for rel in mkota.bench_config()["tool"]["sha256"]:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("changed")
            status = mkota.tool_status(Path(tmp))
            self.assertFalse(status["available"])
            self.assertIn("sha256 differs", status["reason"])
            self.assertEqual(mkota.Writer("auto", Path(tmp)).kind, "builtin")
            with self.assertRaises(RuntimeError):
                mkota.Writer("tool", Path(tmp))

    @unittest.skipUnless(mkota.tool_status()["available"], "pinned ota_image_tool.py not in the cache")
    def test_tool_and_builtin_write_the_same_header(self):
        payload = b"\x01\x02" * 500
        a = otaheader.parse(mkota.Writer("tool").image(SPEC, payload)).fields
        b = otaheader.parse(mkota.builtin_image(SPEC, payload)).fields
        self.assertEqual(a, b)


class Operators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = small_config()
        cls.cases = mutate.all_cases(mkota.Writer("builtin"), cls.cfg)
        with tempfile.TemporaryDirectory() as tmp:
            cls.verdicts = run.judge(cls.cases, Path(tmp))

    def fired(self, verdict):
        return {c for c in self.cfg["scored_checks"] if verdict[c]["label"] in self.cfg["positive_labels"]}

    def test_each_operator_fires_exactly_its_checks(self):
        seen = set()
        for case, verdict in zip(self.cases, self.verdicts):
            with self.subTest(case=case.case_id):
                self.assertEqual(self.fired(verdict), set(case.expected))
            seen.add(case.operator)
        self.assertEqual(seen, set(self.cfg["operators"]) | {"control"})

    def test_cases_are_deterministic(self):
        again = mutate.build_case("vid", self.cases[0].seed, mkota.Writer("builtin"), self.cfg)
        self.assertEqual((again.image, again.ledger), (self.cases[0].image, self.cases[0].ledger))

    def test_only_test_vendor_ids_are_used(self):
        for case in self.cases:
            self.assertIn(case.ledger["vid"], self.cfg["vendor_ids"])

    def test_score_counts_dead_urls_as_not_classified_for_d10(self):
        result = run.score(self.cases, self.verdicts, None, self.cfg)
        self.assertEqual(result["controls"]["fpr"], 0.0)
        self.assertEqual(sum(k["not_classified"] for k in result["d10"].values()), 4)  # 2 dead_url + 2 magic
        for kind in result["d10"].values():
            self.assertEqual(kind["accuracy"], 1.0)
        self.assertEqual(result["not_seen_by_baseline"], [])  # no baseline run -> nothing claimed


class Scoring(unittest.TestCase):
    def test_false_positive_and_miss_are_counted(self):
        cfg = small_config()
        cases = [mutate.Case("a", "vid", 1, "text", b"", {}, expected=frozenset({"D5"})),
                 mutate.Case("b", "control", 2, "text", b"", {})]
        quiet = {c: {"label": "NONE-FOUND", "reason": "x"} for c in cfg["scored_checks"]}
        quiet["D10"], quiet["payload"] = {"label": "NONE-FOUND", "reason": "plaintext"}, {}
        missed = json.loads(json.dumps(quiet))
        noisy = json.loads(json.dumps(quiet))
        noisy["D2"]["label"] = "CONFIRMED"
        result = run.score(cases, [missed, noisy], [["digest"], []], cfg)
        self.assertEqual(result["checks"]["D5"], {"tp": 0, "fp": 0, "fn": 1, "precision": None, "recall": 0.0})
        self.assertEqual(result["checks"]["D2"]["fp"], 1)
        self.assertEqual(result["controls"]["fpr"], 1.0)
        self.assertEqual(result["operators"]["vid"]["recall"], 0.0)
        self.assertEqual(result["baseline_checks"]["D6"]["fp"], 1)
        self.assertFalse(result["baseline_checks"]["D5"]["covered"])
        self.assertEqual(result["not_seen_by_baseline"], ["vid"])


FAKE_TOOL = textwrap.dedent('''
    import sys
    cmd, path = sys.argv[1], sys.argv[2]
    data = open(path, "rb").read()
    if data.startswith(b"CRASH"):
        sys.exit(1)
    if cmd == "show":
        print("Magic: " + ("1beef11e" if data.startswith(b"GOOD") else "0"))
        # markers in the image make the tool print one wrong field each
        print("Total Size: " + str(len(data) + (b"#tot" in data)))
        print("Header Size: 4")
        print("Header TLV:")
        print("  [4] Payload Size: " + str(len(data) - 4 + (b"#pay" in data)) + " (0x0)")
        print("  [8] Digest Type: 1 (0x1)")
        digest = __import__("hashlib").sha256(data[4:]).hexdigest()
        print("  [9] Digest: " + ("00" * 32 if b"#dig" in data else digest))
    else:
        open(sys.argv[3], "wb").write(data[4:])
''')


class Baseline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tool = Path(self.tmp.name) / "fake_tool.py"
        self.tool.write_text(FAKE_TOOL)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_show(self):
        info = baseline.parse_show("Magic: 1beef11e\nTotal Size: 30\nHeader Size: 9\nHeader TLV:\n"
                                   "  [0] Vendor Id: 65521 (0xfff1)\n  [3] Version String: 2.0\n  [9] Digest: ab01\n")
        self.assertEqual(info, {"magic": 0x1BEEF11E, "total_size": 30, "header_size": 9, 0: "65521", 3: "2.0",
                                9: "ab01"})

    def test_signals(self):
        self.assertEqual(baseline.signals(str(self.tool), b"GOODpayload", 30), [])
        self.assertEqual(baseline.signals(str(self.tool), b"BAD!payload", 30), ["magic"])
        self.assertEqual(baseline.signals(str(self.tool), b"CRASH", 30), ["tool_error"])

    def test_each_size_and_digest_signal_fires_alone(self):
        for marker, signal in ((b"#tot", "total_size"), (b"#pay", "payload_size"), (b"#dig", "digest")):
            with self.subTest(signal=signal):
                self.assertEqual(baseline.signals(str(self.tool), b"GOODpayload" + marker, 30), [signal])
        self.assertEqual(baseline.signals(str(self.tool), b"GOOD#tot#pay#dig", 30),
                         ["total_size", "payload_size", "digest"])


class Result(unittest.TestCase):
    def test_run_without_tool_reports_no_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run.run("auto", True, Path(tmp))
        self.assertEqual(result["writer"]["kind"], "builtin")
        self.assertIsNone(result["baseline"])
        self.assertGreaterEqual(result["cases"], 150)
        self.assertEqual(result["cases"], result["mutated_cases"] + result["control_cases"])


if __name__ == "__main__":
    unittest.main()
