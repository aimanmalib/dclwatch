import json
import unittest

from dclwatch import config

EXPECTED_IDS = [f"D{n}" for n in range(1, 14)]
# Label of each check as fixed by the design table (docs/DECISIONS.md); a re-label is a reviewed change.
EXPECTED_LABELS = {
    "D1": "CONFIRMED", "D2": "CONFIRMED", "D3": "CONFIRMED", "D4": "CONFIRMED", "D5": "CONFIRMED",
    "D6": "CONFIRMED", "D7": "CONFIRMED", "D8": "CONFIRMED", "D9": "CONFIRMED", "D10": "UNVERIFIABLE",
    "D11": "CONFIRMED", "D12": "NEEDS-REVIEW", "D13": "NEEDS-REVIEW",
}


class CheckCatalogue(unittest.TestCase):
    def setUp(self):
        self.cat = config.load("checks")
        self.checks = config.checks()

    def test_ids_are_d1_to_d13_in_order_and_unique(self):
        self.assertEqual([c["id"] for c in self.checks], EXPECTED_IDS)

    def test_labels_are_known(self):
        labels = set(self.cat["labels"])
        self.assertEqual(labels, {"CONFIRMED", "NEEDS-REVIEW", "UNVERIFIABLE", "NONE-FOUND"})
        for c in self.checks:
            with self.subTest(check=c["id"]):
                self.assertIn(c["label"], labels)
                self.assertIn(c.get("risk_label", c["label"]), labels)

    def test_expected_labels(self):
        self.assertEqual({c["id"]: c["label"] for c in self.checks}, EXPECTED_LABELS)

    def test_classes_resolve_to_track1_taxonomy(self):
        classes = self.cat["classes"]
        for c in self.checks:
            with self.subTest(check=c["id"]):
                self.assertTrue(c["class"] is None or c["class"] in classes)
                self.assertTrue(c["title"].strip() and c["description"].strip())
        self.assertIn("insecure firmware update mechanisms", classes.values())
        self.assertTrue(self.cat["taxonomy_source"].startswith("https://"))

    def test_only_d10_is_unclassified(self):
        self.assertEqual([c["id"] for c in self.checks if c["class"] is None], ["D10"])


class RequestPolicy(unittest.TestCase):
    def setUp(self):
        self.p = config.policy()

    def test_rate_limits_and_size_cap(self):
        self.assertLessEqual(self.p["dcl"]["max_requests_per_second"], 2)
        self.assertLessEqual(self.p["vendor_hosts"]["max_requests_per_second_per_host"], 1)
        self.assertLessEqual(self.p["vendor_hosts"]["max_image_bytes"], 20 * 1024 * 1024)
        self.assertEqual(self.p["vendor_hosts"]["methods"], ["GET"])
        self.assertTrue(self.p["vendor_hosts"]["respect_robots_txt"])

    def test_user_agent_is_generic(self):
        ua = self.p["user_agent"]
        self.assertTrue(ua.startswith("DCLWatch/"))
        self.assertNotIn("@", ua)
        self.assertNotRegex(ua, r"https?://")

    def test_dcl_uses_https(self):
        self.assertTrue(self.p["dcl"]["base_url"].startswith("https://"))

    def test_cache_is_outside_repository(self):
        repo = config.data_dir().parent.resolve()
        self.assertFalse(str(config.cache_dir().resolve()).startswith(str(repo) + "/"))

    def test_data_files_are_strict_json(self):
        for name in ("checks", "policy"):
            with (config.data_dir() / f"{name}.json").open(encoding="utf-8") as fh:
                json.load(fh)


if __name__ == "__main__":
    unittest.main()
