import json
import stat
import tempfile
import unittest
from pathlib import Path

from dclwatch.anon import AliasMap


class Aliases(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "anon.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_stable_across_reload(self):
        a = AliasMap(self.path)
        self.assertEqual(a.vendor(65521, "Zorvex"), "V001")
        self.assertEqual(a.vendor(65522), "V002")
        self.assertEqual(a.product(65521, 7), "V001-P01")
        self.assertEqual(a.product(65521, 8), "V001-P02")
        self.assertEqual(a.product(65521, 7), "V001-P01")
        self.assertEqual(a.host(65522, "OTA.Example.test"), "V002-H1")
        a.save()
        b = AliasMap(self.path)
        self.assertEqual(b.vendor(65522), "V002")
        self.assertEqual(b.product(65521, 8), "V001-P02")
        self.assertEqual(b.vendor(65523), "V003")
        self.assertEqual(b.secrets(), {"Zorvex", "ota.example.test"})

    def test_file_shape_and_private_mode(self):
        a = AliasMap(self.path)
        a.vendor(65521, "Zorvex")
        a.host(65521, "h.test")
        a.save()
        data = json.loads(self.path.read_text())
        self.assertEqual(data["vendors"]["V001"]["vid"], 65521)
        self.assertEqual(data["vendors"]["V001"]["hosts"], ["h.test"])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_name_filled_later(self):
        a = AliasMap(self.path)
        a.vendor(1)
        a.vendor(1, "Late")
        self.assertEqual(a.vendors["V001"]["name"], "Late")


if __name__ == "__main__":
    unittest.main()
