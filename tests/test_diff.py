"""`dclwatch diff` over two synthetic cached runs (no network): `check` runs on each, then `diff` compares them."""

import base64
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from dclwatch import cli, config, otaheader
from dclwatch.anon import AliasMap
from dclwatch.dcl import write_json
from dclwatch.fetch import url_key
from tests import otabuild

VID, PID, PID2 = 0x1234, 0x5678, 0x0042
SECRET_HOST = "fw.hidden-maker.test"
SECRET_NAME = "Hidden Maker Ltd"


def image(version: int, salt: bytes = b"") -> bytes:
    return otabuild.image(vid=VID, pid=PID, version=version, version_str=f"{version}.0", payload=b"firmware" + salt)


class TwoRuns(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = Path(self.tmp.name, "cache")
        aliases = AliasMap(self.cache / "anon.json")
        aliases.vendor(VID, SECRET_NAME)
        aliases.host(VID, SECRET_HOST)
        aliases.save()
        self.out = Path(self.tmp.name, "results", "run2_diff.json")

    def version(self, run, pid, sv, *, body=None, ledger_body=None, valid=True, status=200, compliance=2):
        """One software version in run ``run``; ``body`` is what the URL serves, ``ledger_body`` what the ledger
        describes (defaults to ``body``); ``body`` None = no otaUrl."""
        rdir = self.cache / "runs" / str(run)
        record = {"vid": VID, "pid": pid, "softwareVersion": sv, "softwareVersionString": f"{sv}.0",
                  "softwareVersionValid": valid}
        if body is not None:
            described = ledger_body if ledger_body is not None else body
            url = f"https://{SECRET_HOST}/{pid}/v{sv}.ota"
            record.update(otaUrl=url, otaFileSize=str(len(described)), otaChecksumType=1,
                          otaChecksum=base64.b64encode(hashlib.sha256(described).digest()).decode())
            fetch = {"url": url, "scheme": "https", "hops": [{"scheme": "https", "status": status}], "status": status}
            if status == 200:
                digest = hashlib.sha256(body)
                (self.cache / "ota").mkdir(parents=True, exist_ok=True)
                (self.cache / "ota" / digest.hexdigest()).write_bytes(body)
                fetch.update(outcome="ok", size=len(body), sha256=digest.hexdigest(),
                             sha256_b64=base64.b64encode(digest.digest()).decode(), image_kept=True,
                             ota=otaheader.inspect_file(io.BytesIO(body), len(body)))
            else:
                fetch["outcome"] = "http_error"
            write_json(rdir / "fetch" / f"{url_key(url)}.json", fetch)
        write_json(rdir / "ledger" / "version" / f"{VID}-{pid}-{sv}.json", {"modelVersion": record})
        return {"vid": VID, "pid": pid, "softwareVersion": sv, "certificationType": "matter",
                "softwareVersionCertificationStatus": compliance}

    def finish(self, run, started, compliance):
        rdir = self.cache / "runs" / str(run)
        write_json(rdir / "ledger" / "compliance" / "page-0000.json", {"complianceInfo": compliance})
        write_json(rdir / "meta.json", {"started_at": started, "crawl": {"complete": True}})

    def cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            rc = cli.main(["--cache", str(self.cache), *argv])
        return rc, buf.getvalue()

    def build_runs(self):
        v2, v3, v4 = image(2), image(3), image(4)
        self.finish(1, "2026-12-10T00:37:11Z", [
            self.version(1, PID, 2, body=v2), self.version(1, PID, 3, body=v3), self.version(1, PID, 4, body=v4),
            self.version(1, PID2, 1, body=image(1))])
        # Run 2: version 1 published (shifts every ordinal of the product by one), version 2's URL now 404s and its
        # certification is revoked, version 3 is marked invalid, version 4's URL serves a different file than the
        # ledger describes, and the second product left the ledger.
        self.finish(2, "2026-12-11T00:40:00Z", [
            self.version(2, PID, 1),
            self.version(2, PID, 2, body=v2, status=404, compliance=3),
            self.version(2, PID, 3, body=v3, valid=False),
            self.version(2, PID, 4, body=image(4, b"-rebuilt"), ledger_body=v4)])
        for run in (1, 2):
            rc, _ = self.cli("check", "--run", str(run), "-o", str(Path(self.tmp.name, f"run{run}_findings.json")))
            self.assertEqual(rc, 0)

    def test_changes_are_matched_on_version_not_alias(self):
        self.build_runs()
        rc, out = self.cli("diff", "1", "2", "-o", str(self.out))
        self.assertEqual(rc, 0)
        self.assertIn("run 1 and run 2", out)
        data = json.loads(self.out.read_text())
        ch = {k: v for k, v in data["changes"].items() if v["count"]}
        self.assertEqual(ch["version_added"], {"count": 1, "examples": ["V001-P01/s1"]})
        self.assertEqual(ch["product_removed"], {"count": 1, "examples": ["V001-P02/s1"]})  # the old run's alias
        self.assertEqual(ch["ota_entry_removed"]["count"], 1)
        # version 3 was /s2 in run 1 and is /s3 in run 2: reported under the new alias, never as add + remove
        self.assertEqual(ch["valid_flag_cleared"], {"count": 1, "examples": ["V001-P01/s3"]})
        self.assertEqual(ch["url_became_unreachable"]["examples"], ["V001-P01/s2"])
        self.assertEqual(ch["compliance_status_changed"]["examples"], ["V001-P01/s2"])
        self.assertEqual(ch["served_image_changed"]["examples"], ["V001-P01/s4"])
        self.assertIn("V001-P01/s4", ch["finding_new:D3"]["examples"])
        self.assertIn("V001-P01/s2", ch["finding_new:D1"]["examples"])
        self.assertEqual(ch["field:softwareVersionValid"]["count"], 1)
        self.assertEqual(data["changes"]["version_removed"]["count"], 1)  # only the second product's version
        self.assertEqual(data["interval_seconds"], 86_569)
        self.assertEqual(data["versions"], {"old": 4, "new": 4})
        self.assertEqual(data["ota_entries"], {"old": 4, "new": 3})
        self.assertEqual(data["changes_total"], sum(v["count"] for v in data["changes"].values()))
        self.assertEqual(data["label_transitions"]["D1"]["NONE-FOUND->CONFIRMED"], 1)

    def test_output_is_anonymous(self):
        self.build_runs()
        self.cli("diff", "1", "2", "-o", str(self.out))
        text = self.out.read_text()
        for private in (SECRET_HOST, "Hidden Maker", str(VID), str(PID), str(PID2), "https://"):
            self.assertNotIn(private, text)

    def test_same_run_twice_reports_every_fixed_kind_as_zero(self):
        self.build_runs()
        rc, _ = self.cli("diff", "1", "1", "-o", str(self.out))
        self.assertEqual(rc, 0)
        data = json.loads(self.out.read_text())
        self.assertEqual(data["changes_total"], 0)
        self.assertEqual(sorted(data["changes"]), sorted(config.policy()["diff"]["kinds"]))
        self.assertEqual(data["interval_seconds"], 0)

    def test_missing_trace_refused(self):
        self.build_runs()
        (self.cache / "runs" / "2" / "findings-trace.json").unlink()
        rc, _ = self.cli("diff", "1", "2", "-o", str(self.out))
        self.assertEqual(rc, 2)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
