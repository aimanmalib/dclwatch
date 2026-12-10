"""Build the sample run of the quick harness: a small DCL ledger and the OTA images it lists, made from benchmark cases.

The case list is ``safeiot/1_analysis_object/dclwatch/sample.json`` (operator and seed per case, see ``data/bench.json``
for what each operator breaks). Every case becomes, in a run folder of its own cache:

* a ledger record ``ledger/version/<vid>-<pid>-<sv>.json`` and a compliance record ``ledger/compliance/page-0000.json``,
  in the layout ``dclwatch crawl`` writes;
* an OTA image built by the builtin writer, served by an in-memory transport (no socket is opened) and downloaded by
  ``dclwatch.fetch.Fetcher``, which writes the fetch records and keeps the image under ``<cache>/ota/<sha256>``.

``dclwatch check --run <n> --cache <cache>`` then reads the run exactly as it reads a live crawl and fetch. Only Matter
test vendor IDs (0xFFF1-0xFFF4) and a reserved ``.invalid`` host appear in the sample.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from bench.mkota import Writer, bench_config
from bench.mutate import Case, build_case
from bench.run import MemoryTransport
from dclwatch import config, dcl
from dclwatch.anon import AliasMap
from dclwatch.fetch import Fetcher, utcnow
from dclwatch.polite import PoliteGetter
from dclwatch.transport import RateLimiter


def load_sample(path: Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k: v for k, v in data.items() if not k.startswith("_")}


def cases(sample: dict) -> list[Case]:
    """The sample's cases, built with the builtin writer (deterministic: the same seed gives the same bytes)."""
    cfg = dict(bench_config(), url_base=sample["url_base"])
    writer = Writer("builtin")
    built = [build_case(c["operator"], int(c["seed"]), writer, cfg) for c in sample["cases"]]
    keys = [(c.ledger["vid"], c.ledger["pid"], c.ledger["softwareVersion"]) for c in built]
    if len(set(keys)) != len(keys):
        raise ValueError("two sample cases share vid/pid/softwareVersion; pick other seeds in sample.json")
    return built


def compliance_records(case: Case) -> list[dict]:
    led = case.ledger
    certification = config.policy()["checks"]["compliance_certification_type"]
    return [{"vid": led["vid"], "pid": led["pid"], "softwareVersion": led["softwareVersion"],
             "softwareVersionString": led["softwareVersionString"], "certificationType": certification, **rec}
            for rec in case.compliance]


def write_run(sample: dict, cache: Path) -> dict:
    """Write the ledger, fetch every otaUrl through the in-memory transport and return a per-case index.

    The run folder and the cache's alias map are rebuilt from scratch, so the result does not depend on earlier runs.
    """
    cache = Path(cache)
    run = int(sample["run"])
    rdir = cache / "runs" / str(run)
    shutil.rmtree(rdir, ignore_errors=True)
    (cache / "anon.json").unlink(missing_ok=True)
    built = cases(sample)
    ledger = rdir / "ledger"
    compliance: list[dict] = []
    for case in built:
        led = case.ledger
        dcl.write_json(ledger / "version" / f"{led['vid']}-{led['pid']}-{led['softwareVersion']}.json",
                       {"modelVersion": led})
        compliance += compliance_records(case)
    dcl.write_json(ledger / "compliance" / "page-0000.json", {"complianceInfo": compliance})
    started = utcnow()
    dcl.write_json(rdir / "meta.json", {"started_at": started, "sample": True,
                                        "crawl": {"complete": True, "versions_with_ota_url": len(built)}})
    aliases = AliasMap(cache / "anon.json")
    for case in built:  # alias order follows the case list, as a crawl follows the ledger
        aliases.product(case.ledger["vid"], case.ledger["pid"])
    aliases.save()

    pol = config.policy()
    vh = pol["vendor_hosts"]
    transport = MemoryTransport()
    for case in built:
        transport.routes[case.ledger["otaUrl"]] = (case.status, case.image if case.status == 200 else b"")
    getter = PoliteGetter(transport, RateLimiter(lambda: 0.0, lambda s: None), user_agent=pol["user_agent"],
                          rate=float(vh["max_requests_per_second_per_host"]), timeout=1)
    fetcher = Fetcher(getter, cache, max_bytes=int(vh["max_image_bytes"]), max_redirects=int(vh["max_redirects"]),
                      min_free_bytes=0, cache_max_bytes=1 << 40, disk_free=lambda p: 1 << 40)
    outcome = fetcher.run(rdir, [c.ledger["otaUrl"] for c in built])
    return {"run": run, "entries": len(built), "fetch": outcome["outcomes"],
            "cases": [{"case": c.case_id, "operator": c.operator, "payload_kind": c.payload_kind,
                       "vid": c.ledger["vid"], "pid": c.ledger["pid"], "softwareVersion": c.ledger["softwareVersion"],
                       "expected": sorted(c.expected)} for c in built]}


def score(index: dict, trace: list[dict]) -> list[dict]:
    """Per case: the checks the run flagged (CONFIRMED or NEEDS-REVIEW, D1-D9) against what its operator must trigger.

    ``trace`` is the private ``findings-trace.json`` of the run; the returned rows name cases by case id and alias only.
    """
    positive = set(bench_config()["positive_labels"])
    scored = set(bench_config()["scored_checks"])
    by_key = {(t["vid"], t["pid"], t["softwareVersion"]): t for t in trace}
    rows = []
    for c in index["cases"]:
        t = by_key[(c["vid"], c["pid"], c["softwareVersion"])]
        flagged = sorted((cid for cid, res in t["results"].items() if cid in scored and res["label"] in positive),
                         key=lambda cid: int(cid[1:]))
        rows.append({"case": c["case"], "operator": c["operator"], "alias": t["alias"], "expected": c["expected"],
                     "flagged": flagged, "d10": (t["payload"] or {}).get("class"), "ok": flagged == c["expected"]})
    return rows
