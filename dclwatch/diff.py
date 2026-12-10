"""Compare two cached runs (``dclwatch diff OLD NEW``) and write the anonymised change file
(``results/run<new>_diff.json``).

Inputs are the private caches of both runs: the ledger (every software-version record and compliance record), the
fetch records, and the findings trace that ``dclwatch check`` writes. Entries are matched on (vid, pid,
softwareVersion), never on the run-local alias, because a version published between the runs can shift the ordinal
``/s<n>`` of its siblings. The public file holds counts per change kind plus a few example aliases (the new run's alias
for anything present in the new run, the old run's alias for anything that disappeared); nothing else about a vendor.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from dclwatch import __version__, checks, config, dcl
from dclwatch.anon import AliasMap
from dclwatch.findings import LABELS, _alias_order, version_ordinals, vocabulary
from dclwatch.fetch import url_key
from dclwatch.summary import leaks

Key = tuple[int, int, int]


def _key(record: dict) -> Key:
    return int(record["vid"]), int(record["pid"]), int(record["softwareVersion"])


class RunView:
    """Everything ``diff`` needs from one cached run, keyed by (vid, pid, softwareVersion)."""

    def __init__(self, run_dir: Path) -> None:
        self.dir = Path(run_dir)
        meta_path = self.dir / "meta.json"
        self.meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
        ledger = self.dir / "ledger"
        self.versions: dict[Key, dict] = {_key(v): v for v in dcl.iter_versions(ledger)}
        self.ordinals = version_ordinals(ledger)
        self.compliance = {k: sorted({int(c.get("softwareVersionCertificationStatus", -1)) for c in recs})
                           for k, recs in checks.compliance_index(ledger).items()}
        trace_path = self.dir / "findings-trace.json"
        if not trace_path.is_file():
            raise FileNotFoundError(trace_path)
        self.results: dict[Key, dict[str, str]] = {
            _key(t): {cid: r["label"] for cid, r in t["results"].items()}
            for t in json.loads(trace_path.read_text(encoding="utf-8"))}

    def url(self, key: Key) -> str:
        return (self.versions.get(key, {}).get("otaUrl") or "").strip()

    def fetch(self, key: Key) -> dict | None:
        url = self.url(key)
        path = self.dir / "fetch" / f"{url_key(url)}.json" if url else None
        return json.loads(path.read_text(encoding="utf-8")) if path and path.is_file() else None


class Changes:
    """Counts and example aliases per change kind."""

    def __init__(self, per_kind: int) -> None:
        self.count: Counter = Counter()
        self.examples: dict[str, set[str]] = defaultdict(set)
        self.per_kind = per_kind

    def add(self, kind: str, alias: str) -> None:
        self.count[kind] += 1
        self.examples[kind].add(alias)

    def as_dict(self, kinds: list[str]) -> dict:
        return {k: {"count": self.count.get(k, 0),
                    "examples": sorted(self.examples.get(k, ()), key=_alias_order)[:self.per_kind]} for k in kinds}


def _seconds(a: str | None, b: str | None) -> int | None:
    if not a or not b:
        return None
    parse = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))  # noqa: E731
    return int((parse(b) - parse(a)).total_seconds())


def _reachable(rec: dict | None) -> bool | None:
    return None if rec is None else rec.get("outcome") == "ok"


def compare(old: RunView, new: RunView, aliases: AliasMap, old_run: int, new_run: int) -> dict:
    pol = config.policy()["diff"]
    fields = list(pol["ledger_fields"])
    ch = Changes(int(pol["examples_per_kind"]))

    def alias(view: RunView, key: Key) -> str:
        return f"{aliases.product(key[0], key[1])}/s{view.ordinals[key]}"

    old_products = {k[:2] for k in old.versions}
    for key in sorted(new.versions.keys() - old.versions.keys()):
        a = alias(new, key)
        ch.add("version_added", a)
        if key[:2] not in old_products:
            ch.add("product_added", a)
        if new.url(key):
            ch.add("ota_entry_added", a)
    new_products = {k[:2] for k in new.versions}
    for key in sorted(old.versions.keys() - new.versions.keys()):
        a = alias(old, key)
        ch.add("version_removed", a)
        if key[:2] not in new_products:
            ch.add("product_removed", a)
        if old.url(key):
            ch.add("ota_entry_removed", a)

    field_changes: Counter = Counter()
    transitions: dict[str, Counter] = defaultdict(Counter)
    for key in sorted(old.versions.keys() & new.versions.keys()):
        a = alias(new, key)
        ov, nv = old.versions[key], new.versions[key]
        for f in fields:
            if ov.get(f) != nv.get(f):
                field_changes[f] += 1
                ch.add(f"field:{f}", a)
        if bool(ov.get("softwareVersionValid")) and not bool(nv.get("softwareVersionValid")):
            ch.add("valid_flag_cleared", a)
        if not bool(ov.get("softwareVersionValid")) and bool(nv.get("softwareVersionValid")):
            ch.add("valid_flag_set", a)
        if old.compliance.get(key) != new.compliance.get(key):
            ch.add("compliance_status_changed", a)
        if old.url(key) and not new.url(key):
            ch.add("ota_url_withdrawn", a)
        elif not old.url(key) and new.url(key):
            ch.add("ota_entry_added", a)
        if not (old.url(key) and new.url(key)):
            continue
        orec, nrec = old.fetch(key), new.fetch(key)
        was, now = _reachable(orec), _reachable(nrec)
        if was and now is False:
            ch.add("url_became_unreachable", a)
        elif was is False and now:
            ch.add("url_became_reachable", a)
        if was and now and orec.get("sha256") != nrec.get("sha256"):
            ch.add("served_image_changed", a)
        olab, nlab = old.results.get(key, {}), new.results.get(key, {})
        for cid in sorted(set(olab) | set(nlab), key=lambda c: int(c[1:])):
            before, after = olab.get(cid, "absent"), nlab.get(cid, "absent")
            if before == after:
                continue
            transitions[cid][f"{before}->{after}"] += 1
            if after != "NONE-FOUND" and before in ("NONE-FOUND", "absent"):
                ch.add(f"finding_new:{cid}", a)
            elif before not in ("NONE-FOUND", "absent") and after == "NONE-FOUND":
                ch.add(f"finding_gone:{cid}", a)

    kinds = list(pol["kinds"])
    extra = sorted(k for k in ch.count if k not in kinds and ":" in k)
    changes = ch.as_dict(kinds + extra)
    return {
        "old_run": old_run, "new_run": new_run, "tool_version": __version__,
        "match_key": "(vid, pid, softwareVersion); aliases are the new run's, or the old run's for removals",
        "started_at": {"old": old.meta.get("started_at"), "new": new.meta.get("started_at")},
        "interval_seconds": _seconds(old.meta.get("started_at"), new.meta.get("started_at")),
        "versions": {"old": len(old.versions), "new": len(new.versions)},
        "ota_entries": {"old": sum(1 for k in old.versions if old.url(k)),
                        "new": sum(1 for k in new.versions if new.url(k))},
        "ledger_fields_compared": fields,
        "changes": changes,
        "changes_total": sum(v["count"] for v in changes.values()),
        "label_transitions": {cid: dict(sorted(t.items())) for cid, t in sorted(transitions.items(),
                                                                               key=lambda i: int(i[0][1:]))},
        "labels": list(LABELS),
    }


def write(cache: Path, old_run: int, new_run: int, output: Path) -> Path:
    cache = Path(cache)
    aliases = AliasMap(cache / "anon.json")
    old, new = RunView(cache / "runs" / str(old_run)), RunView(cache / "runs" / str(new_run))
    public = compare(old, new, aliases, old_run, new_run)
    fixed = (*vocabulary(), *public["changes"], *public["ledger_fields_compared"], public["match_key"])
    bad = leaks(public, aliases.secrets(), vocabulary=fixed, keys=True)
    if bad:
        raise ValueError(f"{len(bad)} private string(s) would be written; diff refused")
    aliases.save()
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(public, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return output
