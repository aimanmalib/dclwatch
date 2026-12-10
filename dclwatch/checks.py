"""Checks D1-D13: each OTA entry of a run (ledger record + fetch record + cached image) gets one label per check.

Unit = OTA entry: a software-version record with a non-empty ``otaUrl``. Every check returns ``(label, reason)`` with a
label from ``data/checks.json`` (CONFIRMED / NEEDS-REVIEW / UNVERIFIABLE / NONE-FOUND) and a short reason code; the
rules for each label are in ``docs/CHECKS.md``. Only cached data is read: no network, and image bytes are only hashed
and classified, never executed.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from dclwatch import config, dcl, otaheader, payload, payloadscan
from dclwatch.fetch import url_key

CONFIRMED, REVIEW, UNVERIFIABLE, NONE = "CONFIRMED", "NEEDS-REVIEW", "UNVERIFIABLE", "NONE-FOUND"
Result = tuple[str, str]


@dataclass
class Entry:
    version: dict  # the ledger modelVersion record
    fetch: dict | None  # the fetch record of its otaUrl (None = never fetched)
    compliance: list[dict] = field(default_factory=list)  # compliance-info records for (vid, pid, softwareVersion)
    image: Path | None = None  # cached image file, when kept
    compliance_complete: bool = True
    product_certified: bool = False  # any compliance-info record exists for (vid, pid), whatever the version

    @property
    def outcome(self) -> str:
        return (self.fetch or {}).get("outcome", "not_fetched")

    @property
    def downloaded(self) -> bool:
        return self.outcome == "ok"

    @property
    def header(self) -> dict | None:
        ota = (self.fetch or {}).get("ota") or {}
        return ota.get("header") if ota.get("ok") else None


def _rules() -> dict:
    return config.policy()["checks"]


def _not_downloaded(e: Entry) -> Result:
    return UNVERIFIABLE, f"not_downloaded_{e.outcome}"


def d1_transport(e: Entry) -> Result:
    rec = e.fetch
    if rec is None:
        return UNVERIFIABLE, "not_fetched"
    if rec.get("scheme") == "http":
        return CONFIRMED, "plain_http"
    schemes = [h.get("scheme") for h in rec.get("hops", [])]
    if "http" in schemes[1:]:
        return CONFIRMED, "redirect_to_http"
    outcome = e.outcome
    if outcome == "http_error":
        status = int(rec.get("status") or 0)
        if status in _rules()["gone_statuses"]:  # the server says the file does not exist
            return CONFIRMED, "http_gone"
        # 403, 429, 5xx ... may depend on the client, the region or the moment
        return REVIEW, "http_4xx_refused" if 400 <= status < 500 else "http_5xx"
    if outcome == "tls":
        return CONFIRMED, "tls_error"
    if outcome in ("unsupported_scheme", "too_many_redirects"):
        return CONFIRMED, outcome
    if outcome in ("timeout", "network"):
        return REVIEW, "unreachable"
    if outcome in ("robots_disallowed", "robots_unreachable"):
        return UNVERIFIABLE, outcome
    if outcome in ("ok", "too_large"):
        return NONE, "reachable"
    return UNVERIFIABLE, f"outcome_{outcome}"


def d2_size(e: Entry) -> Result:
    declared = str(e.version.get("otaFileSize") or "").strip()
    if not declared or declared == "0":
        return CONFIRMED, "size_missing"
    if not e.downloaded:
        return _not_downloaded(e)
    if int(declared) == int(e.fetch["size"]):
        return NONE, "size_equal"
    # the served file is the published one (checksum agrees) -> the ledger size field itself is wrong
    return CONFIRMED, "size_field_wrong" if published_artifact(e) else "size_mismatch"


def ledger_digest(e: Entry) -> tuple[bytes | None, str]:
    """(digest of the served file in the ledger's checksum type, reason when it cannot be computed)."""
    ctype = int(e.version.get("otaChecksumType") or 0)
    if not ctype:
        return None, "checksum_type_missing"
    if ctype not in otaheader.DIGESTS:
        return None, "checksum_type_unknown"
    algo, length = otaheader.DIGESTS[ctype]
    if algo == "sha256" and length == 32:
        return bytes.fromhex(e.fetch["sha256"]), ""
    if e.image is None or not e.image.is_file():
        return None, "image_not_kept"
    h = hashlib.new(algo)
    with e.image.open("rb") as fh:
        while block := fh.read(1 << 16):
            h.update(block)
    return h.digest()[:length], ""


def d3_checksum(e: Entry) -> Result:
    declared = (e.version.get("otaChecksum") or "").strip()
    if not declared:
        return CONFIRMED, "checksum_missing"
    if not e.downloaded:
        return _not_downloaded(e)
    computed, why = ledger_digest(e)
    if computed is None:
        # a checksum without its type breaks the record format; an unknown type or a dropped image cannot be compared
        return (CONFIRMED, why) if why == "checksum_type_missing" else (UNVERIFIABLE, why)
    if base64.b64encode(computed).decode() == declared:
        return NONE, "checksum_equal"
    if declared.lower() == computed.hex():  # right digest, written as hex instead of the base64 the ledger defines
        return CONFIRMED, "checksum_hex_not_base64"
    return CONFIRMED, "checksum_mismatch"


def published_artifact(e: Entry) -> bool | None:
    """True = the served file is the one the ledger describes (checksum equal); None = cannot tell."""
    label, reason = d3_checksum(e)
    if reason in ("checksum_equal", "checksum_hex_not_base64"):
        return True
    if reason == "checksum_mismatch":
        return False
    return None


def container(e: Entry) -> str:
    """Rough kind of a file without the Matter identifier, from its first bytes (for the reason code only)."""
    if e.image is None or not e.image.is_file():
        return "unknown"
    with e.image.open("rb") as fh:
        head = fh.read(64)
    sniff = payload.signature(head, config.policy()["payload"]["compressed_magics"])
    if sniff:
        return sniff
    text = head.lstrip().lower()
    return "html" if text.startswith((b"<!doctype html", b"<html")) else "unknown"


def d4_header(e: Entry) -> Result:
    if not e.downloaded:
        return _not_downloaded(e)
    ota = e.fetch.get("ota") or {}
    if not ota.get("ok"):
        reason = ota.get("reason", "unknown")
        if reason != "bad_magic":
            return CONFIRMED, reason
        kind = container(e)
        if published_artifact(e):
            return CONFIRMED, f"not_ota_image_{kind}"
        return UNVERIFIABLE, f"served_other_content_{kind}"
    if not ota.get("total_size_ok", True):
        return CONFIRMED, "total_size_mismatch"
    if not ota.get("payload_size_ok", True):
        return CONFIRMED, "payload_size_mismatch"
    return NONE, "header_valid"


def _no_header(e: Entry) -> Result:
    return _not_downloaded(e) if not e.downloaded else (UNVERIFIABLE, "no_valid_header")


def d5_identity(e: Entry) -> Result:
    h = e.header
    if h is None:
        return _no_header(e)
    v = e.version
    pairs = (("vendor_id", "vid", "vid_mismatch"), ("product_id", "pid", "pid_mismatch"),
             ("software_version", "softwareVersion", "version_mismatch"),
             ("software_version_string", "softwareVersionString", "version_string_mismatch"))
    for hkey, lkey, reason in pairs:
        if h.get(hkey) != v.get(lkey):
            if hkey == "vendor_id" and h.get(hkey) in _rules()["test_vendor_ids"]:
                return CONFIRMED, "vid_is_test_vendor"
            return CONFIRMED, reason
    return NONE, "identity_equal"


def d6_digest(e: Entry) -> Result:
    if e.header is None:
        return _no_header(e)
    return (NONE, "digest_equal") if e.fetch["ota"].get("payload_digest_ok") else (CONFIRMED, "digest_mismatch")


def d7_range(e: Entry) -> Result:
    h = e.header
    if h is None:
        return _no_header(e)
    for hkey, lkey, reason in (("min_applicable_version", "minApplicableSoftwareVersion", "min_mismatch"),
                               ("max_applicable_version", "maxApplicableSoftwareVersion", "max_mismatch")):
        if hkey in h and int(h[hkey]) != int(e.version.get(lkey) or 0):
            return CONFIRMED, reason
    if "min_applicable_version" not in h and "max_applicable_version" not in h:
        return NONE, "header_range_absent"
    return NONE, "range_equal"


def _served(e: Entry) -> bool | None:
    """True = the URL answered with the file (even if too large to keep), False = not served, None = cannot tell."""
    if e.outcome in ("ok", "too_large"):
        return True
    if e.outcome in ("http_error", "tls", "unsupported_scheme", "too_many_redirects"):
        return False
    return None


def d8_invalid_served(e: Entry) -> Result:
    if e.version.get("softwareVersionValid") is not False:
        return NONE, "version_valid"
    served = _served(e)
    if served is None:
        return UNVERIFIABLE, f"not_fetched_{e.outcome}"
    if not served:
        return NONE, "invalid_not_served"
    same = published_artifact(e) if e.downloaded else None
    if same:
        return CONFIRMED, "invalid_served_same_artifact"
    return REVIEW, "invalid_served_artifact_not_compared" if same is None else "invalid_served_other_artifact"


def d9_compliance(e: Entry) -> Result:
    if not e.compliance_complete:
        return UNVERIFIABLE, "compliance_snapshot_incomplete"
    revoked = set(_rules()["compliance_revoked_statuses"])
    statuses = {int(c.get("softwareVersionCertificationStatus", -1)) for c in e.compliance}
    served = _served(e)
    if served is None:
        return UNVERIFIABLE, f"not_fetched_{e.outcome}"
    if not served:
        return NONE, "not_served"
    if not statuses:
        return CONFIRMED, "served_version_not_certified" if e.product_certified else "served_product_not_certified"
    if statuses <= revoked:
        return CONFIRMED, "served_revoked"
    return NONE, "compliance_record_present"


def d10_payload(e: Entry) -> tuple[Result, dict | None]:
    h = e.header
    if h is None:
        return _no_header(e), None
    if e.image is None or not e.image.is_file():
        return (UNVERIFIABLE, "image_not_kept"), None
    info = payload.classify_file(e.image, int(h["payload_offset"]))
    if info["class"] == "plaintext":
        return (NONE, "plaintext"), info
    return (UNVERIFIABLE, info["class"] if info["class"] == "encrypted" else f"compressed_{info['format']}"), info


CHECKS = {"D1": d1_transport, "D2": d2_size, "D3": d3_checksum, "D4": d4_header, "D5": d5_identity,
          "D6": d6_digest, "D7": d7_range, "D8": d8_invalid_served, "D9": d9_compliance}


def evaluate(e: Entry) -> dict:
    """Labels of D1-D13 for one entry: ``{"D1": {"label", "reason"}, ..., "payload": {...} | None}``.

    D11-D13 run only on a plaintext payload (D10); their public details go to ``payload["scan"]``."""
    out = {cid: dict(zip(("label", "reason"), fn(e))) for cid, fn in CHECKS.items()}
    (label, reason), info = d10_payload(e)
    out["D10"] = {"label": label, "reason": reason}
    if label == NONE and reason == "plaintext":
        with e.image.open("rb") as fh:
            fh.seek(int(e.header["payload_offset"]))
            scans = payloadscan.scan(fh.read())
        info = {**info, "scan": {cid: r.pop("detail") for cid, r in scans.items()}}
        out.update(scans)
    else:  # D11-D13 cannot read an encrypted, compressed or missing payload; the reason says which
        out.update({cid: {"label": UNVERIFIABLE, "reason": reason} for cid in payloadscan.SCANS})
    out["payload"] = info
    return out


# --- loading a cached run ---

def compliance_index(ledger_dir: Path) -> dict[tuple[int, int, int], list[dict]]:
    index: dict[tuple[int, int, int], list[dict]] = {}
    for page in sorted((Path(ledger_dir) / "compliance").glob("page-*.json")):
        for rec in json.loads(page.read_text(encoding="utf-8")).get("complianceInfo", []):
            if rec.get("certificationType", "matter") != _rules()["compliance_certification_type"]:
                continue
            key = (int(rec["vid"]), int(rec["pid"]), int(rec["softwareVersion"]))
            index.setdefault(key, []).append(rec)
    return index


def load_entries(run_dir: Path, cache: Path) -> list[Entry]:
    run_dir, cache = Path(run_dir), Path(cache)
    meta_path = run_dir / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
    complete = bool(meta.get("crawl", {}).get("complete"))
    index = compliance_index(run_dir / "ledger")
    products = {k[:2] for k in index}
    entries = []
    for v in dcl.iter_versions(run_dir / "ledger"):
        url = (v.get("otaUrl") or "").strip()
        if not url:
            continue
        path = run_dir / "fetch" / f"{url_key(url)}.json"
        rec = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
        image = cache / "ota" / rec["sha256"] if rec and rec.get("sha256") else None
        key = (int(v["vid"]), int(v["pid"]), int(v["softwareVersion"]))
        entries.append(Entry(v, rec, index.get(key, []), image if image and image.is_file() else None, complete,
                             key[:2] in products))
    return entries
