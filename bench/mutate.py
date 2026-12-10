"""Benchmark cases: a consistent (ledger record, OTA image) pair, then one mutation operator that breaks one property.

Operators and the checks each one must trigger are listed in ``data/bench.json``. A control case applies no
operator, so every check must stay quiet on it. Cases are deterministic: the same seed gives the same bytes.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import random
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace

from dclwatch import otaheader
from bench.mkota import FIXED, Spec, Writer, bench_config


@dataclass
class Case:
    case_id: str
    operator: str  # "control" or an operator name from data/bench.json
    seed: int
    payload_kind: str
    image: bytes
    ledger: dict  # the DCL modelVersion record
    status: int = 200  # HTTP status the synthetic host answers with
    compliance: list[dict] = field(default_factory=list)
    product_certified: bool = True
    expected: frozenset[str] = frozenset()


def make_payload(kind: str, size: int, rng: random.Random) -> bytes:
    if kind == "random":  # indistinguishable from an encrypted payload for the D10 entropy test
        return rng.randbytes(size)
    words = [b"boot", b"config", b"matter", b"ota", b"sensor", b"thread", b"wifi", b"\x00\x00\x00\x00", b"\xff" * 8]
    text = bytearray()
    while len(text) < size:
        text += rng.choice(words) + bytes([rng.randrange(0, 32)])
    text = bytes(text[:size])
    if kind == "gzip":
        return gzip.compress(text, mtime=0)
    return text


def ledger_record(spec: Spec, image: bytes, url: str) -> dict:
    return {"vid": spec.vendor_id, "pid": spec.product_id, "softwareVersion": spec.version,
            "softwareVersionString": spec.version_str, "otaUrl": url, "otaFileSize": str(len(image)),
            "otaChecksum": base64.b64encode(hashlib.sha256(image).digest()).decode(), "otaChecksumType": 1,
            "minApplicableSoftwareVersion": spec.min_version or 0, "maxApplicableSoftwareVersion": spec.max_version or 0,
            "softwareVersionValid": True}


def _header_spec(op: str, spec: Spec, seed: int, cfg: dict) -> Spec:
    """The header the image declares under a header operator (the ledger keeps ``spec``)."""
    if op == "vid":
        others = [v for v in cfg["vendor_ids"] if v != spec.vendor_id]
        return replace(spec, vendor_id=others[seed % len(others)])
    if op == "pid":
        return replace(spec, product_id=spec.product_id + 1)
    if op == "version":
        return replace(spec, version=spec.version + 1)
    if op == "version_string":
        return replace(spec, version_str=spec.version_str + "-rc1")
    if op == "range":  # stays valid for the reference tool: min <= max < version
        return replace(spec, min_version=spec.min_version + 1) if seed % 2 == 0 else \
            replace(spec, max_version=spec.max_version - 1)
    return spec


def _patch(op: str, image: bytes) -> bytes:
    """Byte-level operators applied to a finished image."""
    buf = bytearray(image)
    if op == "magic":
        buf[0:4] = b"\x00\x00\x00\x00"
    elif op == "total_size":
        magic, total, hsize = FIXED.unpack_from(buf)
        FIXED.pack_into(buf, 0, magic, total + 1, hsize)
    elif op == "header_digest":  # flip the last byte of the digest the header declares (tag order differs by writer)
        digest = otaheader.parse(image).fields["digest"]
        _, _, hsize = FIXED.unpack_from(buf)
        at = image.find(digest, FIXED.size, FIXED.size + hsize)
        buf[at + len(digest) - 1] ^= 0x01
    return bytes(buf)


def _ledger_op(op: str, case: Case, seed: int, cfg: dict) -> None:
    led = case.ledger
    if op == "ledger_size":
        led["otaFileSize"] = str(len(case.image) + 1 + seed % 7)
    elif op == "ledger_checksum":
        led["otaChecksum"] = base64.b64encode(hashlib.sha256(case.image + b"other").digest()).decode()
    elif op == "checksum_hex":  # right digest, written as hex instead of base64 (seen on the live ledger)
        led["otaChecksum"] = hashlib.sha256(case.image).hexdigest()
    elif op == "checksum_missing":
        led["otaChecksum"] = ""
    elif op == "plain_http":
        led["otaUrl"] = "http://" + led["otaUrl"].split("://", 1)[1]
    elif op == "dead_url":
        case.status = 404
    elif op == "invalid_served":
        led["softwareVersionValid"] = False
    elif op == "compliance":
        if seed % 2 == 0:
            case.compliance, case.product_certified = [], False
        else:
            case.compliance = [{"softwareVersionCertificationStatus": cfg["compliance_revoked_status"]}]


def build_case(operator: str, seed: int, writer: Writer, cfg: dict | None = None) -> Case:
    cfg = cfg or bench_config()
    rng = random.Random(seed)
    kind = cfg["payload_kinds"][seed % len(cfg["payload_kinds"])]
    lo, hi = cfg["payload_bytes"]
    payload = make_payload(kind, rng.randrange(lo, hi + 1), rng)
    version = rng.randrange(5, 100)
    spec = Spec(vendor_id=rng.choice(cfg["vendor_ids"]), product_id=rng.randrange(0x8000, 0x8FFF),
                version=version, version_str=f"{version // 10}.{version % 10}.{rng.randrange(0, 10)}",
                digest=rng.choice(cfg["header_digest_types"]), min_version=1, max_version=version - 1)
    if operator == "control" and seed % 2:  # optional header fields absent: the range is then 0 in the ledger
        spec = replace(spec, min_version=None, max_version=None)
    image = _patch(operator, writer.image(_header_spec(operator, spec, seed, cfg), payload))
    case_id = f"{operator}-{seed}"
    case = Case(case_id, operator, seed, kind, image, ledger_record(spec, image, cfg["url_base"] + case_id),
                compliance=[{"softwareVersionCertificationStatus": cfg["compliance_ok_status"]}])
    if operator != "control":
        _ledger_op(operator, case, seed, cfg)
        case.expected = frozenset(cfg["operators"][operator]["expect"])
    return case


def all_cases(writer: Writer, cfg: dict | None = None) -> list[Case]:
    cfg = cfg or bench_config()
    seed = int(cfg["first_seed"])
    plan = []
    for operator in cfg["operators"]:
        for _ in range(int(cfg["seeds_per_operator"])):
            plan.append((operator, seed))
            seed += 1
    for _ in range(int(cfg["controls"])):
        plan.append(("control", seed))
        seed += 1
    # the tool writer runs one subprocess per case; threads only wait on them, results keep plan order
    with ThreadPoolExecutor(max_workers=int(cfg["workers"])) as pool:
        return list(pool.map(lambda job: build_case(job[0], job[1], writer, cfg), plan))
