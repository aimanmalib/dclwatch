"""D11-D13: read-only content scans of a plaintext OTA payload (D10 = plaintext). Nothing in the payload is executed.

* D11 - public Matter test attestation certificates, keys and certification declarations (``data/test_credentials.json``)
  found byte-for-byte: CONFIRMED.
* D12 - the SDK's default test setup passcode near the default discriminator, or the manual pairing code that encodes
  both: NEEDS-REVIEW (a constant compiled in is not proof that a device uses it).
* D13 - an embedded library version string inside a range with a published CVE (``payload_scan.version_rules``):
  NEEDS-REVIEW (a backported fix keeps the old version string).

Every function takes the payload bytes and returns ``(label, reason, detail)``; ``detail`` holds only public facts
(catalogue file names, CVE IDs, library versions, distances), never vendor data.
"""

from __future__ import annotations

import re
from functools import lru_cache

from dclwatch import config, testcreds

CONFIRMED, REVIEW, NONE = "CONFIRMED", "NEEDS-REVIEW", "NONE-FOUND"
Scan = tuple[str, str, dict]

def _settings() -> dict:
    return config.policy()["payload_scan"]


# --- D11 ---

@lru_cache(maxsize=1)
def _matcher() -> testcreds.Matcher:
    return testcreds.Matcher(testcreds.load()["files"])


def d11_credentials(data: bytes, matcher: testcreds.Matcher | None = None) -> Scan:
    hits = (matcher or _matcher()).find(data)
    if not hits:
        return NONE, "no_test_credential", {}
    kinds = sorted({h["kind"] for h in hits})
    reason = "test_private_key" if "key" in kinds else f"test_{kinds[0]}"
    return CONFIRMED, reason, {"matches": [{"name": h["name"].rsplit("/", 1)[-1], "kind": h["kind"]} for h in hits]}


# --- D12 ---

def _verhoeff_check(digits: str) -> str:
    """Verhoeff check digit (the Matter manual pairing code uses it)."""
    d = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
         [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
         [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
         [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
    p = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]]
    for i in range(2, 8):
        p.append([p[1][x] for x in p[i - 1]])
    inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = d[c][p[(i + 1) % 8][int(ch)]]
    return str(inv[c])


def manual_code(passcode: int, discriminator: int) -> str:
    """11-digit Matter manual pairing code (no vendor/product ID) for a passcode and a 12-bit discriminator."""
    short = (discriminator >> 8) & 0xF
    body = f"{short >> 2}{((short & 0x3) << 14) | (passcode & 0x3FFF):05d}{passcode >> 14:04d}"
    return body + _verhoeff_check(body)


def d12_encodings(passcode: int, discriminator: int) -> tuple[list[bytes], list[bytes], bytes]:
    pc = [passcode.to_bytes(4, "little"), str(passcode).encode()]
    disc = [discriminator.to_bytes(2, "little"), str(discriminator).encode()]
    return pc, disc, manual_code(passcode, discriminator).encode()


def d12_default_passcode(data: bytes, settings: dict | None = None) -> Scan:
    cfg = settings or _settings()
    pcs, discs, code = d12_encodings(int(cfg["default_passcode"]), int(cfg["default_discriminator"]))
    if re.search(rb"(?<!\d)" + re.escape(code) + rb"(?!\d)", data):
        return REVIEW, "default_manual_code", {}
    reach = int(cfg["max_distance_bytes"]) + max(len(d) for d in discs)  # gap <= max_distance_bytes between the two
    best: int | None = None
    seen_pc = False
    for pc in pcs:
        start = data.find(pc)
        while start != -1:
            seen_pc = True
            lo, hi = max(0, start - reach), start + len(pc) + reach
            window = data[lo:hi]
            for disc in discs:
                j = window.find(disc)
                while j != -1:
                    pos = lo + j
                    gap = start - (pos + len(disc)) if pos < start else pos - (start + len(pc))
                    if 0 <= gap <= int(cfg["max_distance_bytes"]) and (best is None or gap < best):
                        best = gap
                    j = window.find(disc, j + 1)
            start = data.find(pc, start + 1)
    if best is not None:
        return REVIEW, "passcode_near_discriminator", {"distance_bytes": best}
    return (NONE, "passcode_only", {}) if seen_pc else (NONE, "no_default_passcode", {})


# --- D13 ---

def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split("."))


def in_range(version: str, start: str | None, end: str) -> bool:
    v = version_tuple(version)
    return (start is None or v >= version_tuple(start)) and v < version_tuple(end)


def d13_versions(data: bytes, settings: dict | None = None) -> Scan:
    cfg = settings or _settings()
    found: list[dict] = []
    for rule in cfg["version_rules"]:
        for version in sorted({m.decode() for m in re.findall(rule["pattern"].encode(), data)}, key=version_tuple):
            cves = sorted(c["id"] for c in rule["cves"] if any(in_range(version, s, e) for s, e in c["affected"]))
            found.append({"library": rule["library"], "version": version, "cves": cves})
    if any(f["cves"] for f in found):
        return REVIEW, "version_with_cve", {"versions": found}
    if found:
        return NONE, "version_without_listed_cve", {"versions": found}
    return NONE, "no_version_string", {}


SCANS = {"D11": d11_credentials, "D12": d12_default_passcode, "D13": d13_versions}


def scan(data: bytes) -> dict:
    """``{"D11": {"label", "reason", "detail"}, ...}`` for one plaintext payload."""
    return {cid: dict(zip(("label", "reason", "detail"), fn(data))) for cid, fn in SCANS.items()}
