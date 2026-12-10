"""Build synthetic Matter OTA images for the benchmark.

Two writers produce the same layout (Matter Core Specification, "OTA Software Update File Format"):

* ``tool`` runs ``ota_image_tool.py create`` from project-chip/connectedhomeip at the commit pinned in
  ``data/bench.json``, after checking the SHA-256 of every pinned file. The tool is not shipped with DCLWatch
  (docs/NOTES.md says how to place it in the cache directory).
* ``builtin`` is an equivalent writer used when the tool is not present (for example in CI); the benchmark result
  records which writer produced the images.

Only synthetic payloads and Matter test vendor IDs are used. Nothing here reads or runs a real image.
"""

from __future__ import annotations

import hashlib
import os
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dclwatch import config
from dclwatch.otaheader import MAGIC

FIXED = struct.Struct("<IQI")
# digest algorithm name (ota_image_tool.py -da) -> (IANA id, hashlib name, length in bytes). The truncated SHA-256
# variants (ids 2-6) are left out: the tool only offers names that hashlib itself provides.
DIGEST_ALGORITHMS = {"sha256": (1, "sha256", 32), "sha384": (7, "sha384", 48), "sha512": (8, "sha512", 64),
                     "sha3_224": (9, "sha3_224", 28), "sha3_256": (10, "sha3_256", 32),
                     "sha3_384": (11, "sha3_384", 48), "sha3_512": (12, "sha3_512", 64)}


@dataclass
class Spec:
    """What the image header declares (the ledger record may say something else: that is the mutation)."""

    vendor_id: int
    product_id: int
    version: int
    version_str: str
    digest: str = "sha256"
    min_version: int | None = None
    max_version: int | None = None


def bench_config() -> dict:
    return config.load("bench")


def digest_of(data: bytes, algorithm: str) -> bytes:
    _, name, length = DIGEST_ALGORITHMS[algorithm]
    return hashlib.new(name, data).digest()[:length]


# --- builtin writer: anonymous TLV structure, context tags 0..9 ---

def tlv_uint(tag: int, value: int, width: int | None = None) -> bytes:
    width = width or (1 if value < 0x100 else 2 if value < 0x10000 else 4 if value < 0x100000000 else 8)
    control = {1: 0x24, 2: 0x25, 4: 0x26, 8: 0x27}[width]  # context tag + unsigned int of that width
    return bytes([control, tag]) + value.to_bytes(width, "little")


def tlv_str(tag: int, text: str) -> bytes:
    raw = text.encode("utf-8")
    return bytes([0x2C, tag, len(raw)]) + raw  # UTF-8 string, 1-byte length


def tlv_bytes(tag: int, data: bytes) -> bytes:
    return bytes([0x30, tag, len(data)]) + data  # octet string, 1-byte length


def builtin_image(spec: Spec, payload: bytes) -> bytes:
    algo_id = DIGEST_ALGORITHMS[spec.digest][0]
    fields = [tlv_uint(0, spec.vendor_id), tlv_uint(1, spec.product_id), tlv_uint(2, spec.version),
              tlv_str(3, spec.version_str), tlv_uint(4, len(payload))]
    if spec.min_version is not None:
        fields.append(tlv_uint(5, spec.min_version))
    if spec.max_version is not None:
        fields.append(tlv_uint(6, spec.max_version))
    fields += [tlv_uint(8, algo_id), tlv_bytes(9, digest_of(payload, spec.digest))]
    tlv = b"\x15" + b"".join(fields) + b"\x18"
    return FIXED.pack(MAGIC, FIXED.size + len(tlv) + len(payload), len(tlv)) + tlv + payload


# --- the pinned reference tool ---

def tool_root(cache: Path | None = None) -> Path:
    """Directory holding the tool's ``src/`` tree (``<cache>/tools/chip``)."""
    rel = Path(bench_config()["tool"]["relative_path"])
    return config.cache_dir(cache) / rel.parents[2]


def tool_status(cache: Path | None = None) -> dict:
    """``{"available": bool, "reason", "commit", "path"}``; available only when every pinned SHA-256 matches."""
    cfg = bench_config()["tool"]
    root = tool_root(cache)
    out = {"available": False, "commit": cfg["commit"], "path": str(root / "src/app/ota_image_tool.py")}
    for rel, want in cfg["sha256"].items():
        path = root / rel
        if not path.is_file():
            return {**out, "reason": f"missing {rel}"}
        if hashlib.sha256(path.read_bytes()).hexdigest() != want:
            return {**out, "reason": f"sha256 differs for {rel}"}
    return {**out, "available": True, "reason": "pinned files verified"}


def run_tool(tool: str, args: list[str], timeout: float) -> subprocess.CompletedProcess:
    """Run the reference tool in isolated mode (-I: no user site, no current directory on the path)."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C.UTF-8"}
    return subprocess.run([sys.executable, "-I", tool, *args], capture_output=True, text=True, timeout=timeout,
                          env=env, check=False)


def tool_image(tool: str, spec: Spec, payload: bytes, timeout: float) -> bytes:
    with tempfile.TemporaryDirectory(prefix="dclwatch-mkota-") as tmp:
        src, dst = Path(tmp) / "payload", Path(tmp) / "image"
        src.write_bytes(payload)
        args = ["create", "-v", str(spec.vendor_id), "-p", str(spec.product_id), "-vn", str(spec.version),
                "-vs", spec.version_str, "-da", spec.digest]
        if spec.min_version is not None:
            args += ["-mi", str(spec.min_version)]
        if spec.max_version is not None:
            args += ["-ma", str(spec.max_version)]
        proc = run_tool(tool, [*args, str(src), str(dst)], timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"ota_image_tool.py create failed: {proc.stderr.strip()[-300:]}")
        return dst.read_bytes()


class Writer:
    """``Writer("auto")`` uses the pinned tool when it verifies, else the builtin writer."""

    def __init__(self, kind: str = "auto", cache: Path | None = None) -> None:
        self.status = tool_status(cache)
        if kind == "tool" and not self.status["available"]:
            raise RuntimeError(f"reference tool unavailable: {self.status['reason']}")
        self.kind = "tool" if kind == "tool" or (kind == "auto" and self.status["available"]) else "builtin"
        self.timeout = float(bench_config()["baseline"]["timeout_seconds"])

    def image(self, spec: Spec, payload: bytes) -> bytes:
        if self.kind == "tool":
            return tool_image(self.status["path"], spec, payload, self.timeout)
        return builtin_image(spec, payload)
