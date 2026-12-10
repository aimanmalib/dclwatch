"""Baseline: what connectedhomeip's ``ota_image_tool.py`` reveals about an image on its own, without the ledger.

The tool has ``show`` (print the header) and ``extract`` (write the payload) but no verify command. The baseline
flags an image when ``show`` fails, the printed magic is not 1beef11e, the printed total size is not the file length,
or the payload ``extract`` writes does not have the printed payload size and digest. It never sees the ledger, so a
mismatch between the image and its DCL record is invisible to it by construction; the benchmark measures that gap.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
from pathlib import Path

from bench.mkota import MAGIC, run_tool
from dclwatch import otaheader

_LINE = re.compile(r"^\s*(?:\[(\d+)\]\s*)?([A-Za-z ]+):\s*(.*)$")


def parse_show(text: str) -> dict:
    """``show`` output -> {"magic": int, "total_size": int, "header_size": int, tag: value} (tags as ints)."""
    out: dict = {}
    for line in text.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        tag, name, value = m.group(1), m.group(2).strip().lower().replace(" ", "_"), m.group(3).strip()
        if tag is not None:
            out[int(tag)] = value.split(" ", 1)[0]
        elif name == "magic":
            out["magic"] = int(value, 16)
        elif name in ("total_size", "header_size"):
            out[name] = int(value)
    return out


def signals(tool: str, image: bytes, timeout: float) -> list[str]:
    """Names of the baseline signals raised for ``image`` (empty = the tool sees nothing wrong)."""
    with tempfile.TemporaryDirectory(prefix="dclwatch-baseline-") as tmp:
        path, extracted = Path(tmp) / "image", Path(tmp) / "payload"
        path.write_bytes(image)
        show = run_tool(tool, ["show", str(path)], timeout)
        if show.returncode != 0:
            return ["tool_error"]
        info = parse_show(show.stdout)
        found = []
        if info.get("magic") != MAGIC:
            found.append("magic")
        if info.get("total_size") != len(image):
            found.append("total_size")
        ext = run_tool(tool, ["extract", str(path), str(extracted)], timeout)
        if ext.returncode != 0 or not extracted.is_file():
            return found + ["tool_error"]
        data = extracted.read_bytes()
        if str(len(data)) != info.get(4):
            found.append("payload_size")
        algo = otaheader.DIGESTS.get(int(info.get(8, 0) or 0))
        if algo is None or hashlib.new(algo[0], data).digest()[:algo[1]].hex() != info.get(9):
            found.append("digest")
        return found
