"""D10: classify an OTA payload as plaintext, compressed or encrypted (read-only; the payload is never executed).

Two kinds of evidence, both configured in ``data/policy.json`` (``payload``):

* a known container/compression signature at the start of the payload (``compressed_magics``);
* byte entropy over a deterministic sample of fixed-size blocks: the share of blocks whose entropy reaches
  ``block_entropy_random_min`` bits per byte. Near-random data everywhere and no known signature = ``encrypted``;
  a mix = ``plaintext`` (code, string tables and padding keep many blocks well below random).

The class decides whether the payload scans D11-D13 can see anything: compressed or encrypted = UNVERIFIABLE.
"""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import BinaryIO

from dclwatch import config


def _settings() -> dict:
    return config.policy()["payload"]


def entropy(block: bytes) -> float:
    """Shannon entropy in bits per byte (0 for an empty block)."""
    n = len(block)
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(block).values())


def sample_offsets(size: int, block: int, samples: int) -> list[int]:
    """Up to ``samples`` evenly spaced block offsets covering ``size`` bytes (all blocks when there are fewer)."""
    count = size // block
    if count <= 0:
        return [0] if size else []
    if count <= samples:
        return [i * block for i in range(count)]
    step = count / samples
    return [int(i * step) * block for i in range(samples)]


def signature(head: bytes, magics: dict[str, str]) -> str | None:
    for name, hexmagic in magics.items():
        if head.startswith(bytes.fromhex(hexmagic)):
            return name
    return None


def classify(fh: BinaryIO, offset: int, size: int, settings: dict | None = None) -> dict:
    """Class of the ``size`` bytes at ``offset``: ``{"class", "format"?, "random_block_share", "blocks_sampled"}``."""
    cfg = settings or _settings()
    fh.seek(offset)
    head = fh.read(16)
    fmt = signature(head, cfg["compressed_magics"])
    block, samples = int(cfg["block_bytes"]), int(cfg["sample_blocks"])
    offsets = sample_offsets(size, block, samples)
    random_blocks = 0
    for rel in offsets:
        fh.seek(offset + rel)
        if entropy(fh.read(block)) >= float(cfg["block_entropy_random_min"]):
            random_blocks += 1
    share = round(random_blocks / len(offsets), 4) if offsets else 0.0
    out = {"random_block_share": share, "blocks_sampled": len(offsets)}
    if fmt:
        return {"class": "compressed", "format": fmt, **out}
    if offsets and share >= float(cfg["encrypted_random_share_min"]):
        return {"class": "encrypted", **out}
    return {"class": "plaintext", **out}


def classify_file(path: Path, offset: int, settings: dict | None = None) -> dict:
    path = Path(path)
    size = max(0, path.stat().st_size - offset)
    with path.open("rb") as fh:
        return classify(fh, offset, size, settings)
