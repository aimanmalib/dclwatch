"""Load the check catalogue and request policy from ``data/*.json``.

Values live in data files, not in code. In a source checkout the files are read from ``<repo>/data``;
in an installed wheel they are packaged as ``dclwatch/data``.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

_PKG = Path(__file__).resolve().parent
_CANDIDATES = (_PKG / "data", _PKG.parent / "data")


def data_dir() -> Path:
    for path in _CANDIDATES:
        if (path / "checks.json").is_file():
            return path
    raise FileNotFoundError("data/checks.json not found next to the dclwatch package")


@lru_cache(maxsize=None)
def load(name: str) -> dict[str, Any]:
    """Parsed ``data/<name>.json`` (keys starting with ``_`` are comments and dropped at top level)."""
    with (data_dir() / f"{name}.json").open(encoding="utf-8") as fh:
        data = json.load(fh)
    return {k: v for k, v in data.items() if not k.startswith("_")}


def checks() -> list[dict[str, Any]]:
    return list(load("checks")["checks"])


def policy() -> dict[str, Any]:
    return load("policy")


def cache_dir(override: str | Path | None = None) -> Path:
    """Working cache (ledger JSON, downloaded images). Never inside the repository."""
    return Path(override or policy()["cache"]["default_dir"]).expanduser()
