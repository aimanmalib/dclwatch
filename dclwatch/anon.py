"""Stable vendor/product/host aliases (V001, V001-P01, V001-H1).

The real mapping is written ONLY to the local cache (``<cache>/anon.json``, mode 0600) and is never committed. Every
file under ``results/`` and every report uses the aliases. Aliases are assigned in first-seen order and persisted, so
the same vendor keeps the same alias across runs.

File shape: ``{"vendors": {"V001": {"vid": 4447, "name": "...", "products": {"P01": 32784}, "hosts": ["..."]}}}``
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


class AliasMap:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.is_file() else {}
        self.vendors: dict[str, dict] = data.get("vendors", {})
        self._by_vid = {int(v["vid"]): alias for alias, v in self.vendors.items()}
        self._dirty = False

    def vendor(self, vid: int, name: str | None = None) -> str:
        vid = int(vid)
        alias = self._by_vid.get(vid)
        if alias is None:
            alias = f"V{len(self.vendors) + 1:03d}"
            self.vendors[alias] = {"vid": vid, "name": name or "", "products": {}, "hosts": []}
            self._by_vid[vid] = alias
            self._dirty = True
        elif name and not self.vendors[alias].get("name"):
            self.vendors[alias]["name"] = name
            self._dirty = True
        return alias

    def product(self, vid: int, pid: int) -> str:
        valias = self.vendor(vid)
        products = self.vendors[valias].setdefault("products", {})
        for palias, known in products.items():
            if int(known) == int(pid):
                return f"{valias}-{palias}"
        palias = f"P{len(products) + 1:02d}"
        products[palias] = int(pid)
        self._dirty = True
        return f"{valias}-{palias}"

    def host(self, vid: int, host: str) -> str:
        valias = self.vendor(vid)
        hosts = self.vendors[valias].setdefault("hosts", [])
        host = host.lower()
        if host not in hosts:
            hosts.append(host)
            self._dirty = True
        return f"{valias}-H{hosts.index(host) + 1}"

    def secrets(self) -> set[str]:
        """Strings that must never appear in committed output: vendor names and OTA host names."""
        out: set[str] = set()
        for entry in self.vendors.values():
            if entry.get("name"):
                out.add(entry["name"])
            out.update(entry.get("hosts", []))
        return out

    def save(self) -> None:
        if not self._dirty:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # mkstemp creates the file O_EXCL with mode 0600 (owner only) before any name is written to it.
        fd, tmp = tempfile.mkstemp(prefix=".anon-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"vendors": self.vendors}, fh, indent=1, sort_keys=True)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        self._dirty = False
