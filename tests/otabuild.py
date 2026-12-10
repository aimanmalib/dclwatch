"""Synthetic Matter OTA images for tests (same layout as connectedhomeip's ota_image_tool.py create)."""

import hashlib
import struct

from dclwatch.transport import Response

MAGIC = 0x1BEEF11E


def tlv_uint(tag, value, width=None):
    width = width or (1 if value < 0x100 else 2 if value < 0x10000 else 4 if value < 0x100000000 else 8)
    etype = {1: 0x04, 2: 0x05, 4: 0x06, 8: 0x07}[width]
    fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[width]
    return bytes([0x20 | etype, tag]) + struct.pack(fmt, value)


def tlv_str(tag, text):
    raw = text.encode("utf-8")
    return bytes([0x20 | 0x0C, tag, len(raw)]) + raw


def tlv_bytes(tag, data):
    return bytes([0x20 | 0x10, tag, len(data)]) + data


def header_tlv(vid=0xFFF1, pid=0x8001, version=2, version_str="2.0", payload=b"", digest_type=1, digest=None,
               min_version=None, max_version=None, notes=None, drop=(), extra=b""):
    parts = {
        0: tlv_uint(0, vid), 1: tlv_uint(1, pid), 2: tlv_uint(2, version, 4), 3: tlv_str(3, version_str),
        4: tlv_uint(4, len(payload), 8),
        8: tlv_uint(8, digest_type),
        9: tlv_bytes(9, hashlib.sha256(payload).digest() if digest is None else digest),
    }
    if min_version is not None:
        parts[5] = tlv_uint(5, min_version, 4)
    if max_version is not None:
        parts[6] = tlv_uint(6, max_version, 4)
    if notes is not None:
        parts[7] = tlv_str(7, notes)
    body = b"".join(v for k, v in sorted(parts.items()) if k not in drop)
    return b"\x15" + body + extra + b"\x18"


def image(payload=b"firmware-bytes" * 8, magic=MAGIC, total_delta=0, **kw):
    tlv = header_tlv(payload=payload, **kw)
    total = 16 + len(tlv) + len(payload) + total_delta
    return struct.pack("<IQI", magic, total, len(tlv)) + tlv + payload


class FakeTransport:
    """Serves canned responses by URL; any URL not listed is a test failure (no network is ever used)."""

    def __init__(self, routes=None, default=None):
        self.routes = dict(routes or {})
        self.default = default
        self.calls = []

    def get(self, url, *, max_bytes, timeout):
        self.calls.append(url)
        if url not in self.routes:
            if self.default is not None:
                return self.default(url)
            raise AssertionError(f"unexpected request: {url}")
        item = self.routes[url]
        if isinstance(item, list):  # successive answers
            item = item.pop(0) if len(item) > 1 else item[0]
        resp = item(url) if callable(item) else item
        if len(resp.body) > max_bytes:
            return Response(url, resp.status, resp.headers, b"", "too_large", f">{max_bytes}", True)
        return Response(url, resp.status, dict(resp.headers), resp.body, resp.error, resp.detail)


def ok(body=b"", status=200, **headers):
    return Response("", status, {k.replace("_", "-"): v for k, v in headers.items()}, body)


class FakeClock:
    def __init__(self):
        self.now = 100.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds
