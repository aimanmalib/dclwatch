"""Parser for the Matter OTA image header (read-only; image content is never executed).

Layout (Matter Core Specification, "OTA Software Update File Format"; reference implementation
``src/app/ota_image_tool.py`` in project-chip/connectedhomeip):

    uint32 LE  file identifier 0x1BEEF11E
    uint64 LE  total size (fixed header + TLV header + payload)
    uint32 LE  TLV header size
    TLV        anonymous structure with context tags 0..9 (see FIELDS)
    payload

A file that does not start with the identifier is reported with reason ``bad_magic``; the caller decides whether that
is a defect or an unknown container format (UNVERIFIABLE with a reason, never a guess).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import BinaryIO

from dclwatch import config

_POLICY = config.policy()["ota_header"]
MAGIC = int(str(_POLICY["file_identifier"]), 16)
FIXED = struct.Struct("<IQI")
MAX_HEADER_TLV = int(_POLICY["max_header_tlv_bytes"])  # far above any real header; guards against absurd sizes

# context tag -> field name, and the tags the specification makes mandatory
FIELDS = {0: "vendor_id", 1: "product_id", 2: "software_version", 3: "software_version_string", 4: "payload_size",
          5: "min_applicable_version", 6: "max_applicable_version", 7: "release_notes_url", 8: "digest_type",
          9: "digest"}
REQUIRED = (0, 1, 2, 3, 4, 8, 9)

# IANA "Named Information Hash Algorithm Registry" ids used by Matter (also DCL otaChecksumType)
DIGESTS = {1: ("sha256", 32), 2: ("sha256", 16), 3: ("sha256", 15), 4: ("sha256", 12), 5: ("sha256", 8),
           6: ("sha256", 4), 7: ("sha384", 48), 8: ("sha512", 64), 9: ("sha3_224", 28), 10: ("sha3_256", 32),
           11: ("sha3_384", 48), 12: ("sha3_512", 64)}


class HeaderError(ValueError):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason, self.detail = reason, detail


@dataclass
class OtaHeader:
    total_size: int
    header_size: int  # TLV part only
    fields: dict[str, object] = field(default_factory=dict)
    unknown_tags: list[int] = field(default_factory=list)

    @property
    def payload_offset(self) -> int:
        return FIXED.size + self.header_size

    def as_dict(self) -> dict:
        out = dict(self.fields)
        if isinstance(out.get("digest"), bytes):
            out["digest"] = out["digest"].hex()
        return {"total_size": self.total_size, "header_size": self.header_size, "payload_offset": self.payload_offset,
                **out, "unknown_tags": list(self.unknown_tags)}


# --- Matter TLV (only what the header needs: scalars, strings, and skipping nested containers) ---

_INT = {0: ("<b", 1), 1: ("<h", 2), 2: ("<i", 4), 3: ("<q", 8), 4: ("<B", 1), 5: ("<H", 2), 6: ("<I", 4), 7: ("<Q", 8)}
_LEN = {0: ("<B", 1), 1: ("<H", 2), 2: ("<I", 4), 3: ("<Q", 8)}
_TAG_LEN = {0: 0, 1: 1, 2: 2, 3: 4, 4: 2, 5: 4, 6: 6, 7: 8}
END = 0x18


def _take(buf: bytes, pos: int, n: int) -> tuple[bytes, int]:
    if pos + n > len(buf):
        raise HeaderError("tlv_truncated", f"need {n} bytes at offset {pos}")
    return buf[pos:pos + n], pos + n


def _element(buf: bytes, pos: int) -> tuple[int | None, int, object, int]:
    """Decode one element at ``pos``: (context tag or None, element type, value, next position)."""
    ctrl, pos = _take(buf, pos, 1)
    tag_ctrl, etype = ctrl[0] >> 5, ctrl[0] & 0x1F
    raw_tag, pos = _take(buf, pos, _TAG_LEN[tag_ctrl])
    tag = raw_tag[0] if tag_ctrl == 1 else None
    if etype in _INT:
        fmt, n = _INT[etype]
        raw, pos = _take(buf, pos, n)
        return tag, etype, struct.unpack(fmt, raw)[0], pos
    if etype in (0x08, 0x09):
        return tag, etype, etype == 0x09, pos
    if etype in (0x0A, 0x0B):
        fmt, n = ("<f", 4) if etype == 0x0A else ("<d", 8)
        raw, pos = _take(buf, pos, n)
        return tag, etype, struct.unpack(fmt, raw)[0], pos
    if 0x0C <= etype <= 0x13:
        fmt, n = _LEN[(etype - 0x0C) % 4]
        raw, pos = _take(buf, pos, n)
        data, pos = _take(buf, pos, struct.unpack(fmt, raw)[0])
        if etype <= 0x0F:
            try:
                return tag, etype, data.decode("utf-8"), pos
            except UnicodeDecodeError as exc:
                raise HeaderError("tlv_bad_utf8", f"tag {tag}") from exc
        return tag, etype, bytes(data), pos
    if etype == 0x14:
        return tag, etype, None, pos
    if etype in (0x15, 0x16, 0x17):
        depth = 1
        while depth:
            _, inner, _, pos = _element(buf, pos)
            depth += 1 if inner in (0x15, 0x16, 0x17) else -1 if inner == END else 0
        return tag, etype, None, pos
    if etype == END:
        return tag, etype, None, pos
    raise HeaderError("tlv_bad_type", f"element type 0x{etype:02x} at offset {pos - 1}")


def parse_tlv_header(buf: bytes) -> tuple[dict[str, object], list[int]]:
    ctrl, pos = _take(buf, 0, 1)
    if ctrl[0] != 0x15:  # anonymous structure
        raise HeaderError("tlv_not_structure", f"control byte 0x{ctrl[0]:02x}")
    fields: dict[str, object] = {}
    unknown: list[int] = []
    while True:
        tag, etype, value, pos = _element(buf, pos)
        if etype == END:
            break
        if tag in FIELDS:
            fields[FIELDS[tag]] = value
        elif tag is not None:
            unknown.append(tag)
    missing = [FIELDS[t] for t in REQUIRED if FIELDS[t] not in fields]
    if missing:
        raise HeaderError("missing_field", ",".join(missing))
    return fields, unknown


def parse(prefix: bytes) -> OtaHeader:
    """Parse the header from the first bytes of an image. Raises :class:`HeaderError` with a reason code."""
    if len(prefix) < FIXED.size:
        raise HeaderError("too_short", f"{len(prefix)} bytes")
    magic, total, hsize = FIXED.unpack_from(prefix)
    if magic != MAGIC:
        raise HeaderError("bad_magic", f"0x{magic:08x}")
    if hsize == 0 or hsize > MAX_HEADER_TLV:
        raise HeaderError("header_size_out_of_range", str(hsize))
    if len(prefix) < FIXED.size + hsize:
        raise HeaderError("tlv_truncated", f"header declares {hsize} bytes, {len(prefix) - FIXED.size} available")
    fields, unknown = parse_tlv_header(prefix[FIXED.size:FIXED.size + hsize])
    header = OtaHeader(total, hsize, fields, unknown)
    dtype = fields.get("digest_type")
    if dtype not in DIGESTS:
        raise HeaderError("unknown_digest_type", str(dtype))
    return header


@dataclass
class PayloadCheck:
    payload_size: int
    size_ok: bool
    digest: str  # hex of the (possibly truncated) digest computed over the payload
    digest_ok: bool


def check_payload(fh: BinaryIO, header: OtaHeader, chunk: int = 64 * 1024) -> PayloadCheck:
    """Hash the payload that follows the header and compare it with the header's size and digest."""
    algo, length = DIGESTS[int(header.fields["digest_type"])]
    h = hashlib.new(algo)
    fh.seek(header.payload_offset)
    size = 0
    while block := fh.read(chunk):
        size += len(block)
        h.update(block)
    digest = h.digest()[:length]
    expected = header.fields["digest"]
    return PayloadCheck(size, size == header.fields["payload_size"], digest.hex(),
                        isinstance(expected, bytes) and digest == expected)


def inspect_file(fh: BinaryIO, file_size: int) -> dict:
    """Header + payload verdict for a downloaded image, as a JSON-ready dict (``ok`` False carries ``reason``)."""
    fh.seek(0)
    prefix = fh.read(FIXED.size + MAX_HEADER_TLV)
    try:
        header = parse(prefix)
    except HeaderError as exc:
        return {"ok": False, "reason": exc.reason, "detail": exc.detail}
    pay = check_payload(fh, header)
    return {"ok": True, "header": header.as_dict(), "total_size_ok": header.total_size == file_size,
            "payload_size": pay.payload_size,
            "payload_size_ok": pay.size_ok, "payload_digest": pay.digest, "payload_digest_ok": pay.digest_ok}
