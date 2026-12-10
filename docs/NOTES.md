# Technical notes

Working notes that support the paper and the decisions in [DECISIONS.md](DECISIONS.md). Sources are public.

## Track 1 taxonomy
- The taxonomy classes in `data/checks.json` are quoted from the Track 1 requirements document
  (<https://docs.google.com/document/d/1zkFsbM5YDCZ058SIRBHKXqxlLd_yzl20QCciHur_C1M>, read 2026-12-10):
  "insecure firmware update mechanisms", "specification–implementation inconsistencies",
  "hard-coded or default credentials", "known vulnerable software dependencies".

## Slide template
- `slides/template.pptx` is the official SafeIoT slide template, exported as PPTX from
  <https://docs.google.com/presentation/d/1Spw4jJY4EMfca-S9v5YgR1F6E7alMJ3g0vhYLiVTcyE> on 2026-12-10.
  It provides five event layouts (Cover, Section Divider, Dark Content, Light Content, Two Column);
  `tests/test_slides_template.py` checks that they are present.

## DCL REST API
- Public endpoint: <https://on.dcl.csa-iot.org>. Paths used: `/dcl/model/models` (paged by `pagination.key`),
  `/dcl/model/versions/{vid}/{pid}`, `/dcl/model/versions/{vid}/{pid}/{softwareVersion}`,
  `/dcl/compliance/compliance-info` (paged). The endpoint answers `/robots.txt` with HTTP 501 (no robots file).
  Field definitions: <https://github.com/zigbee-alliance/distributed-compliance-ledger>.
- Also used: `/dcl/vendorinfo/vendors` (paged) for vendor names, which only feed the local alias map.
- Measured 2026-12-10: collection pages accept `pagination.limit=1000` (about 650 KB, 5 s per compliance page), so the
  crawler uses 1000 per page; `pagination.count_total=true` returns the total as a string in `pagination.total`.
  `otaFileSize` is a string; `otaChecksumType` uses the IANA Named Information hash ids (1 = SHA-256);
  `otaChecksum` is base64. An unknown `{vid}/{pid}` answers HTTP 404 with a JSON error body.

## robots.txt and request pacing
- Every host, including the DCL, is asked for `/robots.txt` once. RFC 9309 rules: 4xx = no rules; server or network
  error = complete disallow (the image is then recorded as not fetched). `robots_absent_statuses` in
  `data/policy.json` lists statuses treated like 4xx: the DCL REST gateway answers 501 Not Implemented.
- A TLS or network failure while reading robots.txt is recorded as a TLS/network failure of that image URL.
  A robots.txt larger than `robots_max_bytes` counts as unreachable (disallow). Redirects on robots.txt are followed
  up to `robots_max_redirects` hops (RFC 9309 2.3.1.2); more hops = unavailable, i.e. no rules.
- Redirects are followed one hop at a time (each hop rate-limited, robots-checked and recorded), up to
  `max_redirects`.

## Matter OTA image header
- Layout per the Matter Core Specification ("OTA Software Update File Format") and the reference tool
  `src/app/ota_image_tool.py` in project-chip/connectedhomeip (read at commit
  `e7fd3b2d03f55e91d1dd4785bd843231db891dd1`, file SHA-256
  `6529984215e08e378449b06723cd649e90ad02a292c83d7e6ba7df4223ec3bd2`): little-endian `uint32` file identifier
  `0x1BEEF11E`, `uint64` total size, `uint32` header size, then a TLV structure with context tags 0 vendor id,
  1 product id, 2 software version, 3 version string, 4 payload size, 5/6 min/max applicable version (optional),
  7 release notes URL (optional), 8 digest type, 9 digest. DCLWatch has its own small TLV reader
  (`dclwatch/otaheader.py`); the reference tool is not vendored.
- Benchmark writer and baseline (`docs/BENCH.md`): the same commit of project-chip/connectedhomeip provides
  `src/app/ota_image_tool.py` and its TLV module `src/controller/python/matter/tlv/` (`__init__.py`, `tlvlist.py`,
  standard library only). Place them under `<cache>/tools/chip/` keeping the `src/...` layout the tool expects
  (`src/app/` next to `src/controller/python/`); `data/bench.json` pins the SHA-256 of each file and the benchmark
  uses the tool only when all three match.
- Parse failures carry a reason code (`bad_magic`, `too_short`, `tlv_truncated`, `missing_field`,
  `unknown_digest_type`, ...); the checks decide how each reason is labelled.

## Data locations
- Ledger snapshots, downloaded images and the vendor alias map are kept in a local cache directory outside the
  repository (default `~/.cache/dclwatch/`, configured in `data/policy.json`):
  `runs/<n>/ledger/` (raw DCL JSON, resumable), `runs/<n>/fetch/<sha256(url)>.json` (one record per OTA URL),
  `runs/<n>/meta.json` (`started_at` written once), `ota/<sha256>` (image bytes), `anon.json` (alias map, mode 0600).
  An image is hashed and its header parsed in memory first; it is written to the cache only when that keeps the
  whole cache directory within `cache.max_bytes` and free disk stays above `min_free_disk_bytes`. Otherwise only the
  record is kept (`image_kept: false`, `not_kept_reason: cache_limit | low_disk`).
- A record whose outcome is listed in `vendor_hosts.retry_outcomes` (timeout, network) is fetched again by the next
  `fetch` invocation; every other record is final for that run.
