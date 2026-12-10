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

## Data locations
- Ledger snapshots, downloaded images and the vendor alias map are kept in a local cache directory outside the
  repository (default `~/.cache/dclwatch/`, configured in `data/policy.json`).
