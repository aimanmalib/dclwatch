# Synthetic benchmark (`bench/`)

The benchmark answers two questions: does each DCLWatch check fire on the defect it is written for and stay quiet
otherwise, and what does the reference tool alone (without the ledger) see of the same defects. Results are written
to `results/bench.json`; numbers quoted in the paper and README are read from that file by script.

## Cases
- Every case is a pair built from scratch: a DCL `modelVersion` record and the OTA image it describes. Vendor IDs are
  the Matter test IDs 0xFFF1-0xFFF4 only; payloads are synthetic (low-entropy text, random bytes standing in for an
  encrypted payload, or a gzip stream), sizes and header digest algorithms vary by seed.
- A mutation operator then breaks one property: header identity (vendor ID, product ID, version, version string),
  ledger size or checksum (wrong digest, hex instead of base64, missing), file identifier, total size, header
  digest, applicable version range, plain `http:` URL, a URL answering 404, `softwareVersionValid` false while the
  file is still served, and a missing or revoked compliance record. Controls break nothing; every second control
  also leaves out the optional range fields.
- Operators, the checks each must trigger, seeds, payload kinds and the number of controls are all in
  `data/bench.json`. Cases are deterministic: the same seed gives the same bytes.

## How a case is judged
- The image is served by an in-memory HTTP transport (no socket is opened), downloaded by the same `Fetcher` used
  for the live ledger, and labelled by `dclwatch.checks.evaluate`. A check counts as fired when its label is
  CONFIRMED or NEEDS-REVIEW. Precision and recall are computed per check (D1-D9) and per operator; the control
  false-positive rate is the share of controls on which any check fired. D10 is scored separately as payload-class
  accuracy; cases without a downloaded image or a valid header are counted as `not_classified`.

## Writer and baseline
- Images are written by `ota_image_tool.py create` from project-chip/connectedhomeip (Apache-2.0) at the commit and
  SHA-256 values pinned in `data/bench.json`, when those files are present in the cache directory (see
  `docs/NOTES.md`). Without them an equivalent built-in writer is used and `results/bench.json` says so
  (`writer.kind`); a test checks that both writers produce the same header.
- The baseline is the same tool used on its own: `show` must succeed, the printed identifier must be `1beef11e`, the
  printed total size must equal the file length, and the payload written by `extract` must have the printed size and
  digest. The tool has no verify command and never sees the ledger, so ledger-relative defects are invisible to it by
  construction; `not_seen_by_baseline` lists those operators. Without the pinned tool the baseline is not run and
  `baseline` is `null`.

## Limits
- The operators are written from the same specification as the checks, so a perfect score shows that each rule is
  wired to the defect it names and does not fire on clean images; it does not estimate how often such defects occur.
  Prevalence comes from the live-ledger runs (`results/run*_findings.json`).

## Reproduce
```
uv sync
uv run python -m bench.run --out results/bench.json            # pinned tool if present, else built-in writer
uv run python -m bench.run --writer builtin --no-baseline       # no external files needed
```
