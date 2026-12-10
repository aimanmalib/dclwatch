# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-10

First release, submitted to the SafeIoT Hackathon 2026 (Track 1).

### Added

- `dclwatch diff OLD NEW`: changes between two runs (new and removed versions, withdrawn or dead URLs, validity
  and compliance changes, a different file behind the same URL, findings that appeared or cleared), matched on the
  ledger key and written as counts plus aliases to `results/run<new>_diff.json`.
- Red-team script `docs/redteam.py` (numbers, freshness, anonymity, links, wording, limits) with its report in
  `results/redteam.json` and reasoned exceptions in `data/redteam.json`.
- Ledger client for the public DCL REST interface: models, software versions and compliance records, cached per run,
  resumable, rate-limited.
- Polite fetcher: `robots.txt` per host, GET only, per-host rate limit, size cap, SHA-256 and fetch record per URL.
- Matter OTA header parser (magic, TLV fields, payload digest) with reasoned `UNVERIFIABLE` results for unknown formats.
- Payload scans D11 to D13 on plaintext payloads: public Matter test attestation credentials (catalogue generated from a
  pinned SDK commit, fingerprints only), default test passcode near the default discriminator, library versions with
  listed CVEs.
- Checks D1 to D10 with `CONFIRMED`, `NEEDS-REVIEW`, `UNVERIFIABLE` and `NONE-FOUND` labels and reason codes.
- Anonymised findings (JSON) and reports in English and Malay; the payload-scan summary counts distinct images per
  label as well as OTA entries, since several entries can serve the same file.
- Synthetic OTA benchmark with mutation operators, clean controls and the reference OTA image tool as baseline.
- SafeIoT Track 1 pipeline folders and the `run.sh quick|full|clean-clone` harness.
- Paper, slides on the official template, and the README generator that reads `results/`.
