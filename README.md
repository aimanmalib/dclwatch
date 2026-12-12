<p align="center"><img src="docs/images/logo.svg" width="112" height="112" alt="DCLWatch logo"></p>

<h1 align="center">DCLWatch</h1>

<p align="center"><img src="https://img.shields.io/github/actions/workflow/status/aimanmalib/dclwatch/ci.yml?branch=main&label=CI" alt="CI"> <img src="https://img.shields.io/badge/license-MIT-12261f" alt="License: MIT"> <img src="https://img.shields.io/badge/python-3.11%2B-12261f" alt="Python 3.11+"> <img src="https://img.shields.io/badge/dependencies-stdlib%20only-12261f" alt="Dependencies: standard library only"> <img src="https://img.shields.io/badge/SafeIoT-Track%201-e8a23a" alt="SafeIoT Hackathon 2026 Track 1"></p>

<p align="center"><b>Check that every Matter OTA image matches what the ledger says about it.</b> · <i>Semak setiap imej OTA Matter sepadan dengan rekodnya dalam lejar.</i><br>
<!-- links:start -->
<a href="https://youtu.be/93GDjod4Soo">▶︎ Demo video (3 min 52 s)</a> · <a href="safeiot/4_analysis_output/dclwatch/example/report.md">Demo report</a> · <a href="paper/main.pdf">Paper (PDF)</a> · <a href="#run-in-3-commands-for-judges">Run in 3 commands</a> · <a href="#limitations">Limitations</a> · <a href="#bahasa-melayu">Bahasa Melayu</a><br>
<!-- links:end -->
Built in Malaysia by <a href="https://aimanmalib.com">Aiman Malib</a> · Sasa Teguh</p>

<!-- hero:start -->
In one full run over all 5,687 models in the Distributed Compliance Ledger, 224 of 449 OTA entries (50%) from 36 vendors carry at least one confirmed defect. 45 software versions the vendor marked invalid are still served unchanged.
<!-- hero:end -->

<p align="center"><img src="docs/images/harness-run.png" width="640" alt="Terminal: the pipeline harness run.sh quick on a fresh clone flags every sample case as expected and exits 0"> <img src="docs/images/report-d8.png" width="640" alt="The Markdown report written by that run, at check D8: an image marked invalid in the ledger that is still served"></p>

DCLWatch is our entry for the **SafeIoT Hackathon 2026, Track 1: IoT Vulnerability Detection**.
Matter devices get software updates through the Distributed Compliance Ledger (DCL) run by the Connectivity
Standards Alliance. For every certified software version the ledger can list an OTA URL, the file size and a digest.
Controllers that act as OTA providers trust those records. DCLWatch reads the whole public ledger, downloads every
image it lists, parses the Matter OTA header and checks the file, the header and the ledger record against each other.

Every finding carries a reason code and one of three labels: proven by the record or the file itself, needing a
person to review, or impossible to verify (and why). Nothing is guessed, nothing runs on a device, and vendors stay
anonymous in every committed result.

## Key numbers

All figures are generated from [`results/`](results/) by `docs/gen_readme.py`, the same numbers the paper uses.

<!-- numbers:start -->
| Measure | Result |
| --- | --- |
| Ledger read (run of 2026-12-10 00:37 UTC, 105 min) | 5,687 of 5,687 models, 6,307 software versions, 449 OTA entries from 56 vendors |
| OTA images downloaded | 399 of 442 unique URLs (90.3%) on 71 hosts; 13 excluded by `robots.txt`, 14 over 20 MiB, 16 HTTP errors |
| Entries with at least one confirmed defect | 224 (50%) from 36 of 56 vendors |
| Ledger checksum missing, hex instead of base64, or wrong (D3) | 28 |
| Header vendor, product or version differs from the ledger (D5) | 47, of which 13 carry a test vendor ID |
| Marked invalid in the ledger, same image still served (D8) | 45 |
| Served version with no compliance record (D9) | 132 |
| Plaintext OTA entries that ship the SDK's public development attestation private key (D11) | 16 of 87 plaintext entries (15 distinct images), from 5 vendors |
| Default test passcode next to the default discriminator (D12, needs review) | 8 |
| Encrypted payloads (content checks report UNVERIFIABLE) | 302 of 393 |
| Synthetic benchmark | 190 images (160 with a seeded defect, 30 clean controls), 16 defect types: precision and recall 1.0 for all 9 checks, control false-positive rate 0.0 |
| Reference OTA image tool, which does not read the ledger | sees 3 of 16 defect types |
| Pipeline harness `run.sh quick` from a clean clone | 19 of 19 sample cases as expected in 0.8 s, no network |
| Second full run, 24 h later (2026-12-11 00:38 UTC) | 19 versions added and 0 removed; 0 newly marked invalid; 0 URLs stopped serving the file, 2 serve a different file; findings new on 0 and gone on 0 (version, check) pairs |
<!-- numbers:end -->

## Run in 3 commands (for judges)

You need Python 3.11 or newer; [uv](https://docs.astral.sh/uv/) is used when installed. No network, no downloads,
no devices: the quick run builds synthetic OTA images and a sample ledger, serves them in memory and checks them.

```sh
gh repo clone aimanmalib/dclwatch && cd dclwatch     # or clone it from GitHub any other way
bash safeiot/pipeline_harness/dclwatch/run.sh quick
less safeiot/4_analysis_output/dclwatch/latest/report.md
```

The script prints one row per sample case (expected check, flagged check, payload class) and exits 0 only when every
case is flagged as expected. The report is also written in Malay (`report.ms.md`). A committed copy of the same run
is in [`safeiot/4_analysis_output/dclwatch/example/`](safeiot/4_analysis_output/dclwatch/example/).

To see real ledger data, add `--live 20`: it also reads the first 20 models of the public ledger and downloads their
images within the polite limits below.

## Why this matters

The ledger is the root of trust for Matter software updates. An OTA provider looks up a device's vendor and product,
finds a newer software version, downloads the image from the listed URL and verifies it against the listed digest.
If the record is wrong, the provider either refuses a good update or has nothing to check a bad one against. Image
tools check that a file is a well-formed OTA image; they do not ask whether it is the file the ledger describes.
Nothing in the ecosystem watches the two together over time.

DCLWatch does that. It answers questions a certification body, an OTA provider developer or a vendor can act on:
is the listed digest present and correctly encoded, does the served file match it, does the header name the same
vendor, product and version as the record, and is a version the vendor withdrew still being served.

## Usage

| Command | Purpose |
|---|---|
| `dclwatch crawl --run N` | read models, software versions and compliance records from the DCL into the cache |
| `dclwatch fetch --run N` | download every OTA URL in that snapshot (GET only, rate-limited, size-capped) |
| `dclwatch summary --run N` | write the anonymised coverage and timing summary |
| `dclwatch check --run N` | run checks D1 to D13 and write anonymised findings as JSON |
| `dclwatch report FILE` | render findings as Markdown or JSON, in English or Malay (`--lang ms`) |
| `python -m bench.run` | synthetic benchmark: precision and recall per check, and the reference-tool baseline |

Run them with `uv run dclwatch ...` inside the checkout, or install with `pip install .`. Caches (ledger JSON, images,
the alias map) live in `~/.cache/dclwatch/` and never enter the repository. Request rates, the size cap and the
User-Agent are in [`data/policy.json`](data/policy.json); change them there, not in code.

## How it works

```text
DCL REST (public)          vendor hosts
      |                          |
  1 crawl: models -> versions -> compliance     2 fetch: robots.txt, GET, size cap, SHA-256
      \                          /
       3 check: ledger record  x  served file  x  OTA header (magic 0x1BEEF11E, TLV fields)
                               |
       4 findings.json (labels + reasons, aliases V001...)  ->  report.md / report.ms.md
```

The OTA header parser is our own, written from the Matter specification's layout and tested on synthetic images.
Images are read and hashed only; their content is never executed. A file in an unknown format is labelled
`UNVERIFIABLE` with a reason, never guessed.

## Confirmed, needs review, unverifiable

<!-- checks:start -->
| Check | What it compares | Track 1 class | `CONFIRMED` | `NEEDS-REVIEW` | `UNVERIFIABLE` | `NONE-FOUND` |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| D1 | OTA URL reachability and transport | insecure firmware update mechanisms | 4 | 12 | 13 | 420 |
| D2 | Image size differs from ledger otaFileSize | insecure firmware update mechanisms | 26 | 0 | 43 | 380 |
| D3 | Image digest differs from ledger otaChecksum, or checksum missing | insecure firmware update mechanisms | 28 | 0 | 43 | 378 |
| D4 | Malformed OTA header | specification–implementation inconsistencies | 9 | 0 | 48 | 392 |
| D5 | Header identity differs from ledger | specification–implementation inconsistencies | 47 | 0 | 56 | 346 |
| D6 | Header payload digest differs from payload | insecure firmware update mechanisms | 3 | 0 | 56 | 390 |
| D7 | Applicable version range differs from ledger | specification–implementation inconsistencies | 0 | 0 | 56 | 393 |
| D8 | Version marked invalid but still served | insecure firmware update mechanisms | 45 | 2 | 0 | 402 |
| D9 | Served version without compliance record, or revoked | specification–implementation inconsistencies | 132 | 0 | 13 | 304 |
| D10 | Payload class: plaintext, compressed or encrypted | (payload class only) | 0 | 0 | 362 | 87 |
| D11 | CSA test certificate or key in plaintext payload | hard-coded or default credentials | 16 | 0 | 362 | 71 |
| D12 | Default test passcode and discriminator | hard-coded or default credentials | 0 | 8 | 362 | 79 |
| D13 | Old Matter SDK / mbedTLS version with known CVEs | known vulnerable software dependencies | 0 | 0 | 362 | 87 |
<!-- checks:end -->

Entries counted per check over the full run (one OTA entry is one software version with an OTA URL).

- **`CONFIRMED`**: the ledger record or the served file itself shows the problem, for example a digest written in
  hex where the ledger defines base64, or a header that names another product.
- **`NEEDS-REVIEW`**: the evidence is real but its meaning depends on context. A 403 may depend on the client's
  region; whether a provider installs a version marked invalid depends on the provider.
- **`UNVERIFIABLE`**: the evidence could not be obtained, and the reason says why: the host's `robots.txt` forbids
  the fetch, the image is larger than the cap, the payload is encrypted.
- **`NONE-FOUND`**: the check ran and found nothing.

Every rule and reason code is listed in [docs/CHECKS.md](docs/CHECKS.md); the catalogue with its taxonomy class is
[`data/checks.json`](data/checks.json).

## Benchmark and reproducing the paper

`python -m bench.run` builds OTA images with seeded defects (vendor, product, version, version string, size, digest,
range, ledger checksum, magic, scheme, validity flag) plus clean controls, and measures each check and the reference
OTA image tool (`ota_image_tool.py` from the Matter SDK, pinned commit, run without the ledger). Details and the
per-operator table are in [docs/BENCH.md](docs/BENCH.md); results in [`results/bench.json`](results/bench.json).

`bash safeiot/pipeline_harness/dclwatch/run.sh full` reruns everything behind `results/`: the benchmark and a
complete ledger run (hours, polite limits). `bash paper/build.sh` rebuilds the PDF with a pinned Tectonic and
`python3 paper/check.py` checks the page limits.

## Where it fits in the SafeIoT pipeline

[`safeiot/`](safeiot/) has the same shape as the Track 1 pipeline (`systemsecurity-uiuc/safeiot-vuln-pipeline`):
`1_analysis_object` (the ledger and its images), `2_preprocess` (crawl and polite fetch), `3_security_analysis`
(checks D1 to D13), `4_analysis_output` (anonymised findings and reports) and `pipeline_harness/dclwatch/run.sh`.
Each stage folder can be copied into a clone of the pipeline repository as it is; set `DCLWATCH_REPO` to a checkout.

## Adding a check or a data source

1. Describe the check in [`data/checks.json`](data/checks.json): ID, title, Track 1 class, label, description.
2. Implement it in `dclwatch/checks.py` as a function from one OTA entry (ledger record, fetch record, parsed header)
   to a label and a reason code, and register it in `CHECKS`; thresholds go in `data/policy.json`.
3. Add a mutation operator to `bench/mutate.py` so the benchmark measures it, and a unit test with a synthetic image.
4. Add the message keys to `dclwatch/i18n/en.json` and `ms.json` (a test keeps the two in step).

A new ledger source (another DCL network) is a base URL in `data/policy.json`; the crawler follows the same REST paths.

## Limitations

- **Two snapshots, one day apart.** The headline numbers come from the first full run. The second run a day later
  (table above) shows how the ledger moves within a day, not over a release cycle; any later run can be compared the
  same way with `dclwatch diff`.
- **Encrypted payloads.** Most payloads are encrypted, so checks on image content can only report `UNVERIFIABLE`.
  We never try to decrypt.
- **No signature check.** Payload signing is vendor-specific and not described in the ledger; D6 checks only the
  header's payload digest.
- **Coverage.** URLs excluded by `robots.txt` or above the size cap are reported as `UNVERIFIABLE`, not dropped.
- **One vantage point.** A refusal or server error may depend on region or client, so it is `NEEDS-REVIEW`.
- **Ledger semantics.** D9 reports a missing compliance record for that exact vendor, product and version; a related
  product may be certified. D8 states what is served; the risk depends on the OTA provider.
- **Benchmark.** The seeded defects come from the same specification as the checks, so the benchmark shows that each
  check is wired correctly, not that the list of checks is complete.
- **Payload scan.** D11 to D13 read only plaintext payloads. D11 states what an image carries, not whether a device
  uses the key; D12 flags a compiled-in constant. D13 found no library version strings in the readable images, so its
  `NONE-FOUND` does not mean the libraries are current.

## Ethics

DCLWatch reads only public data: ledger records through the public REST interface and files that vendors publish for
any client. It sends GET requests only, obeys `robots.txt`, keeps to the request rates and the image size cap in
[`data/policy.json`](data/policy.json), and identifies itself as `DCLWatch/0.1 (research)`. It never logs in,
never contacts a device, never decrypts and never runs image content. Vendor and product identifiers are replaced by
aliases (`V001`, `V001-P01`, ...) in every committed result; the alias map stays on the measuring machine. Per-vendor
findings will be reported to the vendors and the CSA after the event, with time to correct the records, before any
vendor is named.

## Tests

```sh
uv run python -m unittest discover -s tests -t .
```

The tests need no network: HTTP is replaced by an in-memory transport, OTA images are generated inside the tests. CI runs them on Linux and runs the quick harness under the macOS system
bash 3.2 ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). A test also keeps this README and the submission
form in step with `results/`.

## Repository layout

| Path | Contents |
|---|---|
| `dclwatch/` | the tool: ledger client, polite fetcher, OTA header parser, checks, reports, i18n |
| `data/` | check catalogue and policy (rates, size cap, thresholds, User-Agent) |
| `bench/` | synthetic OTA writer, mutation operators, benchmark, baseline, harness |
| `results/` | anonymised measured results that the README, paper, slides and video read |
| `safeiot/` | the four pipeline stages and the harness, in the SafeIoT Track 1 shape |
| `paper/` | ACM paper source, generated numbers, build and page-limit check |
| `slides/`, `video/` | pitch deck on the official template and the narration source |
| `docs/` | check rules, benchmark notes, design decisions, README generator |
| `tests/` | unit tests (no network) |

## Bahasa Melayu

DCLWatch membaca Distributed Compliance Ledger (DCL) awam bagi peranti Matter, memuat turun setiap imej kemas kini OTA
yang disenaraikan di situ, lalu menyemak sama ada fail, pengepala dan rekod lejar saling sepadan: saiz, checksum, VID,
PID, versi, julat versi dan status sah. Setiap dapatan dilabel `CONFIRMED` (terbukti), `NEEDS-REVIEW` (perlu disemak
orang) atau `UNVERIFIABLE` (bukti tidak dapat diperoleh), bersama kod sebab. Cuba tanpa rangkaian:
`bash safeiot/pipeline_harness/dclwatch/run.sh quick`, kemudian baca `report.ms.md`. Mesej CLI dalam bahasa Melayu:
`dclwatch --lang ms`.

## Citation

See [CITATION.cff](CITATION.cff). Paper: *DCLWatch: Continuous Verification of Matter OTA Images Against the
Distributed Compliance Ledger*, SafeIoT Hackathon 2026, Track 1.

## Third-party material

- The benchmark baseline runs `src/app/ota_image_tool.py` from `project-chip/connectedhomeip` (Apache License 2.0) at
  a pinned commit, downloaded into the cache at run time; it is not vendored here.
- `data/test_credentials.json` lists SHA-256 fingerprints, needle hashes and 8-byte prefixes of the public test and
  development attestation credentials in `project-chip/connectedhomeip` (Apache License 2.0) at the same commit; the
  credentials themselves are not copied here.
- The paper uses the ACM `acmart` class; the slides use the official SafeIoT Hackathon slide template.
- The ledger data belongs to the Connectivity Standards Alliance and is read through its public interface; only
  anonymised aggregates are committed.

## License

MIT, see [LICENSE](LICENSE).
