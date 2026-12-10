# DCLWatch

Continuous verification of Matter OTA software images against the Distributed Compliance Ledger (DCL).

DCLWatch is a Track 1 (IoT Vulnerability Detection) submission to the **SafeIoT Hackathon 2026**.
It reads the public DCL, downloads the OTA images that vendors publish there, and checks each image's header,
checksum, size, applicable version range and validity status against the ledger record. Two runs at least
24 hours apart show how the ledger and the served images change over time.

Status: under active development. Results, reproduction steps and the paper will be added to this file.

Paper (draft): [`paper/main.pdf`](paper/main.pdf). Rebuild with `bash paper/build.sh` (pinned Tectonic, needs network on
first run); `python3 paper/check.py` checks the page limits and writes `results/paper_check.json`.

## Install

Requires Python 3.11 or newer. With [uv](https://docs.astral.sh/uv/):

```sh
uv sync
uv run dclwatch --help
uv run python -m unittest discover -s tests -t .
```

## Commands

| Command | Purpose |
|---|---|
| `dclwatch crawl --run N` | read models, software versions and compliance records from the DCL into the cache |
| `dclwatch fetch --run N` | download every OTA image URL in that snapshot (GET only, rate-limited, size-capped) |
| `dclwatch check --run N` | run checks D1–D13 and write findings as JSON |
| `dclwatch report FILE` | render findings as Markdown or JSON |
| `dclwatch diff OLD NEW` | compare two runs |
| `python -m bench.run` | synthetic OTA benchmark: precision/recall per check and the reference-tool baseline ([docs/BENCH.md](docs/BENCH.md)) |

Messages are available in English (default) and Malay (`--lang ms`).

## Checks

The check catalogue, with its Track 1 taxonomy class and label, is `data/checks.json`. Request rates, size
limits and the User-Agent are in `data/policy.json`. Labels follow the track's distinction:
**CONFIRMED** (direct, deterministic evidence), **NEEDS-REVIEW** (heuristic, needs a person),
**UNVERIFIABLE** (evidence cannot be obtained) and **NONE-FOUND**.

## Ethics

DCLWatch only reads public ledger records and downloads files that the ledger itself lists, using GET requests at
a limited rate. It does not touch devices, bypass encryption or log in anywhere. Vendor and product identifiers are
replaced by aliases (`V001`, `V001-P01`, ...) in every committed result.

## License

MIT — see [LICENSE](LICENSE).
