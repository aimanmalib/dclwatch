# Pipeline harness — DCLWatch

`run.sh` takes a clean checkout to a result in `4_analysis_output/dclwatch/`.

| Command | What runs | Network | Time |
|---|---|---|---|
| `run.sh quick` | stage 1 sample (`sample.json`) → stage 2 sample ledger and images fetched in memory → stage 3 `dclwatch check` → stage 4 findings, English and Malay reports, per-case table in `latest/`; exit code 1 when a case is not flagged as expected | none | seconds (`results/harness.json`) |
| `run.sh quick --live N` | the same, then `dclwatch crawl --limit N`, `fetch`, `check` and `report` on the first N models of the public ledger, into `latest/live/` | DCL + vendor hosts, polite limits | depends on N |
| `run.sh quick --record` | the quick run, then copies the outputs to the committed `example/` | none | seconds (`results/harness.json`) |
| `run.sh full [--dry-run]` | the synthetic benchmark (`python -m bench.run`) and a complete ledger run (`crawl`, `fetch`, `summary`, `check`) into `latest/full/` — the steps behind `results/` | DCL + vendor hosts | hours |
| `run.sh clean-clone` | clones the current commit into a temporary folder, runs `run.sh quick` there with a fresh environment, checks the clone's working tree is still clean and writes `results/harness.json` | none | seconds |

Requirements: Python 3.11 or newer; DCLWatch itself uses the standard library only. When `uv` is installed the script
runs through `uv run` (locked environment in `.venv/`); otherwise it uses `python3` directly. Caches (ledger JSON,
images, alias map) go to `$DCLWATCH_HARNESS_CACHE`, by default `~/.cache/dclwatch/harness/`, never into the repository.

Outside a DCLWatch checkout (for example after copying the stage folders into the pipeline repository) set
`DCLWATCH_REPO` to a checkout. `--lang ms` prints the harness messages in Malay.
