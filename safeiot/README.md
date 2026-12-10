# DCLWatch in the SafeIoT pipeline

This folder has the same shape as the SafeIoT Track 1 pipeline (`systemsecurity-uiuc/safeiot-vuln-pipeline`): one
sub-folder per stage, each holding a `dclwatch/` directory that can be copied into a clone of the pipeline repository
as it is.

| Stage | Folder | What DCLWatch does there |
|---|---|---|
| 1 | `1_analysis_object/dclwatch/` | the public Distributed Compliance Ledger (DCL) and the OTA images it lists; for the quick run, a sample ledger defined in `sample.json` |
| 2 | `2_preprocess/dclwatch/` | reads the ledger into a local cache and downloads every OTA image politely (or, for the sample, builds the images and serves them in memory) |
| 3 | `3_security_analysis/dclwatch/` | checks D1-D13: each image against its ledger record (URL, size, checksum, header, version range, validity, compliance, payload class) and plaintext payload scans (test credentials, default passcode, library versions) |
| 4 | `4_analysis_output/dclwatch/` | anonymised findings (JSON), a Markdown report in English and Malay, and a per-case table; `example/` is one committed run |
| harness | `pipeline_harness/dclwatch/` | `run.sh quick` runs stages 1 to 4 in seconds without network (timing in `results/harness.json`); `run.sh full` reruns the paper experiments |

Quick start from a fresh clone (Linux or macOS, Python 3.11 or newer; `uv` is used when present):

```sh
bash safeiot/pipeline_harness/dclwatch/run.sh quick
```

Outputs go to `4_analysis_output/dclwatch/latest/`, which git ignores, so the working tree stays clean.
`run.sh quick --record` refreshes the committed `example/` instead. OTA images never enter the repository.

In a clone of the pipeline repository, point `DCLWATCH_REPO` at a DCLWatch checkout and run the same script from the
clone's root:

```sh
DCLWATCH_REPO=/path/to/dclwatch bash pipeline_harness/dclwatch/run.sh quick
```
