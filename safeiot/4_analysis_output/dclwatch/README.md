# Stage 4 — analysis output (DCLWatch)

[`example/`](example/) is one committed quick run:

| File | What it holds |
|---|---|
| `findings.json` | counts per check, label and reason, with example entries named by alias (`dclwatch check` output) |
| `report.md`, `report.ms.md` | the same findings as a Markdown report in English and in Malay (`dclwatch report --lang en|ms`) |
| `cases.json` | per sample case: the checks its operator must trigger, the checks DCLWatch flagged, the payload class |
| `harness.json` | exit code, timing, number of cases flagged as expected, Python and tool version |

`run.sh quick` writes the same files to `latest/`, which git ignores. Findings never name a vendor, product, vendor ID,
product ID or host: entries are aliases such as `V001-P01/s2` (vendor V001, its product P01, second software version),
and the mapping to real identifiers stays in the local cache. The live results behind the paper are in `results/`.
