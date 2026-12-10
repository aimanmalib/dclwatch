---
name: New check or data source
about: Propose a check of OTA images against the ledger, or another ledger network
labels: enhancement
---

**What would be compared**
Which ledger field and which property of the served file or OTA header.

**Label and evidence**
Would a finding be CONFIRMED (the record or file proves it), NEEDS-REVIEW (heuristic) or UNVERIFIABLE in some cases? Why?

**Track 1 class**
Which taxonomy class in `data/checks.json` it belongs to.

**Synthetic case**
How a mutation operator in `bench/mutate.py` could seed this defect, so the benchmark can measure the check.
