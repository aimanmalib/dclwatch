# Stage 1 — analysis object (DCLWatch)

**Live runs** analyse the public Distributed Compliance Ledger of the Connectivity Standards Alliance (REST endpoint in
`data/policy.json`, `dcl.base_url`) and the OTA software images that vendors publish there: every model-version record
with an `otaUrl`, together with its `otaFileSize`, `otaChecksum`, applicable version range, `softwareVersionValid` flag
and compliance records. Nothing is checked in: the ledger is read with GET requests only and cached under
`~/.cache/dclwatch/`, within the request rates set in `data/policy.json`.

**The quick run** analyses a small synthetic ledger instead, defined in [`sample.json`](sample.json): each case names a
benchmark operator and a seed (`bench/mutate.py`, `data/bench.json`). A case is an OTA image built from scratch with a
Matter test vendor ID (0xFFF1-0xFFF4) and a ledger record that matches it; the operator then breaks one property (for
example the header vendor ID, the ledger checksum or the URL scheme); controls break nothing. Seeds fix every
byte, so every machine builds the same sample. To add a case, add an `{"operator", "seed"}` pair.
