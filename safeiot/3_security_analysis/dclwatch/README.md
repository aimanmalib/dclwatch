# Stage 3 — security analysis (DCLWatch)

`dclwatch check --run N` judges every OTA entry of a cached run with checks D1-D13 (`dclwatch/checks.py`; catalogue,
taxonomy class and label rules in `data/checks.json`, thresholds in `data/policy.json`, descriptions in
`docs/CHECKS.md`):

| Check | What it compares | Track 1 class |
|---|---|---|
| D1 | OTA URL reachable, TLS valid, no plain `http:` | insecure firmware update mechanisms |
| D2, D3 | served size and SHA-256 against the ledger `otaFileSize` and `otaChecksum` | insecure firmware update mechanisms |
| D4 | OTA header magic and sizes | specification–implementation inconsistencies |
| D5 | header vendor ID, product ID, version and version string against the ledger | specification–implementation inconsistencies |
| D6 | header payload digest against the payload | insecure firmware update mechanisms |
| D7 | header applicable version range against the ledger | specification–implementation inconsistencies |
| D8 | version marked invalid in the ledger but the same file still served | insecure firmware update mechanisms |
| D9 | served version without a compliance record, or revoked | specification–implementation inconsistencies |
| D10 | payload class (plaintext, compressed, encrypted) from magic bytes and entropy | — |
| D11 | public Matter test attestation certificates, keys and declarations in a plaintext payload | hard-coded or default credentials |
| D12 | default test setup passcode near the default discriminator | hard-coded or default credentials |
| D13 | embedded library version string in a range with a listed CVE | known vulnerable software dependencies |

Every entry gets one label per check: **CONFIRMED** (the artifact or record itself shows the problem), **NEEDS-REVIEW**
(heuristic: a person has to confirm), **UNVERIFIABLE** (evidence cannot be obtained, for example a failed download or an
encrypted payload) or **NONE-FOUND**.

Consumes: a run folder from stage 2. Produces: the anonymised findings file read by stage 4, and a private trace with
real identifiers that stays in the cache.
