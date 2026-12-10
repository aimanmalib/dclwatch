# Stage 2 — preprocess (DCLWatch)

**Live runs:** `dclwatch crawl --run N` pages through the ledger models, their software versions and the compliance
records and stores the raw JSON under `<cache>/runs/N/ledger/`; `dclwatch fetch --run N` downloads every distinct
`otaUrl` (robots.txt respected, redirects followed one hop at a time, TLS always verified, size capped by
`data/policy.json`), records status, hops, size and SHA-256 under `<cache>/runs/N/fetch/`, parses the OTA header and
keeps the image as `<cache>/ota/<sha256>`. Both commands resume from the cache when stopped. Nothing in an image is
executed: images are only read.

**The quick run** (`bench/sample.py`) writes the sample ledger in the same layout, then serves each synthetic image from
an in-memory transport to the same `Fetcher` code, so stage 3 sees exactly what it sees after a live crawl. No socket is
opened.

Consumes: the ledger (or `1_analysis_object/dclwatch/sample.json`). Produces: a run folder in the cache.
