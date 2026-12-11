# Decisions

Short record of design decisions. Each entry states the decision and the reason.

- **D1 — Command-line tool, no hosted service.** DCLWatch is a Python CLI plus a pipeline harness; there is no web UI,
  user account or server database. The SafeIoT pipeline runs tools from the command line.
- **D2 — Standard library first.** The checker has no runtime dependencies; `python-pptx` is a development
  dependency for the slides. A dependency is added only when a check needs it (for example certificate parsing).
- **D3 — Values in data files.** Check ids, taxonomy classes, labels, request rates, size limits and the User-Agent are
  in `data/checks.json` and `data/policy.json`; code reads them. User-facing CLI text is in `dclwatch/i18n/<lang>.json`.
- **D4 — Vendors are anonymised.** Results, the paper and the README use aliases (`V001`, `V001-P01`); the alias map is
  kept in the local cache directory only and is never committed.
- **D5 — Official slide template.** `slides/template.pptx` is the official SafeIoT template exported as PPTX; the deck is
  generated on top of its own layouts.
- **D6 — robots.txt for every host, RFC 9309 semantics.** The DCL gateway's 501 answer to `/robots.txt` is treated as
  "no robots file" through `robots_absent_statuses` in the policy; other server errors mean "do not fetch".
- **D7 — Own OTA header reader.** A small TLV reader in `dclwatch/otaheader.py` instead of importing connectedhomeip
  (which needs its Python controller package); the reference tool is used only to generate and cross-check test images.
- **D8 — Large ledger pages.** Collection pages are requested 1000 items at a time (measured to work), which keeps the
  number of DCL requests low; per-model and per-version records still need one request each.
- **D9 — Every limit is read from the policy and tested through the command.** Request rates, timeouts, response size
  caps (ledger JSON, robots.txt, images), redirect limits, the cache size cap, the OTA file identifier and the header
  size cap come from `data/policy.json`. Tests run `crawl`/`fetch` with recording fakes and assert the values used
  equal the policy, so a hard-coded value in the code fails the suite.
- **D10 — Kept-alive connections and an up-front start time.** The DCL gateway takes about 4 s to answer the first
  request on a new TLS connection and about 0.2 s on a reused one (measured), so the transport keeps one connection per
  host; at the policy rate of 2 requests per second a full crawl then takes hours instead of most of a day. A run's
  `started_at` is written before its first request and never replaced, and a `timeout` stop is recorded as partial, so
  the 24-hour gap between two runs is measured from the real start. Run summaries (`dclwatch summary`) contain counts
  only and are refused if any private vendor name or OTA host would be written. A model whose version list answers 404
  (no version published) counts as a request error in `meta.json`; `models_without_versions` in the coverage file
  reports how many there are, and `by_status` keeps the per-status request counts from the next invocation on.
- **D11 — Check rules are set by what the ledger states, measured on run 1.** One label per check per OTA entry (a
  version record with an `otaUrl`); the reason codes and rules are in `docs/CHECKS.md`. Choices made from the run-1 data:
  a size or digest that differs while the checksum matches the served file means the ledger field is wrong
  (`size_field_wrong`, `checksum_hex_not_base64`) rather than a different file; a file without the Matter identifier is
  CONFIRMED only when it is the published file (checksum matches), otherwise it is UNVERIFIABLE (an HTML page or other
  content served instead); only 404/410 count as a dead URL, other refusals are NEEDS-REVIEW; a header vendor ID in the
  Matter test range is its own reason; D9 separates a product with no compliance record from a version without one and
  never claims the product was untested. D10 thresholds (share of near-random 4 KiB blocks, 0.9) come from the bimodal
  split measured on run 1; the gap is small (margin 0.07 and 0.03), so the measured range per class is written to the
  findings file (`payload_share_range`) rather than quoted by hand. The public findings file holds counts and aliases only and is refused if any private vendor
  name or host would be written; the tool's own words (labels, check titles) are cut out before that search so that a
  short vendor name that is an ordinary word does not block it. The trace with real identifiers stays in the cache.
- **D12 — Benchmark baseline is the reference tool's own output, and the tool is pinned, not shipped.** The
  connectedhomeip `ota_image_tool.py` offers `create`, `show`, `extract` and `change_header`, but no verify command.
  The baseline is therefore defined as what a careful user learns from `show` and `extract` alone (identifier, total
  size, payload size and digest recomputed over the extracted payload), which is the most the tool can see without
  the ledger. The tool imports the TLV module of connectedhomeip's Python controller, so that module is pinned at the
  same commit; both are verified by SHA-256 before use and are not copied into this repository. The tool only accepts
  digest names that `hashlib` provides, so the truncated SHA-256 variants are not used by the benchmark. When the
  files are absent the benchmark falls back to a built-in writer of the same layout and reports `baseline: null`
  instead of an empty baseline. Every benchmark case passes through the real fetcher and checks over an in-memory
  transport, so the benchmark exercises the code that judged the live ledger. A first version counted dead-URL cases
  as D10 misclassifications; they are now `not_classified` (no image, nothing to classify).
- **D13 — The quick harness runs a committed sample through the real fetch path, without network.** The SafeIoT
  pipeline asks for an entry point that takes a fresh clone to a result. A live ledger run needs hours and depends on
  vendor hosts, and OTA images may not be committed, so `run.sh quick` builds a small sample instead: benchmark cases
  listed by operator and seed in `safeiot/1_analysis_object/dclwatch/sample.json`, written in the crawl's ledger
  layout and served to the real `Fetcher` by an in-memory transport (no socket, no listening server). Stage 3 is the
  unchanged `dclwatch check`, so the sample shows exactly what a live run produces, and the harness fails (exit 1)
  when a case is not flagged as its operator requires. `--live N` adds a small real ledger run; `full` lists and runs
  the steps behind `results/`. The committed `example/` is bound to a fresh run by a test. `results/harness.json` is
  written by `run.sh clean-clone` from a clone of the commit in a temporary folder with a fresh environment.
- **D14 — Paper v1: every number is generated, concentration is measured, the build is pinned.** `paper/gen_numbers.py`
  turns `results/*.json` and `data/checks.json` into `paper/numbers.tex` (macros and the three table bodies); a test
  fails when the committed file is stale, when a macro the text uses is not generated, or when a macro swallows the
  space after it. To keep the findings fair, the findings file gained a `concentration` block (entries with any
  CONFIRMED label, distinct vendors per check, share of the most frequent vendor; counts only), and the paper names
  the two checks whose findings come mostly from one vendor. `acmart` `sigconf,nonacm` (ACM double-column layout
  without an ACM copyright block; the event is not an ACM proceeding), built by `paper/build.sh` with Tectonic 0.15.0
  pinned by SHA-256. `paper/check.py` writes `results/paper_check.json` (page counts, embedded fonts, unresolved
  references); a test binds it to the committed PDF by SHA-256. Code-host references are written as `owner/repo`
  without a host URL, because the code host is also a download host in the measured ledger.
- **D15 — Slides and narration from one source.** `slides/content.json` holds the slide text, the narration and the
  chart choice; `slides/build_slides.py` fills the official SafeIoT template (its own five layouts only, sample slides
  removed) and writes `video/narration.md` and `video/narration.json` with a time estimate at 150 words per minute
  against a 270 s limit. Numbers are `{nMacro}` tokens resolved by `paper/gen_numbers.py` (`collect`), the same values
  the paper prints; a test rejects any digit outside a token except check IDs, algorithm names and run ordinals. The
  findings chart is a native PowerPoint bar chart built from `results/run1_findings.json`, so it stays editable and
  sharp at 1080p. The 9.5 pt divider kicker is raised to 14 pt so every text on a 1920-pixel slide is at least 24 px.
  `slides/dclwatch.pdf` is rendered by LibreOffice in a disposable machine (`slides/render.sh`); a test checks that its
  page count and slide titles match the deck. The repository is named as `owner/repo` on the code host, for the same
  reason as in D14.
- **D16 — Pitch video from the slides, a recorded run and one narration source.** The narration is
  `video/narration.json` (D15); `video/voice_script.py` turns it into the voice tool's input with spoken forms for names
  a speech engine misreads (`video/edit.json` `pronounce`), while the burned captions keep the written form. The screen
  segment replays a real `run.sh quick` recorded from a fresh clone (`video/record_run.py`, real line timings, sped up
  only if it would not fit, with the speed-up on screen), then shows the Markdown report written by that same run,
  drawn as a page with Pillow (`video/mdpage.py`) and scrolled to the D8 section at a narration phrase. Frames are drawn
  without a browser (`video/frames.py`). `video/compose.py` renders each part separately and mixes the narration in its
  own pass: one graph with every looped slide was killed on a 3 GB worker, and mixing audio in the same pass as the
  concatenated video stopped the audio after the fifth line. Captions sit in the template's footer band so they never
  cover a chart. The harness narration no longer quotes the recorded seconds: the run on screen and
  `results/harness.json` are different runs. Media and the voice settings stay out of git; `video/narration.srt` is
  committed for players and uploads.
- **D17 — README and submission form generated from the same macros as the paper.** `docs/gen_readme.py` fills the
  marked blocks of `README.md` (headline sentence, key numbers, per-check label counts) and writes
  `docs/BORANG-HOTCRP.md` (title, authors and abstract read from `paper/`, numbers from `paper/gen_numbers.py
  collect`), so the README, the form and the PDF cannot disagree; `tests/test_readme.py` fails when either file is
  stale or a local link is broken. The two README pictures are stills of the video renderer's frames of the recorded
  fresh-clone harness run and of the report that run wrote (D16), scaled to 1280x720. The repository is named as
  `owner/repo` on the code host (D14). CI runs the unit tests and the quick harness on Linux, and the quick harness
  under the macOS system bash 3.2 once the repository is public.
- **D18 — Payload scans D11–D13 read plaintext payloads only, and store no key material.** D11's catalogue
  (`data/test_credentials.json`) is generated by `dclwatch/testcreds.py` from the SDK's test and development
  attestation folders and the test certification-declaration folder at the same pinned commit as the benchmark tool; a
  PEM file with a DER twin is skipped. Each file keeps its SHA-256 fingerprint; the needle is the whole DER, or the
  32-byte scalar for SEC1 P-256 keys (the SDK's example credential provider stores raw scalars). Only an 8-byte prefix
  and a SHA-256 per needle are committed; a prefix hit is confirmed by hashing the full window. D12 searches the default
  passcode and discriminator as little-endian integers and decimal text within a configured distance, and the manual
  pairing code computed from them (Verhoeff check digit). D13's library rules and CVE ranges are copied from the NVD
  CPE configuration of each CVE; the Matter SDK CVEs have no configuration, so their range is the description's
  "through 1.4.0.0". The public test credential file names are added to the anonymisation vocabulary: a three-letter
  vendor name inside "Development" made the leak check refuse the first findings file. Measured on run 1: D11 found
  the same three files (development DAC key and certificate plus the development PAI) in every matching image; D13
  found no version strings at all, reported as `NONE-FOUND` with the limitation stated.
- **D19 — The pitch video link is data, not README text.** `data/video.json` holds the unlisted YouTube URL, the
  measured length and the SHA-256 of the uploaded file. `docs/gen_readme.py` writes the README link row (video first,
  "▶︎ Demo video (3 min 48 s)") and the form's video row from it; without a URL the row falls back to the demo report.
  A local test compares length and hash with the render record when it exists; a new upload means editing one file.
- **D20 — Red-team pass is a script, rerun after every change to the material.** `docs/redteam.py` checks what a judge
  reads: hand-typed numbers in the paper and README (everything else comes from `results/`), artifact freshness (PDFs
  not older than their sources, generators without drift, the published video and captions equal to the committed
  hash and file), vendor anonymity against the private alias map across every tracked file, PDF text, slide text and
  the caption file, relative links and anchors, loaded wording about vendors and tool-use labels, and the presence of
  limits and ethics. Accepted exceptions live in `data/redteam.json`, each with a reason; alias-map terms are stored
  there only as truncated hashes. The first pass replaced two judgemental adjectives in the threat model with neutral
  terms and replaced three test strings that happened to match real vendor names with synthetic ones. External links
  are counted, not fetched, until the repository is public.
- **D21 — Run-to-run changes are matched on the ledger key, not the alias.** `dclwatch diff OLD NEW` pairs entries on
  (vendor ID, product ID, software version) from both private caches, because a version published between the runs
  shifts the per-product ordinal `/s<n>` of its siblings; examples use the new run's alias, or the old run's for
  removals. It needs `dclwatch check` on both runs first (it reads their findings traces). The change kinds that are
  always reported, the ledger fields compared and the number of examples live in `data/policy.json` (`diff`); per-check
  finding changes (`finding_new:D<n>`, `finding_gone:D<n>`) and label transitions are added when they occur. The output
  passes the same private-string filter as the findings file.
- **D22 — Second-run numbers switch on when `results/run2_diff.json` exists.** `paper/gen_numbers.py` adds `RunTwo*`
  macros (interval, each change kind from `data/policy.json` `diff.kinds`, findings new/gone per (version, check) pair)
  only when the diff file is present; the paper's two-run text sits inside `\ifdefined\nRunTwoChanges` with the one-run
  text in the `\else` branch, and `docs/gen_readme.py` adds its second-run row on the same condition. The material is
  therefore correct before and after the second run, and the switch is one regeneration. `changes_total` sums kinds,
  field changes and finding changes, so it is used only as the presence flag, never printed. A trial build with a
  synthetic diff (four-digit counts) kept the body at 5 pages.
- **D23 — Slides and narration follow the same switch.** A segment in `slides/content.json` may carry a `run2` object
  (`text`, `say`); `slides/build_slides.py` uses it in place of the one-run wording when the `RunTwo*` values exist
  (D22). Only the "continuous" slide has one: it states the measured interval, versions added/removed, newly invalid
  flags, URLs that stopped serving or changed file, and findings gained or lost. Before the second run the deck and
  `video/narration.*` are byte-identical to the one-run build; after it, one rebuild of slides and narration picks up the
  numbers and the video is re-voiced from the new narration.
- **D24 — The second-run data lands before the material that quotes it.** The second full run (crawl, fetch, checks)
  is committed as `results/run2_meta.json`, `run2_coverage.json`, `run2_findings.json` and `run2_payload.json`. The
  comparison file `results/run2_diff.json` is the switch of D22/D23: once it is in `results/`, the paper numbers, the
  README, the deck, the narration and the captions all change wording, so it is committed together with that rebuild
  and the re-voiced video, never alone. `dclwatch diff 1 2` is deterministic over the two cached runs, so the rebuild
  regenerates it rather than carrying a copy.
- **D25 — The second-run rebuild and the video record.** `results/run2_diff.json` (42 flagged changes) is committed with
  the rebuilt paper, README, form, deck, narration and captions. The terminal segment of the re-voiced video is
  recorded from a fresh clone with the harness cache inside the clone, so no machine-specific path appears on screen.
  `data/video.json` describes the file prepared for upload: `seconds` and `sha256` follow the new render, while `url`
  keeps the published link until the new file replaces it; then only `url` changes and the README is regenerated.
  The README limitation "one snapshot" became "two snapshots, one day apart".
