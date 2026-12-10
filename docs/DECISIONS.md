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
