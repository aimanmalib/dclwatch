# Contributing to DCLWatch

Thank you for helping. DCLWatch is small on purpose: the standard library only at run time, one module per stage,
and every value that may change (rates, size cap, thresholds, check catalogue) in `data/*.json`.

## Set up

```sh
uv sync
uv run python -m unittest discover -s tests -t .
bash safeiot/pipeline_harness/dclwatch/run.sh quick
```

Tests must not use the network: use the in-memory transport and the synthetic OTA writer in `tests/otabuild.py`.

## Adding a check

1. Add the entry to `data/checks.json` (ID, title, Track 1 class, label, description).
2. Implement it in `dclwatch/checks.py` and register it in `CHECKS`. Return one label and a reason code; put
   thresholds in `data/policy.json`.
3. Document the reason codes in `docs/CHECKS.md`.
4. Add a mutation operator to `bench/mutate.py` and a unit test with a positive, a negative and an
   `UNVERIFIABLE` case.
5. Add message keys to both `dclwatch/i18n/en.json` and `dclwatch/i18n/ms.json`.

## Rules for data

- Never commit OTA images, ledger dumps, the alias map, vendor names, vendor or product IDs, or OTA host names.
  Committed results use aliases (`V001`, `V001-P01`).
- Only GET requests, within `data/policy.json`. No device access, no decryption, no execution of image content.
- Numbers in the README, paper and slides come from `results/*.json` through `docs/gen_readme.py` and
  `paper/gen_numbers.py`; regenerate, do not type them.

## Pull requests

Keep changes small, explain what was checked, and follow the pull request template. By contributing you agree that
your contribution is licensed under the MIT License of this repository.
