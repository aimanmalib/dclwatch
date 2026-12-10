## What this changes

## How it was checked

- [ ] `uv run python -m unittest discover -s tests -t .` passes
- [ ] `bash safeiot/pipeline_harness/dclwatch/run.sh quick` exits 0
- [ ] New or changed checks: catalogue entry in `data/checks.json`, a benchmark operator and a unit test
- [ ] No vendor names, vendor or product IDs, OTA hosts or OTA images in the change (aliases only)
- [ ] README or paper numbers changed only through `docs/gen_readme.py` / `paper/gen_numbers.py`
