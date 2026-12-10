#!/usr/bin/env bash
# DCLWatch pipeline harness (SafeIoT Track 1).
#   run.sh quick [--lang ms]   sample ledger + synthetic OTA images through stages 1-4 -> 4_analysis_output/dclwatch/latest/
#                              (ignored by git; no network)
#   run.sh quick --live N      also check the first N models of the public ledger (network, polite limits)
#   run.sh quick --record      refresh the committed 4_analysis_output/dclwatch/example/ outputs
#   run.sh full [--dry-run]    rerun what the paper numbers come from: benchmark + complete ledger run (hours)
#   run.sh clean-clone         clone the current commit, run quick there, check the tree stays clean -> results/harness.json
# Works in a DCLWatch checkout, and in a copy of the stage folders (for example a clone of the SafeIoT pipeline
# repository) when DCLWATCH_REPO points at a DCLWatch checkout. Needs Python >= 3.11 (standard library only); uses uv
# when present. Caches go to $DCLWATCH_HARNESS_CACHE (default ~/.cache/dclwatch/harness).
set -euo pipefail

started=${EPOCHREALTIME:-$(date +%s)}
mode=${1:-quick}
shift || true
case "$mode" in
  quick|full|clean-clone) ;;
  *) echo "usage: $0 quick [--live N] [--record] [--lang ms] | full [--dry-run] | clean-clone" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
pipeline=$(cd "$here/../.." && pwd)
repo=${DCLWATCH_REPO:-$(dirname "$pipeline")}
if ! grep -q '^name = "dclwatch"$' "$repo/pyproject.toml" 2>/dev/null; then
  echo "no DCLWatch checkout at $repo: clone aimanmalib/dclwatch and set DCLWATCH_REPO to its folder" >&2
  exit 2
fi
repo=$(cd "$repo" && pwd)

if command -v uv >/dev/null 2>&1; then
  py=(uv run --project "$repo" --frozen --quiet python)
else
  py=(python3)
  if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo "need Python 3.11 or newer (or uv: https://docs.astral.sh/uv/)" >&2
    exit 2
  fi
fi

cd "$repo"
exec "${py[@]}" -m bench.harness "$mode" --pipeline "$pipeline" --started "$started" "$@"
