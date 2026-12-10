#!/usr/bin/env bash
# Build paper/main.pdf with Tectonic 0.15.0 (a TeX engine that fetches the LaTeX packages it needs, acmart included,
# on first use; needs network the first time).
#   bash paper/build.sh                    # from anywhere; regenerates paper/numbers.tex from results/ first
#   TECTONIC=/path/to/tectonic bash paper/build.sh
# The engine is looked up in $TECTONIC, then $XDG_CACHE_HOME/dclwatch/tectonic-0.15.0/tectonic, then PATH. Install it
# from the official Tectonic release "tectonic@0.15.0", asset x86_64-unknown-linux-musl; the binary is checked
# against the SHA-256 below so every build uses the same engine.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
version="0.15.0"
sha256="4df19452c202c5bef9f7c7e4a01a3f2b9d5199f0a1f73b70b4fe1bffbc9837f6"  # x86_64-unknown-linux-musl binary

python3 "$here/gen_numbers.py" --results "$root/results" --out "$here/numbers.tex"

tectonic="${TECTONIC:-}"
if [ -z "$tectonic" ]; then
  cached="${XDG_CACHE_HOME:-$HOME/.cache}/dclwatch/tectonic-$version/tectonic"
  if [ -x "$cached" ]; then tectonic="$cached"; else tectonic="$(command -v tectonic || true)"; fi
fi
if [ -z "$tectonic" ] || [ ! -x "$tectonic" ]; then
  echo "Tectonic $version not found: install it or set TECTONIC=/path/to/tectonic" >&2
  exit 2
fi
got="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tectonic")"
if [ "$got" != "$sha256" ] && [ "${TECTONIC_ANY:-0}" != "1" ]; then
  echo "tectonic binary sha256 $got differs from the pinned $version build (TECTONIC_ANY=1 to use it anyway)" >&2
  exit 2
fi

cd "$here"
"$tectonic" -X compile --keep-logs main.tex
echo "built $here/main.pdf"
