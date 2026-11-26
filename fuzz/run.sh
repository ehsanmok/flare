#!/usr/bin/env bash
# Build one harness in fuzz/ AOT and run the binary (the fuzz-*/prop-* tasks).
#
#   bash fuzz/run.sh fuzz/<harness>.mojo
#
# Run from the repo root (pixi tasks do): harnesses read fuzz/corpus/ relative
# to it.
set -euo pipefail

src="${1:?usage: bash fuzz/run.sh fuzz/<harness>.mojo}"
name="$(basename "$src" .mojo)"
case "$src" in
  fuzz/fuzz_*.mojo | fuzz/prop_*.mojo) ;;
  *) echo "fuzz/run.sh: not a harness: $src" >&2; exit 2 ;;
esac
case "$name" in
  *[!a-z0-9_]*) echo "fuzz/run.sh: not a harness: $src" >&2; exit 2 ;;
esac
[ -f "$src" ] || { echo "fuzz/run.sh: no such harness: $src" >&2; exit 2; }

out="build/fuzz/$name"
mkdir -p build/fuzz
rm -f "$out"  # never run a stale binary after a failed build
mojo build -I . "$src" -o "$out"
exec "$out"
