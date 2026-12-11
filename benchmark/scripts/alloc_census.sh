#!/usr/bin/env bash
# Build and run the heap-allocation census.
#
# Everything is built ahead of time: the C shim with the host compiler,
# the server and the client with `mojo build`. The measured process is
# the AOT server, never an interpreted run.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"
OUT="$ROOT/build/alloc-census"
STATIC="$OUT/static"

mkdir -p "$OUT" "$STATIC"
trap 'rm -rf "$OUT/work"' EXIT INT TERM

CC_BIN=""
for candidate in "${CC:-}" cc gcc; do
    if [ -n "$candidate" ] && command -v "$candidate" >/dev/null 2>&1; then
        CC_BIN="$candidate"
        break
    fi
done
if [ -z "$CC_BIN" ]; then
    echo "[alloc-census] no C compiler: set CC (tried '${CC:-}', cc, gcc)" >&2
    exit 1
fi

echo "[alloc-census] building allocator shim"
"$CC_BIN" -O2 -shared -fPIC "$ROOT/benchmark/alloc_shim.c" \
    -o "$OUT/alloc_shim.so" -ldl

cd "$ROOT"
echo "[alloc-census] building server"
mojo build -D ASSERT=none -I "$ROOT" \
    "$ROOT/benchmark/alloc_census_server.mojo" -o "$OUT/server"
echo "[alloc-census] building client"
mojo build -D ASSERT=none -I "$ROOT" \
    "$ROOT/benchmark/alloc_census_client.mojo" -o "$OUT/client"

# Fixed static file: the census compares it against the dynamic body.
python3 - "$STATIC/file.txt" <<'PY'
import sys
with open(sys.argv[1], "w") as fh:
    fh.write("flare allocation census\n" * 64)
PY

rm -rf "$OUT/work"
python3 "$ROOT/benchmark/scripts/alloc_census.py" \
    --root "$ROOT" \
    --workdir "$OUT/work" \
    --shim "$OUT/alloc_shim.so" \
    --server "$OUT/server" \
    --client "$OUT/client" \
    --static-root "$STATIC"
