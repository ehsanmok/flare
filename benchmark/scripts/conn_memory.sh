#!/usr/bin/env bash
# Build the benchmark server and measure resident memory per held idle
# connection, cleartext and TLS.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"
OUT="$ROOT/build/conn-memory"

mkdir -p "$OUT"

# The TLS half uses the same self-signed material as the other TLS
# benchmarks. The script is idempotent.
bash "$ROOT/benchmark/scripts/_make_self_signed.sh" \
    "$ROOT/build/tls-bench-certs" >/dev/null

cd "$ROOT"
echo "[conn-memory] building benchmark server"
mojo build -D ASSERT=none -I "$ROOT" \
    "$ROOT/benchmark/baselines/flare/main.mojo" -o "$OUT/server"

python3 "$ROOT/benchmark/scripts/conn_memory.py" \
    --root "$ROOT" \
    --server "$OUT/server"
