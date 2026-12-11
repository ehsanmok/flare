#!/usr/bin/env python3
"""Drive the heap-allocation census.

For each workload the driver creates a fresh counter file, starts the
server under the allocator shim, runs a warmup, takes a counter
snapshot while the server is idle, releases the client for the measured
phase, and takes a second snapshot. The difference is the server-side
allocator calls made by the measured requests; dividing by the request
count gives allocations per request.

Six workloads: HTTP/1.1, HTTP/2 (h2c) and HTTP/3, each serving a
dynamic ``Hello, World!`` body and a static file.

A run is all-or-nothing: any failed request, missing snapshot, short
counter file or negative delta aborts without writing JSON.
"""

import argparse
import json
import os
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

COUNTER_BYTES = 48
COUNTER_FMT = "<6Q"
MALLOC, CALLOC, REALLOC, ALIGNED, FREE, TOTAL = range(6)

WORKLOADS = [
    ("h1-dynamic", "h1", False),
    ("h1-static", "h1", True),
    ("h2-dynamic", "h2", False),
    ("h2-static", "h2", True),
    ("h3-dynamic", "h3", False),
    ("h3-static", "h3", True),
]


def fail(message):
    print("alloc census: " + message, file=sys.stderr)
    raise SystemExit(1)


def shim_env(shim, counter):
    env = dict(os.environ)
    env.pop("FLARE_BUFRING_HANDLER", None)
    var = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
    prior = env.get(var, "")
    env[var] = shim if not prior else shim + ":" + prior
    env["FF_ALLOC_SHM"] = str(counter)
    return env


def fresh_counter(path):
    path.write_bytes(b"\0" * COUNTER_BYTES)
    return path


def read_counters(path):
    data = path.read_bytes()
    if len(data) < COUNTER_BYTES:
        fail("counter file %s is shorter than %d bytes" % (path, COUNTER_BYTES))
    return struct.unpack_from(COUNTER_FMT, data, 0)


def log_tail(path, limit=1200):
    try:
        return Path(path).read_text(errors="replace")[-limit:]
    except OSError:
        return ""


def wait_for_file(path, timeout_s, what, log_path=None):
    deadline = time.monotonic() + timeout_s
    while not path.exists():
        if time.monotonic() >= deadline:
            detail = log_tail(log_path) if log_path else ""
            fail("timed out waiting for %s (%s)%s"
                 % (what, path, "\n" + detail if detail else ""))
        time.sleep(0.05)


def stop(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()


def spawn(cmd, env, log_path):
    with open(log_path, "wb") as log:
        return subprocess.Popen(
            cmd, env=env, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )


def selftest(server, shim, workdir):
    """Prove the preload shim observes this binary's allocations.

    Three fresh processes must report the same non-zero call count; a
    zero count means the shim is not interposing and no measurement it
    produces would mean anything.
    """
    counts = []
    for i in range(3):
        counter = fresh_counter(workdir / ("selftest-%d.counters" % i))
        env = shim_env(shim, counter)
        env["FF_CENSUS_SELFTEST"] = "1"
        proc = subprocess.run(
            [str(server)], env=env, capture_output=True, text=True, timeout=120
        )
        if proc.returncode != 0:
            fail("shim selftest exited %d: %s" % (proc.returncode, proc.stderr[-400:]))
        total = read_counters(counter)[TOTAL]
        if total == 0:
            fail(
                "the allocator shim saw no allocations; LD_PRELOAD is not"
                " interposing on this binary (no measurement is possible)"
            )
        counts.append(total)
    if len(set(counts)) != 1:
        fail("shim selftest is not stable across runs: %s" % (counts,))
    print("shim selftest: %d allocator calls, stable over 3 runs" % counts[0])


def run_workload(name, proto, static, args):
    workdir = args.workdir / name
    workdir.mkdir(parents=True, exist_ok=True)
    counter = fresh_counter(workdir / "counters.bin")
    ready = workdir / "server.ready"
    client_ready = workdir / "client.ready"
    go = workdir / "go"
    done = workdir / "client.done"
    stop_file = workdir / "client.stop"
    for p in (ready, client_ready, go, done, stop_file):
        p.unlink(missing_ok=True)

    server_env = shim_env(args.shim, counter)
    server_env["FF_PROTO"] = proto
    server_env["FF_READY_FILE"] = str(ready)
    server_env["FF_STATIC_ROOT"] = str(args.static_root) if static else ""
    server_env["FF_TLS_CERT"] = str(args.cert)
    server_env["FF_TLS_KEY"] = str(args.key)
    server = spawn([str(args.server)], server_env, workdir / "server.log")
    client = None
    try:
        wait_for_file(ready, 30, "server ready file", workdir / "server.log")
        ports = ready.read_text().split()
        if len(ports) != 2:
            fail("%s: malformed ready file %r" % (name, ready.read_text()))
        tcp_port, udp_port = int(ports[0]), int(ports[1])
        if proto == "h3" and udp_port <= 0:
            fail("%s: h3 server reported no UDP port" % name)
        # Let the serve loop enter its wait before the first datagram.
        time.sleep(0.1)

        client_env = dict(os.environ)
        client_env.pop("FLARE_BUFRING_HANDLER", None)
        client_env.update(
            FF_PROTO=proto,
            FF_PATH="/file.txt" if static else "/",
            FF_TCP_PORT=str(tcp_port),
            FF_UDP_PORT=str(udp_port),
            FF_READY_FILE_CLIENT=str(client_ready),
            FF_GO_FILE=str(go),
            FF_DONE_FILE=str(done),
            FF_STOP_FILE=str(stop_file),
            FF_WARMUP=str(args.warmup),
            FF_REQUESTS=str(args.requests),
            FF_TLS_CA=str(args.ca),
        )
        client = spawn([str(args.client)], client_env, workdir / "client.log")
        wait_for_file(client_ready, 120, "client warmup", workdir / "client.log")
        time.sleep(0.05)  # let the last warmup response drain
        before = read_counters(counter)
        go.write_text("1\n")

        # Wait for the measured phase, then snapshot while the client
        # still holds its connection open: a teardown racing the
        # snapshot would move allocations across the boundary.
        deadline = time.monotonic() + 600
        while not done.exists():
            if client.poll() is not None:
                err = (workdir / "client.log").read_text(errors="replace")
                fail("%s: client exited %d: %s" % (name, client.returncode, err[-400:]))
            if time.monotonic() >= deadline:
                fail("%s: client did not finish 600 s" % name)
            time.sleep(0.01)
        time.sleep(0.02)  # let the last response/free settle
        after = read_counters(counter)
        stop_file.write_text("1\n")
        try:
            rc = client.wait(timeout=120)
        except subprocess.TimeoutExpired:
            fail("%s: client did not exit after the stop signal" % name)
        if rc != 0:
            err = (workdir / "client.log").read_text(errors="replace")
            fail("%s: client exited %d: %s" % (name, rc, err[-400:]))
        client = None
    finally:
        stop(client)
        stop(server)

    delta = [after[i] - before[i] for i in range(6)]
    if any(v < 0 for v in delta):
        fail("%s: negative counter delta %s" % (name, delta))
    allocations = delta[TOTAL]
    if allocations == 0:
        fail("%s: zero allocations observed for %d requests"
             % (name, args.requests))
    return {
        "tool": "alloc_census",
        "workload": name,
        "protocol": {"h1": "HTTP/1.1", "h2": "HTTP/2", "h3": "HTTP/3"}[proto],
        "static": static,
        "requests": args.requests,
        "allocations_total": allocations,
        "allocations_per_request": allocations / args.requests,
        "malloc_calls": delta[MALLOC],
        "calloc_calls": delta[CALLOC],
        "realloc_calls": delta[REALLOC],
        "aligned_calls": delta[ALIGNED],
        "free_calls": delta[FREE],
        "build_flags": "-D ASSERT=none",
    }


def print_table(records):
    print(
        "workload      protocol   requests  alloc  alloc/req  malloc  calloc"
        "  realloc  aligned   free"
    )
    for r in records:
        print(
            "%-13s %-10s %8d %6d %10.3f %7d %7d %8d %8d %6d"
            % (
                r["workload"],
                r["protocol"],
                r["requests"],
                r["allocations_total"],
                r["allocations_per_request"],
                r["malloc_calls"],
                r["calloc_calls"],
                r["realloc_calls"],
                r["aligned_calls"],
                r["free_calls"],
            )
        )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--shim", required=True)
    ap.add_argument("--server", required=True)
    ap.add_argument("--client", required=True)
    ap.add_argument("--static-root", required=True)
    ap.add_argument("--requests", type=int,
                    default=int(os.environ.get("FF_CENSUS_REQUESTS", "200")))
    ap.add_argument("--warmup", type=int,
                    default=int(os.environ.get("FF_CENSUS_WARMUP", "50")))
    args = ap.parse_args()

    root = Path(args.root)
    args.workdir = Path(args.workdir)
    args.shim = Path(args.shim)
    args.server = Path(args.server)
    args.client = Path(args.client)
    args.static_root = Path(args.static_root)
    args.cert = Path(root) / "tests/tls/fixtures/rustls-quic-client/cert.pem"
    args.key = Path(root) / "tests/tls/fixtures/rustls-quic-client/key.pem"
    args.ca = Path(root) / "tests/tls/fixtures/rustls-quic-client/ca.pem"

    if not (1 <= args.requests <= 1000):
        fail("--requests must be within 1..1000")
    if not (0 <= args.warmup <= 100):
        fail("--warmup must be within 0..100")
    if not args.static_root.is_dir() or not (args.static_root / "file.txt").is_file():
        fail("static root %s has no file.txt" % args.static_root)

    args.workdir.mkdir(parents=True, exist_ok=True)

    selftest(args.server, args.shim, args.workdir)

    records = []
    for name, proto, static in WORKLOADS:
        print("measuring %s ..." % name, file=sys.stderr)
        records.append(run_workload(name, proto, static, args))

    print_table(records)

    results = root / "benchmark" / "results"
    results.mkdir(parents=True, exist_ok=True)
    with open(results / "alloc_census.jsonl", "a") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    print("appended %d records to %s" % (len(records), results / "alloc_census.jsonl"))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130)
