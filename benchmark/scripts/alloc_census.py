#!/usr/bin/env python3
"""Drive the heap-allocation census.

For each workload the driver creates a fresh counter file, starts the
server under the allocator shim, runs a warmup, takes a counter
snapshot while the server is idle, releases the measured phase, and
takes a second snapshot. The difference is the server-side allocator
calls made by the measured requests; dividing by the request count
gives allocations per request.

Six workloads: HTTP/1.1, HTTP/2 (h2c) and HTTP/3, each serving a
dynamic ``Hello, World!`` body and a static file. HTTP/1.1 and HTTP/2
run over a real loopback connection, with each measured request
starting from a quiet connection. HTTP/3 is replayed through the
server's in-process ``Http3Connection``: a live QUIC exchange does not
repeat the same allocator call count (ACK coalescing, packet batching
and pacing move calls between requests), while the request headers,
dispatch and response encoding are the same work. Both variants count
allocator calls in the server process only.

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

    The binary exits immediately in mode 2 and runs a fixed allocation
    loop in mode 1. Both are run three times. Each mode must be stable,
    and the loop must add allocator calls on top of startup: a zero
    difference means the runtime allocates through a path the shim does
    not intercept, so no measurement it produces would mean anything.
    """

    def run(mode, tag):
        counter = fresh_counter(workdir / ("selftest-%s-%s.counters" % (mode, tag)))
        env = shim_env(shim, counter)
        env["FF_CENSUS_SELFTEST"] = mode
        proc = subprocess.run(
            [str(server)], env=env, capture_output=True, text=True, timeout=120
        )
        if proc.returncode != 0:
            fail("shim selftest exited %d: %s" % (proc.returncode, proc.stderr[-400:]))
        return read_counters(counter)[TOTAL]

    startup = [run("2", i) for i in range(3)]
    looped = [run("1", i) for i in range(3)]
    if len(set(startup)) != 1 or len(set(looped)) != 1:
        fail(
            "shim selftest is not stable across runs: startup=%s loop=%s"
            % (startup, looped)
        )
    delta = looped[0] - startup[0]
    if delta <= 0:
        fail(
            "the shim saw no allocator calls from the selftest loop"
            " (startup=%d, with loop=%d): the runtime is not allocating"
            " through the interposed libc symbols, so no measurement is"
            " possible" % (startup[0], looped[0])
        )
    print(
        "shim selftest: startup=%d, selftest loop adds %d allocator calls,"
        " stable over 3 runs" % (startup[0], delta)
    )


def _wait_until_done(proc, done, deadline, log_path, what):
    while not done.exists():
        if proc.poll() is not None:
            err = Path(log_path).read_text(errors="replace")
            fail("%s exited %d: %s" % (what, proc.returncode, err[-400:]))
        if time.monotonic() >= deadline:
            fail("%s did not finish within the phase deadline" % what)
        time.sleep(0.001)


def _replay_total(args, static, run_loop, counter):
    env = shim_env(args.shim, counter)
    env.update(
        FF_PROTO="h3",
        FF_STATIC_ROOT=str(args.static_root) if static else "",
        FF_PATH="/file.txt" if static else "/",
        FF_REQUESTS=str(args.requests),
        FF_REPLAY_LOOP="1" if run_loop else "0",
    )
    proc = subprocess.run(
        [str(args.server)], env=env, capture_output=True, text=True, timeout=600
    )
    if proc.returncode != 0:
        fail("h3 replay exited %d: %s" % (proc.returncode, proc.stderr[-400:]))
    return read_counters(counter)


def run_workload(name, proto, static, args):
    workdir = args.workdir / name
    workdir.mkdir(parents=True, exist_ok=True)
    ready = workdir / "server.ready"
    client_ready = workdir / "client.ready"
    go = workdir / "go"
    done = workdir / "done"
    stop_file = workdir / "stop"
    for p in (ready, client_ready, go, done, stop_file):
        p.unlink(missing_ok=True)

    # HTTP/3 is driven in the server process itself (see
    # docs/benchmark.md): a live QUIC exchange does not repeat the same
    # per-request allocator count. One process runs the loop and one
    # runs only startup/setup; the difference is the per-request work
    # with no snapshot race. h1/h2 stay on the wire.
    server = None
    client = None
    try:
        if proto == "h3":
            base = _replay_total(
                args, static, False, fresh_counter(workdir / "base.counters")
            )
            looped = _replay_total(
                args, static, True, fresh_counter(workdir / "loop.counters")
            )
            before, after = base, looped
        else:
            counter = fresh_counter(workdir / "counters.bin")
            server_env = shim_env(args.shim, counter)
            server_env["FF_PROTO"] = proto
            server_env["FF_READY_FILE"] = str(ready)
            server_env["FF_STATIC_ROOT"] = str(args.static_root) if static else ""
            server = spawn([str(args.server)], server_env, workdir / "server.log")
            wait_for_file(ready, 30, "server ready file", workdir / "server.log")
            ports = ready.read_text().split()
            if len(ports) != 2:
                fail("%s: malformed ready file %r" % (name, ready.read_text()))
            tcp_port = int(ports[0])
            if tcp_port <= 0:
                fail("%s: server reported no TCP port" % name)
            time.sleep(0.1)

            client_env = dict(os.environ)
            client_env.pop("FLARE_BUFRING_HANDLER", None)
            client_env.update(
                FF_PROTO=proto,
                FF_PATH="/file.txt" if static else "/",
                FF_TCP_PORT=str(tcp_port),
                FF_READY_FILE_CLIENT=str(client_ready),
                FF_GO_FILE=str(go),
                FF_DONE_FILE=str(done),
                FF_STOP_FILE=str(stop_file),
                FF_WARMUP=str(args.warmup),
                FF_REQUESTS=str(args.requests),
                # Start every measured request from a quiescent
                # connection so its allocations do not depend on how
                # the client and server happened to overlap.
                FF_REQUEST_GAP_US="2000",
            )
            client = spawn([str(args.client)], client_env, workdir / "client.log")
            wait_for_file(client_ready, 120, "client warmup", workdir / "client.log")
            time.sleep(0.05)
            before = read_counters(counter)
            go.write_text("1\n")
            _wait_until_done(client, done, time.monotonic() + 600,
                             workdir / "client.log", "%s: client" % name)
            time.sleep(0.02)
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
