#!/usr/bin/env python3
"""Resident memory held per idle connection.

Holds ``--connections`` idle connections (10000 by default) against the
flare benchmark server, once cleartext and once over TLS, and reports
the server process's resident-KiB growth per connection. The kernel's
TCP-buffer share is measured separately from ``/proc/net/sockstat``:
that counter covers both loopback endpoints, so the table labels the
pair total and a half share.

No request bytes are sent, so this is the cost of a held idle
connection (accept-path state plus, for TLS, the session state), not
the active-request cost the allocation census measures.

The holder runs in a child process of this script; the driver samples
``/proc/<server pid>`` before and after the ramp.
"""

import argparse
import asyncio
import json
import os
import resource
import signal
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

# The listener's accept backlog is 128 (TcpListener default). Keep the
# in-flight ramp well below it: a deeper burst overflows the queue and
# the kernel silently drops the established-but-unaccepted tail, so the
# server ends up holding fewer sockets than the client believes.
RAMP_CONCURRENCY = 32


def fail(message):
    print("conn memory: " + message, file=sys.stderr)
    raise SystemExit(1)


def pick_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def wait_listening(port, timeout_s, use_tls):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as raw:
                if use_tls:
                    with tls_context().wrap_socket(
                        raw, server_hostname="localhost"
                    ):
                        pass
                return
        except OSError:
            time.sleep(0.05)
    fail("server did not start listening on 127.0.0.1:%d" % port)


def proc_rss_kib(pid):
    try:
        for line in Path("/proc/%d/status" % pid).read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError as e:
        fail("cannot read /proc/%d/status: %s" % (pid, e))
    fail("no VmRSS for pid %d" % pid)


def proc_fd_count(pid):
    try:
        return len(os.listdir("/proc/%d/fd" % pid))
    except OSError as e:
        fail("cannot count fds for pid %d: %s" % (pid, e))


def sockstat_tcp_mem_pages():
    try:
        for line in Path("/proc/net/sockstat").read_text().splitlines():
            if line.startswith("TCP:"):
                fields = dict(zip(line.split()[1::2], line.split()[2::2]))
                return int(fields.get("mem", "0"))
    except OSError as e:
        fail("cannot read /proc/net/sockstat: %s" % e)
    return 0


def sample(pid):
    return {
        "rss_kib": proc_rss_kib(pid),
        "fds": proc_fd_count(pid),
        "tcp_mem_pages": sockstat_tcp_mem_pages(),
    }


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


def run_mode(server, root, mode, n, timeout_s):
    port = pick_port()
    env = dict(os.environ)
    env["FLARE_BENCH_PORT"] = str(port)
    env["FLARE_BENCH_TLS"] = "1" if mode == "tls" else "0"
    with open(root / "build" / "conn-memory-server.log", "wb") as log:
        proc = subprocess.Popen(
            [str(server)], cwd=str(root), env=env,
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        )
    holder = None
    try:
        wait_listening(port, 30, mode == "tls")
        time.sleep(2.0)  # let the readiness probe drain
        before = sample(proc.pid)

        held = root / "build" / ("conn-memory-held-%s" % mode)
        held.unlink(missing_ok=True)
        holder = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--hold",
             "--port", str(port), "--connections", str(n),
             "--mode", mode, "--held-file", str(held)],
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout_s
        while not held.exists():
            if time.monotonic() >= deadline:
                fail("%s: holder did not connect %d sockets in %d s"
                     % (mode, n, timeout_s))
            if holder.poll() is not None:
                fail("%s: holder exited %d" % (mode, holder.returncode))
            time.sleep(0.1)

        fd_deadline = time.monotonic() + 30
        while proc_fd_count(proc.pid) - before["fds"] < n:
            if time.monotonic() >= fd_deadline:
                fail("%s: server accepted %d of %d connections" % (
                    mode, proc_fd_count(proc.pid) - before["fds"], n))
            time.sleep(0.1)

        time.sleep(2.0)
        after = sample(proc.pid)
    finally:
        stop(holder)
        stop(proc)

    rss_kib = after["rss_kib"] - before["rss_kib"]
    if rss_kib <= 0:
        fail("%s: server RSS did not grow (%d -> %d KiB); the measurement"
             " is not usable" % (mode, before["rss_kib"], after["rss_kib"]))
    page = os.sysconf("SC_PAGE_SIZE")
    pair_kib = max(0, after["tcp_mem_pages"] - before["tcp_mem_pages"]) * page / 1024.0
    return {
        "mode": mode,
        "rss_kib": rss_kib,
        "kib_per_conn": rss_kib / n,
        "pair_kib_per_conn": pair_kib / n,
        "kernel_kib_per_conn": pair_kib / n / 2.0,
    }


async def _hold(port, n, tls, held):
    ctx = tls_context() if tls else None
    sem = asyncio.Semaphore(RAMP_CONCURRENCY)
    writers = []

    async def one():
        async with sem:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port, ssl=ctx),
                timeout=120,
            )
            writers.append(writer)

    await asyncio.gather(*(one() for _ in range(n)))
    Path(held).write_text("1\n")
    await asyncio.Event().wait()


def hold_main(args):
    try:
        asyncio.run(_hold(args.port, args.connections, args.mode == "tls",
                          args.held_file))
    except KeyboardInterrupt:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="")
    ap.add_argument("--root", default="")
    ap.add_argument("--connections", type=int, default=10000)
    ap.add_argument("--timeout", type=int, default=1200)
    ap.add_argument("--hold", action="store_true")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--mode", choices=("plain", "tls"), default="plain")
    ap.add_argument("--held-file", default="")
    args = ap.parse_args()

    if args.hold:
        hold_main(args)
        return

    if not sys.platform.startswith("linux"):
        fail("this tool reads /proc and is Linux-only")

    if not (1 <= args.connections <= 100000):
        fail("--connections must be within 1..100000")
    n = args.connections

    def infinite(value):
        return value == resource.RLIM_INFINITY or value < 0

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    need = n + 64
    if not infinite(soft) and soft < need:
        target = need if infinite(hard) else min(hard, need)
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        except (ValueError, OSError):
            pass
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    if not infinite(soft) and soft < need:
        fail("fd limit %d is below the %d descriptors this run needs"
             % (soft, need))

    root = Path(args.root)
    server = Path(args.server)
    (root / "build").mkdir(parents=True, exist_ok=True)

    plain = run_mode(server, root, "plain", n, args.timeout)
    print("cleartext: %d idle connections held" % n, file=sys.stderr)
    tls = run_mode(server, root, "tls", n, args.timeout)
    print("TLS: %d idle connections held" % n, file=sys.stderr)

    record = {
        "tool": "conn_memory",
        "connections": n,
        "cleartext_kib_per_conn": plain["kib_per_conn"],
        "tls_kib_per_conn": tls["kib_per_conn"],
        "cleartext_rss_kib": plain["rss_kib"],
        "tls_rss_kib": tls["rss_kib"],
        "kernel_method": "sockstat_tcp_mem_pages/2",
        "kernel_pair_kib_per_conn": tls["pair_kib_per_conn"],
        "kernel_kib_per_conn": tls["kernel_kib_per_conn"],
        "fd_limit": -1 if infinite(soft) else int(soft),
    }

    print("held-connection memory: %d idle connections" % n)
    print("%-10s %10s %12s" % ("mode", "KiB/conn", "rss_kib"))
    print("%-10s %10.3f %12d" % ("Cleartext", plain["kib_per_conn"],
                                 plain["rss_kib"]))
    print("%-10s %10.3f %12d" % ("TLS", tls["kib_per_conn"],
                                 tls["rss_kib"]))
    print("kernel TCP-buffer share per connection: %.3f KiB "
          "(sockstat mem pages, both loopback endpoints halved: %.3f KiB)"
          % (tls["kernel_kib_per_conn"], tls["pair_kib_per_conn"]))
    print("cleartext kernel pair share: %.3f KiB/conn"
          % plain["pair_kib_per_conn"])

    results = root / "benchmark" / "results"
    results.mkdir(parents=True, exist_ok=True)
    with open(results / "conn_memory.jsonl", "a") as fh:
        fh.write(json.dumps(record) + "\n")
    print("appended one record to %s" % (results / "conn_memory.jsonl"))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130)
