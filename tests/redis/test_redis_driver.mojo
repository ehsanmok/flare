"""``flare.redis`` driver against a scripted Redis in this repo.

A forked child plays the Redis server on a loopback socket (plain or TLS
from the first byte); what it answers is chosen by the key. The app is
served by a real ``HttpServer`` on an OS thread and driven by real
clients, so the whole path runs: deferred handler, pool, non-blocking
connect, TLS, AUTH, command, return or close.

Covers reuse and AUTH once per connection; every malformed, truncated and
oversized reply and every illegal reply for a command (sanitized 502 /
503 / 500, the connection closed and replaced); server errors that keep
the connection; bytes after a reply and bytes pushed into an idle
connection; the wait limit, the waiter cap and FIFO handoff; release by
peer close, deadline and drain while leased and while queued; the
connection cap under load; reconnect backoff; and TLS: verified, wrong CA,
wrong name, a plaintext server, and a server that never answers.
Standalone: it forks.

The scripted server reports what it saw over a socket pair: ``N`` a new
connection, ``D`` a connection ended, ``A`` an accepted AUTH, ``C`` a
command, ``X`` bytes that are not a command (such as a TLS ClientHello).

No forked process outlives the test: a server ends, with its
per-connection children killed and reaped, when its ``_Backend`` is
stopped or dropped, and when the test process dies. The last test checks
that no child is left.
"""

from std.atomic import Atomic
from std.ffi import OwnedDLHandle, c_int, c_size_t, c_uint, external_call
from std.memory import Layout, Pointer, alloc
from std.testing import TestSuite, assert_equal, assert_false, assert_true
from std.time import perf_counter_ns

import libc
from flare.http import (
    HttpClient,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    not_found,
    ok,
)
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.net._libc import _close, _poll, _recv, _send
from flare.net.socket import _find_flare_lib
from flare.redis import RedisCall, RedisConfig, RedisErrorKind, RedisPool
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpListener, TcpStream
from flare.tls import TlsConfig, TlsVerify
from flare.tls._server_ffi import _do_ssl_read_ex, _do_ssl_write_ex
from flare.tls.acceptor import TlsAcceptor, TlsServerConfig
from flare.utils import SIGKILL, exit, fork, kill, usleep

comptime _PASSWORD = "driver-test-pw"
comptime _CA = "tests/certs/ca.crt"
comptime _CERT = "tests/certs/server.crt"
comptime _KEY = "tests/certs/server.key"
comptime _MAX_REPLY = 64 * 1024

comptime M_PLAIN = 0
comptime M_TLS = 1
comptime M_SILENT = 2
"""Accepts, then neither reads nor writes."""
comptime M_FIRST_EOF = 3
"""Closes the first connection at once; serves the rest."""


# ── The scripted server (runs in forked children) ───────────────────────────


def _b(s: String) -> List[UInt8]:
    return List[UInt8](s.as_bytes())


def _rep(c: String, n: Int) -> String:
    var s = String()
    for _ in range(n):
        s += c
    return s^


def _event(fd: c_int, what: String):
    var b = _b(what)
    _ = _send(fd, b.unsafe_ptr(), c_size_t(1), c_int(0))


struct _Chan(Movable):
    """A blocking byte channel to the client: plain, or TLS after
    ``ssl`` is set."""

    var tcp: TcpStream
    var ssl: Int
    var lib: OwnedDLHandle
    var buf: List[UInt8]

    def __init__(out self, var tcp: TcpStream) raises:
        self.tcp = tcp^
        self.ssl = 0
        self.lib = OwnedDLHandle(_find_flare_lib())
        self.buf = List[UInt8]()

    def read_more(mut self) raises:
        var chunk = List[UInt8](length=4096, fill=0)
        var r: Int
        if self.ssl != 0:
            r = _do_ssl_read_ex(
                self.lib, self.ssl, Int(chunk.unsafe_ptr()), 4096
            )
        else:
            r = self.tcp.read(chunk.unsafe_ptr(), 4096)
        if r <= 0:
            raise Error("server: client went away")
        self.buf.extend(Span[UInt8, _](chunk)[0:r])

    def write_all(mut self, data: List[UInt8]) raises:
        if self.ssl == 0:
            self.tcp.write_all(Span[UInt8, _](data))
            return
        var sent = 0
        while sent < len(data):
            var w = _do_ssl_write_ex(
                self.lib,
                self.ssl,
                Int(data.unsafe_ptr().unsafe_offset(sent)),
                len(data) - sent,
            )
            if w <= 0:
                raise Error("server: TLS write failed")
            sent += w

    def say(mut self, s: String) raises:
        self.write_all(_b(s))

    def _line_end(self, start: Int) -> Int:
        """Index of the CR of the CRLF-ended line at ``start``, or -1."""
        var i = start
        while i + 1 < len(self.buf):
            if self.buf[i] == 13 and self.buf[i + 1] == 10:
                return i
            i += 1
        return -1

    def _try_command(mut self, mut args: List[String]) raises -> Bool:
        """Parse one whole command off the front of ``buf``."""
        if len(self.buf) == 0:
            return False
        if self.buf[0] != UInt8(ord("*")):
            raise Error("server: not a command")
        var cr = self._line_end(1)
        if cr < 0:
            return False
        var n = atol(String(unsafe_from_utf8=Span[UInt8, _](self.buf)[1:cr]))
        var i = cr + 2
        for _ in range(n):
            if i >= len(self.buf):
                return False
            if self.buf[i] != UInt8(ord("$")):
                raise Error("server: not a bulk string")
            cr = self._line_end(i + 1)
            if cr < 0:
                return False
            var l = atol(
                String(unsafe_from_utf8=Span[UInt8, _](self.buf)[i + 1 : cr])
            )
            i = cr + 2
            if i + l + 2 > len(self.buf):
                return False
            args.append(
                String(unsafe_from_utf8=Span[UInt8, _](self.buf)[i : i + l])
            )
            i += l + 2
        var rest = List[UInt8]()
        rest.extend(Span[UInt8, _](self.buf)[i:])
        self.buf = rest^
        return True

    def read_command(mut self) raises -> List[String]:
        while True:
            var args = List[String]()
            if self._try_command(args):
                return args^
            self.read_more()


def _case(name: String) -> String:
    """The scripted reply of ``case.<name>``; empty: unknown."""
    var names: List[String] = [
        "bad_type",
        "bare_lf",
        "cr_in_line",
        "lead_zero_len",
        "plus_len",
        "neg_len",
        "no_crlf_after_payload",
        "aggregate",
        "map",
        "resp3_nil",
        "resp3_blob_err",
        "double",
        "int_reply",
        "simple_reply",
        "trailing",
        "huge_len",
        "server_err",
        "oom",
        "noauth",
        "wrongpass",
        "nil_reply",
        "ok_lower",
        "queued",
        "bulk_ok",
        "two",
        "neg",
        "bulk_one",
        "int_lead_zero",
        "empty",
    ]
    var replies: List[String] = [
        "?x\r\n",
        "+OK\n",
        "+O\rK\r\n",
        "$01\r\nx\r\n",
        "$+1\r\nx\r\n",
        "$-2\r\n",
        "$1\r\nxyz\r\n",
        "*1\r\n$1\r\nx\r\n",
        "%1\r\n+a\r\n+b\r\n",
        "_\r\n",
        "!3\r\nERR\r\n",
        ",1.5\r\n",
        ":1\r\n",
        "+OK\r\n",
        "$2\r\nok\r\n+EXTRA MOCKTEXT\r\n",
        "$999999999\r\n",
        "-ERR something went wrong MOCKTEXT\r\n",
        "-OOM command not allowed MOCKTEXT\r\n",
        "-NOAUTH Authentication required MOCKTEXT\r\n",
        "-WRONGPASS invalid username-password pair MOCKTEXT\r\n",
        "$-1\r\n",
        "+ok\r\n",
        "+QUEUED\r\n",
        "$2\r\nOK\r\n",
        ":2\r\n",
        ":-1\r\n",
        "$1\r\n1\r\n",
        ":01\r\n",
        "$0\r\n\r\n",
    ]
    for i in range(len(names)):
        if names[i] == name:
            return replies[i]
    return ""


def _default_reply(cmd: String) -> String:
    if cmd == "SET":
        return "+OK\r\n"
    if cmd == "DEL":
        return ":0\r\n"
    return "$-1\r\n"


def _answer(
    mut chan: _Chan, cmd: String, key: String, size: Int
) raises -> Bool:
    """Reply to one command (``size``: the bytes of a SET value); False
    to close the connection."""
    var parts = key.split(".")
    var verb = String(parts[0])
    var arg = String(parts[1]) if len(parts) > 1 else String("")
    if verb == "len":
        # a SET whose value must have arrived whole
        if size == atol(arg):
            chan.say("+OK\r\n")
        else:
            chan.say("-ERR wrong value length MOCKTEXT\r\n")
    elif verb == "hit":
        chan.say("$" + String(arg.byte_length()) + "\r\n" + arg + "\r\n")
    elif verb == "one":
        chan.say(":1\r\n")
    elif verb == "big":
        var n = atol(arg)
        chan.say("$" + String(n) + "\r\n" + _rep("x", n) + "\r\n")
    elif verb == "delay":
        usleep(atol(arg) * 1000)
        chan.say(_default_reply(cmd))
    elif verb == "drip":
        var whole = _b("$5\r\nhello\r\n")
        for i in range(len(whole)):
            var one = List[UInt8]()
            one.append(whole[i])
            chan.write_all(one)
            usleep(3_000)
    elif verb == "case":
        if arg == "eof":
            return False
        if arg == "truncated_payload":
            chan.say("$10\r\nabc")
            return False
        if arg == "truncated_header":
            chan.say("$1")
            return False
        if arg == "truncated_crlf":
            chan.say("$3\r\nabc\r")
            return False
        if arg == "huge_len_body":
            chan.say("$70000\r\n" + _rep("x", 70000) + "\r\n")
        elif arg == "long_line":
            chan.say("+" + _rep("a", 2000))
        elif arg == "long_line_crlf":
            chan.say("+" + _rep("a", 2000) + "\r\n")
        elif arg == "idle_garbage":
            chan.say("$2\r\nok\r\n")
            # bytes pushed into a connection that sits idle in the pool
            usleep(250_000)
            chan.say("+LATE MOCKTEXT\r\n")
        else:
            var reply = _case(arg)
            if reply.byte_length() == 0:
                raise Error("server: unknown case " + arg)
            chan.say(reply)
    else:
        chan.say(_default_reply(cmd))
    return True


def _serve_conn(var tcp: TcpStream, mode: Int, ev: c_int) raises:
    var fd = Int(tcp.fd())
    tcp.set_recv_timeout(15_000)  # an orphaned child must not linger
    var chan = _Chan(tcp^)
    if mode == M_SILENT:
        usleep(5_000_000)
        chan.buf.clear()  # the socket stays open until here
        return
    if mode == M_TLS:
        var acc = TlsAcceptor(TlsServerConfig(_CERT, _KEY))
        chan.ssl = acc.handshake_fd(fd)[0]
    var authed = False
    while True:
        var args: List[String]
        try:
            args = chan.read_command()
        except e:
            if Bool(String(e).find("not a")):
                _event(ev, "X")
                chan.say("-ERR Protocol error MOCKTEXT\r\n")
            return
        var cmd = args[0].upper()
        if cmd == "AUTH":
            if args[len(args) - 1] == _PASSWORD:
                authed = True
                _event(ev, "A")
                chan.say("+OK\r\n")
            else:
                chan.say(
                    "-WRONGPASS invalid username-password pair MOCKTEXT\r\n"
                )
            continue
        _event(ev, "C")
        if not authed:
            chan.say("-NOAUTH Authentication required MOCKTEXT\r\n")
            continue
        var size = args[2].byte_length() if len(args) > 2 else -1
        if not _answer(chan, cmd, args[1], size):
            return


comptime _WNOHANG = 1


def _wait(pid: Int, options: Int) -> Int:
    """``waitpid(2)``: the reaped pid, 0 when ``_WNOHANG`` found a child
    still running, -1 with no such child. ``pid`` -1 is any child."""
    var status: c_int = 0
    return Int(libc.waitpid(c_int(pid), Pointer(to=status), c_int(options)))


def _signal_group(pgid: Int, sig: Int) -> Int:
    """``kill(2)`` on a process group; refuses ``pgid <= 1``."""
    if pgid <= 1:
        return -1
    return Int(external_call["kill", c_int](c_int(-pgid), c_int(sig)))


def _socketpair(mut fds: List[c_int]) -> Int:
    # AF_UNIX, SOCK_STREAM
    return Int(
        external_call["socketpair", c_int](
            c_int(1), c_int(1), c_int(0), fds.unsafe_ptr()
        )
    )


def _accept_loop(listener: TcpListener, mode: Int, life: c_int, ev: c_int):
    """Serve each connection in a child until ``life`` reports that its
    peer closed, then kill and reap every child still running."""
    var kids = List[Int]()
    var first = True
    # two pollfd: {int fd; short events; short revents}
    var pfd = List[Int32](length=4, fill=0)
    while True:
        pfd[0] = Int32(listener.as_raw_fd())
        pfd[1] = 1  # POLLIN
        pfd[2] = Int32(life)
        pfd[3] = 1
        var n = _poll(
            pfd.unsafe_ptr().unsafe_bitcast[UInt8](), c_uint(2), c_int(200)
        )
        while True:
            var done = _wait(-1, _WNOHANG)
            if done <= 0:
                break
            for i in range(len(kids)):
                if kids[i] == done:
                    _ = kids.pop(i)
                    break
        if n < 0 or Int(pfd[3]) >> 16 != 0:
            break
        if Int(pfd[1]) >> 16 == 0:
            continue
        try:
            var tcp = listener.accept()
            if mode == M_FIRST_EOF and first:
                first = False
                tcp.close()
                continue
            var kid = fork()
            if kid == 0:
                _event(ev, "N")
                try:
                    _serve_conn(tcp^, mode, ev)
                except:
                    pass
                _event(ev, "D")
                exit()
            else:
                tcp.close()
                if kid > 0:
                    kids.append(kid)
        except:
            break
    for i in range(len(kids)):
        _ = kill(kids[i], SIGKILL)
        _ = _wait(kids[i], 0)


@fieldwise_init
struct _Seen(Copyable, ImplicitlyCopyable):
    """What the scripted server has reported so far."""

    var conns: Int
    var ended: Int
    var auths: Int
    var cmds: Int
    var junk: Int
    var peak: Int
    """Most connections open at once."""


struct _Backend(Movable):
    """The forked scripted server: an accept loop with one child per
    connection, in a process group of its own.

    It ends when the test's end of its life socket closes: at ``stop``,
    when this value is dropped (a test that raised), and when the test
    process dies in any way."""

    var pid: Int
    var life: Int
    var seen: _Seen

    def __init__(out self, listener: TcpListener, mode: Int) raises:
        var fds = List[c_int](length=2, fill=c_int(-1))
        if _socketpair(fds) != 0:
            raise Error("redis driver test: socketpair failed")
        var pid = fork()
        if pid < 0:
            _ = _close(fds[0])
            _ = _close(fds[1])
            raise Error("redis driver test: fork failed")
        if pid == 0:
            _ = external_call["setpgid", c_int](c_int(0), c_int(0))
            _ = _close(fds[1])
            _accept_loop(listener, mode, fds[0], fds[0])
            exit()
        # also set here: the group exists as soon as fork returns
        _ = external_call["setpgid", c_int](c_int(pid), c_int(pid))
        _ = _close(fds[0])
        self.pid = pid
        self.life = Int(fds[1])
        self.seen = _Seen(0, 0, 0, 0, 0, 0)

    def see(mut self) -> _Seen:
        """Fold in every event reported since the last call."""
        var buf = List[UInt8](length=4096, fill=0)
        while True:
            # MSG_DONTWAIT
            var n = Int(
                _recv(
                    c_int(self.life),
                    buf.unsafe_ptr(),
                    c_size_t(4096),
                    c_int(64),
                )
            )
            if n <= 0:
                break
            for i in range(n):
                var c = chr(Int(buf[i]))
                if c == "N":
                    self.seen.conns += 1
                elif c == "D":
                    self.seen.ended += 1
                elif c == "A":
                    self.seen.auths += 1
                elif c == "C":
                    self.seen.cmds += 1
                elif c == "X":
                    self.seen.junk += 1
                self.seen.peak = max(
                    self.seen.peak, self.seen.conns - self.seen.ended
                )
        return self.seen

    def stop(mut self) raises:
        """End the server, reap it and check that none of its processes
        is left. Does nothing the second time."""
        if self.pid <= 0:
            return
        var pid = self.pid
        self.pid = 0
        _ = _close(c_int(self.life))
        var reaped = 0
        for _ in range(500):
            reaped = _wait(pid, _WNOHANG)
            if reaped != 0:
                break
            usleep(10_000)
        if reaped == 0:
            _ = _signal_group(pid, SIGKILL)
            _ = _wait(pid, 0)
            raise Error(
                "redis driver test: the server did not end when stopped"
            )
        if _signal_group(pid, 0) == 0:
            _ = _signal_group(pid, SIGKILL)
            raise Error("redis driver test: a server process outlived its test")

    def __deinit__(deinit self):
        try:
            self.stop()
        except e:
            print(e)


# ── The app ─────────────────────────────────────────────────────────────────


struct CacheOp(Pending):
    var call: RedisCall
    var op: Int  # 0 get, 1 set, 2 del

    def __init__(out self, var call: RedisCall, op: Int):
        self.call = call^
        self.op = op

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        var text = String()
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
            text = String(e)
        if kind == RedisErrorKind.UNAVAILABLE or kind == RedisErrorKind.LIMIT:
            return Poll.ready(
                Response(status=503, reason="Service Unavailable")
            )
        if kind == RedisErrorKind.PROTOCOL:
            return Poll.ready(Response(status=502, reason="Bad Gateway"))
        if kind != 0:
            raise Error("redis failed: " + text)  # -> sanitized 500
        if not done:
            return self.call.wait()
        var r = self.call.take_reply()
        if self.op == 1:
            return Poll.ready(Response(status=204, reason="No Content"))
        if self.op == 2:
            if r.deleted() == 0:
                return Poll.ready(not_found())
            return Poll.ready(Response(status=204, reason="No Content"))
        if r.is_nil():
            return Poll.ready(not_found())
        return Poll.ready(ok(String(r.text())))

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection once


@fieldwise_init
struct App(Copyable, Handler):
    """``/stats``, else the last path segment is the key (the server's
    script): GET, PUT (SET with a TTL) or DELETE."""

    var pool: RedisPool

    def serve(self, req: Request) raises -> Response:
        if req.url.endswith("/stats"):
            var st = self.pool.stats()
            var f = [
                st.open,
                st.idle,
                st.leased,
                st.waiting,
                st.opened,
                st.closed,
                st.calls_ok,
                st.calls_failed,
                st.broken,
                st.peak_open,
            ]
            var s = String()
            for v in f:
                s += String(v) + " "
            return ok(s)
        var parts = req.url.split("/")
        var key = String(parts[len(parts) - 1])
        if req.method == "PUT":
            return defer(CacheOp(self.pool.set(key, req.body, px_ms=1000), 1))
        if req.method == "DELETE":
            return defer(CacheOp(self.pool.delete(key), 2))
        return defer(CacheOp(self.pool.get(key), 0))


def _app(
    port: UInt16,
    k: Int,
    tls: Optional[TlsConfig] = None,
    max_wait_ms: Int = 5_000,
    max_waiters: Int = 64,
    password: String = _PASSWORD,
    max_reply: Int = _MAX_REPLY,
) raises -> App:
    return App(
        RedisPool(
            RedisConfig(
                addr=SocketAddr.localhost(port),
                user="app" if password.byte_length() > 0 else "",
                password=password,
                tls=tls.copy(),
                max_connections=k,
                max_reply_bytes=max_reply,
                max_wait_ms=max_wait_ms,
                max_waiters=max_waiters,
            )
        )
    )


# ── An HttpServer on an OS thread ───────────────────────────────────────────

comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]


struct _Run(Movable):
    var srv: Int
    var app: App
    var started: Int
    var workers: Int

    def __init__(out self, srv: Int, var app: App, workers: Int = 1):
        self.srv = srv
        self.app = app^
        self.workers = workers
        var p = alloc(Layout[Int64](length=1)).unsafe_leak()
        p[] = Int64(0)
        self.started = Int(p)


def _flag(addr: Int) -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
    return Pointer[Scalar[DType.int64], MutUntrackedOrigin](
        unsafe_from_address=addr
    )


def _serve_entry(arg: _Opaque) -> _Opaque:
    var run = arg.unsafe_bitcast[_Run]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=run[].srv
    )
    var app = run[].app.copy()
    var workers = run[].workers
    Atomic[Int64].store(_flag(run[].started), Int64(1))
    try:
        if workers > 1:
            srv[].serve(app^, num_workers=workers, pin_cores=False)
        else:
            srv[].serve(app^)
    except e:
        print("redis driver test: serve raised:", e)
    return _Opaque(unsafe_from_address=1)


def _start(mut run: _Run) raises -> ThreadHandle:
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    for _ in range(5_000):
        if Int(Atomic[Int64].load(_flag(run.started))) == 1:
            _ = libc_nanosleep_ms(100)
            return th^
        _ = libc_nanosleep_ms(1)
    raise Error("serve thread did not start")


def _stop(mut srv: HttpServer, mut th: ThreadHandle) raises:
    _ = srv.drain(timeout_ms=0)
    th.join()


def _base(srv: HttpServer) -> String:
    return "http://127.0.0.1:" + String(srv.local_addr().port)


def _now_ms() -> Int:
    return Int(perf_counter_ns() // 1_000_000)


@fieldwise_init
struct _St(Copyable, ImplicitlyCopyable):
    var open: Int
    var idle: Int
    var leased: Int
    var waiting: Int
    var opened: Int
    var closed: Int
    var calls_ok: Int
    var calls_failed: Int
    var broken: Int
    var peak_open: Int


def _stats(base: String, k: Int) raises -> _St:
    var r = HttpClient().get(base + "/stats")
    assert_equal(r.status, 200, "/stats")
    var f = r.text().split(" ")
    var v = List[Int]()
    for i in range(10):
        v.append(atol(String(f[i])))
    var st = _St(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9])
    assert_equal(st.open, st.idle + st.leased, "open == idle + leased")
    assert_equal(st.opened - st.closed, st.open, "opened - closed == open")
    assert_true(st.open <= k and st.peak_open <= k, "cap")
    if st.waiting > 0:
        assert_equal(st.idle, 0, "idle while waiting")
    return st


def _settle(
    base: String, k: Int, leased: Int = 0, waiting: Int = 0
) raises -> _St:
    """Poll /stats until ``leased`` and ``waiting`` are reached."""
    var st = _stats(base, k)
    var waited = 0
    while (st.leased != leased or st.waiting != waiting) and waited < 5_000:
        _ = libc_nanosleep_ms(10)
        waited += 10
        st = _stats(base, k)
    assert_equal(st.leased, leased, "leased never reached")
    assert_equal(st.waiting, waiting, "waiting never reached")
    if leased == 0 and waiting == 0:
        assert_equal(st.broken, 0, "broken when no call runs")
    return st


def _get(base: String, key: String) raises -> Response:
    return HttpClient().get(base + "/k/" + key)


def _put(base: String, key: String, value: String = "v") raises -> Response:
    return HttpClient().put(base + "/k/" + key, value)


def _del(base: String, key: String) raises -> Response:
    return HttpClient().delete(base + "/k/" + key)


def _raw(port: UInt16, key: String) raises -> TcpStream:
    var c = TcpStream.connect(SocketAddr.localhost(port))
    c.write_all(
        (
            "GET /k/"
            + key
            + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        ).as_bytes()
    )
    return c^


def _raw_reply(mut c: TcpStream) raises -> String:
    """Status and body of a ``Connection: close`` reply: ``"200 body"``."""
    var buf = List[UInt8](length=4096, fill=0)
    var got = List[UInt8]()
    while True:
        var n: Int
        try:
            n = c.read(buf.unsafe_ptr(), 4096)
        except:
            break
        if n <= 0:
            break
        got.extend(Span[UInt8, _](buf)[0:n])
    var s = String(unsafe_from_utf8=Span[UInt8, _](got))
    var cut = s.find("\r\n\r\n").or_else(-1)
    if s.byte_length() < 12 or cut < 0:
        return s
    return String(s[byte=9:12]) + " " + String(s[byte = cut + 4 :])


def _sanitized(body: String, what: String) raises:
    """No server text, error kind or flare internals in a peer body."""
    var l = body.lower()
    var bads: List[String] = [
        "mocktext",
        "redis",
        "wrongpass",
        "noauth",
        "oom",
        "protocol",
        "limit",
        "auth",
        "err ",
        "pool",
        "password",
        _PASSWORD,
    ]
    for bad in bads:
        assert_false(Bool(l.find(bad)), what + ": body leaks '" + bad + "'")


struct _Env(Movable):
    """One scripted server plus one HTTP server whose pool points at it."""

    var backend: _Backend
    var serving: Bool
    var srv: HttpServer
    var run: _Run
    var th: ThreadHandle
    var base: String
    var port: UInt16

    def __init__(
        out self,
        mode: Int,
        k: Int,
        tls: Optional[TlsConfig] = None,
        max_wait_ms: Int = 5_000,
        max_waiters: Int = 64,
        timeout_ms: Int = 5_000,
        password: String = _PASSWORD,
        max_reply: Int = _MAX_REPLY,
        workers: Int = 1,
    ) raises:
        var listener = TcpListener.bind(SocketAddr.localhost(0))
        var redis_port = listener.local_addr().port
        # fork before any thread exists in this test
        self.backend = _Backend(listener, mode)
        listener.close()
        self.serving = False
        self.srv = HttpServer.bind(
            SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=timeout_ms)
        )
        self.run = _Run(
            Int(Pointer[HttpServer, _](to=self.srv)),
            _app(
                redis_port,
                k,
                tls.copy(),
                max_wait_ms,
                max_waiters,
                password,
                max_reply,
            ),
            workers,
        )
        self.th = _start(self.run)
        self.serving = True
        self.base = _base(self.srv)
        self.port = self.srv.local_addr().port

    def seen(mut self) -> _Seen:
        """The server's report, once it has had time to send it."""
        _ = libc_nanosleep_ms(60)
        return self.backend.see()

    def stop(mut self) raises:
        try:
            if self.serving:
                self.serving = False
                _stop(self.srv, self.th)
        finally:
            self.backend.stop()

    def __deinit__(deinit self):
        # a test that raised never reached stop()
        try:
            self.stop()
        except e:
            print(e)


# ═════════════════════════════════════════════════════════════════════════════
# Commands, reuse, AUTH
# ═════════════════════════════════════════════════════════════════════════════


def test_commands_reuse_one_connection_and_auth_once() raises:
    var e = _Env(M_PLAIN, 1)
    assert_equal(_put(e.base, "plain.a").status, 204, "SET")
    var r = _get(e.base, "hit.hello")
    assert_equal(r.status, 200, "GET hit")
    assert_equal(r.text(), "hello")
    assert_equal(_get(e.base, "plain.a").status, 404, "GET nil")
    assert_equal(_del(e.base, "one.a").status, 204, "DEL :1")
    assert_equal(_del(e.base, "plain.a").status, 404, "DEL :0")
    r = _get(e.base, "case.empty")
    assert_equal(r.status, 200, "an empty value is a hit")
    assert_equal(r.text(), "")
    # a reply that arrives one byte at a time
    assert_equal(_get(e.base, "drip.x").text(), "hello")
    # a reply that takes several reads, just under max_reply_bytes
    r = _get(e.base, "big.60000")
    assert_equal(r.status, 200)
    assert_equal(r.text().byte_length(), 60000)
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "one connection for sequential calls")
    assert_equal(st.closed, 0)
    assert_equal(st.idle, 1)
    assert_equal(st.calls_ok, 8)
    assert_equal(st.calls_failed, 0)
    var seen = e.seen()
    assert_equal(seen.conns, 1)
    assert_equal(seen.auths, 1, "AUTH once per connection")
    assert_equal(seen.cmds, 8)
    e.stop()


def test_large_set_is_written_whole_across_partial_writes() raises:
    """A value far larger than a socket buffer leaves in several writes,
    plain and over TLS, and arrives whole; the connection is reused."""
    comptime N = 6 * 1024 * 1024
    var value = _rep("0123456789abcdef", N // 16)
    for m in range(2):
        var tls = Optional[TlsConfig](_verified()) if m == 1 else None
        var e = _Env(
            M_TLS if m == 1 else M_PLAIN, 1, tls.copy(), max_reply=8 << 20
        )
        for _ in range(2):
            assert_equal(
                _put(e.base, "len." + String(N), value).status, 204, "big SET"
            )
        assert_equal(_get(e.base, "hit.after").text(), "after")
        var st = _settle(e.base, 1)
        assert_equal(st.opened, 1, "one connection for all three")
        assert_equal(st.calls_failed, 0)
        e.stop()


def test_wrong_password_is_auth_and_closes() raises:
    var e = _Env(M_PLAIN, 1, password="not-the-password")
    var r = _get(e.base, "plain.a")
    assert_equal(r.status, 500, "AUTH -> sanitized 500")
    _sanitized(r.text(), "wrong password")
    assert_false(Bool(r.text().find("not-the-password")))
    var st = _settle(e.base, 1)
    assert_equal(st.open, 0, "a refused AUTH closes the connection")
    assert_equal(st.closed, 1)
    # AUTH opens no backoff window: the next call tries again and fails
    assert_equal(_get(e.base, "plain.b").status, 500)
    assert_equal(_settle(e.base, 1).opened, 2)
    var seen = e.seen()
    assert_equal(seen.auths, 0)
    assert_equal(seen.cmds, 0, "no command before AUTH succeeded")
    e.stop()


def test_noauth_reply_to_a_command_is_auth_and_closes() raises:
    # no password configured, the server wants one
    var e = _Env(M_PLAIN, 1, password="")
    var r = _get(e.base, "plain.a")
    assert_equal(r.status, 500, "NOAUTH -> sanitized 500")
    _sanitized(r.text(), "noauth")
    var st = _settle(e.base, 1)
    assert_equal(st.open, 0, "NOAUTH closes the connection")
    assert_equal(st.calls_failed, 1)
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Fail closed
# ═════════════════════════════════════════════════════════════════════════════


def _expect(
    mut e: _Env, method: String, key: String, want: Int, closes: Bool
) raises:
    var before = _settle(e.base, 1)
    var r: Response
    if method == "PUT":
        r = _put(e.base, key)
    elif method == "DELETE":
        r = _del(e.base, key)
    else:
        r = _get(e.base, key)
    var what = method + " " + key
    assert_equal(r.status, want, what)
    _sanitized(r.text(), what)
    var after = _settle(e.base, 1)
    if closes:
        assert_equal(after.closed, before.closed + 1, what + ": closed once")
        assert_equal(after.open, 0, what + ": not kept")
        # the next request gets exactly one fresh connection, at once
        assert_equal(_get(e.base, "plain.next").status, 404, what + ": next")
        var nx = _settle(e.base, 1)
        assert_equal(nx.opened, after.opened + 1, what + ": one new connection")
    else:
        assert_equal(after.closed, before.closed, what + ": kept")
        assert_equal(after.opened, before.opened, what + ": reused")
        assert_equal(after.idle, 1)


def test_malformed_truncated_and_oversized_replies_fail_closed() raises:
    var e = _Env(M_PLAIN, 1)
    assert_equal(_get(e.base, "plain.warm").status, 404)
    # malformed, or not a reply GET accepts: PROTOCOL -> 502, closed
    var malformed: List[String] = [
        "bad_type",
        "bare_lf",
        "cr_in_line",
        "lead_zero_len",
        "plus_len",
        "neg_len",
        "no_crlf_after_payload",
        "aggregate",
        "map",
        "resp3_nil",
        "resp3_blob_err",
        "double",
        "int_reply",
        "simple_reply",
        "truncated_payload",
        "truncated_header",
        "truncated_crlf",
    ]
    for name in malformed:
        _expect(e, "GET", "case." + name, 502, True)
    # oversized: LIMIT -> 503, closed
    var oversized: List[String] = [
        "huge_len",
        "huge_len_body",
        "long_line",
        "long_line_crlf",
    ]
    for name in oversized:
        _expect(e, "GET", "case." + name, 503, True)
    # EOF before any reply byte: UNAVAILABLE -> 503, closed, no backoff
    _expect(e, "GET", "case.eof", 503, True)
    # a server error: sanitized 500, the connection is reused
    _expect(e, "GET", "case.server_err", 500, False)
    _expect(e, "GET", "case.oom", 500, False)
    _expect(e, "PUT", "case.server_err", 500, False)
    _expect(e, "DELETE", "case.server_err", 500, False)
    # NOAUTH / WRONGPASS to a command: AUTH -> 500, closed
    _expect(e, "GET", "case.noauth", 500, True)
    _expect(e, "GET", "case.wrongpass", 500, True)
    # SET accepts +OK only
    var set_bad: List[String] = [
        "nil_reply",
        "ok_lower",
        "queued",
        "bulk_ok",
        "int_reply",
    ]
    for name in set_bad:
        _expect(e, "PUT", "case." + name, 502, True)
    # DEL accepts :0 and :1 only
    var del_bad: List[String] = [
        "two",
        "neg",
        "bulk_one",
        "int_lead_zero",
        "ok_lower",
        "nil_reply",
    ]
    for name in del_bad:
        _expect(e, "DELETE", "case." + name, 502, True)
    var st = _settle(e.base, 1)
    assert_true(st.calls_failed >= 38)
    assert_true(st.peak_open <= 1)
    assert_equal(e.srv.park_stats().parked, 0)
    e.stop()


def test_bytes_after_a_reply_close_the_connection() raises:
    var e = _Env(M_PLAIN, 1)
    assert_equal(_get(e.base, "plain.warm").status, 404)
    var before = _settle(e.base, 1)
    # read with the reply: 502. Arriving later: the call succeeded and the
    # idle check closes the connection. Either way it is never reused.
    var r = _get(e.base, "case.trailing")
    assert_true(r.status == 502 or r.status == 200, "trailing bytes")
    _sanitized(r.text(), "trailing")
    _ = libc_nanosleep_ms(100)
    assert_equal(_get(e.base, "plain.after").status, 404)
    var after = _settle(e.base, 1)
    assert_equal(after.closed, before.closed + 1, "closed once")
    assert_equal(after.opened, before.opened + 1, "never reused")
    e.stop()


def test_dirty_idle_connection_is_replaced_without_failing() raises:
    var e = _Env(M_PLAIN, 1)
    var r = _get(e.base, "case.idle_garbage")
    assert_equal(r.status, 200)
    assert_equal(r.text(), "ok")
    var st0 = _settle(e.base, 1)
    assert_equal(st0.idle, 1)
    _ = libc_nanosleep_ms(600)  # the server pushes bytes meanwhile
    r = _get(e.base, "hit.fresh")
    assert_equal(r.status, 200, "the idle check must replace it")
    assert_equal(r.text(), "fresh", "never the pushed bytes")
    var st = _settle(e.base, 1)
    assert_equal(st.closed - st0.closed, 1)
    assert_equal(st.opened - st0.opened, 1)
    assert_equal(st.calls_failed, 0, "no call failed")
    assert_equal(e.seen().auths, 2, "AUTH again on the replacement")
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Release while a command is in flight or queued
# ═════════════════════════════════════════════════════════════════════════════


def test_peer_close_and_deadline_close_the_connection() raises:
    var e = _Env(M_PLAIN, 1, timeout_ms=400)
    comptime N = 3
    for i in range(N):
        # peer FIN with the command in flight
        var c = _raw(e.port, "delay.3000.a")
        _ = _settle(e.base, 1, leased=1)
        c.close()
        var st = _settle(e.base, 1)
        assert_equal(st.open, 0, "an abandoned command closes its connection")
        # the next command gets its own reply, never the abandoned one's
        var r = _get(e.base, "hit.v" + String(i))
        assert_equal(r.status, 200)
        assert_equal(r.text(), "v" + String(i))
        # deadline with the command in flight
        assert_equal(_get(e.base, "delay.3000.b").status, 504)
        st = _settle(e.base, 1)
        assert_equal(st.open, 0)
        assert_equal(_get(e.base, "hit.z").text(), "z")
    var st = _settle(e.base, 1)
    assert_equal(st.closed, 2 * N, "one close per abandoned command")
    assert_equal(st.opened, 2 * N + 1, "one replacement per close")
    assert_equal(st.idle, 1)
    assert_equal(st.calls_failed, 2 * N)
    assert_equal(st.calls_ok, 2 * N)
    assert_true(st.peak_open <= 1)
    var ps = e.srv.park_stats()
    assert_equal(ps.released_peer, N, "each FIN released exactly once")
    assert_equal(ps.released_timeout, N)
    assert_equal(ps.parked, 0)
    assert_equal(
        ps.admitted,
        ps.completed
        + ps.released_peer
        + ps.released_timeout
        + ps.released_shutdown
        + ps.released_error
        + ps.parked,
        "park conservation",
    )
    e.stop()


def test_deadline_and_peer_close_while_queued() raises:
    var e = _Env(M_PLAIN, 1, timeout_ms=600)
    # Both the holder and the queued call run into the deadline. When the
    # holder is released its slot goes to the queued call, which opens a
    # fresh connection and is then released too: neither is ever kept.
    var h = _raw(e.port, "delay.3000.h")
    _ = _settle(e.base, 1, leased=1)
    var q = _raw(e.port, "delay.3000.q")
    _ = _settle(e.base, 1, leased=1, waiting=1)
    assert_equal(_raw_reply(h), "504 ")
    assert_equal(_raw_reply(q), "504 ")
    var st = _settle(e.base, 1)
    assert_equal(st.open, 0, "a connection with a command in flight was kept")
    assert_equal(st.calls_ok, 0)
    assert_equal(st.calls_failed, 2)
    assert_equal(e.srv.park_stats().parked, 0)
    # peer FIN while queued: the waiter leaves, the holder is unaffected
    var hold = _raw(e.port, "delay.450.h")
    _ = _settle(e.base, 1, leased=1)
    var cmds = e.seen().cmds
    var gone = _raw(e.port, "hit.gone")
    _ = _settle(e.base, 1, leased=1, waiting=1)
    gone.close()
    _ = _settle(e.base, 1, leased=1, waiting=0)
    assert_equal(_raw_reply(hold), "404 Not Found", "the holder completes")
    st = _settle(e.base, 1)
    assert_equal(st.idle, 1, "a clean lease returns to idle")
    assert_equal(e.seen().cmds, cmds, "the dropped waiter sent nothing")
    assert_equal(e.srv.park_stats().parked, 0)
    e.stop()


def test_drain_releases_leased_and_queued() raises:
    var e = _Env(M_PLAIN, 1, timeout_ms=20_000)
    var a = _raw(e.port, "delay.3000.a")
    _ = _settle(e.base, 1, leased=1)
    var q1 = _raw(e.port, "hit.q1")
    var q2 = _raw(e.port, "hit.q2")
    _ = _settle(e.base, 1, leased=1, waiting=2)
    _ = e.srv.drain(timeout_ms=300)
    e.th.join()
    var ps = e.srv.park_stats()
    assert_equal(ps.parked, 0, "nothing parked after drain")
    assert_true(ps.released_shutdown >= 3, "all three parked calls released")
    a.close()
    q1.close()
    q2.close()
    e.serving = False
    e.stop()


def test_drain_as_the_holder_finishes() raises:
    """The holder's reply and the drain race: a waiter may be handed the
    connection and released before it is ever polled."""
    var e = _Env(M_PLAIN, 1, timeout_ms=20_000)
    var h = _raw(e.port, "delay.200.h")
    _ = _settle(e.base, 1, leased=1)
    var w1 = _raw(e.port, "delay.3000.w1")
    var w2 = _raw(e.port, "delay.3000.w2")
    _ = _settle(e.base, 1, leased=1, waiting=2)
    _ = libc_nanosleep_ms(150)
    _ = e.srv.drain(timeout_ms=200)
    e.th.join()
    var ps = e.srv.park_stats()
    assert_equal(ps.parked, 0, "nothing parked after drain")
    assert_equal(
        ps.admitted,
        ps.completed
        + ps.released_peer
        + ps.released_timeout
        + ps.released_shutdown
        + ps.released_error
        + ps.parked,
        "park conservation",
    )
    h.close()
    w1.close()
    w2.close()
    e.serving = False
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Wait limit, waiter cap, handoff, the cap under load
# ═════════════════════════════════════════════════════════════════════════════


def test_wait_limit_and_waiter_cap() raises:
    var e = _Env(M_PLAIN, 1, max_wait_ms=150, max_waiters=1)
    var hold = _raw(e.port, "delay.900.h")
    _ = _settle(e.base, 1, leased=1)
    var w = _raw(e.port, "hit.w")
    _ = _settle(e.base, 1, leased=1, waiting=1)
    # the queue is full: refused at once, never queued
    var t0 = _now_ms()
    var r = _get(e.base, "hit.x")
    assert_equal(r.status, 503, "waiter max_waiters + 1")
    assert_true(_now_ms() - t0 < 120, "the waiter-cap 503 must not wait")
    _sanitized(r.text(), "max_waiters")
    # the queued call expires after max_wait_ms with a 503
    assert_equal(_raw_reply(w), "503 ")
    assert_true(_now_ms() - t0 >= 100, "the queued call did wait")
    var st = _settle(e.base, 1, leased=1)
    assert_equal(st.opened, 1, "no waiter ever opened a connection")
    assert_equal(_raw_reply(hold), "404 Not Found", "the holder is unaffected")
    st = _settle(e.base, 1)
    assert_equal(st.idle, 1)
    assert_equal(e.srv.park_stats().parked, 0)
    e.stop()


def test_freed_connection_goes_to_the_oldest_live_waiter() raises:
    var e = _Env(M_PLAIN, 1, max_wait_ms=10_000)
    var hold = _raw(e.port, "delay.500.h")
    _ = _settle(e.base, 1, leased=1)
    var w1 = _raw(e.port, "hit.1")
    _ = _settle(e.base, 1, leased=1, waiting=1)
    var wx = _raw(e.port, "hit.x")
    _ = _settle(e.base, 1, leased=1, waiting=2)
    var w3 = _raw(e.port, "hit.3")
    _ = _settle(e.base, 1, leased=1, waiting=3)
    wx.close()  # leaves the queue; never leases
    _ = _settle(e.base, 1, leased=1, waiting=2)
    assert_equal(_raw_reply(hold), "404 Not Found")
    assert_equal(_raw_reply(w1), "200 1")
    assert_equal(_raw_reply(w3), "200 3")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "every waiter reused the one connection")
    assert_equal(st.calls_ok, 3)
    assert_equal(st.calls_failed, 1, "the cancelled waiter")
    assert_equal(st.idle, 1)
    assert_equal(e.seen().cmds, 3, "the cancelled waiter sent nothing")
    e.stop()


def test_pool_cap_under_load() raises:
    comptime K = 2
    comptime CLIENTS = 12
    var e = _Env(M_PLAIN, K, max_wait_ms=10_000, timeout_ms=20_000)
    var cs = List[TcpStream]()
    for i in range(CLIENTS):
        cs.append(_raw(e.port, "delay.40.c" + String(i)))
    var saw_waiting = False
    for _ in range(20):
        var st = _stats(e.base, K)  # the invariants are checked inside
        saw_waiting = saw_waiting or st.waiting > 0
        _ = libc_nanosleep_ms(5)
    for i in range(CLIENTS):
        assert_equal(_raw_reply(cs[i]), "404 Not Found", "client " + String(i))
    var st = _settle(e.base, K)
    assert_true(saw_waiting, "the queue was used")
    assert_equal(st.peak_open, K, "the cap was reached")
    assert_equal(st.opened, K, "never more than the cap")
    assert_equal(st.calls_ok, CLIENTS)
    var seen = e.seen()
    assert_equal(seen.peak, K, "the server never saw more than the cap")
    assert_equal(seen.cmds, CLIENTS)
    assert_equal(e.srv.park_stats().parked, 0)
    e.stop()


def test_pool_cap_per_worker_with_several_workers() raises:
    """Four workers share one pool handle: each keeps its own sub-pool
    within the cap, so the server never sees more than k x workers."""
    comptime K = 2
    comptime WORKERS = 4
    comptime CLIENTS = 40
    var e = _Env(
        M_PLAIN, K, max_wait_ms=10_000, timeout_ms=20_000, workers=WORKERS
    )
    var cs = List[TcpStream]()
    for i in range(CLIENTS):
        cs.append(_raw(e.port, "delay.30.c" + String(i)))
    for _ in range(30):
        _ = _stats(e.base, K)  # whichever worker answers stays within K
        _ = libc_nanosleep_ms(3)
    for i in range(CLIENTS):
        assert_equal(_raw_reply(cs[i]), "404 Not Found", "client " + String(i))
    for _ in range(4 * WORKERS):
        var st = _settle(e.base, K)
        assert_true(st.peak_open <= K, "a worker went over its cap")
        assert_equal(st.calls_failed, 0)
    var seen = e.seen()
    assert_equal(seen.cmds, CLIENTS, "every command reached the server once")
    assert_true(seen.peak <= K * WORKERS, "more connections than k x workers")
    assert_true(seen.peak > K, "more than one worker used the pool")
    var ps = e.srv.park_stats()
    assert_equal(ps.parked, 0)
    assert_equal(ps.completed, CLIENTS)
    # stopping drops the last pool handle on this thread: every worker's
    # sub-pool is freed and its connections closed
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Unreachable server, backoff
# ═════════════════════════════════════════════════════════════════════════════


def test_backoff_then_reconnect_on_demand() raises:
    var e = _Env(M_FIRST_EOF, 2)
    # the server drops the first connection before AUTH is answered
    assert_equal(_get(e.base, "hit.1").status, 503)
    var st = _settle(e.base, 2)
    assert_equal(st.opened, 1)
    assert_equal(st.open, 0)
    # inside the backoff window: fail fast, no connection attempt
    var t0 = _now_ms()
    assert_equal(_get(e.base, "hit.2").status, 503)
    if _now_ms() - t0 < 40:
        assert_equal(_stats(e.base, 2).opened, 1, "no attempt in the window")
    # after it, the next call connects without a restart
    _ = libc_nanosleep_ms(120)
    assert_equal(_get(e.base, "hit.3").text(), "3")
    st = _settle(e.base, 2)
    assert_equal(st.open, 1)
    e.stop()


def test_connect_refused_is_503() raises:
    var l = TcpListener.bind(SocketAddr.localhost(0))
    var dead = l.local_addr().port
    l.close()
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=3_000)
    )
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _app(dead, 1))
    var th = _start(run)
    var t0 = _now_ms()
    var r = _get(_base(srv), "hit.1")
    assert_equal(r.status, 503)
    _sanitized(r.text(), "connect refused")
    assert_true(_now_ms() - t0 < 1_000, "a refused connect fails fast")
    var st = _settle(_base(srv), 1)
    assert_equal(st.open, 0)
    assert_equal(st.closed, st.opened)
    _stop(srv, th)


# ═════════════════════════════════════════════════════════════════════════════
# TLS to Redis
# ═════════════════════════════════════════════════════════════════════════════


def _verified(name: String = "localhost") -> TlsConfig:
    return TlsConfig(verify=TlsVerify.REQUIRED, ca_bundle=_CA, server_name=name)


def test_verified_tls_runs_commands_and_reuses() raises:
    var e = _Env(M_TLS, 1, Optional[TlsConfig](_verified()))
    assert_equal(_put(e.base, "plain.a").status, 204)
    assert_equal(_get(e.base, "hit.1").text(), "1")
    assert_equal(_get(e.base, "big.60000").text().byte_length(), 60000)
    assert_equal(_get(e.base, "hit.2").text(), "2")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "the TLS connection passed the idle check")
    var seen = e.seen()
    assert_equal(seen.auths, 1)
    assert_equal(seen.cmds, 4)
    e.stop()


def test_wrong_ca_or_name_fails_before_auth() raises:
    # the default bundle does not hold the test CA
    var bad_ca = TlsConfig(verify=TlsVerify.REQUIRED, server_name="localhost")
    var bad_name = _verified("not-the-cache.example")
    var cfgs = List[TlsConfig]()
    cfgs.append(bad_ca^)
    cfgs.append(bad_name^)
    for i in range(len(cfgs)):
        var e = _Env(M_TLS, 1, Optional[TlsConfig](cfgs[i].copy()))
        var r = _get(e.base, "hit.1")
        assert_equal(r.status, 503, "verification failure " + String(i))
        _sanitized(r.text(), "tls verification")
        var st = _settle(e.base, 1)
        assert_equal(st.open, 0)
        assert_true(st.closed >= 1)
        var seen = e.seen()
        assert_equal(seen.auths, 0, "AUTH was sent to an unverified server")
        assert_equal(seen.cmds, 0)
        e.stop()


def test_tls_required_against_plaintext_sends_nothing_in_clear() raises:
    var e = _Env(M_PLAIN, 1, Optional[TlsConfig](_verified()))
    var r = _get(e.base, "hit.1")
    assert_equal(r.status, 503, "TLS required, plaintext server: no fallback")
    _sanitized(r.text(), "tls vs plaintext")
    _ = libc_nanosleep_ms(1_100)  # past the reconnect backoff
    assert_equal(_get(e.base, "hit.1").status, 503, "still no fallback")
    var st = _settle(e.base, 1)
    assert_equal(st.open, 0)
    var seen = e.seen()
    assert_true(seen.junk >= 1, "the server saw the ClientHello")
    assert_equal(seen.auths, 0, "the password never crossed in clear")
    assert_equal(seen.cmds, 0, "no command was ever sent in clear")
    e.stop()


def test_tls_against_a_silent_server_ends_at_the_deadline() raises:
    # there is no connect timeout of its own: handler_timeout_ms bounds it
    var e = _Env(M_SILENT, 1, Optional[TlsConfig](_verified()), timeout_ms=400)
    var t0 = _now_ms()
    assert_equal(_get(e.base, "hit.1").status, 504)
    assert_true(_now_ms() - t0 < 2_000)
    var st = _settle(e.base, 1)
    assert_equal(st.open, 0, "the half-open connection is closed")
    assert_equal(st.closed, 1)
    assert_equal(e.srv.park_stats().parked, 0)
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Forked children
# ═════════════════════════════════════════════════════════════════════════════


def test_no_forked_child_is_left() raises:
    """Last on purpose (tests run in file order): whatever the tests
    above did, pass or fail, each forked child has been reaped."""
    assert_equal(_wait(-1, _WNOHANG), -1, "a forked child outlived its test")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
