"""``RedisPool`` and ``RedisCall``: the I/O driver of ``flare.redis``.

``RedisPool`` is a shared handle to one pool; the pool keeps one sub-pool
per worker thread, each capped by ``RedisConfig.max_connections``. A
``RedisCall`` is one GET, SET or DEL: a deferred handler's ``Pending``
owns it and forwards ``poll`` to it, so connect, TLS, AUTH and the command
all run on non-blocking sockets and the worker never blocks.

One command is in flight per connection. A connection goes back to the
pool only when its command was written whole, exactly one accepted reply
came back and no byte followed it (:mod:`flare.redis.session`); every
other ending closes it.

Threads: the shared block holds only an atomic reference count, the
thread-slot table and immutable bytes (the configuration). No ``String``
or ``List`` crosses threads. A sub-pool is created, used and (while the
pool is in use) touched only by the thread that claimed it.

Accounting: every lease, return, close, wait, expiry and handoff goes
through :mod:`flare.pg._pool_ledger`, the ledger the Postgres pool uses.
"""

from std.atomic import Atomic
from std.collections import Dict, Optional
from std.ffi import c_int
from std.memory import Layout, Pointer, alloc

from flare.http.deferred import Park, Poll, Waker
from flare.net import SocketAddr
from flare.pg._pool_ledger import (
    ACQ_QUEUED,
    ACQ_REFUSED,
    OUT_FAILED,
    OUT_NONE,
    OUT_OK,
    PgPoolLedger,
)
from flare.runtime import Pool
from flare.runtime._libc_time import monotonic_now_ms
from flare.runtime._thread import current_thread_id
from flare.runtime.timer_fd import TimerFd
from flare.tcp import TcpStream
from flare.tls import TlsConfig, TlsStream, TlsVerify
from flare.tls._server_ffi import SSL_IO_WANT_READ, SSL_IO_WANT_WRITE

from .error import RedisError, RedisErrorKind, _protocol
from .resp import (
    R_BULK,
    R_ERROR,
    R_INT,
    R_NEED_MORE,
    R_NIL,
    R_SIMPLE,
    RespReply,
    decode_reply,
    encode_auth,
    encode_del,
    encode_get,
    encode_set,
)
from .session import (
    ACC_AUTH,
    ACC_OK,
    ACC_PROTOCOL,
    ACC_SERVER,
    CMD_AUTH,
    CMD_DEL,
    CMD_GET,
    CMD_SET,
    conn_end_clean,
    error_code_len,
    is_auth_code,
    is_ok_line,
    reply_accept,
)

comptime MAX_KEY_BYTES = 1024
comptime MAX_TEXT_BYTES = 1024
comptime MAX_POOL_THREADS = 256
comptime MAX_TTL_S = 315_360_000
"""Ten years."""
comptime _RETAIN_BYTES = 64 * 1024
"""Buffer capacity one connection keeps between calls."""
comptime _CHUNK = 16 * 1024

comptime _WANT_READ = -1
comptime _WANT_WRITE = -2

# ── Shared block: Int cells ─────────────────────────────────────────────────
comptime _P_REFS = 0
comptime _P_CAP = 1
comptime _P_MAX_REPLY = 2
comptime _P_MAX_WAIT = 3
comptime _P_MAX_WAITERS = 4
comptime _P_TLS = 5  # 0: plaintext, 1: verified TLS
comptime _P_TEXT = 6  # (address, length) pairs, indexed by _T_*
comptime _T_ADDR = 0
comptime _T_USER = 1
comptime _T_PASSWORD = 2
comptime _T_CA = 3
comptime _T_NAME = 4
comptime _T_COUNT = 5
comptime _P_THREADS = _P_TEXT + 2 * _T_COUNT  # (thread id, sub-pool)
comptime _P_CELLS = _P_THREADS + 2 * MAX_POOL_THREADS


@always_inline
def _cells(addr: Int) -> Pointer[Int, MutUntrackedOrigin]:
    return Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)


@always_inline
def _atomic(
    addr: Int, i: Int
) -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
    return Pointer[Scalar[DType.int64], MutUntrackedOrigin](
        unsafe_from_address=addr + 8 * i
    )


def _blob(shared: Int, which: Int, text: Span[UInt8, _]):
    """Copy ``text`` into a heap block the pool owns."""
    var n = len(text)
    var p = alloc(Layout[UInt8](count=max(n, 1))).unsafe_leak()
    for i in range(n):
        p[unsafe_offset=i] = text[i]
    _cells(shared)[unsafe_offset=_P_TEXT + 2 * which] = Int(p)
    _cells(shared)[unsafe_offset=_P_TEXT + 2 * which + 1] = n


def _text(shared: Int, which: Int) -> Span[UInt8, MutUntrackedOrigin]:
    """The bytes of a blob: immutable while the pool is alive."""
    var c = _cells(shared)
    return Span[UInt8, MutUntrackedOrigin](
        unsafe_ptr=Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=c[unsafe_offset=_P_TEXT + 2 * which]
        ),
        length=c[unsafe_offset=_P_TEXT + 2 * which + 1],
    )


def _string(shared: Int, which: Int) -> String:
    return String(unsafe_from_utf8=_text(shared, which))


def _free_blob(shared: Int, which: Int):
    var c = _cells(shared)
    var addr = c[unsafe_offset=_P_TEXT + 2 * which]
    if addr == 0:
        return
    var p = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr)
    for i in range(c[unsafe_offset=_P_TEXT + 2 * which + 1]):
        p[unsafe_offset=i] = 0  # the password does not outlive the pool
    p.unsafe_free()


def _unavailable(what: String) -> RedisError:
    return RedisError(RedisErrorKind.UNAVAILABLE, what)


def _wipe(mut b: List[UInt8]):
    """Overwrite, then empty: AUTH bytes do not stay in a buffer."""
    for i in range(len(b)):
        b[i] = 0
    b.clear()


# ── Configuration ───────────────────────────────────────────────────────────


def _check_text(what: String, s: String, line: Bool) raises:
    var b = s.as_bytes()
    if len(b) > MAX_TEXT_BYTES:
        raise Error("RedisConfig: " + what + " is longer than 1024 bytes")
    for c in b:
        if c == 0 or (line and (c == 13 or c == 10)):
            raise Error("RedisConfig: " + what + " contains NUL, CR or LF")


struct RedisConfig(Copyable):
    """Connection and pool settings; ``RedisPool.__init__`` runs ``check``.

    ``tls``: ``None`` is plaintext, and then AUTH and every key and value
    cross the network in clear. A ``TlsConfig`` requires TLS from the first
    byte with the certificate chain and ``server_name`` verified; there is
    no unverified mode and no plaintext fallback.
    """

    var addr: SocketAddr
    """A resolved address: no DNS runs on a worker."""
    var user: String
    """ACL user; empty: the default user."""
    var password: String
    """Empty: no AUTH is sent."""
    var tls: Optional[TlsConfig]
    var max_connections: Int
    """Per worker thread."""
    var max_reply_bytes: Int
    """Caps the payload of one reply, and the value of one SET."""
    var max_wait_ms: Int
    """Longest a call waits in its sub-pool's queue; 0: never wait."""
    var max_waiters: Int
    """Calls that may wait in one sub-pool's queue; 0: never wait."""

    def __init__(
        out self,
        *,
        addr: SocketAddr,
        user: String = "",
        password: String = "",
        var tls: Optional[TlsConfig] = None,
        max_connections: Int = 4,
        max_reply_bytes: Int = 1 << 20,
        max_wait_ms: Int = 10_000,
        max_waiters: Int = 1024,
    ):
        self.addr = addr
        self.user = user
        self.password = password
        self.tls = tls^
        self.max_connections = max_connections
        self.max_reply_bytes = max_reply_bytes
        self.max_wait_ms = max_wait_ms
        self.max_waiters = max_waiters

    def check(self) raises:
        """Fail closed at construction, never at first use."""
        _check_text("user", self.user, True)
        _check_text("password", self.password, True)
        if self.user.byte_length() > 0 and self.password.byte_length() == 0:
            raise Error("RedisConfig: a user needs a password")
        if self.max_connections < 1 or self.max_connections > 1024:
            raise Error("RedisConfig: max_connections must be in [1, 1024]")
        if (
            self.max_reply_bytes < 1024
            or self.max_reply_bytes > 512 * 1024 * 1024
        ):
            raise Error("RedisConfig: max_reply_bytes must be 1 KiB..512 MiB")
        if self.max_wait_ms < 0 or self.max_wait_ms > 600_000:
            raise Error("RedisConfig: max_wait_ms must be in [0, 600000]")
        if self.max_waiters < 0 or self.max_waiters > 1_000_000:
            raise Error("RedisConfig: max_waiters must be in [0, 1000000]")
        if self.tls:
            _check_text("tls.server_name", self.tls.value().server_name, False)
            _check_text("tls.ca_bundle", self.tls.value().ca_bundle, False)
            if self.tls.value().verify != TlsVerify.REQUIRED:
                raise Error("RedisConfig: TLS without verification is refused")
            if self.tls.value().server_name.byte_length() == 0:
                # ``addr`` is an IP literal: there is no name to verify.
                raise Error("RedisConfig: TLS needs tls.server_name")
            if (
                self.tls.value().cert_file.byte_length() > 0
                or self.tls.value().key_file.byte_length() > 0
                or len(self.tls.value().alpn) > 0
            ):
                raise Error(
                    "RedisConfig: client certificates and ALPN are not"
                    " supported"
                )


struct RedisPoolStats(Copyable, ImplicitlyCopyable):
    """One worker's sub-pool, read on that worker.

    ``open == idle + leased``, ``opened - closed == open``, ``peak_open
    <= max_connections``, and ``waiting > 0`` implies ``idle == 0``.
    """

    var open: Int
    """Slots in use: a connection, or one being opened."""
    var idle: Int
    var leased: Int
    var waiting: Int
    var peak_open: Int
    var opened: Int
    var closed: Int
    var calls_ok: Int
    var calls_failed: Int
    var broken: Int
    """Connections seen to break and not yet closed; 0 at rest."""

    def __init__(out self):
        self.open = 0
        self.idle = 0
        self.leased = 0
        self.waiting = 0
        self.peak_open = 0
        self.opened = 0
        self.closed = 0
        self.calls_ok = 0
        self.calls_failed = 0
        self.broken = 0


struct RedisReply(Movable):
    """The reply of one finished call."""

    var _cmd: Int
    var _nil: Bool
    var _deleted: Int
    var _value: List[UInt8]

    def __init__(out self):
        self._cmd = 0
        self._nil = True
        self._deleted = 0
        self._value = List[UInt8]()

    def is_nil(self) -> Bool:
        """GET: the key does not exist (or has expired). An empty value
        is not nil."""
        return self._nil

    def bytes(self) raises -> Span[UInt8, origin_of(self._value)]:
        """The value of a GET hit. Raises for nil and for SET or DEL."""
        if self._cmd != CMD_GET or self._nil:
            raise Error("RedisReply: no value")
        return Span(self._value)

    def text(self) raises -> StringSlice[origin_of(self._value)]:
        """The value as UTF-8 text (checked). Raises like ``bytes``."""
        return StringSlice(from_utf8=self.bytes())

    def deleted(self) raises -> Int:
        """DEL: 1 when the key existed, else 0. Raises for GET or SET."""
        if self._cmd != CMD_DEL:
            raise Error("RedisReply: not a DEL reply")
        return self._deleted


# ── One connection ──────────────────────────────────────────────────────────

comptime _C_CLOSED = 0
comptime _C_DIAL = 1
comptime _C_DIALED = 2
comptime _C_TLS_HS = 3
comptime _C_AUTH = 4
comptime _C_READY = 5
comptime _C_CMD = 6


struct _RedisConn(Movable):
    """A slot's socket and buffers. Used only by the call that holds the
    slot's lease."""

    var tcp: Optional[TcpStream]
    var tls: Optional[TlsStream]
    var stage: Int
    var rbuf: List[UInt8]
    """Bytes of the one reply being read."""
    var wbuf: List[UInt8]
    """The AUTH command, and nothing else."""
    var wpos: Int
    var scratch: List[UInt8]

    def __init__(out self):
        self.tcp = Optional[TcpStream]()
        self.tls = Optional[TlsStream]()
        self.stage = _C_CLOSED
        self.rbuf = List[UInt8]()
        self.wbuf = List[UInt8]()
        self.wpos = 0
        self.scratch = List[UInt8]()

    def close(mut self):
        _wipe(self.wbuf)
        self.tls = Optional[TlsStream]()
        self.tcp = Optional[TcpStream]()
        self.stage = _C_CLOSED
        self.rbuf = List[UInt8]()
        self.wbuf = List[UInt8]()
        self.wpos = 0

    def release(mut self):
        """Back to idle: nothing of this call stays, and no more than
        ``_RETAIN_BYTES`` of capacity."""
        self.stage = _C_READY
        _wipe(self.wbuf)
        self.wpos = 0
        if self.rbuf.capacity() > _RETAIN_BYTES:
            self.rbuf = List[UInt8]()
        else:
            self.rbuf.clear()

    def fd(self) -> c_int:
        if self.tls:
            return self.tls.value().fd()
        if self.tcp:
            return self.tcp.value().fd()
        return c_int(-1)

    def _lost(self) -> RedisError:
        """The peer went away: a truncated reply once any of its bytes
        arrived, else a lost connection."""
        if len(self.rbuf) > 0:
            return _protocol("reply truncated")
        return _unavailable("connection to Redis was lost")

    def read(mut self, limit: Int = _CHUNK) raises RedisError -> Int:
        """One non-blocking read into ``scratch``: the count (> 0),
        ``_WANT_READ`` or ``_WANT_WRITE``. EOF and errors raise."""
        if len(self.scratch) == 0:
            self.scratch = List[UInt8](length=_CHUNK, fill=0)
        var n: Int
        try:
            if self.tls:
                n = self.tls.value().try_read(self.scratch.unsafe_ptr(), limit)
                if n == SSL_IO_WANT_READ:
                    return _WANT_READ
                if n == SSL_IO_WANT_WRITE:
                    return _WANT_WRITE
            else:
                n = self.tcp.value().try_read(self.scratch.unsafe_ptr(), limit)
                if n < 0:
                    return _WANT_READ
        except:
            raise self._lost()
        if n == 0:
            raise self._lost()
        return n

    def write(
        mut self, data: Span[UInt8, _], mut wpos: Int
    ) raises RedisError -> Int:
        """Send ``data`` from ``wpos`` on: 0 when it is all out, else
        ``_WANT_READ`` or ``_WANT_WRITE``."""
        try:
            while wpos < len(data):
                var rest = data[wpos:]
                var n: Int
                if self.tls:
                    n = self.tls.value().try_write(rest)
                    if n == SSL_IO_WANT_READ:
                        return _WANT_READ
                    if n == SSL_IO_WANT_WRITE:
                        return _WANT_WRITE
                else:
                    n = self.tcp.value().try_write(rest)
                    if n < 0:
                        return _WANT_WRITE
                wpos += n
        except:
            raise _unavailable("connection to Redis was lost")
        return 0

    def read_reply(mut self, max_reply: Int) raises RedisError -> RespReply:
        """Read until ``rbuf`` holds one whole reply, the socket would
        block (``R_NEED_MORE``; ``consumed`` is then ``_WANT_*``), or the
        bytes so far are refused. Reading stops at the first whole reply,
        so ``rbuf`` never grows past one reply and one chunk."""
        while True:
            var n = self.read()
            if n < 0:
                return RespReply(R_NEED_MORE, n)
            self.rbuf.extend(Span[UInt8, _](self.scratch)[0:n])
            var r = decode_reply(Span[UInt8, _](self.rbuf), 0, max_reply, False)
            if r.kind != R_NEED_MORE:
                return r

    def is_idle(mut self) -> Bool:
        """The idle check of a pooled connection: nothing to read and
        not closed. Over TLS this goes through OpenSSL, so a
        post-handshake record does not read as garbage."""
        if self.stage != _C_READY:
            return False
        if self.tls:
            try:
                return self.read(1) == _WANT_READ
            except:
                return False
        return self.tcp.value().peek_idle()


# ── One worker's sub-pool ───────────────────────────────────────────────────


struct _SubPool(Movable):
    var ledger: PgPoolLedger
    var conns: List[_RedisConn]
    """Indexed by ledger slot."""
    var wakers: Dict[Int, Waker]
    """Of the calls that wait in the ledger's queue."""
    var timer: Optional[TimerFd]
    var armed: Int
    """The deadline the timer is armed for, or -1."""
    var next_call: Int

    def __init__(out self, cap: Int, max_waiters: Int, max_wait_ms: Int):
        self.ledger = PgPoolLedger(cap, max_waiters, max_wait_ms)
        self.conns = List[_RedisConn]()
        self.wakers = Dict[Int, Waker]()
        self.timer = Optional[TimerFd]()
        self.armed = -1
        self.next_call = 1

    def wake(mut self, call: Int):
        """Resume a waiting call that got a lease or expired."""
        if call not in self.wakers:
            return
        var w = self.wakers.get(call, Waker(0, 0, 0))
        self.forget(call)
        try:
            _ = w.wake()
        except:
            pass

    def forget(mut self, call: Int):
        try:
            _ = self.wakers.pop(call)
        except:
            pass

    def rearm(mut self, now: Int) raises RedisError:
        """Arm the wait timer for the oldest waiter's deadline."""
        var d = self.ledger.next_deadline()
        if d < 0 or d == self.armed:
            return
        try:
            if not self.timer:
                self.timer = Optional[TimerFd](TimerFd())
            self.timer.value().arm(d - now)
        except:
            raise _unavailable("no timer for the pool wait")
        self.armed = d

    def sweep(mut self, now: Int, me: Int) raises RedisError:
        """Expire waiters past their deadline, wake them, re-arm."""
        var expired = List[Int]()
        self.ledger.expire(now, expired)
        for i in range(len(expired)):
            if expired[i] == me:
                self.forget(me)
            else:
                self.wake(expired[i])
        self.rearm(now)

    def end(mut self, slot: Int, call: Int, clean: Bool, outcome: Int):
        """End the lease ``call`` holds on ``slot``: keep or close the
        connection exactly as the ledger does, then hand the connection or
        the freed slot to the oldest waiter. A call that does not hold the
        lease changes nothing."""
        if not self.ledger.owns(slot, call):
            return
        if clean and not self.ledger.slot_broken[slot]:
            self.conns[slot].release()
        else:
            self.conns[slot].close()
        self.wake(self.ledger.finish(slot, call, clean, outcome))


@always_inline
def _sub(addr: Int) -> Pointer[_SubPool, MutUntrackedOrigin]:
    return Pool[_SubPool].get_ptr(addr)


def _free_shared(shared: Int):
    var c = _cells(shared)
    for i in range(MAX_POOL_THREADS):
        var sub = c[unsafe_offset=_P_THREADS + 2 * i + 1]
        if sub != 0:
            for s in range(len(_sub(sub)[].conns)):
                _sub(sub)[].conns[s].close()
            Pool[_SubPool].free(sub)
    for i in range(_T_COUNT):
        _free_blob(shared, i)
    c.unsafe_free()


def _abandon(sub: Int, state: Int, slot: Int, call: Int):
    """A call was dropped before it ended (the request was released):
    end its lease or its place in the queue, exactly once."""
    var sp = _sub(sub)
    if state == _S_ACTIVE:
        # Mid-flight: a reply may still be on its way, so the connection
        # is closed. A SET or DEL already sent may still have run.
        sp[].end(slot, call, False, OUT_FAILED)
        return
    var got = sp[].ledger.granted(call)
    if got >= 0:
        # Handed off but never polled: nothing was written, so a live
        # connection goes straight to the next waiter or back to idle.
        sp[].end(got, call, sp[].ledger.lease_live(got), OUT_FAILED)
    else:
        _ = sp[].ledger.leave(call)
    sp[].forget(call)


# ── The public handle ───────────────────────────────────────────────────────


struct RedisPool(Copyable):
    """A shared handle (atomic reference count) to one pool.

    Every copy reaches the same pool: the per-worker ``H.copy()``, an
    extractor's per-request copy, one handler mounted on several routes.
    Server-side connections are at most (worker threads that used the
    pool) x ``max_connections``. The pool is freed with its last
    reference (handles and live calls); its connections are then closed.

    Example:
        ```mojo
        var pool = RedisPool(RedisConfig(
            addr=SocketAddr.localhost(6379), password="secret",
        ))
        return defer(CacheGet(pool.get("user:1")))
        ```
    """

    var _shared: Int

    def __init__(out self, var config: RedisConfig) raises:
        """Validate ``config`` and allocate the shared block. No I/O."""
        config.check()
        var p = alloc(Layout[Int](count=_P_CELLS)).unsafe_leak()
        for i in range(_P_CELLS):
            p[unsafe_offset=i] = 0
        var s = Int(p)
        self._shared = s
        p[unsafe_offset=_P_REFS] = 1
        p[unsafe_offset=_P_CAP] = config.max_connections
        p[unsafe_offset=_P_MAX_REPLY] = config.max_reply_bytes
        p[unsafe_offset=_P_MAX_WAIT] = config.max_wait_ms
        p[unsafe_offset=_P_MAX_WAITERS] = config.max_waiters
        _blob(s, _T_ADDR, String(config.addr).as_bytes())
        _blob(s, _T_USER, config.user.as_bytes())
        _blob(s, _T_PASSWORD, config.password.as_bytes())
        if config.tls:
            p[unsafe_offset=_P_TLS] = 1
            _blob(s, _T_CA, config.tls.value().ca_bundle.as_bytes())
            _blob(s, _T_NAME, config.tls.value().server_name.as_bytes())

    def __init__(out self, *, copy: Self):
        """Share ``copy``'s pool (one more reference)."""
        self._shared = copy._shared
        _ = Atomic[Int64].fetch_add(_atomic(self._shared, _P_REFS), Int64(1))

    def __deinit__(deinit self):
        if Atomic[Int64].fetch_add(
            _atomic(self._shared, _P_REFS), Int64(-1)
        ) == Int64(1):
            _free_shared(self._shared)

    def _check_key(self, key: Span[UInt8, _]) raises:
        if len(key) < 1 or len(key) > MAX_KEY_BYTES:
            raise Error("RedisPool: a key must be 1..1024 bytes")

    def get(self, key: Span[UInt8, _]) raises -> RedisCall:
        """``GET key``, bound to the calling thread. No I/O happens until
        the call is polled.

        Args:
            key: 1 to 1024 bytes; binary-safe.

        Returns:
            The call, to be polled from a ``Pending``.

        Raises:
            If the key is empty or too long.
        """
        self._check_key(key)
        var cmd = List[UInt8](capacity=len(key) + 32)
        encode_get(key, cmd)
        return RedisCall(self.copy(), CMD_GET, cmd^)

    def get(self, key: String) raises -> RedisCall:
        return self.get(key.as_bytes())

    def delete(self, key: Span[UInt8, _]) raises -> RedisCall:
        """``DEL key`` (one key). ``RedisReply.deleted`` tells whether it
        existed. Raises like ``get``."""
        self._check_key(key)
        var cmd = List[UInt8](capacity=len(key) + 32)
        encode_del(key, cmd)
        return RedisCall(self.copy(), CMD_DEL, cmd^)

    def delete(self, key: String) raises -> RedisCall:
        return self.delete(key.as_bytes())

    def set(
        self,
        key: Span[UInt8, _],
        value: Span[UInt8, _],
        *,
        px_ms: Int = 0,
        ex_s: Int = 0,
    ) raises -> RedisCall:
        """``SET key value`` with a time to live: exactly one of
        ``px_ms`` (milliseconds) and ``ex_s`` (seconds), at most ten
        years. A shared cache entry always expires.

        Args:
            key: 1 to 1024 bytes; binary-safe.
            value: At most ``max_reply_bytes``; binary-safe.
            px_ms: Time to live in milliseconds.
            ex_s: Time to live in seconds.

        Returns:
            The call, to be polled from a ``Pending``.

        Raises:
            If the key, the value or the time to live is out of range.
        """
        self._check_key(key)
        if len(value) > _cells(self._shared)[unsafe_offset=_P_MAX_REPLY]:
            raise Error("RedisPool: value over max_reply_bytes")
        if (
            px_ms < 0
            or ex_s < 0
            or (px_ms > 0) == (ex_s > 0)
            or px_ms > MAX_TTL_S * 1000
            or ex_s > MAX_TTL_S
        ):
            raise Error("RedisPool: SET needs exactly one of px_ms and ex_s")
        var cmd = List[UInt8](capacity=len(key) + len(value) + 80)
        encode_set(key, value, px_ms, ex_s, cmd)
        return RedisCall(self.copy(), CMD_SET, cmd^)

    def set(
        self,
        key: String,
        value: Span[UInt8, _],
        *,
        px_ms: Int = 0,
        ex_s: Int = 0,
    ) raises -> RedisCall:
        return self.set(key.as_bytes(), value, px_ms=px_ms, ex_s=ex_s)

    def set(
        self, key: String, value: String, *, px_ms: Int = 0, ex_s: Int = 0
    ) raises -> RedisCall:
        return self.set(
            key.as_bytes(), value.as_bytes(), px_ms=px_ms, ex_s=ex_s
        )

    def _find_sub(self, claim: Bool) raises RedisError -> Int:
        """The calling thread's sub-pool. A thread claims its slot of
        the table once, by CAS of its id; the scan is read-only after
        that. 0 when it has none and ``claim`` is False."""
        var c = _cells(self._shared)
        var tid = Int64(Int(current_thread_id()))
        for i in range(MAX_POOL_THREADS):
            var cell = _P_THREADS + 2 * i
            var cur = Atomic[Int64].load(_atomic(self._shared, cell))
            if cur == Int64(0):
                if not claim:
                    return 0
                var expected = Int64(0)
                if not Atomic[Int64].compare_exchange(
                    _atomic(self._shared, cell), expected, tid
                ):
                    continue  # another thread took this slot
                cur = tid
            if cur == tid:
                var sub = c[unsafe_offset=cell + 1]
                if sub == 0 and claim:
                    try:
                        sub = Pool[_SubPool].alloc_move(
                            _SubPool(
                                c[unsafe_offset=_P_CAP],
                                c[unsafe_offset=_P_MAX_WAITERS],
                                c[unsafe_offset=_P_MAX_WAIT],
                            )
                        )
                    except:
                        raise RedisError(
                            RedisErrorKind.INTERNAL, "out of memory"
                        )
                    c[unsafe_offset=cell + 1] = sub
                return sub
        raise RedisError(
            RedisErrorKind.INTERNAL, "more than 256 threads use one RedisPool"
        )

    def stats(self) -> RedisPoolStats:
        """The calling thread's sub-pool; zeros before its first call."""
        var st = RedisPoolStats()
        var sub = 0
        try:
            sub = self._find_sub(False)
        except:
            pass
        if sub == 0:
            return st
        var l = Pointer(to=_sub(sub)[].ledger)
        st.open = l[].open
        st.idle = l[].idle
        st.leased = l[].leased
        st.waiting = l[].waiting()
        st.peak_open = l[].peak_open
        st.opened = l[].opened
        st.closed = l[].closed
        st.calls_ok = l[].calls_ok
        st.calls_failed = l[].calls_failed
        st.broken = l[].broken
        return st


# ── One command ─────────────────────────────────────────────────────────────

comptime _S_NEW = 0
comptime _S_QUEUED = 1
comptime _S_ACTIVE = 2
"""Holds a lease."""
comptime _S_DONE = 3
comptime _S_FAILED = 4


struct RedisCall(Movable):
    """One GET, SET or DEL, bound to the sub-pool of the thread that
    created it. It holds a pool reference, so a parked call keeps the pool
    alive.

    Dropping it at any point (the request was released by peer close,
    deadline or drain) ends its lease or its place in the queue exactly
    once: a connection with a command in flight is closed, never returned.
    """

    var _pool: RedisPool
    var _cmd: Int
    var _buf: List[UInt8]
    """The encoded command."""
    var _wpos: Int
    var _tid: UInt64
    var _state: Int
    var _sub: Int
    var _slot: Int
    var _id: Int
    var _wait_fd: c_int
    var _wait_w: Bool
    var _reply: RedisReply

    def __init__(out self, var pool: RedisPool, cmd: Int, var buf: List[UInt8]):
        self._pool = pool^
        self._cmd = cmd
        self._buf = buf^
        self._wpos = 0
        self._tid = current_thread_id()
        self._state = _S_NEW
        self._sub = 0
        self._slot = -1
        self._id = 0
        self._wait_fd = c_int(-1)
        self._wait_w = False
        self._reply = RedisReply()

    def __deinit__(deinit self):
        if (
            self._sub != 0
            and (self._state == _S_ACTIVE or self._state == _S_QUEUED)
            and current_thread_id() == self._tid
        ):
            _abandon(self._sub, self._state, self._slot, self._id)

    def wait(self) -> Poll:
        """The wait of the last ``poll`` that returned False: the
        connection's fd, or the pool's wait timer while queued (a handoff
        arrives through this request's ``Waker``)."""
        if self._wait_w:
            return Poll.writable(self._wait_fd)
        return Poll.readable(self._wait_fd)

    def take_reply(mut self) -> RedisReply:
        """The reply, once, after ``poll`` returned True."""
        var out = RedisReply()
        swap(out, self._reply)
        return out^

    def poll(mut self, mut park: Park) raises RedisError -> Bool:
        """Advance without blocking. True: the reply is ready. False:
        return ``self.wait()`` from ``Pending.poll``.

        An error reply to the command raises ``SERVER`` and keeps the
        connection. Every other error closes it. Call it on the creating
        thread.

        Args:
            park: The park handle passed to ``Pending.poll``.

        Returns:
            True when the reply is ready, False to wait.

        Raises:
            RedisError: ``kind`` says why (see ``RedisErrorKind``).

        Example:
            ```mojo
            def poll(mut self, mut park: Park) raises -> Poll:
                if not self.call.poll(park):
                    return self.call.wait()
                var r = self.call.take_reply()
                if r.is_nil():
                    return Poll.ready(not_found())
                return Poll.ready(ok(String(r.text())))
            ```
        """
        if current_thread_id() != self._tid:
            raise RedisError(
                RedisErrorKind.INTERNAL, "RedisCall polled off its thread"
            )
        if self._state == _S_DONE:
            return True
        if self._state == _S_FAILED:
            raise RedisError(
                RedisErrorKind.INTERNAL, "RedisCall polled after it failed"
            )
        var now = monotonic_now_ms()
        try:
            return self._advance(park, now)
        except e:
            self._fail(e.kind, now)
            raise e^

    def _fail(mut self, kind: Int, now: Int):
        """An error left ``_advance``: close what this call still holds."""
        if self._state == _S_ACTIVE:
            var sp = _sub(self._sub)
            if kind == RedisErrorKind.UNAVAILABLE:
                if sp[].conns[self._slot].stage < _C_READY:
                    # Redis is unreachable: space out new attempts.
                    sp[].ledger.connect_failed(now)
                else:
                    sp[].ledger.mark_broken(self._slot, self._id)
            sp[].end(self._slot, self._id, False, OUT_FAILED)
        elif self._state == _S_QUEUED:
            _abandon(self._sub, self._state, self._slot, self._id)
        self._state = _S_FAILED

    def _park(mut self, want: Int) -> Bool:
        self._wait_fd = _sub(self._sub)[].conns[self._slot].fd()
        self._wait_w = want == _WANT_WRITE
        return False

    def _advance(mut self, mut park: Park, now: Int) raises RedisError -> Bool:
        if self._state == _S_NEW:
            self._sub = self._pool._find_sub(True)
            self._id = _sub(self._sub)[].next_call
            _sub(self._sub)[].next_call += 1
        var sp = _sub(self._sub)
        if self._state == _S_QUEUED:
            sp[].sweep(now, self._id)
            var got = sp[].ledger.granted(self._id)
            if got >= 0:
                sp[].forget(self._id)
                self._slot = got
                self._state = _S_ACTIVE
                if not self._adopt(now):
                    self._state = _S_NEW
            elif sp[].ledger.is_waiting(self._id):
                return False  # still parked on the wait timer
            else:
                self._state = _S_FAILED
                raise _unavailable("no connection within max_wait_ms")
        while self._state != _S_ACTIVE:
            var r = sp[].ledger.acquire(self._id, now)
            if r == ACQ_REFUSED:
                self._state = _S_FAILED
                raise _unavailable("no connection available")
            if r == ACQ_QUEUED:
                self._state = _S_QUEUED
                sp[].wakers[self._id] = park.waker()
                sp[].rearm(now)
                self._wait_fd = sp[].timer.value().fd()
                self._wait_w = False
                return False
            self._slot = r
            self._state = _S_ACTIVE
            if not self._adopt(now):
                self._state = _S_NEW
        return self._drive()

    def _adopt(mut self, now: Int) raises RedisError -> Bool:
        """Make the leased slot's connection usable: check a pooled one,
        or start a new one. False: a dead or dirty pooled connection was
        closed and the lease given up (nothing was sent, so acquiring
        again is not a retry)."""
        var sp = _sub(self._sub)
        while len(sp[].conns) <= self._slot:
            sp[].conns.append(_RedisConn())
        if sp[].ledger.lease_live(self._slot):
            if sp[].conns[self._slot].is_idle():
                return True
            sp[].ledger.mark_broken(self._slot, self._id)
            sp[].end(self._slot, self._id, False, OUT_NONE)
            return False
        if not sp[].ledger.may_connect(now):
            # Inside the backoff window: fail fast, without an attempt
            # and without extending the window.
            sp[].end(self._slot, self._id, False, OUT_FAILED)
            self._state = _S_FAILED
            raise _unavailable("Redis unreachable")
        try:
            sp[].conns[self._slot].tcp = Optional[TcpStream](
                TcpStream.connect_nonblocking(
                    SocketAddr.parse(_string(self._pool._shared, _T_ADDR))
                )
            )
        except:
            raise _unavailable("cannot connect to Redis")
        sp[].conns[self._slot].stage = _C_DIAL
        return True

    def _start_tls(mut self) raises RedisError:
        """TLS from the first byte: nothing is sent in clear."""
        var shared = self._pool._shared
        var conn = Pointer(to=_sub(self._sub)[].conns[self._slot])
        try:
            var addr = SocketAddr.parse(_string(shared, _T_ADDR))
            var cfg = TlsConfig(
                verify=TlsVerify.REQUIRED,
                ca_bundle=_string(shared, _T_CA),
                server_name=_string(shared, _T_NAME),
                enable_session_resumption=False,
            )
            conn[].tls = Optional[TlsStream](
                TlsStream.client_nonblocking(
                    conn[].tcp.take(), String(addr.ip), cfg
                )
            )
        except:
            raise _unavailable("TLS to Redis failed")
        conn[].stage = _C_TLS_HS

    def _transport_ready(mut self):
        """The socket is connected and, with TLS, the server verified:
        only now is the AUTH command produced."""
        var shared = self._pool._shared
        var sp = _sub(self._sub)
        var conn = Pointer(to=sp[].conns[self._slot])
        var password = _text(shared, _T_PASSWORD)
        if len(password) == 0:
            sp[].ledger.connect_ok()
            conn[].stage = _C_READY
            return
        var user = _text(shared, _T_USER)
        # Sized up front: growing would leave a copy of the password in
        # freed memory.
        conn[].wbuf = List[UInt8](capacity=len(user) + len(password) + 64)
        conn[].wpos = 0
        encode_auth(user, password, conn[].wbuf)
        conn[].stage = _C_AUTH

    def _drive(mut self) raises RedisError -> Bool:
        """Run the leased connection as far as it goes without blocking."""
        var sp = _sub(self._sub)
        var conn = Pointer(to=sp[].conns[self._slot])
        var max_reply = _cells(self._pool._shared)[unsafe_offset=_P_MAX_REPLY]
        while True:
            if conn[].stage == _C_DIAL:
                conn[].stage = _C_DIALED
                return self._park(_WANT_WRITE)
            if conn[].stage == _C_DIALED:
                try:
                    conn[].tcp.value().finish_connect()
                except:
                    raise _unavailable("cannot connect to Redis")
                if _cells(self._pool._shared)[unsafe_offset=_P_TLS] != 0:
                    self._start_tls()
                else:
                    self._transport_ready()
                continue
            if conn[].stage == _C_TLS_HS:
                var rc: Int
                try:
                    rc = conn[].tls.value().handshake_step()
                except:
                    raise _unavailable("TLS to Redis failed")
                if rc == SSL_IO_WANT_READ:
                    return self._park(_WANT_READ)
                if rc == SSL_IO_WANT_WRITE:
                    return self._park(_WANT_WRITE)
                self._transport_ready()
                continue
            if conn[].stage == _C_READY:
                # ``rbuf`` was cleared when the connection went idle.
                self._wpos = 0
                conn[].stage = _C_CMD
                continue
            var auth = conn[].stage == _C_AUTH
            var w: Int
            if auth:
                w = conn[].write(Span[UInt8, _](conn[].wbuf), conn[].wpos)
                if w == 0:
                    _wipe(conn[].wbuf)
                    conn[].wpos = 0
            else:
                w = conn[].write(Span[UInt8, _](self._buf), self._wpos)
            if w != 0:
                return self._park(w)
            var r = conn[].read_reply(max_reply)
            if r.kind == R_NEED_MORE:
                return self._park(r.consumed)
            var line = Span[UInt8, _](conn[].rbuf)[
                r.payload_start : r.payload_end
            ]
            var acc = reply_accept(
                CMD_AUTH if auth else self._cmd,
                r.kind,
                r.kind == R_SIMPLE and is_ok_line(line),
                r.int_value,
                r.kind == R_ERROR and is_auth_code(line),
            )
            var remainder = len(conn[].rbuf) - r.consumed
            if acc == ACC_AUTH:
                raise RedisError(RedisErrorKind.AUTH, "Redis refused AUTH")
            if acc == ACC_PROTOCOL:
                raise _protocol("unexpected reply to the command")
            if remainder > 0:
                raise _protocol("bytes after the reply")
            if auth:
                sp[].ledger.connect_ok()
                conn[].rbuf.clear()
                conn[].stage = _C_READY
                continue
            var clean = conn_end_clean(acc, remainder, True)
            if acc == ACC_SERVER:
                var code = String(
                    unsafe_from_utf8=line[0 : error_code_len(line)]
                )
                sp[].end(self._slot, self._id, clean, OUT_FAILED)
                self._state = _S_FAILED
                raise RedisError(
                    RedisErrorKind.SERVER,
                    "Redis answered the command with an error",
                    code,
                )
            self._reply._cmd = self._cmd
            self._reply._nil = r.kind != R_BULK
            self._reply._deleted = r.int_value
            if r.kind == R_BULK:
                var value = List[UInt8](capacity=len(line))
                value.extend(line)
                self._reply._value = value^
            sp[].end(self._slot, self._id, clean, OUT_OK)
            self._state = _S_DONE
            return True
