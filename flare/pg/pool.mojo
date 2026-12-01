"""``PgPool`` and ``PgCall``: the I/O driver of ``flare.pg``.

``PgPool`` is a shared handle to one pool; the pool keeps one sub-pool
per worker thread, each capped by ``PgConfig.max_connections``. A
``PgCall`` is one execution of one registered statement: a deferred
handler's ``Pending`` owns it and forwards ``poll`` to it, so connect,
TLS, SCRAM and the query all run on non-blocking sockets and the worker
never blocks.

Threads: the shared block holds only an atomic reference count, the
thread-slot table and immutable bytes (configuration text and SQL). No
``String`` or ``List`` crosses threads. A sub-pool is created, used and
(while the pool is in use) touched only by the thread that claimed it.

Accounting: every lease, return, close, wait, expiry and handoff goes
through :mod:`flare.pg._pool_ledger`.
"""

from std.atomic import Atomic
from std.collections import Dict, Optional
from std.ffi import c_int
from std.memory import Layout, Pointer, alloc

from flare.crypto.base64 import base64_encode
from flare.crypto.random import random_bytes
from flare.dns import BackgroundResolver
from flare.http.deferred import Park, Poll, Waker
from flare.net import IpAddr, SocketAddr
from flare.runtime import Pool
from flare.runtime._libc_time import monotonic_now_ms
from flare.runtime._thread import current_thread_id
from flare.runtime.timer_fd import TimerFd
from flare.tcp import TcpStream
from flare.tls import TlsConfig, TlsStream, TlsVerify
from flare.tls._server_ffi import SSL_IO_WANT_READ, SSL_IO_WANT_WRITE

from ._pool_ledger import (
    ACQ_QUEUED,
    ACQ_REFUSED,
    OUT_FAILED,
    OUT_NONE,
    OUT_OK,
    PgPoolLedger,
)
from .error import PgError, PgErrorKind
from .session import MAX_STATEMENTS, ST_IDLE, PgResult, PgSession
from .wire import PgParams, encode_terminate, find_nul

comptime MAX_SQL_BYTES = 64 * 1024
comptime MAX_TEXT_BYTES = 1024
comptime MAX_POOL_THREADS = 256
comptime _RETAIN_BYTES = 64 * 1024
"""Buffer capacity one connection keeps between calls."""
comptime _CHUNK = 16 * 1024
comptime _MAX_RETIRE_MS = 86_400_000
"""Upper bound of ``idle_timeout_ms`` and ``max_lifetime_ms`` (24 h)."""

comptime _WANT_READ = -1
comptime _WANT_WRITE = -2

# ── Shared block: Int cells ─────────────────────────────────────────────────
comptime _P_REFS = 0
comptime _P_ID = 1
comptime _P_CAP = 2
comptime _P_MAX_RESULT = 3
comptime _P_MAX_WAIT = 4
comptime _P_MAX_WAITERS = 5
comptime _P_TLS = 6  # 0: none, 1: verify NONE, 2: verify REQUIRED
comptime _P_NSTMT = 7
comptime _P_FROZEN = 8  # set by the first copy of the handle, for good
comptime _P_TRUST = 9  # 1: PgConfig.allow_trust
comptime _P_IDLE = 10  # PgConfig.idle_timeout_ms
comptime _P_LIFE = 11  # PgConfig.max_lifetime_ms
comptime _P_PORT = 12  # PgConfig.port, with _T_HOST
comptime _P_TEXT = 13  # (address, length) pairs, indexed by _T_*
comptime _T_ADDR = 0  # the server's SocketAddr; empty with _T_HOST
comptime _T_USER = 1
comptime _T_PASSWORD = 2
comptime _T_DATABASE = 3
comptime _T_CA = 4
comptime _T_NAME = 5  # the name TLS verifies and sends as SNI
comptime _T_HOST = 6  # a host name, looked up on every new connection
comptime _T_COUNT = 7
comptime _P_STMTS = _P_TEXT + 2 * _T_COUNT  # (address, length) pairs
comptime _P_THREADS = _P_STMTS + 2 * MAX_STATEMENTS  # (thread id, sub-pool)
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


def _blob(shared: Int, pair: Int, text: Span[UInt8, _]):
    """Copy ``text`` into a heap block the pool owns."""
    var n = len(text)
    var p = alloc(Layout[UInt8](count=max(n, 1))).unsafe_leak()
    for i in range(n):
        p[unsafe_offset=i] = text[i]
    _cells(shared)[unsafe_offset=pair] = Int(p)
    _cells(shared)[unsafe_offset=pair + 1] = n


def _text(shared: Int, pair: Int) -> Span[UInt8, MutUntrackedOrigin]:
    """The bytes of a blob: immutable while the pool is alive."""
    var c = _cells(shared)
    return Span[UInt8, MutUntrackedOrigin](
        unsafe_ptr=Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=c[unsafe_offset=pair]
        ),
        length=c[unsafe_offset=pair + 1],
    )


def _string(shared: Int, which: Int) -> String:
    return String(unsafe_from_utf8=_text(shared, _P_TEXT + 2 * which))


def _free_blob(shared: Int, pair: Int):
    var c = _cells(shared)
    var addr = c[unsafe_offset=pair]
    if addr == 0:
        return
    var p = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr)
    for i in range(c[unsafe_offset=pair + 1]):
        p[unsafe_offset=i] = 0  # the password does not outlive the pool
    p.unsafe_free()


def _unavailable(what: String) -> PgError:
    return PgError(PgErrorKind.UNAVAILABLE, what)


# ── Configuration ───────────────────────────────────────────────────────────


def _check_text(what: String, s: String, allow_empty: Bool) raises:
    var b = s.as_bytes()
    if len(b) == 0 and not allow_empty:
        raise Error("PgConfig: " + what + " is empty")
    if len(b) > MAX_TEXT_BYTES:
        raise Error("PgConfig: " + what + " is longer than 1024 bytes")
    if find_nul(b, 0, len(b)) >= 0:
        raise Error("PgConfig: " + what + " contains NUL")


struct PgConfig(Copyable):
    """Connection and pool settings; ``PgPool.__init__`` runs ``check``.

    ``tls``: ``None`` is plaintext (libpq ``sslmode=disable``). A
    ``TlsConfig`` requires TLS with no plaintext fallback: with
    ``verify=REQUIRED`` (its default) the certificate chain and
    ``server_name`` are verified (``verify-full``); with ``verify=NONE``
    the channel is encrypted but the server is not authenticated
    (``require``).

    The server is either ``addr`` (a resolved address) or ``host`` and
    ``port``. A ``host`` that is an IP literal is used as is. A host
    name is looked up off the worker thread for every new connection,
    and the returned addresses are tried in order. With TLS and an
    empty ``server_name``, the host name is the name verified.
    """

    var addr: SocketAddr
    """The server, when built with ``addr=``; ignored with ``host=``."""
    var host: String
    """A host name or IP literal, when built with ``host=``."""
    var port: UInt16
    """The server's port, with ``host``. 1..65535."""
    var _by_host: Bool
    var user: String
    var password: String
    var database: String
    var tls: Optional[TlsConfig]
    var max_connections: Int
    """Per worker thread."""
    var max_result_bytes: Int
    """Caps the backend bytes of one call, skipped notices included."""
    var max_wait_ms: Int
    """Longest a call waits in its sub-pool's queue; 0: never wait."""
    var max_waiters: Int
    """Calls that may wait in one sub-pool's queue; 0: never wait."""
    var allow_trust: Bool
    """Also accept a server that sends AuthenticationOk without asking
    for a password (pg_hba ``trust``). Off: SCRAM-SHA-256 only. Cleartext
    and MD5 stay refused either way, and so does AuthenticationOk once
    SCRAM has started. On, the server is not authenticated: use it only
    on a local or otherwise trusted network, or with verified TLS."""
    var idle_timeout_ms: Int
    """An idle connection unused this long is closed (with Terminate) at
    the sub-pool's next call or ``stats()``; 0: never. 0..86_400_000."""
    var max_lifetime_ms: Int
    """A connection this old is never handed to a new call and is closed
    (with Terminate) when it is idle or returns, never mid-statement; 0:
    never. 0..86_400_000."""

    def __init__(
        out self,
        *,
        addr: SocketAddr,
        user: String,
        password: String,
        database: String,
        var tls: Optional[TlsConfig] = None,
        max_connections: Int = 4,
        max_result_bytes: Int = 1 << 20,
        max_wait_ms: Int = 10_000,
        max_waiters: Int = 1024,
        allow_trust: Bool = False,
        idle_timeout_ms: Int = 0,
        max_lifetime_ms: Int = 0,
    ):
        self.addr = addr
        self.host = String()
        self.port = 0
        self._by_host = False
        self.user = user
        self.password = password
        self.database = database
        self.tls = tls^
        self.max_connections = max_connections
        self.max_result_bytes = max_result_bytes
        self.max_wait_ms = max_wait_ms
        self.max_waiters = max_waiters
        self.allow_trust = allow_trust
        self.idle_timeout_ms = idle_timeout_ms
        self.max_lifetime_ms = max_lifetime_ms

    def __init__(
        out self,
        *,
        host: String,
        port: UInt16,
        user: String,
        password: String,
        database: String,
        var tls: Optional[TlsConfig] = None,
        max_connections: Int = 4,
        max_result_bytes: Int = 1 << 20,
        max_wait_ms: Int = 10_000,
        max_waiters: Int = 1024,
        allow_trust: Bool = False,
        idle_timeout_ms: Int = 0,
        max_lifetime_ms: Int = 0,
    ):
        self = Self(
            addr=SocketAddr.unspecified(port),
            user=user,
            password=password,
            database=database,
            tls=tls^,
            max_connections=max_connections,
            max_result_bytes=max_result_bytes,
            max_wait_ms=max_wait_ms,
            max_waiters=max_waiters,
            allow_trust=allow_trust,
            idle_timeout_ms=idle_timeout_ms,
            max_lifetime_ms=max_lifetime_ms,
        )
        self.host = host
        self.port = port
        self._by_host = True

    def _host_name(self) -> String:
        """The host to look up: empty for ``addr=`` and for an IP literal."""
        if not self._by_host:
            return String()
        try:
            _ = IpAddr.parse(self.host)
            return String()
        except:
            return self.host

    def check(self) raises:
        """Fail closed at construction, never at first use."""
        if self._by_host:
            # resolve() also refuses CR, LF, '@' and over-long labels
            # when the name is looked up.
            _check_text("host", self.host, False)
            if self.port == 0:
                raise Error("PgConfig: port must be in [1, 65535]")
        _check_text("user", self.user, False)
        _check_text("database", self.database, True)
        _check_text("password", self.password, True)
        if self.max_connections < 1 or self.max_connections > 1024:
            raise Error("PgConfig: max_connections must be in [1, 1024]")
        if (
            self.max_result_bytes < 8 * 1024
            or self.max_result_bytes > 256 * 1024 * 1024
        ):
            raise Error("PgConfig: max_result_bytes must be 8 KiB..256 MiB")
        if self.max_wait_ms < 0 or self.max_wait_ms > 600_000:
            raise Error("PgConfig: max_wait_ms must be in [0, 600000]")
        if self.max_waiters < 0 or self.max_waiters > 1_000_000:
            raise Error("PgConfig: max_waiters must be in [0, 1000000]")
        if self.idle_timeout_ms < 0 or self.idle_timeout_ms > _MAX_RETIRE_MS:
            raise Error("PgConfig: idle_timeout_ms must be in [0, 86400000]")
        if self.max_lifetime_ms < 0 or self.max_lifetime_ms > _MAX_RETIRE_MS:
            raise Error("PgConfig: max_lifetime_ms must be in [0, 86400000]")
        if self.tls:
            _check_text("tls.server_name", self.tls.value().server_name, True)
            _check_text("tls.ca_bundle", self.tls.value().ca_bundle, True)
            if (
                self.tls.value().verify == TlsVerify.REQUIRED
                and self.tls.value().server_name.byte_length() == 0
                and self._host_name().byte_length() == 0
            ):
                # An IP address only: there is no name to verify.
                raise Error("PgConfig: verified TLS needs tls.server_name")
            if (
                self.tls.value().cert_file.byte_length() > 0
                or self.tls.value().key_file.byte_length() > 0
                or len(self.tls.value().alpn) > 0
            ):
                raise Error(
                    "PgConfig: client certificates and ALPN are not supported"
                )


struct PgStatement(Copyable, ImplicitlyCopyable):
    """Handle to SQL registered with ``PgPool.prepare``."""

    var _pool: Int
    var _idx: Int

    def __init__(out self, pool: Int, idx: Int):
        self._pool = pool
        self._idx = idx


struct PgPoolStats(Copyable, ImplicitlyCopyable):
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
    var closed_idle: Int
    """Closed past ``idle_timeout_ms``; counted in ``closed`` too."""
    var closed_lifetime: Int
    """Closed past ``max_lifetime_ms``; counted in ``closed`` too."""
    var lookups: Int
    """Host name lookups started (``PgConfig.host`` a name)."""
    var lookups_failed: Int
    """Lookups that failed, timed out or returned no address."""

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
        self.closed_idle = 0
        self.closed_lifetime = 0
        self.lookups = 0
        self.lookups_failed = 0


# ── One connection ──────────────────────────────────────────────────────────

comptime _C_CLOSED = 0
comptime _C_RESOLVE = 1
comptime _C_DIAL = 2
comptime _C_DIALED = 3
comptime _C_SSL_WAIT = 4
comptime _C_TLS_HS = 5
comptime _C_STARTUP = 6
comptime _C_READY = 7
"""Every stage below this one is a connection attempt."""
comptime _C_QUERY = 8


struct _PgConn(Movable):
    """A slot's socket, session and buffers. Used only by the call that
    holds the slot's lease."""

    var tcp: Optional[TcpStream]
    var tls: Optional[TlsStream]
    var session: Optional[PgSession]
    var stage: Int
    var rbuf: List[UInt8]
    """Bytes of an incomplete message."""
    var wbuf: List[UInt8]
    var wpos: Int
    var scratch: List[UInt8]
    var addrs: List[SocketAddr]
    """Where a new connection may go, in the order tried."""
    var addr_i: Int
    """The address being dialed, or the one connected to."""

    def __init__(out self):
        self.tcp = Optional[TcpStream]()
        self.tls = Optional[TlsStream]()
        self.session = Optional[PgSession]()
        self.stage = _C_CLOSED
        self.rbuf = List[UInt8]()
        self.wbuf = List[UInt8]()
        self.wpos = 0
        self.scratch = List[UInt8]()
        self.addrs = List[SocketAddr]()
        self.addr_i = 0

    def close(mut self):
        self.tls = Optional[TlsStream]()
        self.tcp = Optional[TcpStream]()
        self.session = Optional[PgSession]()
        self.stage = _C_CLOSED
        self.rbuf = List[UInt8]()
        self.wbuf = List[UInt8]()
        self.wpos = 0
        self.addrs = List[SocketAddr]()
        self.addr_i = 0

    # shortcut: no per-address connect timeout; a dial that gets no answer
    # waits until the request's deadline. Add one if a blackholed address
    # must fall through to the next.
    def dial(mut self) raises PgError:
        """Start a non-blocking connect to the first address, from
        ``addr_i`` on, that takes one."""
        self.tcp = Optional[TcpStream]()
        while self.addr_i < len(self.addrs):
            try:
                self.tcp = Optional[TcpStream](
                    TcpStream.connect_nonblocking(self.addrs[self.addr_i])
                )
                self.stage = _C_DIAL
                return
            except:
                self.addr_i += 1
        raise _unavailable("cannot connect to the database")

    def retire(mut self):
        """Close an idle connection, telling the server (best effort)."""
        if self.stage == _C_READY:
            self.wbuf.clear()
            self.wpos = 0
            encode_terminate(self.wbuf)
            try:
                _ = self.write()
            except:
                pass
        self.close()

    def release(mut self):
        """Back to idle: nothing of this call stays, and no more than
        ``_RETAIN_BYTES`` of capacity per buffer."""
        self.stage = _C_READY
        self.wpos = 0
        if self.rbuf.capacity() > _RETAIN_BYTES:
            self.rbuf = List[UInt8]()
        else:
            self.rbuf.clear()
        if self.wbuf.capacity() > _RETAIN_BYTES:
            self.wbuf = List[UInt8]()
        else:
            self.wbuf.clear()

    def fd(self) -> c_int:
        if self.tls:
            return self.tls.value().fd()
        if self.tcp:
            return self.tcp.value().fd()
        return c_int(-1)

    def read(mut self, limit: Int = _CHUNK) raises PgError -> Int:
        """One non-blocking read into ``scratch``: the count (> 0), 0 at
        EOF, ``_WANT_READ`` or ``_WANT_WRITE``."""
        if len(self.scratch) == 0:
            self.scratch = List[UInt8](length=_CHUNK, fill=0)
        try:
            if self.tls:
                var t = self.tls.value().try_read(
                    self.scratch.unsafe_ptr(), limit
                )
                if t == SSL_IO_WANT_READ:
                    return _WANT_READ
                if t == SSL_IO_WANT_WRITE:
                    return _WANT_WRITE
                return t
            var n = self.tcp.value().try_read(self.scratch.unsafe_ptr(), limit)
            return n if n >= 0 else _WANT_READ
        except:
            raise _unavailable("connection to the database was lost")

    def write(mut self) raises PgError -> Int:
        """Send what is left of ``wbuf``: 0 when it is all out, else
        ``_WANT_READ`` or ``_WANT_WRITE``. The pending bytes are not
        touched until they are sent."""
        try:
            while self.wpos < len(self.wbuf):
                var rest = Span[UInt8, _](self.wbuf)[self.wpos :]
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
                self.wpos += n
        except:
            raise _unavailable("connection to the database was lost")
        self.wbuf.clear()
        self.wpos = 0
        return 0

    def feed(mut self, n: Int) raises PgError:
        """Give the ``n`` bytes just read to the session; keep what it
        did not consume (an incomplete message) in ``rbuf``."""
        var direct = len(self.rbuf) == 0
        if not direct:
            self.rbuf.extend(Span[UInt8, _](self.scratch)[0:n])
        var total = n if direct else len(self.rbuf)
        var used: Int
        try:
            used = self._feed_once(direct, n)
        except e:
            if (
                e.kind != PgErrorKind.SERVER
                or not self.session.value().reusable()
            ):
                raise e^
            # The statement's error, after ReadyForQuery: the session
            # now reports how much that call had consumed.
            used = self._feed_once(direct, n)
            self._keep(direct, used, total)
            raise e^
        self._keep(direct, used, total)

    def _feed_once(mut self, direct: Bool, n: Int) raises PgError -> Int:
        if direct:
            return self.session.value().feed(
                Span[UInt8, _](self.scratch)[0:n], self.wbuf
            )
        return self.session.value().feed(Span[UInt8, _](self.rbuf), self.wbuf)

    def _keep(mut self, direct: Bool, used: Int, total: Int):
        if direct:
            if used < total:
                self.rbuf.extend(Span[UInt8, _](self.scratch)[used:total])
        elif used == total:
            self.rbuf.clear()
        elif used > 0:
            var rest = List[UInt8](capacity=total - used)
            rest.extend(Span[UInt8, _](self.rbuf)[used:total])
            self.rbuf = rest^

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

    def clean(self) -> Bool:
        """Whether the connection may go back to idle."""
        return (
            self.session.value().reusable()
            and len(self.rbuf) == 0
            and len(self.wbuf) == 0
        )


# ── One worker's sub-pool ───────────────────────────────────────────────────


struct _SubPool(Movable):
    var ledger: PgPoolLedger
    var conns: List[_PgConn]
    """Indexed by ledger slot."""
    var wakers: Dict[Int, Waker]
    """Of the calls that wait in the ledger's queue."""
    var timer: Optional[TimerFd]
    var armed: Int
    """The deadline the timer is armed for, or -1."""
    var next_call: Int
    var retired: List[Int]
    """Slots the ledger just retired (scratch, reused)."""
    var resolver: Optional[BackgroundResolver]
    """Looks the host name up; at most one lookup in flight."""
    var lookups_done: Int
    """Lookups finished (harvested) so far."""
    var last_addrs: List[IpAddr]
    """The latest finished lookup's addresses; empty if it failed."""
    var lookup_waiters: List[Int]
    """Calls waiting for the lookup in flight; their wakers are in
    ``wakers``."""
    var lookups: Int
    var lookups_failed: Int

    def __init__(
        out self,
        cap: Int,
        max_waiters: Int,
        max_wait_ms: Int,
        idle_timeout_ms: Int,
        max_lifetime_ms: Int,
    ):
        self.ledger = PgPoolLedger(cap, max_waiters, max_wait_ms)
        self.ledger.set_retire(idle_timeout_ms, max_lifetime_ms)
        self.conns = List[_PgConn]()
        self.wakers = Dict[Int, Waker]()
        self.timer = Optional[TimerFd]()
        self.armed = -1
        self.next_call = 1
        self.retired = List[Int](capacity=cap)
        self.resolver = Optional[BackgroundResolver]()
        self.lookups_done = 0
        self.last_addrs = List[IpAddr]()
        self.lookup_waiters = List[Int]()
        self.lookups = 0
        self.lookups_failed = 0

    def lookup(
        mut self, host: String, call: Int, waker: Waker
    ) raises PgError -> Int:
        """Join the lookup in flight, or start one; ``call`` waits for
        it. Returns the ``lookups_done`` value that answers it."""
        try:
            if not self.resolver or not self.resolver.value().busy():
                self.lookups += 1
                if not self.resolver:
                    self.resolver = Optional[BackgroundResolver](
                        BackgroundResolver(host)
                    )
                self.resolver.value().start()
        except:
            # No pipe or no thread: a failed lookup (the caller's _fail
            # starts the backoff).
            self.lookups_failed += 1
            raise _unavailable("cannot resolve the database host")
        self.lookup_waiters.append(call)
        self.wakers[call] = waker
        return self.lookups_done + 1

    # shortcut: no lookup timeout of flare's own; a lookup ends when the
    # system resolver gives up (resolv.conf timeout x attempts). Add one if
    # that is longer than the request deadline.
    def harvest(mut self, now: Int, me: Int):
        """Collect a finished lookup: record it, back off once if it
        failed and a call waited for it, and wake those calls (``me``,
        being polled, is not woken)."""
        if not self.resolver or not self.resolver.value().finished():
            return
        self.lookups_done += 1
        try:
            self.last_addrs = self.resolver.value().take()
        except:
            self.last_addrs = List[IpAddr]()
            self.lookups_failed += 1
            if len(self.lookup_waiters) > 0:
                self.ledger.connect_failed(now)
        var waiting = self.lookup_waiters^
        self.lookup_waiters = List[Int]()
        for i in range(len(waiting)):
            if waiting[i] == me:
                self.forget(me)
            else:
                self.wake(waiting[i])

    def stop_waiting(mut self, call: Int):
        """``call`` no longer waits for a lookup (it was dropped)."""
        for i in range(len(self.lookup_waiters)):
            if self.lookup_waiters[i] == call:
                _ = self.lookup_waiters.pop(i)
                break
        self.forget(call)

    def _close_retired(mut self):
        """Close what the ledger retired: idle, so Terminate is sent."""
        for i in range(len(self.retired)):
            self.conns[self.retired[i]].retire()

    def reap(mut self, now: Int):
        """Close every idle connection past a limit."""
        self.retired.clear()
        self.ledger.reap(now, self.retired)
        self._close_retired()

    def take(mut self, call: Int, now: Int) -> Int:
        """``ledger.take``; what it retired is closed before anything
        else, whatever the result."""
        self.retired.clear()
        var r = self.ledger.take(call, now, self.retired)
        self._close_retired()
        return r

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

    def rearm(mut self, now: Int) raises PgError:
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

    def sweep(mut self, now: Int, me: Int) raises PgError:
        """Expire waiters past their deadline, wake them, re-arm."""
        var expired = List[Int]()
        self.ledger.expire(now, expired)
        for i in range(len(expired)):
            if expired[i] == me:
                self.forget(me)
            else:
                self.wake(expired[i])
        self.rearm(now)

    def end(
        mut self, slot: Int, call: Int, clean: Bool, outcome: Int, now: Int
    ):
        """End a lease: keep or close the connection, then hand the
        connection or the freed slot to the oldest waiter. A clean
        connection past its lifetime is closed with Terminate."""
        if not self.ledger.owns(slot, call):
            return
        var life = self.ledger.closed_lifetime
        var next = self.ledger.give_back(slot, call, clean, outcome, now)
        if self.ledger.lease_live(slot):
            self.conns[slot].release()
        elif self.ledger.closed_lifetime != life:
            self.conns[slot].release()  # back to _C_READY for Terminate
            self.conns[slot].retire()
        else:
            self.conns[slot].close()
        self.wake(next)


@always_inline
def _sub(addr: Int) -> Pointer[_SubPool, MutUntrackedOrigin]:
    return Pool[_SubPool].get_ptr(addr)


def _free_shared(shared: Int):
    var c = _cells(shared)
    for i in range(MAX_POOL_THREADS):
        var sub = c[unsafe_offset=_P_THREADS + 2 * i + 1]
        if sub != 0:
            for s in range(len(_sub(sub)[].conns)):
                _sub(sub)[].conns[s].retire()
            Pool[_SubPool].free(sub)
    for i in range(_T_COUNT):
        _free_blob(shared, _P_TEXT + 2 * i)
    for i in range(c[unsafe_offset=_P_NSTMT]):
        _free_blob(shared, _P_STMTS + 2 * i)
    c.unsafe_free()


def _abandon(sub: Int, state: Int, slot: Int, call: Int):
    """A call was dropped before it ended (the request was released):
    end its lease or its place in the queue, exactly once."""
    var sp = _sub(sub)
    var now = monotonic_now_ms()
    if state == _S_ACTIVE:
        # Mid-flight: the connection's state is unknown, so it is
        # closed. A statement already sent may still have run. A lookup
        # it waited for runs on and is collected by a later call.
        sp[].stop_waiting(call)
        sp[].end(slot, call, False, OUT_FAILED, now)
        return
    var got = sp[].ledger.granted(call)
    if got >= 0:
        # Handed off but never polled: nothing was written, so a live
        # connection goes straight to the next waiter or back to idle.
        sp[].end(got, call, sp[].ledger.lease_live(got), OUT_FAILED, now)
    else:
        _ = sp[].ledger.leave(call)
    sp[].forget(call)


# ── The public handle ───────────────────────────────────────────────────────


struct PgPool(Copyable):
    """A shared handle (atomic reference count) to one pool.

    Every copy reaches the same pool: the per-worker ``H.copy()``, an
    extractor's per-request copy, one handler mounted on several routes.
    Server-side connections are at most (worker threads that used the
    pool) x ``max_connections``. The pool is freed with its last
    reference (handles and live calls); its idle connections are then
    closed.

    Example:
        ```mojo
        var pool = PgPool(PgConfig(
            addr=SocketAddr.localhost(5432), user="app",
            password="secret", database="app",
        ))
        var stmt = pool.prepare("SELECT id, name FROM items WHERE id = $1")
        ```
    """

    var _shared: Int

    def __init__(out self, var config: PgConfig) raises:
        """Validate ``config`` and allocate the registry. No I/O."""
        config.check()
        var id = random_bytes(8)
        var p = alloc(Layout[Int](count=_P_CELLS)).unsafe_leak()
        for i in range(_P_CELLS):
            p[unsafe_offset=i] = 0
        var s = Int(p)
        self._shared = s
        p[unsafe_offset=_P_REFS] = 1
        for i in range(7):
            p[unsafe_offset=_P_ID] = (p[unsafe_offset=_P_ID] << 8) | Int(id[i])
        p[unsafe_offset=_P_CAP] = config.max_connections
        p[unsafe_offset=_P_MAX_RESULT] = config.max_result_bytes
        p[unsafe_offset=_P_MAX_WAIT] = config.max_wait_ms
        p[unsafe_offset=_P_MAX_WAITERS] = config.max_waiters
        p[unsafe_offset=_P_TRUST] = 1 if config.allow_trust else 0
        p[unsafe_offset=_P_IDLE] = config.idle_timeout_ms
        p[unsafe_offset=_P_LIFE] = config.max_lifetime_ms
        var name = config._host_name()
        if name.byte_length() > 0:
            _blob(s, _P_TEXT + 2 * _T_HOST, name.as_bytes())
            p[unsafe_offset=_P_PORT] = Int(config.port)
        else:
            var addr = config.addr
            if config._by_host:
                addr = SocketAddr(IpAddr.parse(config.host), config.port)
            _blob(s, _P_TEXT + 2 * _T_ADDR, String(addr).as_bytes())
        _blob(s, _P_TEXT + 2 * _T_USER, config.user.as_bytes())
        _blob(s, _P_TEXT + 2 * _T_PASSWORD, config.password.as_bytes())
        _blob(s, _P_TEXT + 2 * _T_DATABASE, config.database.as_bytes())
        if config.tls:
            var required = config.tls.value().verify == TlsVerify.REQUIRED
            p[unsafe_offset=_P_TLS] = 2 if required else 1
            _blob(
                s, _P_TEXT + 2 * _T_CA, config.tls.value().ca_bundle.as_bytes()
            )
            # The configured host name unless server_name is set; never a
            # name or address the resolver returned.
            var verified = config.tls.value().server_name
            if verified.byte_length() == 0:
                verified = name
            _blob(s, _P_TEXT + 2 * _T_NAME, verified.as_bytes())

    def __init__(out self, *, copy: Self):
        """Share ``copy``'s pool (one more reference)."""
        self._shared = copy._shared
        _ = Atomic[Int64].fetch_add(_atomic(self._shared, _P_REFS), Int64(1))
        Atomic[Int64].store(_atomic(self._shared, _P_FROZEN), Int64(1))

    def __deinit__(deinit self):
        if Atomic[Int64].fetch_add(
            _atomic(self._shared, _P_REFS), Int64(-1)
        ) == Int64(1):
            _free_shared(self._shared)

    def prepare(mut self, sql: StringSlice) raises -> PgStatement:
        """Register a statement; identical SQL returns the same handle.

        Raises for SQL that is empty, contains NUL or is over 64 KiB, for
        a 257th statement, and once the handle has ever been copied (into
        a handler or a call): statements are declared before the pool is
        shared, so SQL can never be built per request and every thread
        reads the registry without synchronisation.
        """
        var c = _cells(self._shared)
        if Atomic[Int64].load(_atomic(self._shared, _P_FROZEN)) != Int64(0):
            raise Error("PgPool.prepare: the pool has been shared")
        var b = sql.as_bytes()
        if len(b) == 0 or len(b) > MAX_SQL_BYTES:
            raise Error("PgPool.prepare: SQL must be 1..65536 bytes")
        if find_nul(b, 0, len(b)) >= 0:
            raise Error("PgPool.prepare: SQL contains NUL")
        var n = c[unsafe_offset=_P_NSTMT]
        for i in range(n):
            var have = _text(self._shared, _P_STMTS + 2 * i)
            if len(have) != len(b):
                continue
            var same = True
            for k in range(len(b)):
                if have[k] != b[k]:
                    same = False
                    break
            if same:
                return PgStatement(c[unsafe_offset=_P_ID], i)
        if n >= MAX_STATEMENTS:
            raise Error("PgPool.prepare: 256 statements already registered")
        _blob(self._shared, _P_STMTS + 2 * n, b)
        c[unsafe_offset=_P_NSTMT] = n + 1
        return PgStatement(c[unsafe_offset=_P_ID], n)

    def prepare(mut self, sql: String) raises -> PgStatement:
        return self.prepare(StringSlice(sql))

    def call(self, stmt: PgStatement, var params: PgParams) raises -> PgCall:
        """One execution of ``stmt``, bound to the calling thread. No
        I/O happens until it is polled.

        Args:
            stmt: A handle from ``prepare`` on this pool.
            params: The values bound to ``$1..$n``.

        Returns:
            The call, to be polled from a ``Pending``.

        Raises:
            If ``stmt`` belongs to another pool.

        Example:
            ```mojo
            var p = PgParams()
            p.add(42)
            return defer(ItemQuery(pool.call(stmt, p^)))
            ```
        """
        var c = _cells(self._shared)
        if (
            stmt._pool != c[unsafe_offset=_P_ID]
            or stmt._idx < 0
            or stmt._idx >= c[unsafe_offset=_P_NSTMT]
        ):
            raise Error("PgPool.call: statement of another pool")
        return PgCall(self.copy(), stmt._idx, params^)

    def _find_sub(self, claim: Bool) raises PgError -> Int:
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
                                c[unsafe_offset=_P_IDLE],
                                c[unsafe_offset=_P_LIFE],
                            )
                        )
                    except:
                        raise PgError(PgErrorKind.INTERNAL, "out of memory")
                    c[unsafe_offset=cell + 1] = sub
                return sub
        raise PgError(
            PgErrorKind.INTERNAL, "more than 256 threads use one PgPool"
        )

    def stats(self) -> PgPoolStats:
        """The calling thread's sub-pool; zeros before its first call.
        Idle connections past a limit are closed first."""
        var st = PgPoolStats()
        var sub = 0
        try:
            sub = self._find_sub(False)
        except:
            pass
        if sub == 0:
            return st
        _sub(sub)[].reap(monotonic_now_ms())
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
        st.closed_idle = l[].closed_idle
        st.closed_lifetime = l[].closed_lifetime
        st.lookups = _sub(sub)[].lookups
        st.lookups_failed = _sub(sub)[].lookups_failed
        return st


# ── One statement execution ─────────────────────────────────────────────────

comptime _S_NEW = 0
comptime _S_QUEUED = 1
comptime _S_ACTIVE = 2
"""Holds a lease."""
comptime _S_DONE = 3
comptime _S_FAILED = 4


struct PgCall(Movable):
    """One execution of one statement, bound to the sub-pool of the
    thread that created it. It holds a pool reference, so a parked call
    keeps the pool alive.

    Dropping it at any point (the request was released by peer close,
    deadline or drain) ends its lease or its place in the queue exactly
    once: an in-flight connection is closed, never returned.
    """

    var _pool: PgPool
    var _stmt: Int
    var _params: PgParams
    var _tid: UInt64
    var _state: Int
    var _sub: Int
    var _slot: Int
    var _id: Int
    var _wait_fd: c_int
    var _wait_w: Bool
    var _result: PgResult
    var _want: Int
    """The ``lookups_done`` value whose lookup this call waits for."""

    def __init__(out self, var pool: PgPool, stmt: Int, var params: PgParams):
        self._pool = pool^
        self._stmt = stmt
        self._params = params^
        self._tid = current_thread_id()
        self._state = _S_NEW
        self._sub = 0
        self._slot = -1
        self._id = 0
        self._wait_fd = c_int(-1)
        self._wait_w = False
        self._result = PgResult()
        self._want = 0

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

    def take_result(mut self) -> PgResult:
        """The result, once, after ``poll`` returned True."""
        var out = PgResult()
        swap(out, self._result)
        return out^

    def poll(mut self, mut park: Park) raises PgError -> Bool:
        """Advance without blocking. True: the result is ready. False:
        return ``self.wait()`` from ``Pending.poll``.

        A server ErrorResponse for the statement raises ``SERVER`` only
        after ReadyForQuery, so the connection stays usable. Every other
        error closes the connection. Call it on the creating thread.

        Args:
            park: The park handle passed to ``Pending.poll``.

        Returns:
            True when the result is ready, False to wait.

        Raises:
            PgError: ``kind`` says why (see ``PgErrorKind``).

        Example:
            ```mojo
            def poll(mut self, mut park: Park) raises -> Poll:
                if not self.call.poll(park):
                    return self.call.wait()
                var res = self.call.take_result()
                return Poll.ready(ok(String(res.rows())))
            ```
        """
        if current_thread_id() != self._tid:
            raise PgError(PgErrorKind.INTERNAL, "PgCall polled off its thread")
        if self._state == _S_DONE:
            return True
        if self._state == _S_FAILED:
            raise PgError(PgErrorKind.INTERNAL, "PgCall polled after it failed")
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
            if kind == PgErrorKind.UNAVAILABLE:
                if sp[].conns[self._slot].stage < _C_READY:
                    # The database is unreachable: space out new attempts.
                    sp[].ledger.connect_failed(now)
                else:
                    sp[].ledger.mark_broken(self._slot, self._id)
            sp[].end(self._slot, self._id, False, OUT_FAILED, now)
        elif self._state == _S_QUEUED:
            _abandon(self._sub, self._state, self._slot, self._id)
        self._state = _S_FAILED

    def _park(mut self, want: Int) -> Bool:
        self._wait_fd = _sub(self._sub)[].conns[self._slot].fd()
        self._wait_w = want == _WANT_WRITE
        return False

    def _advance(mut self, mut park: Park, now: Int) raises PgError -> Bool:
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
                if not self._adopt(park, now):
                    self._state = _S_NEW
            elif sp[].ledger.is_waiting(self._id):
                return False  # still parked on the wait timer
            else:
                self._state = _S_FAILED
                raise _unavailable("no connection within max_wait_ms")
        while self._state != _S_ACTIVE:
            var r = sp[].take(self._id, now)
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
            if not self._adopt(park, now):
                self._state = _S_NEW
        return self._drive(now)

    def _adopt(mut self, mut park: Park, now: Int) raises PgError -> Bool:
        """Make the leased slot's connection usable: check a pooled one,
        or start a new one (with a host name, by a lookup first). False:
        a dead pooled connection was closed and the lease given up
        (nothing was sent, so acquiring again is not a retry)."""
        var sp = _sub(self._sub)
        while len(sp[].conns) <= self._slot:
            sp[].conns.append(_PgConn())
        if sp[].ledger.lease_live(self._slot):
            if sp[].conns[self._slot].is_idle():
                return True
            sp[].ledger.mark_broken(self._slot, self._id)
            sp[].end(self._slot, self._id, False, OUT_NONE, now)
            return False
        # A lookup that finished unseen: its failure backs off this call.
        sp[].harvest(now, self._id)
        if not sp[].ledger.may_connect(now):
            # Inside the backoff window: fail fast, without an attempt
            # and without extending the window.
            sp[].end(self._slot, self._id, False, OUT_FAILED, now)
            self._state = _S_FAILED
            raise _unavailable("database unreachable")
        var shared = self._pool._shared
        var conn = Pointer(to=sp[].conns[self._slot])
        var nonce: String
        try:
            var raw = random_bytes(18)
            nonce = base64_encode(Span[UInt8, _](raw))
        except:
            raise _unavailable("cannot connect to the database")
        conn[].session = Optional[PgSession](
            PgSession(
                _string(shared, _T_USER),
                _string(shared, _T_PASSWORD),
                _string(shared, _T_DATABASE),
                _cells(shared)[unsafe_offset=_P_TLS] != 0,
                _cells(shared)[unsafe_offset=_P_MAX_RESULT],
                nonce,
                _cells(shared)[unsafe_offset=_P_TRUST] != 0,
            )
        )
        var host = _string(shared, _T_HOST)
        if host.byte_length() > 0:
            self._want = sp[].lookup(host, self._id, park.waker())
            conn[].stage = _C_RESOLVE
            return True
        try:
            conn[].addrs.append(SocketAddr.parse(_string(shared, _T_ADDR)))
        except:
            raise _unavailable("cannot connect to the database")
        conn[].dial()
        return True

    def _start_tls(mut self) raises PgError:
        """The server accepted TLS: from here every byte goes through
        the TLS stream. The StartupMessage is produced only once the
        handshake, verification included, has finished."""
        var shared = self._pool._shared
        var conn = Pointer(to=_sub(self._sub)[].conns[self._slot])
        try:
            var addr = conn[].addrs[conn[].addr_i]
            var required = _cells(shared)[unsafe_offset=_P_TLS] == 2
            var cfg = TlsConfig(
                verify=TlsVerify.REQUIRED if required else TlsVerify.NONE,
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
            raise _unavailable("TLS to the database failed")
        conn[].stage = _C_TLS_HS

    def _drive(mut self, now: Int) raises PgError -> Bool:
        """Run the leased connection as far as it goes without blocking."""
        var sp = _sub(self._sub)
        var conn = Pointer(to=sp[].conns[self._slot])
        while True:
            if conn[].stage == _C_RESOLVE:
                sp[].harvest(now, self._id)
                if sp[].lookups_done < self._want:
                    self._wait_fd = sp[].resolver.value().fd()
                    self._wait_w = False
                    return False
                if len(sp[].last_addrs) == 0:
                    # The harvest already backed off, once for every
                    # call that waited: end the lease here, not in _fail.
                    sp[].end(self._slot, self._id, False, OUT_FAILED, now)
                    self._state = _S_FAILED
                    raise _unavailable("cannot resolve the database host")
                if not sp[].ledger.may_connect(now):
                    # Another attempt failed while this call waited:
                    # no dial inside the window it opened.
                    sp[].end(self._slot, self._id, False, OUT_FAILED, now)
                    self._state = _S_FAILED
                    raise _unavailable("database unreachable")
                var port = UInt16(
                    _cells(self._pool._shared)[unsafe_offset=_P_PORT]
                )
                for i in range(len(sp[].last_addrs)):
                    conn[].addrs.append(SocketAddr(sp[].last_addrs[i], port))
                conn[].dial()
                continue
            if conn[].stage == _C_DIAL:
                conn[].stage = _C_DIALED
                return self._park(_WANT_WRITE)
            if conn[].stage == _C_DIALED:
                try:
                    conn[].tcp.value().finish_connect()
                except:
                    # Refused or unreachable: the next address, within
                    # the same attempt.
                    conn[].addr_i += 1
                    conn[].dial()
                    continue
                conn[].session.value().start(conn[].wbuf)
                if _cells(self._pool._shared)[unsafe_offset=_P_TLS] != 0:
                    conn[].stage = _C_SSL_WAIT
                else:
                    conn[].stage = _C_STARTUP
                continue
            if conn[].stage == _C_SSL_WAIT:
                var w = conn[].write()
                if w != 0:
                    return self._park(w)
                # Exactly one byte: nothing the server sends after it
                # is read outside the TLS stream.
                var n = conn[].read(1)
                if n < 0:
                    return self._park(n)
                if n == 0:
                    raise _unavailable("connection closed by the database")
                conn[].feed(1)
                self._start_tls()
                continue
            if conn[].stage == _C_TLS_HS:
                var rc: Int
                try:
                    rc = conn[].tls.value().handshake_step()
                except:
                    raise _unavailable("TLS to the database failed")
                if rc == SSL_IO_WANT_READ:
                    return self._park(_WANT_READ)
                if rc == SSL_IO_WANT_WRITE:
                    return self._park(_WANT_WRITE)
                conn[].session.value().on_tls_ready(conn[].wbuf)
                conn[].stage = _C_STARTUP
                continue
            if conn[].stage == _C_READY:
                # Buffers were cleared when the connection went idle.
                conn[].session.value().begin(
                    self._stmt,
                    _text(self._pool._shared, _P_STMTS + 2 * self._stmt),
                    self._params,
                    conn[].wbuf,
                )
                conn[].stage = _C_QUERY
                continue
            # _C_STARTUP and _C_QUERY: write what is pending, then read
            # until the session is idle or the socket would block.
            var querying = conn[].stage == _C_QUERY
            var want: Int
            try:
                want = self._pump()
            except e:
                if (
                    querying
                    and e.kind == PgErrorKind.SERVER
                    and self._state == _S_ACTIVE
                ):
                    sp[].end(
                        self._slot, self._id, conn[].clean(), OUT_FAILED, now
                    )
                    self._state = _S_FAILED
                raise e^
            if want != 0:
                return self._park(want)
            if not querying:
                sp[].ledger.connect_ok()
                conn[].stage = _C_READY
                continue
            self._result = conn[].session.value().take_result()
            sp[].end(self._slot, self._id, conn[].clean(), OUT_OK, now)
            self._state = _S_DONE
            return True

    def _pump(mut self) raises PgError -> Int:
        """0: the session is idle (setup done, or the statement ended).
        Else what the socket waits for."""
        var conn = Pointer(to=_sub(self._sub)[].conns[self._slot])
        while True:
            var w = conn[].write()
            if w != 0:
                return w
            if conn[].session.value().state() == ST_IDLE:
                return 0
            # Read to would-block: that also drains what OpenSSL has
            # already decrypted, which the fd would never signal again.
            var n = conn[].read()
            if n < 0:
                return n
            if n == 0:
                raise _unavailable("connection closed by the database")
            conn[].feed(n)
