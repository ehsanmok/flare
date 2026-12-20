"""``PgPool`` and ``PgCall``: the I/O driver of ``flare.pg``."""

from std.atomic import Atomic
from std.collections import Dict, Optional
from std.ffi import c_int
from std.memory import Pointer, unsafe_memmove

from flare.crypto.base64 import base64_encode
from flare.crypto.random import random_bytes
from flare.dns import BackgroundResolver
from flare.http.deferred import Park, Poll, Waker
from flare.net import IpAddr, SocketAddr
from flare.runtime import Pool
from flare.runtime._libc_time import monotonic_now_ms
from flare.runtime._thread import current_thread_id
from flare.runtime._worker_pool import (
    MAX_POOL_THREADS,
    NbConnIo,
    POOL_CHUNK,
    POOL_WANT_READ,
    POOL_WANT_WRITE,
    WaiterCore,
    pool_alloc_shared,
    pool_atomic,
    pool_blob,
    pool_cells,
    pool_dec_ref_is_last,
    pool_find_thread_cell,
    pool_free_blob,
    pool_inc_ref,
    pool_retain_buf,
    pool_string,
    pool_text,
)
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
comptime _MAX_RETIRE_MS = 86_400_000

comptime _P_REFS = 0
comptime _P_ID = 1
comptime _P_CAP = 2
comptime _P_MAX_RESULT = 3
comptime _P_MAX_WAIT = 4
comptime _P_MAX_WAITERS = 5
comptime _P_TLS = 6
comptime _P_NSTMT = 7
comptime _P_FROZEN = 8
comptime _P_TRUST = 9
comptime _P_IDLE = 10
comptime _P_LIFE = 11
comptime _P_PORT = 12
comptime _P_PIPE = 13
comptime _P_TEXT = 14
comptime _T_ADDR = 0
comptime _T_USER = 1
comptime _T_PASSWORD = 2
comptime _T_DATABASE = 3
comptime _T_CA = 4
comptime _T_NAME = 5
comptime _T_HOST = 6
comptime _T_COUNT = 7
comptime _P_STMTS = _P_TEXT + 2 * _T_COUNT
comptime _P_THREADS = _P_STMTS + 2 * MAX_STATEMENTS
comptime _P_CELLS = _P_THREADS + 2 * MAX_POOL_THREADS


def _unavailable(what: String) -> PgError:
    return PgError(PgErrorKind.UNAVAILABLE, what)


def _pg_string(shared: Int, which: Int) -> String:
    return pool_string(shared, _P_TEXT + 2 * which)


def _check_text(what: String, s: String, allow_empty: Bool) raises:
    var b = s.as_bytes()
    if len(b) == 0 and not allow_empty:
        raise Error("PgConfig: " + what + " is empty")
    if len(b) > MAX_TEXT_BYTES:
        raise Error("PgConfig: " + what + " is longer than 1024 bytes")
    if find_nul(b, 0, len(b)) >= 0:
        raise Error("PgConfig: " + what + " contains NUL")


struct PgConfig(Copyable):
    """Connection and pool settings; ``PgPool.__init__`` runs ``check``."""

    var addr: SocketAddr
    var host: String
    var port: UInt16
    var _by_host: Bool
    var user: String
    var password: String
    var database: String
    var tls: Optional[TlsConfig]
    var max_connections: Int
    var max_result_bytes: Int
    var max_wait_ms: Int
    var max_waiters: Int
    var allow_trust: Bool
    var idle_timeout_ms: Int
    var max_lifetime_ms: Int
    var pipeline_depth: Int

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
        pipeline_depth: Int = 16,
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
        self.pipeline_depth = pipeline_depth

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
        pipeline_depth: Int = 16,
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
            pipeline_depth=pipeline_depth,
        )
        self.host = host
        self.port = port
        self._by_host = True

    @staticmethod
    def from_url(
        url: String,
        *,
        max_connections: Int = 4,
        pipeline_depth: Int = 16,
        max_waiters: Int = 1024,
        max_result_bytes: Int = 1 << 20,
        max_wait_ms: Int = 10_000,
        allow_trust: Optional[Bool] = None,
        idle_timeout_ms: Int = 0,
        max_lifetime_ms: Int = 0,
    ) raises -> PgConfig:
        """Parse a PostgreSQL connection URL (``postgres://`` or ``postgresql://``).

        Never includes the raw URL or password in error messages.
        """
        var rest: String
        if url.startswith("postgresql://"):
            rest = String(url[byte=13:])
        elif url.startswith("postgres://"):
            rest = String(url[byte=11:])
        else:
            raise Error(
                "PgConfig.from_url: URL must start with postgres:// or"
                " postgresql://"
            )
        # Split optional query string.
        var query = String("")
        var qpos = rest.find("?")
        if qpos:
            var qi = qpos.value()
            query = String(rest[byte = qi + 1 :])
            var rest_no_q = String(rest[byte=:qi])
            rest = rest_no_q^
        # Split optional user[:password]@authority.
        var user = String("postgres")
        var password = String("")
        var at_pos = rest.find("@")
        if at_pos:
            var ai = at_pos.value()
            var userinfo = String(rest[byte=:ai])
            var rest_after_at = String(rest[byte = ai + 1 :])
            rest = rest_after_at^
            var colon = userinfo.find(":")
            if colon:
                var ci = colon.value()
                user = String(userinfo[byte=:ci])
                password = String(userinfo[byte = ci + 1 :])
            else:
                user = userinfo
        # Split host[:port] and optional /database.
        var database = user
        var slash = rest.find("/")
        var hostport = rest
        if slash:
            var si = slash.value()
            hostport = String(rest[byte=:si])
            var db_part = String(rest[byte = si + 1 :])
            if db_part.byte_length() > 0:
                database = db_part
        var host = String("127.0.0.1")
        var port: UInt16 = UInt16(5432)
        if hostport.byte_length() > 0:
            if hostport.startswith("["):
                var rb = hostport.find("]")
                if not rb:
                    raise Error("PgConfig.from_url: malformed IPv6 host")
                var rbi = rb.value()
                host = String(hostport[byte=1:rbi])
                if rbi + 1 < hostport.byte_length():
                    if hostport[byte = rbi + 1 : rbi + 2] != ":":
                        raise Error("PgConfig.from_url: malformed host:port")
                    var pstr = String(hostport[byte = rbi + 2 :])
                    var pv = atol(pstr)
                    if pv < 1 or pv > 65535:
                        raise Error("PgConfig.from_url: port out of [1, 65535]")
                    port = UInt16(pv)
            else:
                var colon = hostport.rfind(":")
                if colon:
                    var ci = colon.value()
                    host = String(hostport[byte=:ci])
                    var pstr = String(hostport[byte = ci + 1 :])
                    var pv = atol(pstr)
                    if pv < 1 or pv > 65535:
                        raise Error("PgConfig.from_url: port out of [1, 65535]")
                    port = UInt16(pv)
                else:
                    host = hostport
        if host.byte_length() == 0:
            raise Error("PgConfig.from_url: host is empty")
        var tls_opt = Optional[TlsConfig](None)
        if (
            "sslmode=require" in query
            or "sslmode=verify-ca" in query
            or "sslmode=verify-full" in query
        ):
            var tc = TlsConfig()
            tc.server_name = host
            tls_opt = Optional[TlsConfig](tc^)
        var trust: Bool
        if allow_trust:
            trust = allow_trust.value()
        else:
            trust = (
                password.byte_length() == 0
                or host == "localhost"
                or host == "127.0.0.1"
                or host == "::1"
            )
        var parsed_ip = False
        var ip = IpAddr.localhost()
        try:
            ip = IpAddr.parse(host)
            parsed_ip = True
        except:
            pass
        if parsed_ip:
            var cfg = PgConfig(
                addr=SocketAddr(ip, port),
                user=user,
                password=password,
                database=database,
                tls=tls_opt^,
                max_connections=max_connections,
                max_result_bytes=max_result_bytes,
                max_wait_ms=max_wait_ms,
                max_waiters=max_waiters,
                allow_trust=trust,
                idle_timeout_ms=idle_timeout_ms,
                max_lifetime_ms=max_lifetime_ms,
                pipeline_depth=pipeline_depth,
            )
            cfg.check()
            return cfg^
        var cfg = PgConfig(
            host=host,
            port=port,
            user=user,
            password=password,
            database=database,
            tls=tls_opt^,
            max_connections=max_connections,
            max_result_bytes=max_result_bytes,
            max_wait_ms=max_wait_ms,
            max_waiters=max_waiters,
            allow_trust=trust,
            idle_timeout_ms=idle_timeout_ms,
            max_lifetime_ms=max_lifetime_ms,
            pipeline_depth=pipeline_depth,
        )
        cfg.check()
        return cfg^

    def _host_name(self) -> String:
        if not self._by_host:
            return String()
        try:
            _ = IpAddr.parse(self.host)
            return String()
        except:
            return self.host

    def check(self) raises:
        if self._by_host:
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
        if self.pipeline_depth < 1 or self.pipeline_depth > 64:
            raise Error("PgConfig: pipeline_depth must be in [1, 64]")
        if self.tls:
            _check_text("tls.server_name", self.tls.value().server_name, True)
            _check_text("tls.ca_bundle", self.tls.value().ca_bundle, True)
            if (
                self.tls.value().verify == TlsVerify.REQUIRED
                and self.tls.value().server_name.byte_length() == 0
                and self._host_name().byte_length() == 0
            ):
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
    """One worker's sub-pool stats."""

    var open: Int
    var idle: Int
    var leased: Int
    var waiting: Int
    var peak_open: Int
    var opened: Int
    var closed: Int
    var calls_ok: Int
    var calls_failed: Int
    var broken: Int
    var closed_idle: Int
    var closed_lifetime: Int
    var lookups: Int
    var lookups_failed: Int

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


comptime _C_CLOSED = 0
comptime _C_RESOLVE = 1
comptime _C_DIAL = 2
comptime _C_DIALED = 3
comptime _C_SSL_WAIT = 4
comptime _C_TLS_HS = 5
comptime _C_STARTUP = 6
comptime _C_READY = 7
comptime _C_QUERY = 8


@fieldwise_init
struct _PipeItem(Copyable, Movable):
    var call_id: Int
    var stmt: Int
    var cancelled: Bool


struct _PgConn(Movable):
    var io: NbConnIo
    var session: Optional[PgSession]
    var stage: Int
    var rbuf: List[UInt8]
    var rpos: Int
    var wbuf: List[UInt8]
    var wpos: Int
    var addrs: List[SocketAddr]
    var addr_i: Int
    var pipe: List[_PipeItem]
    var pipe_head: Int
    var drop_head: Bool

    def __init__(out self):
        self.io = NbConnIo()
        self.session = Optional[PgSession]()
        self.stage = _C_CLOSED
        self.rbuf = List[UInt8]()
        self.rpos = 0
        self.wbuf = List[UInt8]()
        self.wpos = 0
        self.addrs = List[SocketAddr]()
        self.addr_i = 0
        self.pipe = List[_PipeItem]()
        self.pipe_head = 0
        self.drop_head = False

    @always_inline
    def pipe_len(self) -> Int:
        return len(self.pipe) - self.pipe_head

    @always_inline
    def pipe_push(mut self, call_id: Int, stmt: Int):
        self.pipe.append(_PipeItem(call_id, stmt, False))

    @always_inline
    def pipe_pop(mut self) -> _PipeItem:
        var it = self.pipe[self.pipe_head].copy()
        self.pipe_head += 1
        if self.pipe_head == len(self.pipe):
            self.pipe.clear()
            self.pipe_head = 0
        return it^

    def pipe_cancel(mut self, call_id: Int):
        for i in range(self.pipe_head, len(self.pipe)):
            if self.pipe[i].call_id == call_id:
                self.pipe[i].cancelled = True
                return

    def pipe_clear(mut self):
        self.pipe.clear()
        self.pipe_head = 0
        self.drop_head = False

    def close(mut self):
        self.io.close()
        self.session = Optional[PgSession]()
        self.stage = _C_CLOSED
        self.rbuf = List[UInt8]()
        self.rpos = 0
        self.wbuf = List[UInt8]()
        self.wpos = 0
        self.addrs = List[SocketAddr]()
        self.addr_i = 0
        self.pipe_clear()

    def dial(mut self) raises PgError:
        self.io.tcp = Optional[TcpStream]()
        while self.addr_i < len(self.addrs):
            try:
                self.io.tcp = Optional[TcpStream](
                    TcpStream.connect_nonblocking(self.addrs[self.addr_i])
                )
                self.stage = _C_DIAL
                return
            except:
                self.addr_i += 1
        raise _unavailable("cannot connect to the database")

    def retire(mut self):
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
        self.stage = _C_READY
        self.rpos = 0
        self.wpos = 0
        pool_retain_buf(self.rbuf)
        pool_retain_buf(self.wbuf)

    def fd(self) -> c_int:
        return self.io.fd()

    def _compact_rbuf(mut self):
        if self.rpos == 0:
            return
        var total = len(self.rbuf)
        if self.rpos >= total:
            self.rbuf.clear()
            self.rpos = 0
            return
        var rem = total - self.rpos
        var ptr = self.rbuf.unsafe_ptr()
        unsafe_memmove(
            dest=ptr,
            src=ptr.unsafe_offset(self.rpos).unsafe_origin_cast[MutAnyOrigin](),
            count=rem,
        )
        self.rbuf.resize(unsafe_uninit_length=rem)
        self.rpos = 0

    def read(mut self, limit: Int = 128 * 1024) raises PgError -> Int:
        """Read directly into ``rbuf`` (zero scratch copy)."""
        self._compact_rbuf()
        try:
            return self.io.read_into(self.rbuf, limit)
        except:
            raise _unavailable("connection to the database was lost")

    @always_inline
    def write(mut self) raises PgError -> Int:
        if len(self.wbuf) == 0:
            return 0
        try:
            var rc = self.io.write_span(Span[UInt8, _](self.wbuf), self.wpos)
            if rc != 0:
                return rc
        except:
            raise _unavailable("connection to the database was lost")
        self.wbuf.clear()
        self.wpos = 0
        return 0

    def feed(mut self) raises PgError:
        """Feed ``rbuf[rpos:]`` to the session; advance cursor without memmove.
        """
        var total = len(self.rbuf)
        var slice = Span[UInt8, _](self.rbuf)[self.rpos : total]
        var used: Int
        try:
            used = self.session.value().feed(slice, self.wbuf)
        except e:
            if (
                e.kind != PgErrorKind.SERVER
                or not self.session.value().reusable()
            ):
                raise e^
            used = self.session.value().feed(slice, self.wbuf)
            self._advance_rpos(used, total)
            raise e^
        self._advance_rpos(used, total)

    @always_inline
    def _advance_rpos(mut self, used: Int, total: Int):
        self.rpos += used
        if self.rpos >= total:
            self.rbuf.clear()
            self.rpos = 0

    def is_idle(mut self) -> Bool:
        return self.stage == _C_READY and self.io.is_idle_ready()

    def clean(self) -> Bool:
        if not self.session:
            return False
        return (
            self.session.value().reusable()
            and self.rpos >= len(self.rbuf)
            and len(self.wbuf) == 0
        )


struct _SubPool(Movable):
    var ledger: PgPoolLedger
    var conns: List[_PgConn]
    var waiters: WaiterCore
    var retired: List[Int]
    var resolver: Optional[BackgroundResolver]
    var lookups_done: Int
    var last_addrs: List[IpAddr]
    var lookup_waiters: List[Int]
    var lookups: Int
    var lookups_failed: Int
    var pipe_depth: Int
    var pipe_done: Dict[Int, PgResult]
    var pipe_err: Dict[Int, PgError]
    var dirty_slots: List[Int]
    var dirty_marked: List[Bool]
    var dirty_wakers: List[Waker]

    def __init__(
        out self,
        cap: Int,
        max_waiters: Int,
        max_wait_ms: Int,
        idle_timeout_ms: Int,
        max_lifetime_ms: Int,
        pipe_depth: Int = 1,
    ):
        self.ledger = PgPoolLedger(cap, max_waiters, max_wait_ms)
        self.ledger.set_retire(idle_timeout_ms, max_lifetime_ms)
        self.conns = List[_PgConn]()
        self.waiters = WaiterCore()
        self.retired = List[Int](capacity=cap)
        self.resolver = Optional[BackgroundResolver]()
        self.lookups_done = 0
        self.last_addrs = List[IpAddr]()
        self.lookup_waiters = List[Int]()
        self.lookups = 0
        self.lookups_failed = 0
        self.pipe_depth = pipe_depth
        self.pipe_done = Dict[Int, PgResult]()
        self.pipe_err = Dict[Int, PgError]()
        self.dirty_slots = List[Int](capacity=cap)
        self.dirty_marked = List[Bool](length=cap, fill=False)
        self.dirty_wakers = List[Waker](length=cap, fill=Waker(0, 0, 0))

    @always_inline
    def mark_dirty_write(mut self, slot: Int, owner_waker: Waker):
        while len(self.dirty_marked) <= slot:
            self.dirty_marked.append(False)
            self.dirty_wakers.append(Waker(0, 0, 0))
        if owner_waker._ledger != 0:
            self.dirty_wakers[slot] = owner_waker
        if not self.dirty_marked[slot]:
            self.dirty_marked[slot] = True
            self.dirty_slots.append(slot)

    def pick_pipeline_slot(self, stmt: Int) -> Int:
        """Least-loaded querying connection with ``stmt`` already prepared."""
        var best = -1
        var best_load = self.pipe_depth
        var n = len(self.conns)
        for s in range(n):
            if self.ledger.slot_broken[s]:
                continue
            ref c = self.conns[s]
            if c.stage != _C_QUERY or not c.session:
                continue
            if not c.session.value().is_prepared(stmt):
                continue
            if not c.session.value().in_ready_tx():
                continue
            var load = c.pipe_len() + 1
            if load < best_load:
                best = s
                best_load = load
                if load == 1:
                    return s
        return best

    def fail_pipeline(mut self, slot: Int, err: PgError, skip_id: Int = -1):
        if slot < 0 or slot >= len(self.conns):
            return
        var conn = Pointer(to=self.conns[slot])
        while conn[].pipe_len() > 0:
            var it = conn[].pipe_pop()
            if not it.cancelled and it.call_id != skip_id:
                self.pipe_err[it.call_id] = err.copy()
                self.ledger.calls_failed += 1
                self.waiters.wake(it.call_id)
        conn[].drop_head = False

    def drain_or_handoff(
        mut self, slot: Int, owner_id: Int, owner_ok: Bool, now: Int
    ):
        """After head ``owner_id`` finished on ``slot`` with pipelined followers,
        drain any responses already buffered in ``rbuf``, then hand off fd
        ownership to the next live follower or release the clean slot."""
        if owner_ok:
            self.ledger.calls_ok += 1
        else:
            self.ledger.calls_failed += 1
        var conn = Pointer(to=self.conns[slot])
        while conn[].pipe_len() > 0:
            var it = conn[].pipe_pop()
            conn[].session.value().resume_pipelined(it.stmt)
            var server_err = Optional[PgError]()
            if conn[].rpos < len(conn[].rbuf):
                try:
                    conn[].feed()
                except e:
                    if (
                        e.kind == PgErrorKind.SERVER
                        and conn[].session.value().reusable()
                    ):
                        server_err = Optional[PgError](e^)
                    else:
                        if not it.cancelled:
                            self.pipe_err[it.call_id] = e.copy()
                            self.ledger.calls_failed += 1
                            self.waiters.wake(it.call_id)
                        self.fail_pipeline(slot, e)
                        self.end(slot, owner_id, False, OUT_NONE, now)
                        return
            if server_err:
                if not it.cancelled:
                    self.pipe_err[it.call_id] = server_err.take()
                    self.ledger.calls_failed += 1
                    self.waiters.wake(it.call_id)
                continue
            if conn[].session.value().state() == ST_IDLE:
                if not it.cancelled:
                    self.pipe_done[it.call_id] = (
                        conn[].session.value().take_result()
                    )
                    self.ledger.calls_ok += 1
                    self.waiters.wake(it.call_id)
                else:
                    _ = conn[].session.value().take_result()
                    self.ledger.calls_ok += 1
                continue
            # ``it`` still needs more bytes from the socket: promote a live owner.
            if not it.cancelled:
                conn[].drop_head = False
                self.ledger.slot_owner[slot] = it.call_id
                self.waiters.wake(it.call_id)
                return
            # ``it`` was cancelled; find first live follower to drain it.
            var live_id = -1
            for j in range(conn[].pipe_head, len(conn[].pipe)):
                if not conn[].pipe[j].cancelled:
                    live_id = conn[].pipe[j].call_id
                    break
            if live_id < 0:
                conn[].pipe_clear()
                self.end(slot, owner_id, False, OUT_NONE, now)
                return
            conn[].drop_head = True
            self.ledger.slot_owner[slot] = live_id
            self.waiters.wake(live_id)
            return
        conn[].drop_head = False
        self.end(slot, owner_id, conn[].clean(), OUT_NONE, now)

    def lookup(
        mut self, host: String, call: Int, waker: Waker
    ) raises PgError -> Int:
        try:
            if not self.resolver or not self.resolver.value().busy():
                self.lookups += 1
                if not self.resolver:
                    self.resolver = Optional[BackgroundResolver](
                        BackgroundResolver(host)
                    )
                self.resolver.value().start()
        except:
            self.lookups_failed += 1
            raise _unavailable("cannot resolve the database host")
        self.lookup_waiters.append(call)
        self.waiters.wakers[call] = waker
        return self.lookups_done + 1

    def harvest(mut self, now: Int, me: Int):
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
        self.waiters.wake_expired(waiting, me)

    def stop_waiting(mut self, call: Int):
        for i in range(len(self.lookup_waiters)):
            if self.lookup_waiters[i] == call:
                _ = self.lookup_waiters.pop(i)
                break
        self.waiters.forget(call)

    def _close_retired(mut self):
        for i in range(len(self.retired)):
            self.conns[self.retired[i]].retire()

    def reap(mut self, now: Int):
        self.retired.clear()
        self.ledger.reap(now, self.retired)
        self._close_retired()

    def take(mut self, call: Int, now: Int) -> Int:
        self.retired.clear()
        var r = self.ledger.take(call, now, self.retired)
        self._close_retired()
        return r

    def rearm(mut self, now: Int) raises PgError:
        try:
            self.waiters.rearm(self.ledger.next_deadline(), now)
        except:
            raise _unavailable("no timer for the pool wait")

    def sweep(mut self, now: Int, me: Int) raises PgError:
        var expired = List[Int]()
        self.ledger.expire(now, expired)
        self.waiters.wake_expired(expired, me)
        self.rearm(now)

    def end(
        mut self, slot: Int, call: Int, clean: Bool, outcome: Int, now: Int
    ):
        if not self.ledger.owns(slot, call):
            return
        var life = self.ledger.closed_lifetime
        var next = self.ledger.give_back(slot, call, clean, outcome, now)
        if self.ledger.lease_live(slot):
            self.conns[slot].release()
        elif self.ledger.closed_lifetime != life:
            self.conns[slot].release()
            self.conns[slot].retire()
        else:
            self.conns[slot].close()
        self.waiters.wake(next)


@always_inline
def _sub(addr: Int) -> Pointer[_SubPool, MutUntrackedOrigin]:
    return Pool[_SubPool].get_ptr(addr)


def _free_shared(shared: Int):
    var c = pool_cells(shared)
    for i in range(MAX_POOL_THREADS):
        var sub = c[unsafe_offset=_P_THREADS + 2 * i + 1]
        if sub != 0:
            for s in range(len(_sub(sub)[].conns)):
                _sub(sub)[].conns[s].retire()
            Pool[_SubPool].free(sub)
    for i in range(_T_COUNT):
        pool_free_blob(shared, _P_TEXT + 2 * i)
    for i in range(c[unsafe_offset=_P_NSTMT]):
        pool_free_blob(shared, _P_STMTS + 2 * i)
    c.unsafe_free()


def _abandon(sub: Int, state: Int, slot: Int, call: Int):
    var sp = _sub(sub)
    var now = monotonic_now_ms()
    if state == _S_PIPELINED:
        try:
            if call in sp[].pipe_done:
                _ = sp[].pipe_done.pop(call)
            if call in sp[].pipe_err:
                _ = sp[].pipe_err.pop(call)
        except:
            pass
        if sp[].ledger.owns(slot, call):
            sp[].fail_pipeline(
                slot, _unavailable("database connection aborted")
            )
            sp[].end(slot, call, False, OUT_FAILED, now)
        elif slot >= 0 and slot < len(sp[].conns):
            sp[].conns[slot].pipe_cancel(call)
        sp[].waiters.forget(call)
        return
    if state == _S_ACTIVE:
        sp[].stop_waiting(call)
        sp[].fail_pipeline(slot, _unavailable("database connection aborted"))
        sp[].end(slot, call, False, OUT_FAILED, now)
        return
    var got = sp[].ledger.granted(call)
    if got >= 0:
        sp[].end(got, call, sp[].ledger.lease_live(got), OUT_FAILED, now)
    else:
        _ = sp[].ledger.leave(call)
    sp[].waiters.forget(call)


struct PgPool(Copyable):
    """A shared handle (atomic reference count) to one Postgres pool."""

    var _shared: Int

    def __init__(out self, var config: PgConfig) raises:
        config.check()
        var id = random_bytes(8)
        var s = pool_alloc_shared(_P_CELLS)
        self._shared = s
        var p = pool_cells(s)
        for i in range(7):
            p[unsafe_offset=_P_ID] = (p[unsafe_offset=_P_ID] << 8) | Int(id[i])
        p[unsafe_offset=_P_CAP] = config.max_connections
        p[unsafe_offset=_P_MAX_RESULT] = config.max_result_bytes
        p[unsafe_offset=_P_MAX_WAIT] = config.max_wait_ms
        p[unsafe_offset=_P_MAX_WAITERS] = config.max_waiters
        p[unsafe_offset=_P_TRUST] = 1 if config.allow_trust else 0
        p[unsafe_offset=_P_IDLE] = config.idle_timeout_ms
        p[unsafe_offset=_P_LIFE] = config.max_lifetime_ms
        p[unsafe_offset=_P_PIPE] = config.pipeline_depth
        var host = config._host_name()
        if host.byte_length() > 0:
            p[unsafe_offset=_P_PORT] = Int(config.port)
            pool_blob(s, _P_TEXT + 2 * _T_HOST, host.as_bytes())
        else:
            var addr = SocketAddr(
                IpAddr.parse(config.host), config.port
            ) if config._by_host else config.addr
            pool_blob(s, _P_TEXT + 2 * _T_ADDR, String(addr).as_bytes())
        pool_blob(s, _P_TEXT + 2 * _T_USER, config.user.as_bytes())
        pool_blob(s, _P_TEXT + 2 * _T_PASSWORD, config.password.as_bytes())
        pool_blob(s, _P_TEXT + 2 * _T_DATABASE, config.database.as_bytes())
        if config.tls:
            p[unsafe_offset=_P_TLS] = (
                2 if config.tls.value().verify == TlsVerify.REQUIRED else 1
            )
            pool_blob(
                s, _P_TEXT + 2 * _T_CA, config.tls.value().ca_bundle.as_bytes()
            )
            var name = config.tls.value().server_name
            if name.byte_length() == 0:
                name = host
            pool_blob(s, _P_TEXT + 2 * _T_NAME, name.as_bytes())

    def __init__(out self, *, copy: Self):
        self._shared = copy._shared
        Atomic[Int64].store(pool_atomic(self._shared, _P_FROZEN), Int64(1))
        pool_inc_ref(self._shared)

    def __deinit__(deinit self):
        if pool_dec_ref_is_last(self._shared):
            _free_shared(self._shared)

    def prepare(mut self, sql: StringSpan) raises -> PgStatement:
        var c = pool_cells(self._shared)
        if Atomic[Int64].load(pool_atomic(self._shared, _P_FROZEN)) != Int64(0):
            raise Error("PgPool.prepare: the pool has been shared")
        var b = sql.as_bytes()
        if len(b) == 0 or len(b) > MAX_SQL_BYTES:
            raise Error("PgPool.prepare: SQL must be 1..65536 bytes")
        if find_nul(b, 0, len(b)) >= 0:
            raise Error("PgPool.prepare: SQL contains NUL")
        var n = c[unsafe_offset=_P_NSTMT]
        for i in range(n):
            var have = pool_text(self._shared, _P_STMTS + 2 * i)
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
        pool_blob(self._shared, _P_STMTS + 2 * n, b)
        c[unsafe_offset=_P_NSTMT] = n + 1
        return PgStatement(c[unsafe_offset=_P_ID], n)

    def prepare(mut self, sql: String) raises -> PgStatement:
        return self.prepare(StringSpan(sql))

    def call(self, stmt: PgStatement, var params: PgParams) raises -> PgCall:
        var c = pool_cells(self._shared)
        if (
            stmt._pool != c[unsafe_offset=_P_ID]
            or stmt._idx < 0
            or stmt._idx >= c[unsafe_offset=_P_NSTMT]
        ):
            raise Error("PgPool.call: statement of another pool")
        return PgCall(self.copy(), stmt._idx, params^)

    def call(self, stmt: PgStatement) raises -> PgCall:
        """Start a zero-parameter execution of prepared statement ``stmt``."""
        return self.call(stmt, PgParams())

    def _find_sub(self, claim: Bool) raises PgError -> Int:
        var cell = pool_find_thread_cell(self._shared, _P_THREADS, claim)
        if cell == -1:
            return 0
        if cell == -2:
            raise PgError(
                PgErrorKind.INTERNAL, "more than 256 threads use one PgPool"
            )
        var c = pool_cells(self._shared)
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
                        c[unsafe_offset=_P_PIPE],
                    )
                )
            except:
                raise PgError(PgErrorKind.INTERNAL, "out of memory")
            c[unsafe_offset=cell + 1] = sub
        return sub

    def stats(self) -> PgPoolStats:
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


comptime _S_NEW = 0
comptime _S_QUEUED = 1
comptime _S_ACTIVE = 2
comptime _S_DONE = 3
comptime _S_FAILED = 4
comptime _S_PIPELINED = 5


def _pg_sub_flush_dirty(sub: Int):
    """Batch-end callback: flush coalesced pipelined writes for all dirty slots
    in one ``send(2)`` per PG connection."""
    var sp = _sub(sub)
    var n = len(sp[].dirty_slots)
    if n == 0:
        return
    for i in range(n):
        var s = sp[].dirty_slots[i]
        if s >= 0 and s < len(sp[].conns):
            var conn = Pointer(to=sp[].conns[s])
            if conn[].stage == _C_QUERY and len(conn[].wbuf) > conn[].wpos:
                var rc = 0
                var broken = False
                try:
                    rc = conn[].write()
                except:
                    broken = True
                if rc != 0 or broken:
                    if (
                        s < len(sp[].dirty_wakers)
                        and sp[].dirty_wakers[s]._ledger != 0
                    ):
                        try:
                            _ = sp[].dirty_wakers[s].wake()
                        except:
                            pass
            if s < len(sp[].dirty_marked):
                sp[].dirty_marked[s] = False
            if s < len(sp[].dirty_wakers):
                sp[].dirty_wakers[s] = Waker(0, 0, 0)
    sp[].dirty_slots.clear()


struct PgCall(Movable):
    """One execution of one statement bound to the creating thread's sub-pool.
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
    var _wait_persist: Bool
    var _result: PgResult
    var _want: Int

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
        self._wait_persist = False
        self._result = PgResult()
        self._want = 0

    def __deinit__(deinit self):
        if (
            self._sub != 0
            and (
                self._state == _S_ACTIVE
                or self._state == _S_QUEUED
                or self._state == _S_PIPELINED
            )
            and current_thread_id() == self._tid
        ):
            _abandon(self._sub, self._state, self._slot, self._id)

    def wait(self) -> Poll:
        if self._state == _S_PIPELINED and self._wait_fd < 0:
            return Poll.woken()
        if self._wait_w:
            return Poll.writable(self._wait_fd)
        return Poll.readable(self._wait_fd, self._wait_persist)

    def take_result(mut self) -> PgResult:
        var out = PgResult()
        swap(out, self._result)
        return out^

    def poll(mut self, mut park: Park) raises PgError -> Bool:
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
        if self._state == _S_ACTIVE:
            var sp = _sub(self._sub)
            if kind == PgErrorKind.UNAVAILABLE:
                if sp[].conns[self._slot].stage < _C_READY:
                    sp[].ledger.connect_failed(now)
                else:
                    sp[].ledger.mark_broken(self._slot, self._id)
            sp[].fail_pipeline(
                self._slot,
                _unavailable("database connection aborted"),
                self._id,
            )
            sp[].end(self._slot, self._id, False, OUT_FAILED, now)
        elif self._state == _S_QUEUED or self._state == _S_PIPELINED:
            _abandon(self._sub, self._state, self._slot, self._id)
        self._state = _S_FAILED

    def _park(mut self, want: Int) -> Bool:
        ref c = _sub(self._sub)[].conns[self._slot]
        self._wait_fd = c.fd()
        self._wait_w = want == POOL_WANT_WRITE
        self._wait_persist = want == POOL_WANT_READ and c.stage == _C_QUERY
        return False

    def _advance(mut self, mut park: Park, now: Int) raises PgError -> Bool:
        if self._state == _S_NEW:
            self._sub = self._pool._find_sub(True)
            self._id = _sub(self._sub)[].waiters.alloc_call_id()
        var sp = _sub(self._sub)
        if self._state == _S_PIPELINED:
            if self._id in sp[].pipe_done:
                sp[].waiters.forget(self._id)
                try:
                    self._result = sp[].pipe_done.pop(self._id)
                except:
                    pass
                self._state = _S_DONE
                return True
            if self._id in sp[].pipe_err:
                sp[].waiters.forget(self._id)
                var err = _unavailable("database error")
                try:
                    err = sp[].pipe_err.pop(self._id)
                except:
                    pass
                self._state = _S_FAILED
                raise err^
            if sp[].ledger.owns(self._slot, self._id):
                sp[].waiters.forget(self._id)
                self._state = _S_ACTIVE
                return self._drive(park, now)
            return False
        if self._state == _S_QUEUED:
            sp[].sweep(now, self._id)
            var got = sp[].ledger.granted(self._id)
            if got >= 0:
                sp[].waiters.forget(self._id)
                self._slot = got
                self._state = _S_ACTIVE
                if not self._adopt(park, now):
                    self._state = _S_NEW
            elif sp[].ledger.is_waiting(self._id):
                return False
            else:
                self._state = _S_FAILED
                raise _unavailable("no connection within max_wait_ms")
        while self._state != _S_ACTIVE:
            if (
                sp[].pipe_depth > 1
                and sp[].ledger.idle == 0
                and sp[].ledger.open >= sp[].ledger.cap
            ):
                var pslot = sp[].pick_pipeline_slot(self._stmt)
                if pslot >= 0:
                    var conn = Pointer(to=sp[].conns[pslot])
                    conn[].session.value().begin_pipelined(
                        self._stmt, self._params, conn[].wbuf
                    )
                    conn[].pipe_push(self._id, self._stmt)
                    if len(conn[].wbuf) > 0:
                        if len(conn[].wbuf) < 16384 and park.defer_flush(
                            _pg_sub_flush_dirty, self._sub
                        ):
                            sp[].mark_dirty_write(pslot, Waker(0, 0, 0))
                        else:
                            try:
                                _ = conn[].write()
                            except:
                                pass
                    sp[].waiters.wakers[self._id] = park.waker()
                    self._slot = pslot
                    self._state = _S_PIPELINED
                    self._wait_fd = c_int(-1)
                    self._wait_w = False
                    self._wait_persist = False
                    return False
            var r = sp[].take(self._id, now)
            if r == ACQ_REFUSED:
                self._state = _S_FAILED
                raise _unavailable("no connection available")
            if r == ACQ_QUEUED:
                self._state = _S_QUEUED
                sp[].waiters.wakers[self._id] = park.waker()
                sp[].rearm(now)
                self._wait_fd = sp[].waiters.timer.value().fd()
                self._wait_w = False
                self._wait_persist = False
                return False
            self._slot = r
            self._state = _S_ACTIVE
            if not self._adopt(park, now):
                self._state = _S_NEW
        return self._drive(park, now)

    def _adopt(mut self, mut park: Park, now: Int) raises PgError -> Bool:
        var sp = _sub(self._sub)
        while len(sp[].conns) <= self._slot:
            sp[].conns.append(_PgConn())
        if sp[].ledger.lease_live(self._slot):
            if sp[].conns[self._slot].is_idle():
                return True
            sp[].ledger.mark_broken(self._slot, self._id)
            sp[].end(self._slot, self._id, False, OUT_NONE, now)
            return False
        sp[].harvest(now, self._id)
        if not sp[].ledger.may_connect(now):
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
                _pg_string(shared, _T_USER),
                _pg_string(shared, _T_PASSWORD),
                _pg_string(shared, _T_DATABASE),
                pool_cells(shared)[unsafe_offset=_P_TLS] != 0,
                pool_cells(shared)[unsafe_offset=_P_MAX_RESULT],
                nonce,
                pool_cells(shared)[unsafe_offset=_P_TRUST] != 0,
            )
        )
        var host = _pg_string(shared, _T_HOST)
        if host.byte_length() > 0:
            self._want = sp[].lookup(host, self._id, park.waker())
            conn[].stage = _C_RESOLVE
            return True
        try:
            conn[].addrs.append(SocketAddr.parse(_pg_string(shared, _T_ADDR)))
        except:
            raise _unavailable("cannot connect to the database")
        conn[].dial()
        return True

    def _start_tls(mut self) raises PgError:
        var shared = self._pool._shared
        var conn = Pointer(to=_sub(self._sub)[].conns[self._slot])
        try:
            var addr = conn[].addrs[conn[].addr_i]
            var required = pool_cells(shared)[unsafe_offset=_P_TLS] == 2
            var cfg = TlsConfig(
                verify=TlsVerify.REQUIRED if required else TlsVerify.NONE,
                ca_bundle=_pg_string(shared, _T_CA),
                server_name=_pg_string(shared, _T_NAME),
                enable_session_resumption=False,
            )
            conn[].io.tls = Optional[TlsStream](
                TlsStream.client_nonblocking(
                    conn[].io.tcp.take(), String(addr.ip), cfg
                )
            )
        except:
            raise _unavailable("TLS to the database failed")
        conn[].stage = _C_TLS_HS

    def _drive(mut self, mut park: Park, now: Int) raises PgError -> Bool:
        var sp = _sub(self._sub)
        var conn = Pointer(to=sp[].conns[self._slot])
        while True:
            if conn[].stage == _C_RESOLVE:
                sp[].harvest(now, self._id)
                if sp[].lookups_done < self._want:
                    self._wait_fd = sp[].resolver.value().fd()
                    self._wait_w = False
                    self._wait_persist = False
                    return False
                if len(sp[].last_addrs) == 0:
                    sp[].end(self._slot, self._id, False, OUT_FAILED, now)
                    self._state = _S_FAILED
                    raise _unavailable("cannot resolve the database host")
                if not sp[].ledger.may_connect(now):
                    sp[].end(self._slot, self._id, False, OUT_FAILED, now)
                    self._state = _S_FAILED
                    raise _unavailable("database unreachable")
                var port = UInt16(
                    pool_cells(self._pool._shared)[unsafe_offset=_P_PORT]
                )
                for i in range(len(sp[].last_addrs)):
                    conn[].addrs.append(SocketAddr(sp[].last_addrs[i], port))
                conn[].dial()
                continue
            if conn[].stage == _C_DIAL:
                conn[].stage = _C_DIALED
                return self._park(POOL_WANT_WRITE)
            if conn[].stage == _C_DIALED:
                try:
                    conn[].io.tcp.value().finish_connect()
                except:
                    conn[].addr_i += 1
                    conn[].dial()
                    continue
                conn[].session.value().start(conn[].wbuf)
                if pool_cells(self._pool._shared)[unsafe_offset=_P_TLS] != 0:
                    conn[].stage = _C_SSL_WAIT
                else:
                    conn[].stage = _C_STARTUP
                continue
            if conn[].stage == _C_SSL_WAIT:
                var w = conn[].write()
                if w != 0:
                    return self._park(w)
                var n = conn[].read(1)
                if n < 0:
                    return self._park(n)
                if n == 0:
                    raise _unavailable("connection closed by the database")
                conn[].feed()
                self._start_tls()
                continue
            if conn[].stage == _C_TLS_HS:
                var rc: Int
                try:
                    rc = conn[].io.tls.value().handshake_step()
                except:
                    raise _unavailable("TLS to the database failed")
                if rc == SSL_IO_WANT_READ:
                    return self._park(POOL_WANT_READ)
                if rc == SSL_IO_WANT_WRITE:
                    return self._park(POOL_WANT_WRITE)
                conn[].session.value().on_tls_ready(conn[].wbuf)
                conn[].stage = _C_STARTUP
                continue
            if conn[].stage == _C_READY:
                var was_prepared = (
                    conn[].session.value().is_prepared(self._stmt)
                )
                conn[].session.value().begin(
                    self._stmt,
                    pool_text(self._pool._shared, _P_STMTS + 2 * self._stmt),
                    self._params,
                    conn[].wbuf,
                )
                conn[].stage = _C_QUERY
                if (
                    was_prepared
                    and len(conn[].wbuf) < 16384
                    and park.defer_flush(_pg_sub_flush_dirty, self._sub)
                ):
                    sp[].mark_dirty_write(self._slot, park.waker())
                    return self._park(POOL_WANT_READ)
                continue
            var querying = conn[].stage == _C_QUERY
            var want: Int
            try:
                want = self._pump()
            except e:
                if (
                    querying
                    and conn[].drop_head
                    and e.kind == PgErrorKind.SERVER
                    and conn[].session.value().reusable()
                ):
                    sp[].ledger.calls_failed += 1
                    var it = conn[].pipe_pop()
                    conn[].session.value().resume_pipelined(it.stmt)
                    if it.call_id == self._id:
                        conn[].drop_head = False
                    continue
                if (
                    querying
                    and not conn[].drop_head
                    and e.kind == PgErrorKind.SERVER
                    and self._state == _S_ACTIVE
                ):
                    if (
                        conn[].pipe_len() > 0
                        and conn[].session.value().reusable()
                    ):
                        sp[].drain_or_handoff(self._slot, self._id, False, now)
                    else:
                        sp[].fail_pipeline(self._slot, e, self._id)
                        sp[].end(
                            self._slot,
                            self._id,
                            conn[].clean(),
                            OUT_FAILED,
                            now,
                        )
                    self._state = _S_FAILED
                raise e^
            if want != 0:
                return self._park(want)
            if not querying:
                sp[].ledger.connect_ok()
                if conn[].rbuf.capacity() < 128 * 1024:
                    conn[].rbuf.reserve(128 * 1024)
                conn[].stage = _C_READY
                continue
            if conn[].drop_head:
                _ = conn[].session.value().take_result()
                sp[].ledger.calls_ok += 1
                var it = conn[].pipe_pop()
                conn[].session.value().resume_pipelined(it.stmt)
                if it.call_id == self._id:
                    conn[].drop_head = False
                continue
            self._result = conn[].session.value().take_result()
            if conn[].pipe_len() > 0 and conn[].session.value().reusable():
                sp[].drain_or_handoff(self._slot, self._id, True, now)
            else:
                sp[].fail_pipeline(
                    self._slot,
                    _unavailable("database connection closed"),
                    self._id,
                )
                sp[].end(self._slot, self._id, conn[].clean(), OUT_OK, now)
            self._state = _S_DONE
            return True

    def _pump(mut self) raises PgError -> Int:
        var conn = Pointer(to=_sub(self._sub)[].conns[self._slot])
        while True:
            var w = conn[].write()
            if w != 0:
                return w
            if conn[].session.value().state() == ST_IDLE:
                return 0
            if conn[].rpos < len(conn[].rbuf):
                var before = conn[].rpos
                conn[].feed()
                if conn[].rpos > before:
                    continue
            var n = conn[].read()
            if n < 0:
                return n
            if n == 0:
                raise _unavailable("connection closed by the database")
            conn[].feed()
