"""Shared lock-free worker-pool primitives for ``flare.pg`` and ``flare.redis``.

Provides:
- Refcounted ``Int`` cell-block helpers (``pool_cells``, ``pool_atomic``,
  ``pool_blob``, ``pool_text``, ``pool_string``, ``pool_free_blob``,
  ``pool_find_thread_cell``) so immutable config/SQL bytes and per-worker
  sub-pool pointers are shared across threads with zero ``String``/``List``
  crossing thread boundaries.
- ``WaiterCore``: waker map + ``TimerFd`` deadline arming/expiry shared by
  both Postgres and Redis sub-pools.
- ``NbConnIo``: non-blocking TCP / TLS transport that reads directly into
  ``rbuf`` via ``unsafe_uninit_length`` (no intermediate scratch buffer).
"""

from std.atomic import Atomic
from std.collections import Dict, Optional
from std.ffi import c_int
from std.memory import Layout, Pointer, alloc, stack_allocation

from flare.http.deferred import Waker
from flare.runtime._thread import current_thread_id
from flare.runtime.timer_fd import TimerFd
from flare.tcp import TcpStream
from flare.tls import TlsStream
from flare.tls._server_ffi import SSL_IO_WANT_READ, SSL_IO_WANT_WRITE

comptime MAX_POOL_THREADS = 256
comptime POOL_RETAIN_BYTES = 64 * 1024
comptime POOL_CHUNK = 16 * 1024
comptime POOL_WANT_READ = -1
comptime POOL_WANT_WRITE = -2


# ── Shared cell-block helpers ───────────────────────────────────────────────


@always_inline
def pool_cells(addr: Int) -> Pointer[Int, MutUntrackedOrigin]:
    return Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)


@always_inline
def pool_atomic(
    addr: Int, i: Int
) -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
    return Pointer[Scalar[DType.int64], MutUntrackedOrigin](
        unsafe_from_address=addr + 8 * i
    )


def pool_alloc_shared(cell_count: Int) -> Int:
    var p = alloc(Layout[Int](count=cell_count)).unsafe_leak()
    for i in range(cell_count):
        p[unsafe_offset=i] = 0
    p[unsafe_offset=0] = 1
    return Int(p)


@always_inline
def pool_inc_ref(shared: Int):
    _ = Atomic[Int64].fetch_add(pool_atomic(shared, 0), Int64(1))


@always_inline
def pool_dec_ref_is_last(shared: Int) -> Bool:
    return Atomic[Int64].fetch_add(pool_atomic(shared, 0), Int64(-1)) == Int64(
        1
    )


def pool_blob(shared: Int, pair: Int, text: Span[UInt8, _]):
    """Copy ``text`` into an owned heap block stored at ``pair``..``pair+1``."""
    var n = len(text)
    var p = alloc(Layout[UInt8](count=max(n, 1))).unsafe_leak()
    for i in range(n):
        p[unsafe_offset=i] = text[i]
    pool_cells(shared)[unsafe_offset=pair] = Int(p)
    pool_cells(shared)[unsafe_offset=pair + 1] = n


def pool_text(shared: Int, pair: Int) -> Span[UInt8, MutUntrackedOrigin]:
    var c = pool_cells(shared)
    return Span[UInt8, MutUntrackedOrigin](
        unsafe_ptr=Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=c[unsafe_offset=pair]
        ),
        length=c[unsafe_offset=pair + 1],
    )


def pool_string(shared: Int, pair: Int) -> String:
    return String(unsafe_from_utf8=pool_text(shared, pair))


def pool_free_blob(shared: Int, pair: Int):
    var c = pool_cells(shared)
    var addr = c[unsafe_offset=pair]
    if addr == 0:
        return
    var p = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr)
    for i in range(c[unsafe_offset=pair + 1]):
        p[unsafe_offset=i] = 0
    p.unsafe_free()


def pool_find_thread_cell(shared: Int, threads_offset: Int, claim: Bool) -> Int:
    """Return the cell index for the calling thread's sub-pool slot.

    Returns ``-1`` if absent and ``claim`` is False, or ``-2`` if all
    ``MAX_POOL_THREADS`` slots are occupied by other threads.
    """
    var tid = Int64(Int(current_thread_id()))
    for i in range(MAX_POOL_THREADS):
        var cell = threads_offset + 2 * i
        var cur = Atomic[Int64].load(pool_atomic(shared, cell))
        if cur == Int64(0):
            if not claim:
                return -1
            var expected = Int64(0)
            if not Atomic[Int64].compare_exchange(
                pool_atomic(shared, cell), expected, tid
            ):
                continue
            cur = tid
        if cur == tid:
            return cell
    return -2


def pool_retain_buf(mut buf: List[UInt8]):
    """Clear ``buf``, dropping backing memory if it grew past ``POOL_RETAIN_BYTES``.
    """
    if buf.capacity() > POOL_RETAIN_BYTES:
        buf = List[UInt8]()
    else:
        buf.clear()


# ── Shared waiter + TimerFd core ────────────────────────────────────────────


struct WaiterCore(Movable):
    """Waker registry and single deadline ``TimerFd`` for one worker sub-pool.
    """

    var wakers: Dict[Int, Waker]
    var timer: Optional[TimerFd]
    var armed: Int
    var next_call: Int

    def __init__(out self):
        self.wakers = Dict[Int, Waker]()
        self.timer = Optional[TimerFd]()
        self.armed = -1
        self.next_call = 1

    def alloc_call_id(mut self) -> Int:
        var id = self.next_call
        self.next_call += 1
        return id

    def wake(mut self, call: Int):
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

    def rearm(mut self, deadline: Int, now: Int) raises:
        if deadline < 0 or deadline == self.armed:
            return
        if not self.timer:
            self.timer = Optional[TimerFd](TimerFd())
        self.timer.value().arm(deadline - now)
        self.armed = deadline

    def wake_expired(mut self, expired: List[Int], me: Int):
        for i in range(len(expired)):
            if expired[i] == me:
                self.forget(me)
            else:
                self.wake(expired[i])


# ── Shared non-blocking TCP / TLS transport ─────────────────────────────────


struct NbConnIo(Movable):
    """Non-blocking TCP or TLS stream with direct-to-buffer uninit reads."""

    var tcp: Optional[TcpStream]
    var tls: Optional[TlsStream]

    def __init__(out self):
        self.tcp = Optional[TcpStream]()
        self.tls = Optional[TlsStream]()

    def close(mut self):
        self.tls = Optional[TlsStream]()
        self.tcp = Optional[TcpStream]()

    def fd(self) -> c_int:
        if self.tls:
            return self.tls.value().fd()
        if self.tcp:
            return self.tcp.value().fd()
        return c_int(-1)

    def read_into(
        mut self, mut buf: List[UInt8], limit: Int = POOL_CHUNK
    ) raises -> Int:
        """Read up to ``limit`` bytes directly into ``buf`` without zero-fill.

        Returns byte count (> 0), 0 at EOF, ``POOL_WANT_READ``, or
        ``POOL_WANT_WRITE``.
        """
        var old_len = len(buf)
        buf.resize(unsafe_uninit_length=old_len + limit)
        var dst = buf.unsafe_ptr().unsafe_offset(old_len)
        var n: Int
        try:
            if self.tls:
                n = self.tls.value().try_read(dst, limit)
                if n == SSL_IO_WANT_READ:
                    buf.resize(unsafe_uninit_length=old_len)
                    return POOL_WANT_READ
                if n == SSL_IO_WANT_WRITE:
                    buf.resize(unsafe_uninit_length=old_len)
                    return POOL_WANT_WRITE
            else:
                n = self.tcp.value().try_read(dst, limit)
                if n < 0:
                    buf.resize(unsafe_uninit_length=old_len)
                    return POOL_WANT_READ
        except e:
            buf.resize(unsafe_uninit_length=old_len)
            raise e^
        if n > 0:
            buf.resize(unsafe_uninit_length=old_len + n)
        else:
            buf.resize(unsafe_uninit_length=old_len)
        return n

    def write_span(mut self, data: Span[UInt8, _], mut wpos: Int) raises -> Int:
        """Write ``data[wpos:]`` until drained or would-block.

        Returns 0 when all bytes are sent, else ``POOL_WANT_READ`` or
        ``POOL_WANT_WRITE``.
        """
        while wpos < len(data):
            var rest = data[wpos:]
            var n: Int
            if self.tls:
                n = self.tls.value().try_write(rest)
                if n == SSL_IO_WANT_READ:
                    return POOL_WANT_READ
                if n == SSL_IO_WANT_WRITE:
                    return POOL_WANT_WRITE
            else:
                n = self.tcp.value().try_write(rest)
                if n < 0:
                    return POOL_WANT_WRITE
            wpos += n
        return 0

    def is_idle_ready(mut self) -> Bool:
        """True when nothing is readable and the socket is still open."""
        if self.tls:
            var probe = stack_allocation[1, UInt8]()
            try:
                return self.tls.value().try_read(probe, 1) == SSL_IO_WANT_READ
            except:
                return False
        return self.tcp.value().peek_idle()
