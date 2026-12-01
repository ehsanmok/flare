"""DNS resolution on a separate thread + happy-eyeballs ordering.

``getaddrinfo(3)`` is a blocking syscall with no async variant on the
platforms flare targets. :func:`resolve_async` runs it on a fresh pool
thread (the pthread mechanism :func:`block_in_pool` uses) **and waits
for that thread**: the caller is blocked for the whole lookup, exactly
as with :func:`flare.dns.resolve`. What it adds is a separate stack and
a :class:`Cancel` check before the lookup starts and after it returns.
It does not free a reactor thread to serve other connections while the
lookup runs, and a cancel that arrives mid-lookup takes effect only
when ``getaddrinfo`` returns. Errors come back with the resolver's
message (``DnsError(host): reason``) as a plain ``Error``, which is
what a raised ``DnsError`` is by the time any caller sees it.

:func:`order_happy_eyeballs` reorders a resolved address list into the
RFC 8305 connection-attempt order (interleave IPv6 / IPv4, starting with
the family of the first address) so a dialer can race families without one
stalling the other.

The worker thread is joined (the public API is synchronous --
the submitter waits for the result anyway), so a flipped ``cancel`` is
honored at the pre-flight and post-flight boundaries, the same contract
as ``block_in_pool``.

:class:`BackgroundResolver` is the lookup that does not block its caller:
``start`` hands the name to a detached OS thread and returns, and the
caller's event loop waits on ``fd()`` (readable once the lookup has
finished), then collects the addresses with ``take``.
"""

from std.atomic import Atomic, Ordering
from std.ffi import OwnedDLHandle, c_int, c_size_t
from std.memory import Layout, Pointer, alloc, stack_allocation
from std.memory.alloc import unsafe_alloc

from ..http.cancel import Cancel
from ..net import IpAddr
from ..net._libc import _close, _set_cloexec
from ..net._libc_event import _pipe
from ..net._libc_fileio import FlareRawIO, _write_fd
from ..net.error import AddressParseError, DnsError
from ..net.socket import _do_flare_set_nonblocking, _find_flare_lib
from ..runtime._thread import ThreadHandle, _OpaquePtr
from ..runtime.blocking import _pool_try_acquire, _pool_release, MAX_POOL_SIZE
from ..runtime.pool import Pool
from .resolver import resolve


@fieldwise_init
struct _ResolveCtx(Movable):
    """Cross-thread handoff cell for one :func:`resolve_async` call.

    The submitter fills ``host_addr`` (a heap ``String`` cell) and zeroes
    the rest; the worker writes ``result_addr`` (a heap ``List[IpAddr]``
    cell) on success or ``err_addr`` (a heap ``String`` cell) on failure,
    then sets ``ok``. ``pthread_join`` provides the happens-before edge,
    so plain fields (no atomics) are safe to read after the join."""

    var host_addr: Int
    var result_addr: Int
    var err_addr: Int
    var ok: Int


def _resolve_start(arg: _OpaquePtr) -> _OpaquePtr:
    """pthread start routine: resolve the host named by ``arg`` (a
    ``_ResolveCtx*``) and record the outcome in the cell. Must not raise
    (pthread has no exception channel), so all fallible work is wrapped."""
    var ctx = arg.unsafe_bitcast[_ResolveCtx]()
    var host = Pool[String].get_ptr(ctx[].host_addr)[].copy()
    var res_addr = 0
    var err_addr = 0
    var success = False
    try:
        var addrs = resolve(host)
        res_addr = Pool[List[IpAddr]].alloc_move(addrs^)
        success = True
    except e:
        try:
            err_addr = Pool[String].alloc_move(String(e))
        except:
            err_addr = 0
    ctx[].result_addr = res_addr
    ctx[].err_addr = err_addr
    ctx[].ok = 1 if success else 0
    return arg


def resolve_async(host: String, cancel: Cancel) raises -> List[IpAddr]:
    """Resolve ``host`` on a pool thread and wait for it.

    Same result as :func:`flare.dns.resolve`, and it blocks the caller
    just as long: the ``getaddrinfo`` call runs on a fresh kernel thread
    that this function joins. A flipped ``cancel`` is honoured before
    the thread starts and after it finishes, not during the lookup.

    Args:
        host: Hostname or numeric IP string.
        cancel: Per-request cancel token (use ``Cancel.never()`` for an
            uncancellable call).

    Returns:
        A non-empty ``List[IpAddr]`` (OS-preference order; pass through
        :func:`order_happy_eyeballs` for connection-attempt order).

    Raises:
        AddressParseError: empty ``host``.
        DnsError / Error: resolver failure (propagated from the worker),
            or cancellation.
    """
    if cancel.cancelled():
        raise Error("resolve_async: cancelled")
    if host.byte_length() == 0:
        raise AddressParseError("empty hostname")

    # Admission: share the process-wide pool-thread cap with
    # ``block_in_pool`` so a fan-out of resolves cannot thread-bomb.
    if not _pool_try_acquire():
        raise Error(
            "resolve_async: pool saturated (MAX_POOL_SIZE="
            + String(MAX_POOL_SIZE)
            + " concurrent pool threads)"
        )

    var host_addr = Pool[String].alloc_move(host)
    var ctx_ptr = unsafe_alloc[_ResolveCtx](1)
    ctx_ptr.unsafe_write(_ResolveCtx(host_addr, 0, 0, 0))
    var ctx_opaque = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(ctx_ptr)
    )

    try:
        var handle = ThreadHandle.spawn[_resolve_start](ctx_opaque)
        handle.join()
    except e:
        Pool[String].free(host_addr)
        ctx_ptr.unsafe_deinit_pointee()
        ctx_ptr.unsafe_free()
        _pool_release()
        raise e^
    _pool_release()

    var ok = ctx_ptr[].ok == 1
    var res_addr = ctx_ptr[].result_addr
    var err_addr = ctx_ptr[].err_addr
    Pool[String].free(host_addr)
    ctx_ptr.unsafe_deinit_pointee()
    ctx_ptr.unsafe_free()

    if ok:
        var out = Pool[List[IpAddr]].get_ptr(res_addr)[].copy()
        Pool[List[IpAddr]].free(res_addr)
        if cancel.cancelled():
            raise Error("resolve_async: cancelled mid-flight")
        return out^

    var msg = String("resolve_async: resolution failed")
    if err_addr != 0:
        msg = Pool[String].get_ptr(err_addr)[].copy()
        Pool[String].free(err_addr)
    raise Error(msg)


def order_happy_eyeballs(addrs: List[IpAddr]) -> List[IpAddr]:
    """Reorder ``addrs`` into RFC 8305 connection-attempt order.

    Interleaves the two address families, **starting with the family of
    ``addrs[0]``** (the resolver's most-preferred address, RFC 8305 §4:
    "whichever address family is first in the list should be followed by an
    address of the other address family"), preserving each family's relative
    order: ``[v6, v4, v6, v4, ...]`` for an IPv6-first input and
    ``[v4, v6, v4, v6, ...]`` for an IPv4-first one. A dialer can then race
    the two families without one family's slow first address starving the
    other, and the first attempt still goes to the address the OS ranked
    highest. Returns a new list; the input is unchanged.
    """
    var v6 = List[IpAddr]()
    var v4 = List[IpAddr]()
    for i in range(len(addrs)):
        if addrs[i].is_v6():
            v6.append(addrs[i].copy())
        else:
            v4.append(addrs[i].copy())
    var first_v6 = len(addrs) == 0 or addrs[0].is_v6()
    ref first = v6 if first_v6 else v4
    ref second = v4 if first_v6 else v6
    var out = List[IpAddr](capacity=len(addrs))
    var i = 0
    while i < len(first) or i < len(second):
        if i < len(first):
            out.append(first[i].copy())
        if i < len(second):
            out.append(second[i].copy())
        i += 1
    return out^


# ── A lookup that does not block its caller ─────────────────────────────────

# Cells of the block a resolver shares with its running helper thread.
comptime _R_REFS = 0  # atomic: the resolver's reference + one per running helper
comptime _R_DONE = 1  # atomic: 1 once the helper has stored the result
comptime _R_RFD = 2
comptime _R_WFD = 3
comptime _R_HOST = 4  # address of an immutable copy of the host bytes
comptime _R_HOST_LEN = 5
comptime _R_RESULT = 6  # Pool[List[IpAddr]] address; 0: failed or empty
comptime _R_CELLS = 7


@always_inline
def _rcell(block: Int, i: Int) -> Pointer[Int, MutUntrackedOrigin]:
    return Pointer[Int, MutUntrackedOrigin](unsafe_from_address=block + 8 * i)


@always_inline
def _ratomic(
    block: Int, i: Int
) -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
    return Pointer[Scalar[DType.int64], MutUntrackedOrigin](
        unsafe_from_address=block + 8 * i
    )


def _rfree_result(block: Int):
    var res = _rcell(block, _R_RESULT)[]
    if res != 0:
        Pool[List[IpAddr]].free(res)
        _rcell(block, _R_RESULT)[] = 0


def _rrelease(block: Int):
    """Drop one reference; the last one closes both fds and frees the
    block, the host copy and any result nobody took."""
    if Atomic[Int64].fetch_add(_ratomic(block, _R_REFS), Int64(-1)) != Int64(1):
        return
    _ = _close(c_int(_rcell(block, _R_RFD)[]))
    _ = _close(c_int(_rcell(block, _R_WFD)[]))
    _rfree_result(block)
    Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=_rcell(block, _R_HOST)[]
    ).unsafe_free()
    Pointer[Int, MutUntrackedOrigin](unsafe_from_address=block).unsafe_free()


def _background_entry(arg: _OpaquePtr) -> _OpaquePtr:
    """Helper thread: resolve, store the result, mark done, signal the
    fd, drop its reference. It touches nothing but its block, and never
    raises."""
    var block = Int(arg)
    var res = 0
    try:
        var host = String(
            unsafe_from_utf8=Span[UInt8, MutUntrackedOrigin](
                unsafe_ptr=Pointer[UInt8, MutUntrackedOrigin](
                    unsafe_from_address=_rcell(block, _R_HOST)[]
                ),
                length=_rcell(block, _R_HOST_LEN)[],
            )
        )
        var addrs = resolve(host)
        if len(addrs) > 0:
            res = Pool[List[IpAddr]].alloc_move(addrs^)
    except:
        res = 0
    _rcell(block, _R_RESULT)[] = res
    Atomic[Int64].store[ordering=Ordering.RELEASE](
        _ratomic(block, _R_DONE), Int64(1)
    )
    var one = UInt8(1)
    try:
        _ = _write_fd(
            c_int(_rcell(block, _R_WFD)[]), Pointer(to=one), c_size_t(1)
        )
    except:
        pass
    _rrelease(block)
    return arg


struct BackgroundResolver(Movable):
    """Resolves one host name off the calling thread, one lookup at a
    time, and signals completion through a pipe.

    ``start`` runs :func:`resolve` (its validation and ``getaddrinfo``)
    on a detached OS thread and returns at once. The caller waits for
    ``fd()`` to be readable (a reactor or ``Poll.readable``), checks
    ``finished()``, then collects the addresses with ``take()``. All
    methods are for the owning thread. ``fd()`` stays the same for the
    resolver's lifetime, so an event loop that keys waiters by fd number
    never sees it reused under it.

    Dropping the resolver mid-lookup is safe: the helper thread holds a
    reference of its own and frees everything when ``getaddrinfo``
    returns. There is no timeout of its own: a lookup ends when the
    system resolver gives up (``resolv.conf`` ``timeout``/``attempts``).

    Example:
        ```mojo
        var r = BackgroundResolver("db.internal")
        r.start()
        # ... park on Poll.readable(r.fd()) until r.finished() ...
        var addrs = r.take()  # raises if the lookup failed or was empty
        ```
    """

    var _block: Int
    var _io: FlareRawIO
    var _busy: Bool

    def __init__(out self, host: String) raises:
        """Copy ``host`` and open the signal pipe. No lookup yet.

        Raises:
            Error: The pipe or the flare library cannot be opened.
        """
        var fds = List[c_int](length=2, fill=c_int(-1))
        if _pipe(fds.unsafe_ptr()) != 0:
            raise Error("BackgroundResolver: pipe failed")
        try:
            var lib = OwnedDLHandle(_find_flare_lib())
            for i in range(2):
                _ = _do_flare_set_nonblocking(lib, fds[i], c_int(1))
                _set_cloexec(fds[i])
            _ = lib^
            self._io = FlareRawIO()
        except e:
            _ = _close(fds[0])
            _ = _close(fds[1])
            raise e^
        var b = host.as_bytes()
        var h = alloc(Layout[UInt8](count=max(len(b), 1))).unsafe_leak()
        for i in range(len(b)):
            h[unsafe_offset=i] = b[i]
        var p = alloc(Layout[Int](count=_R_CELLS)).unsafe_leak()
        self._block = Int(p)
        for i in range(_R_CELLS):
            p[unsafe_offset=i] = 0
        p[unsafe_offset=_R_REFS] = 1
        p[unsafe_offset=_R_RFD] = Int(fds[0])
        p[unsafe_offset=_R_WFD] = Int(fds[1])
        p[unsafe_offset=_R_HOST] = Int(h)
        p[unsafe_offset=_R_HOST_LEN] = len(b)
        self._busy = False

    def __deinit__(deinit self):
        _rrelease(self._block)

    def fd(self) -> c_int:
        """Readable once a started lookup has finished."""
        return c_int(_rcell(self._block, _R_RFD)[])

    def busy(self) -> Bool:
        """A lookup was started and its result not yet taken."""
        return self._busy

    def start(mut self) raises:
        """Start a lookup on a new OS thread.

        Raises:
            Error: A lookup is already in flight, or the thread could
                not be spawned (nothing was started).
        """
        if self._busy:
            raise Error("BackgroundResolver: a lookup is in flight")
        _rfree_result(self._block)
        Atomic[Int64].store(_ratomic(self._block, _R_DONE), Int64(0))
        _ = Atomic[Int64].fetch_add(_ratomic(self._block, _R_REFS), Int64(1))
        var th: ThreadHandle
        try:
            th = ThreadHandle.spawn_os[_background_entry](
                _OpaquePtr(unsafe_from_address=self._block)
            )
        except e:
            _ = Atomic[Int64].fetch_add(
                _ratomic(self._block, _R_REFS), Int64(-1)
            )
            raise e^
        self._busy = True
        try:
            th.detach()
        except:
            pass  # still running; only its kernel bookkeeping lingers

    def finished(mut self) -> Bool:
        """Whether the lookup in flight has finished. Drains the pipe
        first, then reads the done flag, so a wakeup is never lost and a
        stale byte never reads as a result."""
        if not self._busy:
            return False
        var buf = stack_allocation[16, UInt8]()
        while True:
            if self._io.read(self.fd(), buf, c_size_t(16)) <= 0:
                break
        return Atomic[Int64].load[ordering=Ordering.ACQUIRE](
            _ratomic(self._block, _R_DONE)
        ) == Int64(1)

    def take(mut self) raises -> List[IpAddr]:
        """The finished lookup's addresses, in resolver order; the
        resolver is idle again.

        Raises:
            Error: No lookup has finished, or it failed or found nothing.
                The message names neither the host nor the reason.
        """
        if not self.finished():
            raise Error("BackgroundResolver: no finished lookup")
        self._busy = False
        var res = _rcell(self._block, _R_RESULT)[]
        if res == 0:
            raise Error("BackgroundResolver: lookup failed")
        var out = Pool[List[IpAddr]].get_ptr(res)[].copy()
        _rfree_result(self._block)
        return out^
