"""Blocking-escape hatch: ``block_in_pool``."""

from std.ffi import external_call
from std.memory import Layout, Pointer, alloc, unsafe_memcpy
from std.sys.info import CompilationTarget

from ..http.cancel import Cancel, CancelReason
from ._thread import ThreadHandle


# Process-wide cap on concurrent pool threads. Enforced by
# ``block_in_pool`` and ``resolve_async`` via a kernel-backed POSIX
# named semaphore (see ``_pool_try_acquire`` / ``_pool_release``): a
# call that would exceed the cap raises "pool saturated" instead of
# spawning the over-limit thread, so a pathological fan-out cannot
# thread-bomb the process. The cap is shared across both entry points
# (they draw from the same pool).
comptime MAX_POOL_SIZE: Int = 32


# ── Process-wide thread-count cap (POSIX named semaphore) ────────────────────
# Mojo has no module-level mutable globals, so the cap lives in a
# kernel object keyed by a per-pid name. ``sem_open(O_CREAT)`` sets the
# initial value only on first creation; later opens reuse the existing
# object, so the count persists across calls. The mechanism is
# fail-closed: if the semaphore cannot be opened (fd exhaustion,
# /dev/shm full) the acquire is refused, because a fail-open acquire that
# did not decrement would let its paired release raise the cap by one for
# the rest of the process (RT-07).
#
# ponytail: kernel-name-keyed cap. Ceiling: a prior process with the
# SAME pid that crashed while holding slots can leave the cap reduced
# until reboot clears /dev/shm (benign -- results are never wrong, only
# the cap tightens). Upgrade path: a C-static atomic counter in the FFI
# lib, or Mojo module-globals once the language supports them.

comptime _SEM_MODE: Int32 = 0o600


@always_inline
def _o_creat() -> Int32:
    """``O_CREAT`` flag value (differs between Linux and macOS)."""
    comptime if CompilationTarget.is_linux():
        return Int32(0x40)
    else:
        return Int32(0x200)


@always_inline
def _pool_sem_name() -> String:
    """Per-process semaphore name (``/flare_pool_<pid>``)."""
    var pid = external_call["getpid", Int32]()
    return String("/flare_pool_") + String(Int(pid))


@always_inline
def _pool_reset():
    """Unlink the per-process pool semaphore so the next acquire recreates it at ``MAX_POOL_SIZE``.
    """
    var name = _pool_sem_name()
    _ = external_call["sem_unlink", Int32](name.unsafe_ptr())


@always_inline
def _pool_sem_open(name: String) -> Pointer[UInt8, MutUntrackedOrigin]:
    """Open (creating at ``MAX_POOL_SIZE`` on first use) the pool semaphore."""
    comptime if CompilationTarget.is_macos():
        return external_call["sem_open", Pointer[UInt8, MutUntrackedOrigin]](
            name.unsafe_ptr(),
            _o_creat(),
            0,
            0,
            0,
            0,
            0,
            0,
            Int(_SEM_MODE),
            Int(MAX_POOL_SIZE),
        )
    else:
        return external_call["sem_open", Pointer[UInt8, MutUntrackedOrigin]](
            name.unsafe_ptr(), _o_creat(), _SEM_MODE, Int32(MAX_POOL_SIZE)
        )


@always_inline
def _sem_open_failed(sem: Pointer[UInt8, MutUntrackedOrigin]) -> Bool:
    """True when ``sem_open`` returned ``SEM_FAILED``."""
    var addr = Int(sem)
    return addr == -1 or addr == 0


@always_inline
def _pool_try_acquire() -> Bool:
    """Try to claim one pool slot."""
    var name = _pool_sem_name()
    var sem = _pool_sem_open(name)
    if _sem_open_failed(sem):
        return False
    var rc = external_call["sem_trywait", Int32](sem)
    _ = external_call["sem_close", Int32](sem)
    return rc == Int32(0)


@always_inline
def _pool_release():
    """Return one pool slot claimed by ``_pool_try_acquire``."""
    var name = _pool_sem_name()
    var sem = _pool_sem_open(name)
    if _sem_open_failed(sem):
        return
    _ = external_call["sem_post", Int32](sem)
    _ = external_call["sem_close", Int32](sem)


# Error message buffer size. Truncates longer Error strings.
comptime _ERR_BUF_CAP: Int = 256


# ── Internal task struct (heap-allocated; owned by submitter or thread) ─────


@fieldwise_init
struct _Task[T: Deinitable & Movable](Movable):
    """Heap-allocated task delivered to the worker."""

    var work: def() raises thin -> Self.T
    """User-supplied work function. Runs on the worker."""

    var result_addr: Int
    """Address of the heap slot the worker writes the success result into via ``unsafe_write``."""

    var err_buf_addr: Int
    """Address of a ``UInt8`` buffer of size ``_ERR_BUF_CAP`` the worker writes the error message into on raise."""

    var err_len_addr: Int
    """Address of an ``Int`` slot the worker writes the actual error message length into."""

    var success_addr: Int
    """Address of a ``UInt8`` flag the worker sets to 1 on success and 0 on raise."""


# ── Per-T worker thunk ──────────────────────────────────────────────────────


def _block_thunk[
    T: Deinitable & Movable
](arg: Pointer[UInt8, MutUntrackedOrigin]) -> Pointer[
    UInt8, MutUntrackedOrigin
]:
    """Task start routine. Per-T monomorphisation."""
    var raw = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=Int(arg))
    var task_ptr = raw.unsafe_bitcast[_Task[T]]()
    var task = task_ptr.unsafe_take_pointee()

    var result_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=task.result_addr
    ).unsafe_bitcast[T]()
    var err_buf = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=task.err_buf_addr
    )
    var err_len_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=task.err_len_addr
    ).unsafe_bitcast[Int]()
    var success_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=task.success_addr
    )

    try:
        var result = task.work()
        result_ptr.unsafe_write(result^)
        success_ptr[unsafe_offset=0] = UInt8(1)
        err_len_ptr[unsafe_offset=0] = 0
    except e:
        var msg = String(e)
        var msg_span = msg.as_bytes()
        var n = msg.byte_length()
        if n > _ERR_BUF_CAP - 1:
            n = _ERR_BUF_CAP - 1
        unsafe_memcpy(dest=err_buf, src=msg_span.unsafe_ptr(), count=n)
        err_buf[unsafe_offset=n] = UInt8(0)  # NUL terminator
        err_len_ptr[unsafe_offset=0] = n
        success_ptr[unsafe_offset=0] = UInt8(0)

    # The submitter owns the result / err / success buffers; it
    # frees them after the join returns. We only own the
    # _Task allocation itself.
    task_ptr.unsafe_free()

    # Pointer is non-nullable; build C NULL from a runtime 0.
    var null_addr = 0
    return Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=null_addr)


# ── Cancel-reason error formatting ──────────────────────────────────────────


def _raise_cancel(prefix: String, reason: Int) raises:
    """Raise with the prefix + per-reason suffix that test_block_in_pool pins in its assert_raises blocks.
    """
    if reason == CancelReason.PEER_CLOSED:
        raise Error(prefix + " (peer closed)")
    elif reason == CancelReason.TIMEOUT:
        raise Error(prefix + " (timeout)")
    elif reason == CancelReason.SHUTDOWN:
        raise Error(prefix + " (shutdown)")
    else:
        raise Error(prefix)


# ── Public API ──────────────────────────────────────────────────────────────


def block_in_pool[
    T: Deinitable & Movable
](work: def() raises thin -> T, cancel: Cancel) raises -> T:
    """Run ``work()`` as an AsyncRT task; wait for its result on the calling thread.
    """
    # ── Pre-flight cancel check ─────────────────────────────────────────────
    if cancel.cancelled():
        _raise_cancel("block_in_pool: cancelled", cancel.reason())

    # ── Admission: claim a pool slot before spawning ───────────────────────
    # Enforces the process-wide MAX_POOL_SIZE cap so a fan-out burst
    # cannot thread-bomb the process. Acquired before any allocation so
    # the saturation path needs no cleanup.
    if not _pool_try_acquire():
        raise Error(
            "block_in_pool: pool saturated (MAX_POOL_SIZE="
            + String(MAX_POOL_SIZE)
            + " concurrent pool threads)"
        )

    # ── Heap-allocate task buffers ──────────────────────────────────────────
    # The result slot is sized to T; the err buf is fixed _ERR_BUF_CAP;
    # the four flag bytes + err_len Int slot are 1-byte / sizeof(Int)
    # allocations. Splitting them across allocs (rather than one big
    # block) keeps the per-T parametric step (the result slot) cleanly
    # separate from the type-erased flag bytes.
    var result_ptr = alloc(Layout[T](count=1)).unsafe_leak()
    var err_buf = alloc(Layout[UInt8](count=_ERR_BUF_CAP)).unsafe_leak()
    var err_len_ptr = alloc(Layout[Int](count=1)).unsafe_leak()
    var success_ptr = alloc(Layout[UInt8](count=1)).unsafe_leak()

    # Initialise flags to 0. (T's slot is uninitialised; the worker
    # unsafe_write's into it on success.)
    err_len_ptr[unsafe_offset=0] = 0
    success_ptr[unsafe_offset=0] = UInt8(0)

    var task_ptr = alloc(Layout[_Task[T]](count=1)).unsafe_leak()
    task_ptr.unsafe_write(
        _Task[T](
            work=work,
            result_addr=Int(result_ptr),
            err_buf_addr=Int(err_buf),
            err_len_addr=Int(err_len_ptr),
            success_addr=Int(success_ptr),
        )
    )

    # ── Spawn worker task + block on join ───────────────────────────────────
    # Joining is the right primitive here: the user-visible API
    # is synchronous, so the submitter needs to wait until the worker
    # has finished writing the result/error buffers anyway. Polling
    # would mean either burning CPU (busy-wait) or going through
    # libc_usleep, which hits the documented 1000-1500x multiplier
    # in multi-threaded contexts and inflates
    # per-call latency from ~50 us to ~1 s.
    var task_opaque = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(task_ptr)
    )
    try:
        var handle = ThreadHandle.spawn[_block_thunk[T]](task_opaque)
        handle.join()
    except e:
        _pool_release()
        raise e^
    _pool_release()

    # ── Worker finished. Read result + free buffers. ───────────────────────
    var success = success_ptr[unsafe_offset=0] == UInt8(1)
    var post_cancelled = cancel.cancelled()
    var post_reason = cancel.reason() if post_cancelled else CancelReason.NONE

    if success:
        var out = result_ptr.unsafe_take_pointee()
        result_ptr.unsafe_free()
        err_buf.unsafe_free()
        err_len_ptr.unsafe_free()
        success_ptr.unsafe_free()

        # Post-flight cancel check: if the cell flipped while
        # work() ran, raise rather than return a now-stale result.
        if post_cancelled:
            _raise_cancel("block_in_pool: cancelled mid-flight", post_reason)

        return out^

    # Failure path: copy the error message out and raise.
    var n = err_len_ptr[unsafe_offset=0]
    var msg_bytes = List[UInt8]()
    msg_bytes.resize(n, UInt8(0))
    if n > 0:
        unsafe_memcpy(dest=msg_bytes.unsafe_ptr(), src=err_buf, count=n)
    var msg = String(
        unsafe_from_utf8=Span[UInt8, origin_of(msg_bytes)](msg_bytes)
    )

    result_ptr.unsafe_free()
    err_buf.unsafe_free()
    err_len_ptr.unsafe_free()
    success_ptr.unsafe_free()

    raise Error(msg)
