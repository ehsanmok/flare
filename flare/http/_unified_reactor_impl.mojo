# Unified reactor loop: HTTP/1.1 + HTTP/2 on the same listener.
#
# TODO(2026-07-13): split the unified auto-dispatch reactor (the h1/h2
# per-event dispatch helpers + the accept drainer) into a flare/http/_reactor/
# submodule to drop back under the 1000-line Pass-B cap. It crossed the cap
# with the D5 (atomic stop flag) / D8 (accept admission) / D9 (per-worker
# stats) cross-cutting wiring; a structural split is the real fix.
#
# The per-tick body and the dedicated/shared single-listener loops
# share one comptime-parametric core
# (`_run_unified_loop_for_fd[H, is_shared]`). The
# multi-listener variant retains its own outer loop because it
# discriminates accept events by ``fd in listener_fds_dict``
# instead of ``token == LISTENER_TOKEN``; that fd-set discriminator is
# structurally distinct and unifying it would add complexity
# rather than remove it.

"""Unified reactor loop: HTTP/1.1 + HTTP/2 on the same listener.

Wires :class:`flare.http._server_reactor_impl.ConnHandle` (HTTP/1.1)
and :class:`flare.http._h2_conn_handle.Http2ConnHandle` (HTTP/2)
behind a single accept loop that auto-detects the wire protocol per
connection by peeking the first 24 bytes for the RFC 9113 §3.4
client connection preface (``"PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n"``).

Per-connection lifecycle:

::

    accept -> PendingConnHandle (buffer up to 24 bytes)
                   |
       +-----------+----------+
       v                      v
     PROTO_HTTP1           PROTO_HTTP2
       |                      |
       v                      v
     ConnHandle            Http2ConnHandle
   (existing HTTP/1.1)   (HTTP/2 driver in the reactor)

Both terminal handles dispatch through the same
:meth:`flare.http.Handler.serve` callback, so the user's
application code is unchanged: a :class:`flare.http.Router`,
a middleware-wrapped chain -- they
all serve identically over both wire protocols. The unified loop
exists so the user never has to choose: every accepted
connection auto-dispatches to the right per-conn state machine.

Single-listener variant (:func:`run_unified_reactor_loop`) is
the single-threaded entry point used by
:meth:`HttpServer.serve(handler, num_workers=1)`. The shared
variant (:func:`run_unified_reactor_loop_shared`) is the
multi-worker entry point used when ``num_workers >= 2``: the
:class:`Scheduler` owns the listener, every worker borrows the
fd and registers it with ``EPOLLEXCLUSIVE`` (Linux) so the
kernel wakes one worker per accept event.
"""

from std.builtin.debug_assert import debug_assert
from std.collections import Dict, Optional
from std.ffi import c_int, get_errno
from std.memory import Pointer

from flare.http.cancel import CancelReason
from flare.http.handler import Handler
from flare.http.server import ServerConfig
from flare.http2.server import Http2Config
from flare.net import RawSocket, SocketAddr
from flare.net._libc import AF_INET, SOCK_STREAM, _close
from flare.runtime import (
    Reactor,
    Event,
    TimerWheel,
    INTEREST_READ,
    INTEREST_WRITE,
    LISTENER_TOKEN,
)
from flare.runtime._balance import Balancer
from flare.runtime.pool import Pool
from flare.runtime.scheduler import (
    load_stop_flag,
    store_worker_stat,
    WORKER_STAT_INFLIGHT,
    WORKER_STAT_STATUS,
    WORKER_STATUS_CLEAN,
    WORKER_STATUS_CRASHED,
)
from flare.tcp import TcpListener, TcpStream, accept_fd
from flare.ws.server_h2 import WsH2Hooks
from ._ws_conn_handle import (
    _drive_ws,
    _migrate_h1_to_ws,
    _ws_conn_free_addr,
    _ws_conn_ptr_from_int,
)

from ._h2_conn_handle import (
    Http2ConnHandle,
    PendingConnHandle,
    PROTO_HTTP1,
    PROTO_HTTP2,
    PROTO_NEED_MORE,
    _h2_conn_alloc_addr,
    _h2_conn_alloc_addr_from_h2c_upgrade,
    _h2_conn_free_addr,
    _h2_conn_ptr_from_int,
    _pending_conn_alloc_addr,
    _pending_conn_free_addr,
    _pending_conn_ptr_from_int,
)
from ._park import (
    PARK_TOKEN,
    ParkDone,
    park_table,
    park_table_free,
    park_table_new,
    park_take_ready,
)
from ._reactor.idle_rearm import _rearm_unexpired, _settle_idle_timer
from ._reactor.lifecycle import (
    _collect_fired_timers,
    _expired_idle_conns,
    _spare_waiting_requests,
    _hand_off_stream,
    ListenerGate,
)
from ._reactor.keepalive_scan import STATE_PARKED
from ._server_reactor_impl import (
    ConnHandle,
    StepResult,
    STATE_READING,
    STATE_WRITING,
    _apply_step,
    _conn_alloc_addr,
    _conn_free_addr,
    _conn_ptr_from_int,
    _monotonic_ms,
    _poll_timeout_ms,
    _accept_errno_is_retry,
    _arm_accept_timer,
)


# ────────────────────────────────────────────────────────────────────────────
# Tagged-pointer dispatch encoding lives in ``_reactor/tagged_dispatch.mojo``
# (split out for file size); imported here unchanged.
# ────────────────────────────────────────────────────────────────────────────
from ._reactor.tagged_dispatch import (
    _TAG_SHIFT,
    _ADDR_MASK,
    KIND_PENDING,
    KIND_H1,
    KIND_H2,
    KIND_TLS,
    KIND_WS,
    _pack,
    _kind,
    _addr,
)
from ._reactor.tls_conn_handle import (
    TlsConnHandle,
    _tls_conn_alloc_addr,
    _tls_conn_free_addr,
    _tls_conn_ptr_from_int,
)
from ._reactor.tls_transport import TlsTransport
from flare.tls._server_ffi import ServerCtx


# ── Per-conn dispatch helpers ──────────────────────────────────────────────


def _drive_h1[
    H: Handler
](
    fd: Int,
    addr: Int,
    ref handler: H,
    config: ServerConfig,
    h2_config: Http2Config,
    mut conns: Dict[Int, Int],
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    ws_hooks: Optional[WsH2Hooks] = None,
) raises -> Bool:
    """Drive one HTTP/1.1 ConnHandle through ``on_readable`` (with
    the same 3-cycle inline fast-path the standalone HTTP/1.1
    reactor uses) and apply the resulting StepResult.

    If a step returns ``h2c_upgrade=True`` (the 101 Switching
    Protocols response has flushed and the conn must migrate to
    HTTP/2), :func:`_migrate_h1_to_h2` is called to swap the
    conn-dict entry; the function then immediately drives the new
    Http2ConnHandle once so the server's initial SETTINGS frame
    flushes without a kernel round-trip.

    Returns ``True`` when the connection is finished (caller
    must clean it up); ``False`` to keep it live.
    """
    var ch_ptr = _conn_ptr_from_int(addr)
    var step_done: Bool
    try:
        var last_step = ch_ptr[].on_readable(handler, config)
        step_done = last_step.done
        var cycles = 0
        while (not step_done) and cycles < 3:
            cycles += 1
            if last_step.h2c_upgrade or last_step.ws_upgrade:
                break
            if (
                last_step.want_write
                and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
            ):
                last_step = ch_ptr[].on_writable(config)
                step_done = last_step.done
            elif (
                last_step.want_read
                and len(ch_ptr[].read_buf) > 0
                and ch_ptr[].state == STATE_READING
            ):
                last_step = ch_ptr[].on_readable(handler, config)
                step_done = last_step.done
            else:
                break
        if (last_step.ws_upgrade or last_step.h2c_upgrade) and not step_done:
            # The next handle takes over ``timers[fd]`` as it stands.
            _settle_idle_timer(fd, wheel, timers, ch_ptr)
        if last_step.ws_upgrade and not step_done:
            return _migrate_h1_to_ws(
                fd, config.ws.reactor.value(), conns, reactor, wheel, timers
            )
        if last_step.h2c_upgrade and not step_done:
            # The h1 ConnHandle has flushed the 101 response. Migrate
            # to the h2 handle in place; the conn-dict entry swaps
            # KIND_H1 -> KIND_H2 + the original request becomes
            # stream id 1 on the new Http2ConnHandle.
            var migrated = _migrate_h1_to_h2(
                fd, h2_config, conns, ws_hooks.copy()
            )
            if not migrated:
                return True  # migration failed; caller cleans up
            # Drive the new Http2ConnHandle once so its initial-SETTINGS
            # write_buf flushes immediately + reactor interest is
            # registered on the writable side.
            if fd in conns:
                var packed = conns[fd]
                if _kind(packed) == KIND_H2:
                    var done_h2 = _drive_h2(
                        fd,
                        _addr(packed),
                        handler,
                        config,
                        False,
                        reactor,
                        wheel,
                        timers,
                    )
                    return done_h2
            return False
        if (
            not step_done
            and last_step.want_read
            and ch_ptr[].has_buffered_request()
        ):
            # Cycle cap hit with a whole request still buffered: a
            # writable edge (immediate on a level-triggered socket)
            # brings the connection back through the writable branch,
            # which re-parses. See ConnHandle.has_buffered_request.
            last_step.want_write = True
        if (
            not step_done
            and ch_ptr[].state == STATE_PARKED
            and not last_step.want_read
            and not last_step.want_write
            and ch_ptr[].last_interest != 0
        ):
            # Parked with a full read buffer: stop watching the socket
            # (the reactor has no empty interest) until the response is
            # ready; `_park_deliver_unified` registers it again.
            reactor.unregister(c_int(fd))
            ch_ptr[].last_interest = 0
        if not step_done:
            _apply_step(fd, last_step, reactor, wheel, timers, ch_ptr)
    except:
        step_done = True
    return step_done


def _drive_h1_writable(
    fd: Int,
    addr: Int,
    config: ServerConfig,
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
) raises -> Bool:
    """Drive one HTTP/1.1 ConnHandle through ``on_writable`` only."""
    var ch_ptr = _conn_ptr_from_int(addr)
    var step_done: Bool
    try:
        var last_step = ch_ptr[].on_writable(config)
        step_done = last_step.done
        if not step_done:
            _apply_step(fd, last_step, reactor, wheel, timers, ch_ptr)
    except:
        step_done = True
    return step_done


def _apply_step_h2(
    fd: Int,
    step: StepResult,
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    h2_ptr: Pointer[Http2ConnHandle, MutUntrackedOrigin],
) raises:
    """Translate an :class:`Http2ConnHandle` step into reactor + timer ops.

    Identical to :func:`_apply_step` but typed for Http2ConnHandle's
    ``last_interest`` field (the actual reactor.modify call shape
    is the same; we just need the type-correct pointer field
    update so the keep-alive interest cache works).
    """
    debug_assert[assert_mode="safe"](
        fd >= 0,
        "_apply_step_h2: fd must be non-negative; got ",
        fd,
    )
    debug_assert[assert_mode="safe"](
        Int(h2_ptr) != 0,
        "_apply_step_h2: h2_ptr must be non-NULL",
    )
    var interest: Int = 0
    if step.want_read:
        interest |= INTEREST_READ
    if step.want_write:
        interest |= INTEREST_WRITE
    if interest != 0 and interest != h2_ptr[].last_interest:
        try:
            reactor.modify(c_int(fd), interest)
            h2_ptr[].last_interest = interest
        except:
            pass
    if step.idle_timeout_ms == 0:
        if fd in timers:
            _ = wheel.cancel(timers[fd])
            _ = timers.pop(fd)
    elif step.idle_timeout_ms > 0:
        if fd in timers:
            _ = wheel.cancel(timers[fd])
        var tid = wheel.schedule(step.idle_timeout_ms, UInt64(fd))
        timers[fd] = tid


def _drive_h2[
    H: Handler
](
    fd: Int,
    addr: Int,
    ref handler: H,
    config: ServerConfig,
    is_readable: Bool,
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
) raises -> Bool:
    """Drive one HTTP/2 Http2ConnHandle through one event."""
    var h2_ptr = _h2_conn_ptr_from_int(addr)
    var step_done: Bool
    try:
        var last_step: StepResult
        if is_readable:
            last_step = h2_ptr[].on_readable(handler, config)
        else:
            last_step = h2_ptr[].on_writable(config)
        step_done = last_step.done
        # Inline cycle: if the read produced bytes to send, drain
        # them in the same iteration to avoid a kernel round-trip.
        var cycles = 0
        while (not step_done) and cycles < 3:
            cycles += 1
            if (
                last_step.want_write
                and len(h2_ptr[].write_buf) > h2_ptr[].write_pos
            ):
                last_step = h2_ptr[].on_writable(config)
                step_done = last_step.done
            else:
                break
        if (
            not step_done
            and len(h2_ptr[].parked) > 0
            and not last_step.want_write
        ):
            # Streams with a deferred response are bounded by their own
            # deadline; the idle timer must not reap the connection.
            last_step.idle_timeout_ms = 0
        if not step_done:
            _apply_step_h2(fd, last_step, reactor, wheel, timers, h2_ptr)
    except:
        step_done = True
    return step_done


def _cleanup_conn_unified(
    fd: Int,
    mut conns: Dict[Int, Int],
    mut timers: Dict[Int, UInt64],
    mut reactor: Reactor,
    mut wheel: TimerWheel,
):
    """Unregister, cancel timers, and free whichever per-conn handle
    owns ``fd``. Single-dict variant -- dispatches by the kind tag
    packed into ``conns[fd]``."""
    # Cancel, not just forget. A timer left in the wheel fires later
    # with this fd number as its payload; if the kernel has handed the
    # number to a new connection by then, the expiry closed *that*
    # connection mid-request.
    if fd in timers:
        var tid = UInt64(0)
        try:
            tid = timers.pop(fd)
        except:
            pass
        try:
            _ = wheel.cancel(tid)
        except:
            pass
    try:
        reactor.unregister(c_int(fd))
    except:
        pass
    if fd not in conns:
        return
    try:
        var packed = conns.pop(fd)
        var k = _kind(packed)
        var a = _addr(packed)
        if k == KIND_PENDING:
            _pending_conn_free_addr(a)
        elif k == KIND_H1:
            # Requests parked on this connection are released before its
            # fd is closed (PEER_CLOSED); nothing is written for them.
            var parks = _conn_ptr_from_int(a)[].parks
            if parks != 0 and park_table(parks)[].active():
                park_table(parks)[].close_conn(fd, reactor)
            _conn_free_addr(a)
        elif k == KIND_H2:
            var parks2 = _h2_conn_ptr_from_int(a)[].parks
            if parks2 != 0 and park_table(parks2)[].active():
                park_table(parks2)[].close_conn(fd, reactor)
            _h2_conn_free_addr(a)
        elif k == KIND_TLS:
            _tls_conn_free_addr(a)
        elif k == KIND_WS:
            _ws_conn_free_addr(a)
    except:
        pass


def _unified_h1_addr(packed: Int) -> Int:
    """The ``ConnHandle`` address behind ``packed``, or 0 when the
    connection is not HTTP/1.1 (for ``_rearm_unexpired``)."""
    return _addr(packed) if _kind(packed) == KIND_H1 else 0


def _unified_reading(packed: Int) -> Bool:
    """Whether the connection behind ``packed`` is registered for reads."""
    var k = _kind(packed)
    var a = _addr(packed)
    var interest = 0
    if k == KIND_PENDING:
        interest = _pending_conn_ptr_from_int(a)[].last_interest
    elif k == KIND_H1:
        interest = _conn_ptr_from_int(a)[].last_interest
    elif k == KIND_H2:
        interest = _h2_conn_ptr_from_int(a)[].last_interest
    elif k == KIND_TLS:
        interest = _tls_conn_ptr_from_int(a)[].last_interest
    elif k == KIND_WS:
        interest = _ws_conn_ptr_from_int(a)[].last_interest
    return (interest & INTEREST_READ) != 0


def _migrate_h1_to_h2(
    fd: Int,
    h2_config: Http2Config,
    mut conns: Dict[Int, Int],
    ws_hooks: Optional[WsH2Hooks] = None,
) raises -> Bool:
    """Migrate an h1 ``ConnHandle`` to an h2 :class:`Http2ConnHandle`.

    Triggered by ``ConnHandle.on_writable`` returning a
    :class:`StepResult` with ``h2c_upgrade=True`` after the
    ``101 Switching Protocols`` response has flushed (RFC 7540
    §3.2). Snapshots the saved ``Request`` + decoded
    ``HTTP2-Settings`` payload from the h1 handle, builds an
    Http2ConnHandle pre-seeded with those (the original request
    becomes stream id 1), and swaps the conn-dict entry from
    ``KIND_H1`` to ``KIND_H2``. The h1 handle's heap allocation is
    freed; its TCP fd is inherited by the new h2 handle.

    Returns ``True`` on success; ``False`` if the dict entry was
    missing or the migration raised mid-transition (the entry is
    already removed in that case so the caller should NOT attempt
    cleanup).
    """
    if fd not in conns:
        return False
    var packed = conns[fd]
    debug_assert[assert_mode="safe"](
        _kind(packed) == KIND_H1,
        "_migrate_h1_to_h2: entry is not KIND_H1; kind=",
        _kind(packed),
    )
    var h1_addr = _addr(packed)
    debug_assert[assert_mode="safe"](
        h1_addr != 0,
        "_migrate_h1_to_h2: conns[fd] returned null addr; fd=",
        fd,
    )
    var h1_ptr = _conn_ptr_from_int(h1_addr)
    # Pull the migration payload off the h1 handle BEFORE we
    # detach its TcpStream. ``take_h2c_upgrade_settings`` resets
    # the pending flag so a second migration attempt on the same
    # fd raises rather than silently double-using the request.
    var req = h1_ptr[].take_h2c_upgrade_request()
    var settings_payload = h1_ptr[].take_h2c_upgrade_settings()
    # Detach the TCP fd from the h1 handle: snapshot fd + peer,
    # zero the field on the h1 handle so its destructor doesn't
    # close the fd we want to inherit.
    var inherited_fd = h1_ptr[]._stream._socket.fd
    var inherited_peer = h1_ptr[].peer
    var parks = h1_ptr[].parks
    debug_assert[assert_mode="safe"](
        Int(inherited_fd) == fd,
        "_migrate_h1_to_h2: h1 fd does not match dispatch fd; got ",
        Int(inherited_fd),
        " vs ",
        fd,
    )
    h1_ptr[]._stream._socket.fd = c_int(-1)
    _conn_free_addr(h1_addr)

    var raw = RawSocket(inherited_fd, AF_INET, SOCK_STREAM, _wrap=True)
    var stream = TcpStream(raw^, inherited_peer)

    try:
        var addr = _h2_conn_alloc_addr_from_h2c_upgrade(
            stream^, h2_config.copy(), req, settings_payload^, ws_hooks.copy()
        )
        conns[fd] = _pack(KIND_H2, addr)
        _h2_conn_ptr_from_int(addr)[].parks = parks
        return True
    except:
        try:
            _ = conns.pop(fd)
        except:
            pass
        return False


def _migrate_tls(
    fd: Int,
    h2_config: Http2Config,
    mut conns: Dict[Int, Int],
    ws_hooks: Optional[WsH2Hooks] = None,
    parks: Int = 0,
) raises -> Bool:
    """Promote a handshaken ``TlsConnHandle`` to h1 or h2 by ALPN.

    The TLS twin of :func:`_migrate_pending`. Where the cleartext path
    peeks 24 bytes for the HTTP/2 preface, here the protocol was already
    settled during the handshake, so the negotiated ALPN decides: ``h2``
    goes to :class:`Http2ConnHandle`, anything else (including a client
    that offered no ALPN) goes to h1.

    Both halves of the connection move: the fd is detached and rewrapped
    exactly as ``_migrate_pending`` does, and the ``SSL*`` is passed via
    ``TlsTransport.release`` / ``adopt`` because an ``Pointer``
    deref has no tracked origin to ``^``-move a field out of.

    Returns ``True`` on success; ``False`` means the entry was already
    removed and the caller must not clean up again.
    """
    if fd not in conns:
        return False
    var packed = conns[fd]
    debug_assert[assert_mode="safe"](
        _kind(packed) == KIND_TLS,
        "_migrate_tls: entry is not KIND_TLS; kind=",
        _kind(packed),
    )
    var tls_addr = _addr(packed)
    debug_assert[assert_mode="safe"](
        tls_addr != 0,
        "_migrate_tls: conns[fd] returned null addr; fd=",
        fd,
    )
    var tls_ptr = _tls_conn_ptr_from_int(tls_addr)
    var alpn = tls_ptr[].alpn
    var inherited_fd = tls_ptr[]._stream._socket.fd
    debug_assert[assert_mode="safe"](
        Int(inherited_fd) == fd,
        "_migrate_tls: tls fd does not match dispatch fd; got ",
        Int(inherited_fd),
        " vs ",
        fd,
    )
    var inherited_peer = tls_ptr[].peer
    # Detach both owned resources before freeing the handshake handle:
    # zero the fd so its stream destructor is a no-op, and release the
    # SSL* so its transport destructor is a no-op.
    var ssl_addr = tls_ptr[].transport.release()
    tls_ptr[]._stream._socket.fd = c_int(-1)
    _tls_conn_free_addr(tls_addr)

    var raw = RawSocket(inherited_fd, AF_INET, SOCK_STREAM, _wrap=True)
    var stream = TcpStream(raw^, inherited_peer)

    if alpn == "h2":
        try:
            var addr = _h2_conn_alloc_addr(
                stream^, h2_config.copy(), ws_hooks.copy()
            )
            conns[fd] = _pack(KIND_H2, addr)
            var h2_ptr = _h2_conn_ptr_from_int(addr)
            h2_ptr[].parks = parks
            h2_ptr[].attach_tls(TlsTransport.adopt(ssl_addr))
            return True
        except:
            try:
                _ = conns.pop(fd)
            except:
                pass
            return False
    try:
        var addr = _conn_alloc_addr(stream^)
        conns[fd] = _pack(KIND_H1, addr)
        var ch_ptr = _conn_ptr_from_int(addr)
        ch_ptr[].parks = parks
        ch_ptr[].attach_tls(TlsTransport.adopt(ssl_addr))
        return True
    except:
        try:
            _ = conns.pop(fd)
        except:
            pass
        return False


def _migrate_pending(
    fd: Int,
    decision: Int,
    h2_config: Http2Config,
    mut conns: Dict[Int, Int],
    ws_hooks: Optional[WsH2Hooks] = None,
    parks: Int = 0,
) raises -> Bool:
    """Promote a pending conn to either ConnHandle or Http2ConnHandle.

    Mutates the dict entry **in place**: replaces the
    KIND_PENDING-tagged value with a KIND_H1- or KIND_H2-tagged
    one. Returns ``True`` on success; ``False`` means the
    migration failed AND the entry has been removed (caller
    should not attempt cleanup -- the pending was already freed).
    """
    if fd not in conns:
        return False
    var packed = conns[fd]
    debug_assert[assert_mode="safe"](
        _kind(packed) == KIND_PENDING,
        "_migrate_pending: entry is not KIND_PENDING; kind=",
        _kind(packed),
    )
    var pending_addr = _addr(packed)
    debug_assert[assert_mode="safe"](
        pending_addr != 0,
        "_migrate_pending: conns[fd] returned null addr; fd=",
        fd,
    )
    debug_assert[assert_mode="safe"](
        decision == PROTO_HTTP1 or decision == PROTO_HTTP2,
        "_migrate_pending: invalid decision sentinel; got ",
        decision,
    )
    var pending_ptr = _pending_conn_ptr_from_int(pending_addr)
    # Snapshot what we need OUT of the pending handle before
    # destroying it. Pointer dereference does not give
    # Mojo a tracked origin, so we cannot ``^`` -move the
    # ``_stream`` field directly out of ``pending_ptr[]``.
    var prefaced = pending_ptr[].take_stream_and_buf()
    var inherited_fd = pending_ptr[]._stream._socket.fd
    debug_assert[assert_mode="safe"](
        Int(inherited_fd) >= 0,
        "_migrate_pending: pending handle fd was already detached; got ",
        Int(inherited_fd),
    )
    debug_assert[assert_mode="safe"](
        Int(inherited_fd) == fd,
        "_migrate_pending: pending fd does not match dispatch fd; got ",
        Int(inherited_fd),
        " vs ",
        fd,
    )
    var inherited_peer = pending_ptr[].peer
    pending_ptr[]._stream._socket.fd = c_int(-1)
    _pending_conn_free_addr(pending_addr)

    var raw = RawSocket(inherited_fd, AF_INET, SOCK_STREAM, _wrap=True)
    var stream = TcpStream(raw^, inherited_peer)

    if decision == PROTO_HTTP2:
        try:
            var addr = _h2_conn_alloc_addr(
                stream^, h2_config.copy(), ws_hooks.copy()
            )
            conns[fd] = _pack(KIND_H2, addr)
            var h2_ptr = _h2_conn_ptr_from_int(addr)
            h2_ptr[].parks = parks
            if len(prefaced) > 0:
                h2_ptr[].push_initial_bytes(Span[UInt8, _](prefaced))
            return True
        except:
            try:
                _ = conns.pop(fd)
            except:
                pass
            return False
    # HTTP/1.1: allocate ConnHandle and pre-load read_buf with
    # the bytes the pending handle already drained from the
    # socket so the HTTP/1.1 parser sees a contiguous stream.
    try:
        var addr = _conn_alloc_addr(stream^)
        conns[fd] = _pack(KIND_H1, addr)
        var ch_ptr = _conn_ptr_from_int(addr)
        # Cleartext, and this loop can migrate to h2: the one case
        # where Upgrade: h2c may be honoured.
        ch_ptr[].h2c_upgrade_allowed = True
        ch_ptr[].parks = parks
        if len(prefaced) > 0:
            for i in range(len(prefaced)):
                ch_ptr[].read_buf.append(prefaced[i])
        return True
    except:
        try:
            _ = conns.pop(fd)
        except:
            pass
        return False


# ── Accept loop with deferred-protocol handles ─────────────────────────────


def _adopt_unified_stream(
    var stream: TcpStream,
    mut reactor: Reactor,
    mut conns: Dict[Int, Int],
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    idle_timeout_ms: Int,
    tls_ctx_addr: Int,
):
    """Register an accepted (non-blocking) stream on this worker.

    Cleartext listeners produce a KIND_PENDING
    :class:`PendingConnHandle` that peeks for the HTTP/2 preface. When
    ``tls_ctx_addr`` is non-zero the connection starts as a KIND_TLS
    :class:`TlsConnHandle` instead and the protocol is settled by ALPN
    at the end of the handshake. A failed allocation or registration
    drops the stream, which closes it.
    """
    var client_fd = Int(stream._socket.fd)
    var addr: Int
    var kind: Int
    if tls_ctx_addr != 0:
        var ctx_ptr = Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=tls_ctx_addr
        ).unsafe_bitcast[ServerCtx]()
        try:
            addr = _tls_conn_alloc_addr(stream^, ctx_ptr[])
        except:
            return
        kind = KIND_TLS
    else:
        try:
            addr = _pending_conn_alloc_addr(stream^)
        except:
            return
        kind = KIND_PENDING
    conns[client_fd] = _pack(kind, addr)
    try:
        reactor.register(c_int(client_fd), UInt64(client_fd), INTEREST_READ)
    except:
        if kind == KIND_TLS:
            _tls_conn_free_addr(addr)
        else:
            _pending_conn_free_addr(addr)
        try:
            _ = conns.pop(client_fd)
        except:
            pass
        return
    _arm_accept_timer(client_fd, wheel, timers, idle_timeout_ms)


def _adopt_handed_off(
    bal: Balancer,
    mut reactor: Reactor,
    mut conns: Dict[Int, Int],
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    idle_timeout_ms: Int,
    max_connections: Int,
    tls_ctx_addr: Int,
):
    """Register every stream peers left in this worker's inbox."""
    while True:
        var addr = bal.pop()
        if addr == 0:
            break
        var cell = Pool[TcpStream].get_ptr(addr)
        var stream = cell.unsafe_take_pointee()
        cell.unsafe_free()
        if max_connections > 0 and len(conns) >= max_connections:
            continue
        _adopt_unified_stream(
            stream^,
            reactor,
            conns,
            wheel,
            timers,
            idle_timeout_ms,
            tls_ctx_addr,
        )
    bal.publish(len(conns))


def _accept_loop_unified_fd(
    listener_fd: Int,
    mut reactor: Reactor,
    mut conns: Dict[Int, Int],
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    idle_timeout_ms: Int,
    max_connections: Int = 0,
    tls_ctx_addr: Int = 0,
    bal: Balancer = Balancer(),
):
    """Accept every available connection on ``listener_fd`` and
    register it in the shared ``conns`` table.

    Used by every single-listener unified loop variant (dedicated,
    shared/EPOLLEXCLUSIVE, multi-listener); the dedicated variant
    extracts the listener fd before calling.

    ``max_connections`` (0 = unlimited) caps the per-worker live table
    and the errno decides the stop/skip action -- same admission
    contract as the HTTP/1.1 ``_accept_loop_fd`` (D8).

    When ``bal`` is enabled and this worker holds clearly more
    connections than the least-loaded peer, the new stream goes to that
    peer instead (see ``flare.runtime._balance``); otherwise it stays
    here, as before.
    """
    while True:
        if max_connections > 0 and len(conns) >= max_connections:
            break
        var stream: TcpStream
        try:
            stream = accept_fd(c_int(listener_fd))
        except:
            if _accept_errno_is_retry(Int(get_errno().value)):
                continue
            break
        try:
            stream._socket.set_nonblocking(True)
        except:
            pass
        if bal.enabled():
            var target = bal.pick(len(conns))
            if target >= 0:
                var back = _hand_off_stream(stream^, target, bal)
                if not back:
                    continue
                stream = back.take()
        _adopt_unified_stream(
            stream^,
            reactor,
            conns,
            wheel,
            timers,
            idle_timeout_ms,
            tls_ctx_addr,
        )
        bal.publish(len(conns))


# ── Shared per-event dispatch + lifecycle helpers ──────────────────────────
#
# The three reactor entry points
# (run_unified_reactor_loop, _multi, _shared) used to embed three
# byte-for-byte copies of the same per-event dispatch body
# (~80 LOC each). Behaviour-preserving extraction collapses
# them into a single ``_unified_handle_conn_event`` core; the
# entry points keep their distinct accept-routing (single
# listener, multi listener, EPOLLEXCLUSIVE-shared listener) and
# each becomes a ~30-line wrapper that polls + advances timers
# + delegates per-event dispatch + drains on shutdown.


def _unified_handle_conn_event[
    H: Handler
](
    fd: Int,
    packed: Int,
    is_readable: Bool,
    is_writable: Bool,
    ref handler: H,
    config: ServerConfig,
    h2_config: Http2Config,
    mut conns: Dict[Int, Int],
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    ws_hooks: Optional[WsH2Hooks] = None,
    peer_hup: Bool = False,
    parks: Int = 0,
) raises:
    """Dispatch one reactor event for an already-known connection fd.

    Caller has filtered out wakeup events and listener-accept
    events; ``fd`` is in ``conns``; ``packed`` is the tagged
    pointer pulled from ``conns[fd]``. The body branches on
    ``_kind(packed)`` exactly the way the three duplicate copies
    used to: HTTP/1.1 hot path first (most common in production
    keep-alive workloads), then HTTP/2, then the cold pending
    (preface-peek) path which migrates to KIND_H1 / KIND_H2 and
    drives the chosen handle once to consume any prefetched bytes.
    """
    var k = _kind(packed)

    # Hot path: HTTP/1.1 keep-alive (the most common kind in
    # production). Branch first so the optimiser can speculate
    # the success case.
    if k == KIND_H1:
        var done3 = False
        # A TLS session that asked for the opposite readiness gets
        # routed to the *read* driver on a writable edge: SSL_read
        # returning WANT_WRITE only clears once the socket drains, and
        # only _drive_h1 carries the handler needed to finish the
        # request. Cleartext never sets the flag.
        #
        # A pending h2c upgrade also goes to the *read* driver on a
        # writable edge: only `_drive_h1` migrates the connection once
        # the 101 has flushed. `_drive_h1_writable` applies the step
        # without migrating, so a 101 held back by a full send buffer
        # would leave the connection write-armed and re-announcing the
        # upgrade on every poll (APP-47). With the handle in
        # STATE_WRITING, `on_readable` is a no-op that hands over to
        # `on_writable` inside `_drive_h1`.
        var h1_ptr = _conn_ptr_from_int(_addr(packed))
        var tls_cross = h1_ptr[].tls_cross_interest
        if tls_cross:
            h1_ptr[].tls_cross_interest = False
        if (
            is_readable
            or (tls_cross and is_writable)
            or h1_ptr[]._h2c_upgrade_pending
            or h1_ptr[]._ws_upgrade_pending
        ):
            h1_ptr[].short_read_ok = not peer_hup
            done3 = _drive_h1(
                fd,
                _addr(packed),
                handler,
                config,
                h2_config,
                conns,
                reactor,
                wheel,
                timers,
                ws_hooks.copy(),
            )
        elif is_writable:
            done3 = _drive_h1_writable(
                fd,
                _addr(packed),
                config,
                reactor,
                wheel,
                timers,
            )
            # The flush finished with a pipelined request already in
            # read_buf: serve it now rather than wait for a readable
            # event that will not come.
            if (
                not done3
                and fd in conns
                and _kind(conns[fd]) == KIND_H1
                and _conn_ptr_from_int(
                    _addr(conns[fd])
                )[].has_buffered_request()
            ):
                # This event carries its own HUP status: the buffered
                # request may be served now, but the drain must not skip
                # the close_notify on a HUP event.
                _conn_ptr_from_int(
                    _addr(conns[fd])
                )[].short_read_ok = not peer_hup
                done3 = _drive_h1(
                    fd,
                    _addr(conns[fd]),
                    handler,
                    config,
                    h2_config,
                    conns,
                    reactor,
                    wheel,
                    timers,
                    ws_hooks.copy(),
                )
        if done3:
            _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
        return

    if k == KIND_WS:
        if _drive_ws(fd, _addr(packed), is_readable, reactor, wheel, timers):
            _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
        return

    if k == KIND_H2:
        var done4 = _drive_h2(
            fd,
            _addr(packed),
            handler,
            config,
            is_readable,
            reactor,
            wheel,
            timers,
        )
        if done4:
            _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
        return

    if k == KIND_TLS:
        var tls_ptr = _tls_conn_ptr_from_int(_addr(packed))
        var hs: StepResult
        try:
            hs = tls_ptr[].drive_handshake()
        except:
            _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
            return
        if hs.done:
            _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
            return
        if not tls_ptr[].handshake_done():
            # Still negotiating: re-arm whichever direction OpenSSL
            # asked for and wait for the next edge.
            var want = INTEREST_READ if hs.want_read else INTEREST_WRITE
            if want != tls_ptr[].last_interest:
                try:
                    reactor.modify(c_int(fd), want)
                    tls_ptr[].last_interest = want
                except:
                    _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
                    return
            # Bound a stalled handshake on the same idle timer that
            # bounds a stalled request: a peer that opens a connection,
            # dribbles one record and goes quiet must not hold a slot
            # for the life of the process.
            if config.idle_timeout_ms > 0:
                if fd in timers:
                    _ = wheel.cancel(timers[fd])
                timers[fd] = wheel.schedule(config.idle_timeout_ms, UInt64(fd))
            return
        # Handshake complete: ALPN decides the protocol handle.
        if not _migrate_tls(fd, h2_config, conns, ws_hooks.copy(), parks):
            _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
            return
        # Drive once so the first application record (which OpenSSL may
        # already hold buffered) is consumed without another wakeup.
        if fd not in conns:
            return
        var tpacked = conns[fd]
        if _kind(tpacked) == KIND_H2:
            if _drive_h2(
                fd,
                _addr(tpacked),
                handler,
                config,
                True,
                reactor,
                wheel,
                timers,
            ):
                _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
        else:
            if _drive_h1(
                fd,
                _addr(tpacked),
                handler,
                config,
                h2_config,
                conns,
                reactor,
                wheel,
                timers,
                ws_hooks.copy(),
            ):
                _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
        return

    # Cold path: protocol-undecided (PendingConnHandle). Runs at
    # most once per accepted conn before it promotes to KIND_H1
    # or KIND_H2 via _migrate_pending.
    if not is_readable:
        return
    var pending_ptr = _pending_conn_ptr_from_int(_addr(packed))
    var decision: Int
    try:
        decision = pending_ptr[].on_readable()
    except:
        decision = PROTO_HTTP1
    if decision == PROTO_NEED_MORE:
        return
    var ok = _migrate_pending(
        fd, decision, h2_config, conns, ws_hooks.copy(), parks
    )
    if not ok:
        _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
        return
    # After migration, drive the chosen handle once to consume
    # any prefetched bytes (e.g. the bytes that arrived after
    # the 24-byte preface in the same TCP segment).
    if fd not in conns:
        return
    var packed2 = conns[fd]
    var k2 = _kind(packed2)
    if k2 == KIND_H2:
        var done = _drive_h2(
            fd,
            _addr(packed2),
            handler,
            config,
            True,
            reactor,
            wheel,
            timers,
        )
        if done:
            _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
    elif k2 == KIND_H1:
        var done2 = _drive_h1(
            fd,
            _addr(packed2),
            handler,
            config,
            h2_config,
            conns,
            reactor,
            wheel,
            timers,
            ws_hooks.copy(),
        )
        if done2:
            _cleanup_conn_unified(fd, conns, timers, reactor, wheel)


@always_inline
def _drain_remaining_conns_unified(
    mut conns: Dict[Int, Int],
    mut timers: Dict[Int, UInt64],
    mut reactor: Reactor,
    mut wheel: TimerWheel,
) raises -> Int:
    """Flip ``Cancel.SHUTDOWN`` on every live connection, then close it.

    Called from the shutdown tail of each loop variant. Listener fds
    (when applicable) are not in ``conns`` and are closed by the caller;
    the loop only borrows them.

    The flip is what the legacy epoll loop always did and the unified
    loop never did: cancel-aware handlers (``CancelHandler`` /
    ``ViewHandler``) and streaming bodies poll the cell and can stop
    producing, instead of having the socket yanked mid-chunk. Plain
    ``Handler``s ignore Cancel and run to completion, unchanged.

    Returns the number of connections that were still live, which the
    caller reports as ``in_flight_at_deadline``.
    """
    var leftover = List[Int]()
    for kv in conns.items():
        leftover.append(kv.key)
    for i in range(len(leftover)):
        var fd = leftover[i]
        # Resolve the entry first: the dict lookup raises DictKeyError
        # while signal_drain raises Error, and one `try` cannot cover
        # both error types.
        var packed: Int
        try:
            packed = conns[fd]
        except:
            packed = 0
        if packed != 0:
            var k = _kind(packed)
            if k == KIND_H1:
                _conn_ptr_from_int(_addr(packed))[].cancel_cell.flip(
                    CancelReason.SHUTDOWN
                )
            elif k == KIND_H2:
                try:
                    _h2_conn_ptr_from_int(_addr(packed))[].signal_drain()
                except:
                    pass
        _cleanup_conn_unified(fd, conns, timers, reactor, wheel)
    return len(leftover)


# ── Deferred responses: the park phase ─────────────────────────────────────


def _park_deliver_unified[
    H: Handler
](
    var done: ParkDone,
    ref handler: H,
    config: ServerConfig,
    h2_config: Http2Config,
    mut conns: Dict[Int, Int],
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    ws_hooks: Optional[WsH2Hooks],
    parks: Int,
) raises:
    """Queue the response of a parked request that just ended on its
    connection, then drive the connection's writable side (which also
    serves a pipelined request that waited behind it)."""
    var fd = done.conn
    if not done.resp or fd not in conns:
        return
    var packed = conns[fd]
    var k = _kind(packed)
    if k == KIND_H1:
        var ch = _conn_ptr_from_int(_addr(packed))
        _ = ch[].finish_parked(done.resp.take(), done.close)
        if ch[].last_interest == 0:
            # Read interest was dropped at the parked read cap.
            reactor.register(c_int(fd), UInt64(fd), INTEREST_WRITE)
            ch[].last_interest = INTEREST_WRITE
    elif k == KIND_H2:
        _h2_conn_ptr_from_int(_addr(packed))[].finish_parked(
            done.sid, done.resp.take()
        )
    else:
        return
    _unified_handle_conn_event(
        fd,
        packed,
        False,
        True,
        handler,
        config,
        h2_config,
        conns,
        reactor,
        wheel,
        timers,
        ws_hooks.copy(),
        parks=parks,
    )


def _park_phase_unified[
    H: Handler
](
    parks: Int,
    ref handler: H,
    config: ServerConfig,
    h2_config: Http2Config,
    mut conns: Dict[Int, Int],
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    ws_hooks: Optional[WsH2Hooks],
) raises:
    """Run every queued park entry once: first polls, polls after a
    readiness event or a wake, deadline and reset releases. Entries
    queued while this runs wait for the next turn, so a wake loop cannot
    starve I/O."""
    var slots = List[Int]()
    var gens = List[Int]()
    park_take_ready(parks, slots, gens)
    for i in range(len(slots)):
        var done = park_table(parks)[].step(slots[i], gens[i], reactor)
        if done:
            _park_deliver_unified(
                done.take(),
                handler,
                config,
                h2_config,
                conns,
                reactor,
                wheel,
                timers,
                ws_hooks,
                parks,
            )


def _park_drain_unified(
    parks: Int,
    config: ServerConfig,
    conns: Dict[Int, Int],
    mut reactor: Reactor,
):
    """The loop is stopping: release what is still parked with
    ``SHUTDOWN`` and try once to write each a 503 before the connections
    are closed."""
    var left = park_table(parks)[].drain_deadline(reactor)
    for i in range(len(left)):
        var fd = left[i].conn
        var packed = conns.get(fd, 0)
        if not left[i].resp or packed == 0:
            continue
        try:
            if _kind(packed) == KIND_H1:
                var ch = _conn_ptr_from_int(_addr(packed))
                _ = ch[].finish_parked(left[i].resp.take(), True)
                _ = ch[].on_writable(config)
            elif _kind(packed) == KIND_H2:
                var h2 = _h2_conn_ptr_from_int(_addr(packed))
                h2[].finish_parked(left[i].sid, left[i].resp.take())
                _ = h2[].on_writable(config)
        except:
            pass


# ── Unified reactor loop -- single listener (single-worker) ────────────────


def _run_unified_loop_for_fd[
    H: Handler,
    is_shared: Bool,
](
    listener_fd: Int,
    config: ServerConfig,
    var h2_config: Http2Config,
    ref handler: H,
    ref stopping: Bool,
    stats_addr: Int = 0,
    ws_hooks: Optional[WsH2Hooks] = None,
    tls_ctx_addr: Int = 0,
    extra_fds: List[Int] = List[Int](),
    park_ctl: Int = 0,
) raises:
    """Shared body for the unified reactor loops.

    Identical poll-and-dispatch core for the dedicated
    (``is_shared=False``) and shared (``is_shared=True``) variants;
    the only listener-side difference is ``register`` vs
    ``register_exclusive``.

    ``listener_fd`` registers under ``token = LISTENER_TOKEN`` (a value no
    fd can take, so a client that ``accept`` hands fd 0 is not mistaken for
    the listener), which keeps the single-listener path a straight token
    compare. ``extra_fds`` (the
    N x M case: this worker's own listener on each *additional*
    address) register under ``token = fd`` and are routed through an
    fd set consulted before the ``conns`` lookup. When ``extra_fds`` is
    empty -- the overwhelmingly common case -- the set is never built
    and the dispatch is byte-for-byte what it was.
    """
    var reactor = Reactor()
    var wheel = TimerWheel(now_ms=UInt64(_monotonic_ms()))
    var conns = Dict[Int, Int]()
    var timers = Dict[Int, UInt64]()
    # This worker's park table for deferred responses. Idle (one branch
    # per turn) until a handler returns ``defer(...)``.
    var parks = park_table_new(
        config.max_parked_per_worker,
        config.max_parked_per_conn,
        config.handler_timeout_ms,
        park_ctl,
    )

    comptime if is_shared:
        reactor.register_exclusive(
            c_int(listener_fd), LISTENER_TOKEN, INTEREST_READ
        )
    else:
        reactor.register(c_int(listener_fd), LISTENER_TOKEN, INTEREST_READ)

    var gate = ListenerGate(exclusive=is_shared)
    gate.add(listener_fd, LISTENER_TOKEN)
    var listener_fds = Dict[Int, Bool]()
    for i in range(len(extra_fds)):
        var xf = c_int(extra_fds[i])
        listener_fds[Int(xf)] = True
        gate.add(Int(xf), UInt64(Int(xf)))
        comptime if is_shared:
            reactor.register_exclusive(xf, UInt64(Int(xf)), INTEREST_READ)
        else:
            reactor.register(xf, UInt64(Int(xf)), INTEREST_READ)

    var events = List[Event]()
    var exit_status = WORKER_STATUS_CLEAN
    var stopping_addr = Int(Pointer[Bool, _](to=stopping))
    # Joins the scheduler's accept-balancing group (disabled for a lone
    # worker or when ``FLARE_BALANCE_ACCEPT=0``).
    var bal = Balancer.open(stats_addr, reactor.wake_fd())
    while not load_stop_flag(stopping_addr):
        store_worker_stat(stats_addr, WORKER_STAT_INFLIGHT, len(conns))
        bal.publish(len(conns))
        events.clear()
        var timeout_ms = _poll_timeout_ms(wheel)
        if park_table(parks)[].active():
            # No blocking while a parked request is due a poll, and no
            # sleeping past the next parked deadline.
            timeout_ms = park_table(parks)[].poll_timeout(timeout_ms)
        try:
            _ = reactor.poll(timeout_ms, events)
        except:
            exit_status = WORKER_STATUS_CRASHED
            break
        if bal.pending() > 0:
            _adopt_handed_off(
                bal,
                reactor,
                conns,
                wheel,
                timers,
                config.idle_timeout_ms,
                config.max_connections,
                tls_ctx_addr,
            )

        var now_ms = UInt64(_monotonic_ms())
        var fired_fds = List[Int]()
        var fired_ids = List[UInt64]()
        _collect_fired_timers(now_ms, wheel, timers, fired_fds, fired_ids)
        _rearm_unexpired[_unified_h1_addr](
            wheel, timers, conns, fired_fds, fired_ids
        )

        for i in range(len(events)):
            var evt = events[i]
            if evt.is_wakeup():
                continue
            if evt.token == LISTENER_TOKEN:
                _accept_loop_unified_fd(
                    listener_fd,
                    reactor,
                    conns,
                    wheel,
                    timers,
                    config.idle_timeout_ms,
                    config.max_connections,
                    tls_ctx_addr,
                    bal,
                )
                continue
            var fd = Int(evt.token)
            if len(listener_fds) > 0 and fd in listener_fds:
                _accept_loop_unified_fd(
                    fd,
                    reactor,
                    conns,
                    wheel,
                    timers,
                    config.idle_timeout_ms,
                    config.max_connections,
                    tls_ctx_addr,
                    bal,
                )
                continue
            if fd not in conns:
                if (evt.token & PARK_TOKEN) != 0:
                    # A parked request's wait fd: queue its poll for the
                    # park phase below.
                    var any = evt.is_error() or evt.is_hup()
                    park_table(parks)[].on_fd_event(
                        Int(evt.token ^ PARK_TOKEN),
                        evt.is_readable() or any,
                        evt.is_writable() or any,
                    )
                continue
            var packed = conns[fd]
            _unified_handle_conn_event(
                fd,
                packed,
                evt.is_readable(),
                evt.is_writable(),
                handler,
                config,
                h2_config,
                conns,
                reactor,
                wheel,
                timers,
                ws_hooks.copy(),
                peer_hup=evt.is_hup(),
                parks=parks,
            )

        if park_table(parks)[].active():
            _park_phase_unified(
                parks,
                handler,
                config,
                h2_config,
                conns,
                reactor,
                wheel,
                timers,
                ws_hooks,
            )

        # Deadlines that passed while this poll's events were pending are
        # enforced only now: a connection that had a request waiting was
        # served above and re-armed its timer, so it is spared.
        var expired = _expired_idle_conns(fired_fds, fired_ids, conns, timers)
        _spare_waiting_requests[_unified_reading](
            expired, conns, len(events), config.idle_timeout_ms, wheel, timers
        )
        for i in range(len(expired)):
            _cleanup_conn_unified(expired[i], conns, timers, reactor, wheel)
        gate.sync(reactor, len(conns), config.max_connections)

    store_worker_stat(stats_addr, WORKER_STAT_STATUS, exit_status)
    # Stop taking hand-offs, then close what peers queued before that
    # (a stream dropped here closes its fd).
    bal.close()
    while True:
        var left = bal.pop()
        if left == 0:
            break
        Pool[TcpStream].free(left)
    # Publish what was actually still in flight when the loop stopped,
    # so Scheduler.drain reports a measured number rather than the
    # count from whichever iteration happened to run last.
    _park_drain_unified(parks, config, conns, reactor)
    var still_live = _drain_remaining_conns_unified(
        conns, timers, reactor, wheel
    )
    park_table_free(parks, reactor)
    store_worker_stat(stats_addr, WORKER_STAT_INFLIGHT, still_live)


def run_unified_reactor_loop[
    H: Handler
](
    mut listener: TcpListener,
    config: ServerConfig,
    var h2_config: Http2Config,
    ref handler: H,
    ref stopping: Bool,
    ws_hooks: Optional[WsH2Hooks] = None,
    tls_ctx_addr: Int = 0,
    extra_fds: List[Int] = List[Int](),
    park_ctl: Int = 0,
) raises:
    """Single-threaded reactor loop that auto-dispatches HTTP/1.1 vs
    HTTP/2 per connection.

    Args:
        listener: Bound + listening :class:`TcpListener`. Caller
            retains ownership; we only borrow for accept.
        config: HTTP/1.1 server configuration (used by the
            :class:`ConnHandle` state machine and timer wheel).
        h2_config: HTTP/2 server configuration (used by every
            :class:`Http2ConnHandle` we instantiate when the
            preface peek decides a connection is h2).
        handler: User's request handler.
        stopping: External stop flag; checked each loop iteration
            via a fresh :class:`Pointer` so the optimiser
            cannot LICM-hoist the load (the multicore Scheduler
            mutates it from another thread).
        ws_hooks: WebSocket-over-h2 sidecar, if one is attached.
        tls_ctx_addr: ``SSL_CTX`` for TLS connections, 0 for cleartext.
        extra_fds: Listeners on the additional addresses given to
            :meth:`HttpServer.bind`; borrowed, closed by the server.

    Delegates to :func:`_run_unified_loop_for_fd[H, False]` after
    extracting the listener fd; identical to the shared variant
    except for ``register`` vs ``register_exclusive``.
    """
    from flare.net.socket import RawSocket, INVALID_FD, AF_INET, SOCK_STREAM

    listener._socket.set_nonblocking(True)
    for i in range(len(extra_fds)):
        # Wrap the fd in a temp RawSocket purely so we can call
        # set_nonblocking via the existing platform-aware path
        # (macOS arm64 routes through a libflare shim; Linux uses
        # fcntl directly). Must zero the fd before drop so the
        # destructor doesn't close what HttpServer still owns.
        try:
            var tmp = RawSocket(
                c_int(extra_fds[i]), AF_INET, SOCK_STREAM, _wrap=True
            )
            tmp.set_nonblocking(True)
            tmp.fd = INVALID_FD
        except:
            pass

    _run_unified_loop_for_fd[H, False](
        Int(listener._socket.fd),
        config,
        h2_config^,
        handler,
        stopping,
        0,
        ws_hooks,
        tls_ctx_addr,
        extra_fds,
        park_ctl,
    )


# ── Unified reactor loop -- shared listener (multi-worker) ──────────────────


def run_unified_reactor_loop_shared[
    H: Handler
](
    listener_fd: Int,
    config: ServerConfig,
    var h2_config: Http2Config,
    ref handler: H,
    ref stopping: Bool,
    stats_addr: Int = 0,
    tls_ctx_addr: Int = 0,
    extra_fds: List[Int] = List[Int](),
    ws_hooks: Optional[WsH2Hooks] = None,
    park_ctl: Int = 0,
) raises:
    """Multi-worker variant of :func:`run_unified_reactor_loop`.

    The :class:`Scheduler` owns the listener; this worker borrows
    the fd and registers it with ``EPOLLEXCLUSIVE`` so the kernel
    wakes one worker per accept event (Linux >= 4.5; macOS
    degrades to plain ``register`` -- the wakeup pattern is
    "wake-all, one-wins" but practical behaviour is similar
    because ``accept(2)`` on the losers returns ``EAGAIN``).

    ``extra_fds`` carries this worker's listeners on the *additional*
    addresses of a multi-address :meth:`HttpServer.bind` server -- one fd per
    extra address, per worker. That is the N x M shape: N addresses
    times M workers, each pairing owning its own ``SO_REUSEPORT``
    listener, rather than N addresses on one worker (multi-listener)
    or one address across M workers (multi-worker).

    Delegates to :func:`_run_unified_loop_for_fd[H, True]`.
    """
    _run_unified_loop_for_fd[H, True](
        listener_fd,
        config,
        h2_config^,
        handler,
        stopping,
        stats_addr,
        ws_hooks,
        tls_ctx_addr,
        extra_fds,
        park_ctl,
    )
