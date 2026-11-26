"""The HTTP/3 serving loop, on one thread or across workers.

:func:`serve_h3` runs the QUIC reactor loop for an HTTP/3 listener. When
the listener was configured with ``num_workers > 1``
(:attr:`flare.quic.QuicServerConfig.num_workers`), it binds one more
``SO_REUSEPORT`` listener per extra worker on the same port, runs each on
its own OS thread with its own copy of the handler, and runs worker 0 on
the calling thread. The kernel spreads client flows across the sockets by
4-tuple; a packet that lands on the wrong worker after a migration is
forwarded to its owner (see :mod:`flare.quic._worker_route`).

The workers share nothing but a control cell (stop flag + drain window,
written by :class:`flare.http.HttpServer`) and the forwarded-datagram
inboxes.
"""

from std.atomic import Atomic, Ordering
from std.ffi import c_int
from std.memory import Layout, Pointer, alloc

from ..errors import log_handler_error, map_handler_error
from ..runtime import Event, INTEREST_READ, Reactor
from ..quic.server import QuicListener
from ..quic._server_support import _monotonic_ms
from ..quic._worker_route import free_inbox_table, new_inbox_table
from ..runtime._thread import ThreadHandle, _OpaquePtr
from ..ws.server_h3 import (
    WsH3Hooks,
    WsOverH3ServerStream,
    ws_h3_accept,
    ws_h3_dispatch,
)
from ._park import (
    PARK_TOKEN,
    ParkDone,
    park_admit,
    park_refusal,
    park_table,
    park_table_free,
    park_table_new,
    park_take_ready,
)
from ._server.config import ServerConfig
from .cancel import Cancel, CancelReason
from .handler import Handler
from .response import Response


# ── Control cell: [0] stop flag, [1] drain window in ms (-1: none) ──────


def new_h3_control() -> Int:
    var p = alloc(Layout[Int64](count=2)).unsafe_leak()
    p[unsafe_offset=0] = 0
    p[unsafe_offset=1] = -1
    return Int(p)


def free_h3_control(addr: Int):
    if addr != 0:
        Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=addr
        ).unsafe_free()


def _cell(addr: Int, i: Int) -> Pointer[Int64, MutUntrackedOrigin]:
    return (
        Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr)
        .unsafe_bitcast[Int64]()
        .unsafe_offset(i)
    )


def h3_control_set(addr: Int, i: Int, value: Int):
    """Release-store slot ``i`` of the control cell (no-op at 0)."""
    if addr != 0:
        Atomic[Int64].store[ordering=Ordering.RELEASE](
            _cell(addr, i), Int64(value)
        )


def h3_control_get(addr: Int, i: Int) -> Int:
    """Acquire-load slot ``i`` of the control cell."""
    return Int(Atomic[Int64].load[ordering=Ordering.ACQUIRE](_cell(addr, i)))


# ── One request ─────────────────────────────────────────────────────────


def _serve_h3_stream[
    H: Handler & Copyable
](
    mut listener: QuicListener,
    slot: Int,
    stream_id: Int,
    mut handler: H,
    parks: Int = 0,
):
    """Answer one completed HTTP/3 request stream, whatever happens.

    Both h3 dispatch loops used to call take / serve / emit bare, so a
    request the h3 layer could not build or a handler that raised
    propagated out of ``serve_http3`` and stopped the server for every
    connection. Now a request that cannot be built gets a 400, a handler
    error is mapped the way the h1 and h2 paths map it (``500``, the
    text only with ``expose_errors``), and a response that cannot be
    framed ends just that stream.

    A deferred response is parked on the worker's table at ``parks`` and
    answered later by the park phase; with no table (0) it is a 500.
    """
    var resp: Response
    var expose = False
    var request_id = String("")
    try:
        var req = listener.take_http3_request(slot, stream_id)
        expose = req.expose_errors
        request_id = req.headers.get("x-request-id")
        try:
            resp = handler.serve(req).lower()
        except e:
            log_handler_error(request_id, String(e))
            var mapped = map_handler_error(String(e), expose)
            resp = Response(status=mapped.status, reason=mapped.reason)
    except e:
        if "too large" in String(e):
            resp = Response(status=413, reason="Content Too Large")
        else:
            resp = Response(status=400, reason="Bad Request")
    if resp.is_deferred():
        var parked = park_admit(
            parks,
            slot,
            stream_id,
            listener.slot_serial(slot),
            resp,
            expose,
            request_id,
        )
        if parked >= 0:
            return
        resp = park_refusal(-parked)
    try:
        listener.emit_http3_response(slot, stream_id, resp^)
    except:
        pass


def pump_h3_requests[
    H: Handler & Copyable
](mut listener: QuicListener, mut handler: H, parks: Int = 0) raises -> Int:
    """Run ``handler`` over every completed request on every connection
    of ``listener``; returns how many were answered or parked."""
    var dispatched = 0
    for slot in listener.take_ready_slots():
        var ready = listener.take_http3_completed_streams(slot)
        for j in range(len(ready)):
            _serve_h3_stream[H](listener, slot, ready[j], handler, parks)
            dispatched += 1
    return dispatched


# ── Deferred responses ──────────────────────────────────────────────────

comptime _H3_UDP_TOKEN: UInt64 = 1
"""Reactor token of the listener's UDP socket in the loop's reactor
(only its readiness matters; park fds carry ``PARK_TOKEN``)."""


def _h3_deliver(mut listener: QuicListener, var done: ParkDone):
    """Answer a parked request that just ended, if its stream still can
    be; a request the peer cancelled is abandoned instead."""
    if not done.resp:
        listener.abandon_http3_request(done.conn, done.serial, done.sid)
        return
    if not listener.http3_request_live(done.conn, done.serial, done.sid):
        return
    try:
        listener.emit_http3_response(done.conn, done.sid, done.resp.take())
    except:
        pass


def _h3_park_phase(
    mut listener: QuicListener, parks: Int, mut reactor: Reactor
):
    """Release parked requests whose stream or connection is gone, then
    run every queued park entry once (first polls, polls after readiness
    or a wake, deadline releases)."""
    var t = park_table(parks)
    # shortcut: one pass over the park slots per loop turn while any
    # request is parked; have QuicListener report reset streams and
    # closed slots if a profile shows this scan.
    for slot in range(len(t[]._l()[].live)):
        if (
            t[]._l()[].live[slot]
            and t[].kill[slot] == 0
            and not listener.http3_request_live(
                t[]._l()[].conn[slot], t[].serial[slot], t[].sid[slot]
            )
        ):
            t[].cancel(
                slot,
                t[]._l()[].conn[slot],
                t[].sid[slot],
                CancelReason.PEER_CLOSED,
            )
    var slots = List[Int]()
    var gens = List[Int]()
    park_take_ready(parks, slots, gens)
    for i in range(len(slots)):
        var done = t[].step(slots[i], gens[i], reactor)
        if done:
            _h3_deliver(listener, done.take())


def _h3_park_drain(
    mut listener: QuicListener, parks: Int, mut reactor: Reactor
):
    """Release everything still parked with ``SHUTDOWN``; each stream
    gets a 503, best effort."""
    var left = park_table(parks)[].drain_deadline(reactor)
    for i in range(len(left)):
        var conn = left[i].conn
        var sid = left[i].sid
        if left[i].resp and listener.http3_request_live(
            conn, left[i].serial, sid
        ):
            try:
                listener.emit_http3_response(conn, sid, left[i].resp.take())
            except:
                pass


# ── The loop ────────────────────────────────────────────────────────────


def _serve_loop[
    H: Handler & Copyable
](
    mut listener: QuicListener,
    mut handler: H,
    ctl: Int,
    ws: Optional[WsH3Hooks] = None,
    config: ServerConfig = ServerConfig(),
    park_ctl: Int = 0,
) raises:
    """One worker's reactor loop, until the control cell says stop or a
    requested drain has closed every connection. ``ws`` takes the
    WebSocket extended CONNECT streams (RFC 9220) before ``handler``
    sees the rest.

    With nothing parked the loop blocks in ``QuicListener.tick`` as it
    always did. While deferred responses are parked it waits in its own
    reactor instead, on the UDP socket and the parked requests' fds, and
    then ticks the listener without blocking.
    """
    var tunnels = List[WsOverH3ServerStream]()
    var reactor = Reactor()
    reactor.register(c_int(listener.udp_fd()), _H3_UDP_TOKEN, INTEREST_READ)
    var events = List[Event]()
    var parks = park_table_new(
        config.max_parked_per_worker,
        config.max_parked_per_conn,
        config.handler_timeout_ms,
        park_ctl,
    )
    try:
        while not listener._stopping and h3_control_get(ctl, 0) == 0:
            # Graceful drain: GOAWAY to every connection, then each closes
            # once its requests are answered (RFC 9114 sec 5.2); the loop
            # ends when none is left.
            var drain_ms = h3_control_get(ctl, 1)
            if drain_ms >= 0:
                if listener._drain_deadline_ms == 0:
                    listener.begin_drain(drain_ms)
                if (
                    park_table(parks)[].active()
                    and _monotonic_ms() >= listener._drain_deadline_ms
                ):
                    # Before drain_step closes the connections, so the
                    # release reason is SHUTDOWN, not a peer close.
                    _h3_park_drain(listener, parks, reactor)
                if listener.drain_step():
                    break
            if park_table(parks)[].active():
                events.clear()
                _ = reactor.poll(
                    park_table(parks)[].poll_timeout(
                        listener.poll_timeout_ms()
                    ),
                    events,
                )
                for i in range(len(events)):
                    var evt = events[i]
                    if not evt.is_wakeup() and (evt.token & PARK_TOKEN) != 0:
                        var any = evt.is_error() or evt.is_hup()
                        park_table(parks)[].on_fd_event(
                            Int(evt.token ^ PARK_TOKEN),
                            evt.is_readable() or any,
                            evt.is_writable() or any,
                        )
                _ = listener.tick(wait=False)
            else:
                _ = listener.tick(timeout_ms=listener.poll_timeout_ms())
            if ws:
                ws_h3_accept(ws.value(), listener, tunnels)
            _ = pump_h3_requests[H](listener, handler, parks)
            if park_table(parks)[].active():
                _h3_park_phase(listener, parks, reactor)
            if ws:
                ws_h3_dispatch(ws.value(), listener, tunnels)
            # Advance in-flight streaming responses by one chunk each so
            # their DATA rides this turn's drain.
            _ = listener.pump_http3_streams(Cancel.never())
            # Flush what the handler just queued on this turn.
            _ = listener.drain_all_egress()
            _ = listener.advance_timers(_monotonic_ms())
    finally:
        _h3_park_drain(listener, parks, reactor)
        park_table_free(parks, reactor)


struct _WorkerCtx[H: Handler & Copyable](Movable):
    var listener: QuicListener
    var handler: Self.H
    var ctl: Int
    var ws: Optional[WsH3Hooks]
    """This worker's own copy of the WebSocket sidecar, if any."""
    var config: ServerConfig
    var park_ctl: Int

    def __init__(
        out self,
        var listener: QuicListener,
        var handler: Self.H,
        ctl: Int,
        ws: Optional[WsH3Hooks],
        config: ServerConfig,
        park_ctl: Int,
    ):
        self.listener = listener^
        self.handler = handler^
        self.ctl = ctl
        self.ws = ws.copy()
        self.config = config.copy()
        self.park_ctl = park_ctl


def _worker_entry[H: Handler & Copyable](arg: _OpaquePtr) -> _OpaquePtr:
    var ctx = arg.unsafe_bitcast[_WorkerCtx[H]]()
    try:
        _serve_loop[H](
            ctx[].listener,
            ctx[].handler,
            ctx[].ctl,
            ctx[].ws,
            ctx[].config,
            ctx[].park_ctl,
        )
    except:
        pass  # this worker's connections end; the others keep serving
    return arg


def serve_h3[
    H: Handler & Copyable
](
    mut first: QuicListener,
    mut handler: H,
    ctl: Int,
    ws: Optional[WsH3Hooks] = None,
    config: ServerConfig = ServerConfig(),
    park_ctl: Int = 0,
) raises:
    """Serve HTTP/3 on ``first`` and, for ``num_workers > 1``, on one
    more ``SO_REUSEPORT`` listener per extra worker, each on its own OS
    thread. Returns when every worker has stopped; the extra listeners
    are closed and freed here. Each extra worker serves its own copy of
    the WebSocket sidecar (``ws``). ``config`` supplies the deferred-
    response limits and deadline; ``park_ctl`` is the server's shared
    counter block."""
    var n = first.config.num_workers
    if n <= 1:
        _serve_loop[H](first, handler, ctl, ws, config, park_ctl)
        return
    first.config.inbox_table = new_inbox_table(n)
    var threads = alloc(Layout[ThreadHandle](count=n)).unsafe_leak()
    var ctxs = List[Int]()
    var started = 0
    var err = String("")
    try:
        for w in range(1, n):
            var cfg = first.config.copy()
            cfg.worker_id = w
            cfg.port = first.local_addr().port
            var ctx = alloc(Layout[_WorkerCtx[H]](count=1)).unsafe_leak()
            var mine = Optional[WsH3Hooks](None)
            if ws:
                mine = ws.value().clone()
            ctx.unsafe_write(
                _WorkerCtx[H](
                    QuicListener.bind(cfg),
                    handler.copy(),
                    ctl,
                    mine,
                    config,
                    park_ctl,
                )
            )
            ctxs.append(Int(ctx))
            threads.unsafe_offset(started).unsafe_write(
                ThreadHandle.spawn_os[_worker_entry[H]](
                    ctx.unsafe_bitcast[UInt8]()
                )
            )
            started += 1
        _serve_loop[H](first, handler, ctl, ws, config, park_ctl)
    except e:
        err = String(e)
    h3_control_set(ctl, 0, 1)
    for i in range(started):
        try:
            threads.unsafe_offset(i)[].join()
        except:
            pass
        threads.unsafe_offset(i).unsafe_deinit_pointee()
    threads.unsafe_bitcast[UInt8]().unsafe_free()
    for i in range(len(ctxs)):
        var ctx = Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=ctxs[i]
        ).unsafe_bitcast[_WorkerCtx[H]]()
        ctx[].listener.close()
        if ctx[].ws:
            ctx[].ws.value().destroy(ctx[].ws.value().addr)
        ctx.unsafe_deinit_pointee()
        ctx.unsafe_bitcast[UInt8]().unsafe_free()
    free_inbox_table(first.config.inbox_table, n)
    first.config.inbox_table = 0
    if err.byte_length() > 0:
        raise Error(err)
