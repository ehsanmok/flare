"""Composable deferred HTTP response adapter for ``PgCall``."""

from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.response import Response

from .error import PgError
from .pool import PgCall
from .session import PgResult


def pg_error_response(e: PgError) -> Response:
    """Convert a :class:`PgError` to an HTTP error response."""
    return Response.empty(e.http_status())


trait PgResultHandler(Movable):
    """Transforms a completed :class:`PgResult` into an HTTP :class:`Response`.
    """

    def on_result(mut self, var res: PgResult) raises -> Response:
        ...


struct PgPending[H: PgResultHandler](Pending):
    """Generic :trait:`Pending` driving a :class:`PgCall` and mapping its result
    through ``H`` (and any ``PgError`` through :func:`pg_error_response`)."""

    var _call: PgCall
    var _handler: Self.H

    def __init__(out self, var call: PgCall, var handler: Self.H):
        self._call = call^
        self._handler = handler^

    def poll(mut self, mut park: Park) raises -> Poll:
        var ready = False
        try:
            ready = self._call.step(park)
        except e:
            return Poll.ready(pg_error_response(e))
        if not ready:
            return self._call.wait()
        var res = self._call.take()
        return Poll.ready(self._handler.on_result(res^))

    def release(mut self, reason: Int):
        self._call.cancel()


def defer_pg[
    H: PgResultHandler
](var call: PgCall, var handler: H, deadline_ms: Int = 0) -> Response:
    """Defer an HTTP response on a :class:`PgCall` and transform the result with ``handler``.
    """
    return defer(PgPending[H](call^, handler^), deadline_ms=deadline_ms)
