"""Composable deferred HTTP response adapter for ``PgCall``."""

from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.response import Response

from .error import PgError
from .pool import PgCall
from .session import PgResult


def pg_error_response(e: PgError) -> Response:
    """Convert a :class:`PgError` to an HTTP error response."""
    return Response.empty(e.http_status())


trait PgResultHandler(Deinitable, Movable):
    """Transforms a completed :class:`PgResult` into an HTTP :class:`Response`.
    """

    def on_result(mut self, var res: PgResult) raises -> Response:
        ...

    def on_error(mut self, err: PgError) raises -> Response:
        return pg_error_response(err)

    def on_release(mut self, reason: Int):
        pass


struct PgPending[H: PgResultHandler](Pending):
    """Generic :trait:`Pending` driving a :class:`PgCall` and mapping its result
    through ``H`` (and any ``PgError`` through ``H.on_error``)."""

    var _call: PgCall
    var _handler: Self.H

    def __init__(out self, var call: PgCall, var handler: Self.H):
        self._call = call^
        self._handler = handler^

    def poll(mut self, mut park: Park) raises -> Poll:
        var ready: Bool
        try:
            ready = self._call.poll(park)
        except e:
            return Poll.ready(self._handler.on_error(e))
        if not ready:
            return self._call.wait()
        var res = self._call.take_result()
        return Poll.ready(self._handler.on_result(res^))

    def release(mut self, reason: Int):
        self._handler.on_release(reason)


def defer_pg[
    H: PgResultHandler
](var call: PgCall, var handler: H, deadline_ms: Int = 0) -> Response:
    """Defer an HTTP response on a :class:`PgCall` and transform the result with ``handler``.
    """
    return defer(PgPending[H](call^, handler^), deadline_ms=deadline_ms)
