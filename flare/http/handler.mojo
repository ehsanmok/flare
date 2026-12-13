"""The ``Handler`` trait: flare's request-to-response contract."""

from .body import Body, InlineBody
from .cancel import Cancel
from .request import Request
from .request_view import RequestView
from .response import Response, ResponseImpl


# ── Trait ────────────────────────────────────────────────────────────────────


trait Handler(Deinitable, Movable):
    """The request-to-response contract every flare endpoint satisfies."""

    comptime BodyType: Body = InlineBody
    """The ``Body`` impl this handler authors its response with."""

    def serve(self, req: Request) raises -> ResponseImpl[Self.BodyType]:
        """Produce a ``Response`` for ``req``."""
        ...


# ── HandlerExtractor: convenience trait composition ──────────────────────────


trait HandlerExtractor(Copyable, Defaultable, Handler):
    """Convenience trait composition for typed-extractor handler structs."""

    pass


trait HandlerInfallible(Deinitable, Movable):
    """A :trait:`Handler` whose ``serve`` is provably infallible."""

    def serve(self, req: Request) -> Response:
        """Produce a ``Response`` for ``req``. Cannot fail."""
        ...


# ── FnHandler: backwards-compatibility shim ───────────────────────────────────


struct FnHandler(Copyable, Handler):
    """Adapts a plain ``def(Request) raises -> Response`` into a ``Handler``."""

    var f: def(Request) raises thin -> Response
    """The wrapped function."""

    @always_inline
    def __init__(out self, f: def(Request) raises thin -> Response):
        """Wrap ``f`` as a ``Handler``."""
        self.f = f

    @always_inline
    def serve(self, req: Request) raises -> Response:
        """Call the wrapped function with ``req``."""
        return self.f(req)


# ── FnHandlerCT: comptime-parametric, zero-size ─────────────────────────────


struct FnHandlerCT[F: def(Request) raises thin -> Response](Copyable, Handler):
    """Comptime-parametric adapter: the wrapped function is a type parameter, not a runtime field.
    """

    @always_inline
    def __init__(out self):
        """Default-construct the zero-size handler."""
        pass

    @always_inline
    def serve(self, req: Request) raises -> Response:
        """Direct call to the comptime-bound function ``F``."""
        return Self.F(req)


# ── CancelHandler trait + WithCancel adapter ────────────────


trait CancelHandler(Deinitable, Movable):
    """A request-to-response contract that takes a ``Cancel`` token."""

    def serve(self, req: Request, cancel: Cancel) raises -> Response:
        """Produce a ``Response`` for ``req``, observing ``cancel``."""
        ...


# ── ViewHandler trait + WithViewCancel adapter ────


trait ViewHandler(Deinitable, Movable):
    """Borrowed-input request-to-response contract."""

    def serve_view[
        origin: Origin
    ](self, req: RequestView[origin], cancel: Cancel) raises -> Response:
        """Produce a ``Response`` for ``req``, observing ``cancel``."""
        ...


@fieldwise_init
struct WithViewCancel[H: Handler & Copyable](Copyable, ViewHandler):
    """Adapter that lets a plain ``Handler`` plug into the view-aware reactor path.
    """

    var inner: Self.H
    """Wrapped plain handler; ``serve(req)`` is called after ``view.into_owned()``."""

    def serve_view[
        origin: Origin
    ](self, req: RequestView[origin], cancel: Cancel) raises -> Response:
        """Materialise an owned ``Request`` and forward."""
        var owned = req.into_owned()
        return self.inner.serve(owned).lower()


# ── (existing) WithCancel adapter ──────────────────────────────────────────


@fieldwise_init
struct WithCancel[H: Handler & Copyable](CancelHandler, Copyable):
    """Adapter that lets a plain ``Handler`` plug into the cancel-aware reactor path.
    """

    var inner: Self.H
    """Wrapped plain handler; ``serve(req)`` is called from the cancel-aware ``serve(req, cancel)``."""

    @always_inline
    def serve(self, req: Request, cancel: Cancel) raises -> Response:
        """Ignore ``cancel`` and forward to ``self.inner.serve(req)``."""
        return self.inner.serve(req).lower()


# ── WithRaises: HandlerInfallible -> Handler adapter ─────────────────────────


@fieldwise_init
struct WithRaises[Inner: HandlerInfallible & Copyable](Copyable, Handler):
    """Adapt a :trait:`HandlerInfallible` so it fits the regular :trait:`Handler` constraint.
    """

    var inner: Self.Inner
    """The wrapped infallible handler."""

    @always_inline
    def serve(self, req: Request) raises -> Response:
        """Forward to ``self.inner.serve(req)``."""
        return self.inner.serve(req)
