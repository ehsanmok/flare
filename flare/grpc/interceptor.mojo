"""``flare.grpc.interceptor`` -- chainable unary server interceptors."""

from std.collections import Optional
from std.collections.span import Span

from .server import GrpcCallContext, GrpcUnary, GrpcUnaryReply


trait GrpcInterceptor(Copyable):
    """A unary server interceptor: a ``before`` gate + an ``after`` post-processor around a wrapped :trait:`GrpcUnary` handler.
    """

    def before(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> Optional[GrpcUnaryReply]:
        """Run before the inner handler."""
        ...

    def after(
        mut self,
        ctx: GrpcCallContext,
        var reply: GrpcUnaryReply,
    ) raises -> GrpcUnaryReply:
        """Run after the inner handler with its reply. Return the (possibly modified) reply.
        """
        ...


struct Intercepted[
    I: GrpcInterceptor & Deinitable,
    H: Copyable & GrpcUnary & Deinitable,
](Copyable, GrpcUnary):
    """Wrap ``handler`` with ``interceptor`` to form a new :trait:`GrpcUnary`.
    """

    var interceptor: Self.I
    var handler: Self.H

    def __init__(out self, var interceptor: Self.I, var handler: Self.H):
        self.interceptor = interceptor^
        self.handler = handler^

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        var short = self.interceptor.before(ctx, request_bytes)
        if Bool(short):
            return short.value().copy()
        var reply = self.handler.serve_unary(ctx, request_bytes)
        return self.interceptor.after(ctx, reply^)
