"""Deferred responses through the shipped middleware.

Every wrapper that only passes the inner response on (or adds headers to
it) must hand the placeholder through untouched: still deferred, its
``Pending`` neither polled nor released. Wrappers that replace the
response drop the placeholder, which releases the ``Pending`` once with
``REJECTED``. Driven through ``TestClient``, which returns the placeholder
itself. ``docs/features.md#middleware-and-deferred-responses`` documents
exactly this table.
"""

from std.atomic import Atomic
from std.memory import Layout, Pointer, alloc
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import Request, Response, ok
from flare.http.cache.middleware import Cache
from flare.http.cache.store import InMemoryCacheStore
from flare.http.cancel import CancelReason
from flare.http.conditional import Conditional
from flare.http.cors import Cors, CorsConfig
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.http.metrics import Metrics
from flare.http.middleware import (
    AltSvc,
    CatchPanic,
    Compress,
    Logger,
    RequestId,
)
from flare.http.reliability import (
    CircuitBreaker,
    PostHocDeadline,
    RateLimit,
    Retry,
)
from flare.http.structured_logger import StructuredLogger
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.testing import TestClient

comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]

comptime C_POLLS = 0
comptime C_REL = 1
comptime C_REASON = 2


def _cells() -> Int:
    var p = alloc(Layout[Int64](length=4)).unsafe_leak()
    for i in range(4):
        p[unsafe_offset=i] = Int64(0)
    return Int(p)


def _ld(base: Int, i: Int) -> Int:
    return Int(Atomic[Int64].load(_I64P(unsafe_from_address=base + i * 8)))


struct _P(Pending):
    var ctr: Int

    def __init__(out self, ctr: Int):
        self.ctr = ctr

    def poll(mut self, mut park: Park) raises -> Poll:
        _ = Atomic[Int64].fetch_add(
            _I64P(unsafe_from_address=self.ctr + C_POLLS * 8), Int64(1)
        )
        return Poll.ready(ok("late"))

    def release(mut self, reason: Int):
        _ = Atomic[Int64].fetch_add(
            _I64P(unsafe_from_address=self.ctr + C_REL * 8), Int64(1)
        )
        Atomic[Int64].store(
            _I64P(unsafe_from_address=self.ctr + C_REASON * 8),
            Int64(reason + 1),
        )


@fieldwise_init
struct _App(Copyable, Handler):
    var ctr: Int

    def serve(self, req: Request) raises -> Response:
        return defer(_P(self.ctr))


@fieldwise_init
struct _SlowApp(Copyable, Handler):
    """Defers only after 20 ms, past a 1 ms ``PostHocDeadline`` budget."""

    var ctr: Int

    def serve(self, req: Request) raises -> Response:
        _ = libc_nanosleep_ms(20)
        return defer(_P(self.ctr))


def _passes_through[H: Handler](var handler: H, ctr: Int) raises:
    """GET through ``handler``: the placeholder comes back deferred and
    untouched; dropping it is the one release."""
    var tc = TestClient(handler^)
    var resp = tc.get("/x")
    assert_true(resp.is_deferred(), "the wrapper dropped the placeholder")
    assert_equal(resp.status, 0)
    assert_equal(len(resp.body), 0)
    assert_equal(_ld(ctr, C_REL), 0, "released while still owned")
    _ = resp^
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_REASON) - 1, CancelReason.REJECTED)
    assert_equal(_ld(ctr, C_POLLS), 0)


def test_logger_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(Logger(_App(ctr)), ctr)


def test_structured_logger_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(StructuredLogger(_App(ctr)), ctr)


def test_request_id_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(RequestId(_App(ctr)), ctr)


def test_alt_svc_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(AltSvc(_App(ctr), 443), ctr)


def test_compress_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(Compress(_App(ctr)), ctr)


def test_catch_panic_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(CatchPanic(_App(ctr)), ctr)


def test_conditional_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(Conditional(_App(ctr)), ctr)
    var ctr2 = _cells()
    _passes_through(Conditional[_App].with_auto_etag(_App(ctr2)), ctr2)


def test_cors_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(Cors(_App(ctr), CorsConfig()), ctr)


def test_metrics_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(Metrics(_App(ctr)), ctr)


def test_retry_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(Retry(_App(ctr)), ctr)


def test_rate_limit_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(RateLimit(_App(ctr), 1000), ctr)


def test_circuit_breaker_passes_the_placeholder() raises:
    var ctr = _cells()
    _passes_through(CircuitBreaker(_App(ctr), 3), ctr)


def test_cache_passes_the_placeholder_and_stores_nothing() raises:
    var ctr = _cells()
    var tc = TestClient(Cache(_App(ctr), InMemoryCacheStore()))
    var first = tc.get("/x")
    assert_true(first.is_deferred(), "Cache dropped the placeholder")
    _ = first^
    # Not served from the cache: the handler runs (and defers) again.
    var second = tc.get("/x")
    assert_true(second.is_deferred(), "a placeholder was cached")
    _ = second^
    assert_equal(_ld(ctr, C_REL), 2)
    assert_equal(_ld(ctr, C_POLLS), 0)


def test_post_hoc_deadline_replaces_the_placeholder() raises:
    """A wrapper that substitutes its own response drops the placeholder:
    its answer goes out and the ``Pending`` is released (REJECTED)."""
    var ctr = _cells()
    var tc = TestClient(PostHocDeadline(_SlowApp(ctr), 1))
    var resp = tc.get("/x")
    assert_false(resp.is_deferred())
    assert_equal(resp.status, 504)
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_REASON) - 1, CancelReason.REJECTED)
    assert_equal(_ld(ctr, C_POLLS), 0)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
