"""Reliability middleware: ``Retry`` / ``PostHocDeadline`` / ``RateLimit`` / ``CircuitBreaker`` policies."""

from std.atomic import Atomic, Ordering
from std.memory import Pointer
from std.memory.alloc import unsafe_alloc
from std.time import perf_counter_ns
from std.random import random_ui64

from ..runtime._libc_time import libc_nanosleep_ms
from .handler import Handler
from .request import Request
from .response import Response


# ── Shared atomic-cell helpers (leaked, process-lifetime) ────────────────
def _alloc_cell(n: Int) -> Int:
    var p = unsafe_alloc[Int](n)
    for i in range(n):
        (p.unsafe_offset(i)).unsafe_write(0)
    return Int(p)


@always_inline
def _cell_get(addr: Int, i: Int) -> Int64:
    var p = Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)
    var slot = (p.unsafe_offset(i)).unsafe_bitcast[Scalar[DType.int64]]()
    return Atomic[Int64].load[ordering=Ordering.ACQUIRE](slot)


@always_inline
def _cell_set(addr: Int, i: Int, v: Int64):
    var p = Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)
    var slot = (p.unsafe_offset(i)).unsafe_bitcast[Scalar[DType.int64]]()
    Atomic[Int64].store[ordering=Ordering.RELEASE](slot, v)


def _cell_lock(addr: Int, i: Int):
    var p = Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)
    var slot = (p.unsafe_offset(i)).unsafe_bitcast[Scalar[DType.int64]]()
    while True:
        var expected = Int64(0)
        if Atomic[Int64].compare_exchange(slot, expected, Int64(1)):
            return


def _cell_cas(addr: Int, i: Int, expected: Int64, desired: Int64) -> Bool:
    """Atomically set slot ``i`` to ``desired`` if it holds ``expected``; True when this call made the change.
    """
    var p = Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)
    var slot = (p.unsafe_offset(i)).unsafe_bitcast[Scalar[DType.int64]]()
    var e = expected
    return Atomic[Int64].compare_exchange(slot, e, desired)


def _cell_unlock(addr: Int, i: Int):
    _cell_set(addr, i, Int64(0))


@fieldwise_init
struct RetryPolicy(Copyable, Defaultable):
    """Tunable retry policy."""

    var max_attempts: Int
    var retry_only_idempotent: Bool
    var initial_backoff_ms: Int
    var backoff_multiplier: Int
    var max_backoff_ms: Int

    def __init__(out self):
        self.max_attempts = 3
        self.retry_only_idempotent = True
        self.initial_backoff_ms = 0
        self.backoff_multiplier = 2
        self.max_backoff_ms = 2_000


def _is_idempotent_method(method: String) -> Bool:
    """Return True if ``method`` is in the RFC 9110 §9.2.2 idempotent set: GET, HEAD, OPTIONS, TRACE, PUT, DELETE.
    """
    return (
        method == String("GET")
        or method == String("HEAD")
        or method == String("OPTIONS")
        or method == String("TRACE")
        or method == String("PUT")
        or method == String("DELETE")
    )


def _backoff_sleep_ms(policy: RetryPolicy, attempt: Int) -> Int:
    if policy.initial_backoff_ms <= 0 or attempt <= 1:
        return 0
    var capped = policy.initial_backoff_ms
    var i = 2
    while i < attempt:
        var next = capped * policy.backoff_multiplier
        if policy.max_backoff_ms > 0 and next > policy.max_backoff_ms:
            capped = policy.max_backoff_ms
            break
        capped = next
        i += 1
    if policy.max_backoff_ms > 0 and capped > policy.max_backoff_ms:
        capped = policy.max_backoff_ms
    if capped <= 0:
        return 0
    return Int(random_ui64(0, UInt64(capped)))


struct Retry[Inner: Handler & Copyable](Copyable, Handler):
    """Retry the inner handler on transient failure."""

    var inner: Self.Inner
    var policy: RetryPolicy

    def __init__(
        out self, var inner: Self.Inner, var policy: RetryPolicy = RetryPolicy()
    ):
        self.inner = inner^
        self.policy = policy^

    def serve(self, req: Request) raises -> Response:
        var allow_retry = True
        if self.policy.retry_only_idempotent and not _is_idempotent_method(
            req.method
        ):
            allow_retry = False
        if not allow_retry or self.policy.max_attempts <= 1:
            return self.inner.serve(req).lower()
        var attempt = 0
        var last_err: String = String("")
        var last_raised = False
        while attempt < self.policy.max_attempts:
            attempt += 1
            try:
                var resp = self.inner.serve(req).lower()
                if resp.status < 500 or attempt == self.policy.max_attempts:
                    return resp^
                var nap = _backoff_sleep_ms(self.policy, attempt + 1)
                if nap > 0:
                    _ = libc_nanosleep_ms(nap)
            except e:
                last_err = String(e)
                last_raised = True
                if attempt == self.policy.max_attempts:
                    break
                var nap = _backoff_sleep_ms(self.policy, attempt + 1)
                if nap > 0:
                    _ = libc_nanosleep_ms(nap)
        if last_raised:
            raise Error(last_err)
        return self.inner.serve(req).lower()


struct PostHocDeadline[Inner: Handler & Copyable](Copyable, Handler):
    """Post-hoc wall-clock deadline check."""

    var inner: Self.Inner
    var budget_ms: Int

    def __init__(out self, var inner: Self.Inner, budget_ms: Int = 30_000):
        self.inner = inner^
        self.budget_ms = budget_ms

    def serve(self, req: Request) raises -> Response:
        if self.budget_ms <= 0:
            return Response(status=504, reason=String("Gateway Timeout"))
        var start = perf_counter_ns()
        var resp = self.inner.serve(req).lower()
        var elapsed_ms = (perf_counter_ns() - start) // 1_000_000
        if elapsed_ms > self.budget_ms:
            return Response(status=504, reason=String("Gateway Timeout"))
        return resp^


struct RateLimit[Inner: Handler & Copyable](Copyable, Handler):
    """Token-bucket rate limiter."""

    var inner: Self.Inner
    var rate_per_sec: Int
    var burst: Int
    var _cell: Int

    def __init__(
        out self, var inner: Self.Inner, rate_per_sec: Int, burst: Int = 0
    ):
        self.inner = inner^
        self.rate_per_sec = rate_per_sec
        self.burst = burst if burst > 0 else rate_per_sec
        self._cell = _alloc_cell(3)
        if self.rate_per_sec > 0:
            _cell_set(self._cell, 0, Int64(self.burst) * 1000)
            _cell_set(self._cell, 1, Int64(perf_counter_ns()))

    def serve(self, req: Request) raises -> Response:
        if self.rate_per_sec <= 0:
            return self.inner.serve(req).lower()
        _cell_lock(self._cell, 2)
        var now = Int64(perf_counter_ns())
        var last = _cell_get(self._cell, 1)
        var tokens = _cell_get(self._cell, 0)
        var elapsed = now - last
        if elapsed < 0:
            elapsed = 0
        # milli-tokens accrued: elapsed_ns * rate / 1e6 (1 token = 1000 milli).
        var rate = Int64(self.rate_per_sec)
        var max_elapsed = (Int64(self.burst) * 1000 * 1_000_000) // rate + 1
        if elapsed > max_elapsed:
            elapsed = max_elapsed
        var refill = (elapsed * rate) // 1_000_000
        if refill > 0:
            last += (refill * 1_000_000) // rate
        var cap = Int64(self.burst) * 1000
        var new_tokens = tokens + refill
        if new_tokens >= cap:
            new_tokens = cap
            last = now
        var allow = new_tokens >= 1000
        if allow:
            new_tokens -= 1000
        _cell_set(self._cell, 0, new_tokens)
        _cell_set(self._cell, 1, last)
        _cell_unlock(self._cell, 2)
        if not allow:
            return Response(status=429, reason=String("Too Many Requests"))
        return self.inner.serve(req).lower()


# CircuitBreaker states.
comptime _CB_CLOSED: Int64 = 0
comptime _CB_OPEN: Int64 = 1
comptime _CB_HALF_OPEN: Int64 = 2


struct CircuitBreaker[Inner: Handler & Copyable](Copyable, Handler):
    """Trip open after consecutive failures, fast-fail during cooldown."""

    var inner: Self.Inner
    var failure_threshold: Int
    var cooldown_ms: Int
    var _cell: Int

    def __init__(
        out self,
        var inner: Self.Inner,
        failure_threshold: Int,
        cooldown_ms: Int = 5_000,
    ):
        self.inner = inner^
        self.failure_threshold = failure_threshold
        self.cooldown_ms = cooldown_ms
        self._cell = _alloc_cell(3)

    def _record_failure(self, now: Int64):
        var fails = _cell_get(self._cell, 1) + 1
        _cell_set(self._cell, 1, fails)
        if fails >= Int64(self.failure_threshold):
            _cell_set(self._cell, 0, _CB_OPEN)
            _cell_set(self._cell, 2, now)

    def _record_success(self):
        _cell_set(self._cell, 1, 0)
        _cell_set(self._cell, 0, _CB_CLOSED)

    def serve(self, req: Request) raises -> Response:
        if self.failure_threshold <= 0:
            return self.inner.serve(req).lower()
        var now = Int64(perf_counter_ns())
        var state = _cell_get(self._cell, 0)
        if state == _CB_OPEN:
            var opened = _cell_get(self._cell, 2)
            var cooldown_ns = Int64(self.cooldown_ms) * 1_000_000
            if now - opened < cooldown_ns:
                return Response(
                    status=503, reason=String("Service Unavailable")
                )
            if not _cell_cas(self._cell, 0, _CB_OPEN, _CB_HALF_OPEN):
                return Response(
                    status=503, reason=String("Service Unavailable")
                )
        elif state == _CB_HALF_OPEN:
            return Response(status=503, reason=String("Service Unavailable"))
        try:
            var resp = self.inner.serve(req).lower()
            if resp.status >= 500:
                self._record_failure(Int64(perf_counter_ns()))
            else:
                self._record_success()
            return resp^
        except e:
            self._record_failure(Int64(perf_counter_ns()))
            raise e^
