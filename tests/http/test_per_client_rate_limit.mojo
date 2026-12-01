"""Edge cases for ``PerClientRateLimit`` and its token-bucket kernel:
constructor rejections, key limits, eviction and the kernel functions."""

from std.testing import assert_equal, assert_false, assert_true
from std.testing import TestSuite

from flare.http import (
    MAX_RATE_KEY_BYTES,
    Handler,
    PerClientRateLimit,
    Request,
    Response,
    ok,
)
from flare.http._token_bucket import (
    TABLE_EVICT_INSERT,
    TABLE_HIT,
    TABLE_INSERT,
    TABLE_REFUSE,
    bucket_is_full,
    bucket_step,
    retry_after_s,
    table_decide,
)
from flare.runtime import libc_nanosleep_ms


@fieldwise_init
struct _Inner(Copyable, Handler):
    def serve(self, req: Request) raises -> Response:
        return ok("inner")


def _header_key(req: Request) raises -> String:
    return req.headers.get("x-client")


def _raising_key(req: Request) raises -> String:
    raise Error("no key")


def _keyed(key: String) raises -> Request:
    var r = Request(method=String("GET"), url=String("/"))
    r.headers.set("x-client", key)
    return r^


def _limiter(
    rate: Int, burst: Int, max_keys: Int
) raises -> PerClientRateLimit[_Inner]:
    return PerClientRateLimit(
        _Inner(),
        rate_per_sec=rate,
        burst=burst,
        max_keys=max_keys,
        key=_header_key,
    )


def _rejects(rate: Int, burst: Int, max_keys: Int) -> Bool:
    try:
        _ = _limiter(rate, burst, max_keys)
        return False
    except:
        return True


def test_constructor_rejects_bad_config() raises:
    assert_true(_rejects(0, 1, 8), "rate 0")
    assert_true(_rejects(-5, 1, 8), "negative rate")
    assert_true(_rejects((1 << 62) + 1, 1, 8), "rate over 2^62")
    assert_true(_rejects(1, (1 << 62) // 1_000_000_000 + 1, 8), "burst")
    assert_true(_rejects(1, 1, 0), "max_keys 0")
    assert_true(_rejects(1, 1, -1), "negative max_keys")
    assert_true(_rejects(1, 1, (1 << 20) + 1), "max_keys over 2^20")
    assert_false(_rejects(1, 0, 1), "burst <= 0 defaults to the rate")


def test_overlong_key_is_400_and_never_runs_inner() raises:
    var rl = _limiter(1, 1, 4)
    var long_key = String("")
    for _ in range(MAX_RATE_KEY_BYTES + 1):
        long_key += "a"
    var r = rl.serve(_keyed(long_key))
    assert_equal(r.status, 400)
    assert_equal(len(r.body), 0)
    assert_equal(rl.key_count(), 0, "a rejected key took a bucket")
    # A key of exactly the cap is accepted.
    var max_key = String(long_key[byte=0:MAX_RATE_KEY_BYTES])
    assert_equal(rl.serve(_keyed(max_key)).status, 200)
    assert_equal(rl.serve(_keyed(max_key)).status, 429)


def test_empty_key_is_one_shared_bucket() raises:
    var rl = _limiter(1, 2, 4)
    var plain = Request(method=String("GET"), url=String("/"))
    assert_equal(rl.serve(plain).status, 200)
    assert_equal(rl.serve(_keyed("")).status, 200)
    assert_equal(rl.serve(plain).status, 429)
    assert_equal(rl.key_count(), 1)


def test_raising_key_function_never_admits() raises:
    var rl = PerClientRateLimit(_Inner(), rate_per_sec=100, key=_raising_key)
    var raised = False
    try:
        _ = rl.serve(_keyed("a"))
    except:
        raised = True
    assert_true(raised, "key error was swallowed")
    assert_equal(rl.key_count(), 0)


def test_full_table_of_drained_buckets_is_503_retry_after_1() raises:
    var rl = _limiter(1, 1, 1)
    assert_equal(rl.serve(_keyed("a")).status, 200)
    var r = rl.serve(_keyed("b"))
    assert_equal(r.status, 503)
    assert_equal(len(r.body), 0)
    assert_equal(r.headers.get("Retry-After"), "1")
    assert_equal(rl.key_count(), 1)


def test_drained_bucket_survives_key_churn() raises:
    """New keys cannot push out a drained bucket to reset it."""
    var rl = _limiter(1, 1, 2)
    assert_equal(rl.serve(_keyed("a")).status, 200)
    for i in range(20):
        _ = rl.serve(_keyed(String("n", i)))
    assert_equal(rl.serve(_keyed("a")).status, 429, "churn reset a's bucket")
    assert_true(rl.key_count() <= 2)


def test_evicted_full_bucket_behaves_like_new() raises:
    """At 50/s burst 1 a bucket refills in 20 ms; a new key then replaces
    it, and the evicted key comes back with exactly one fresh token."""
    var rl = _limiter(50, 1, 1)
    assert_equal(rl.serve(_keyed("a")).status, 200)
    _ = libc_nanosleep_ms(60)
    assert_equal(rl.serve(_keyed("b")).status, 200)
    _ = libc_nanosleep_ms(60)
    assert_equal(rl.serve(_keyed("a")).status, 200)
    assert_equal(rl.serve(_keyed("a")).status, 429)
    assert_equal(rl.key_count(), 1)


def test_kernel_full_bucket_steps_like_fresh() raises:
    var rate = 7
    var burst = 3
    var cap = burst * 1000
    # Drained at t=0, so full by burst/rate s; check a step at 1 s.
    var now = 1_000_000_000
    assert_true(bucket_is_full(rate, burst, 0, 0, now))
    var a = bucket_step(rate, burst, 0, 0, now)
    var b = bucket_step(rate, burst, cap, now, now)
    assert_equal(a[0], b[0])
    assert_equal(a[1], b[1])
    assert_equal(a[2], b[2])
    assert_false(bucket_is_full(rate, burst, 0, 0, 100_000_000))


def test_kernel_retry_after() raises:
    # 10/s: one token is 100 ms away -> 1 s.
    assert_equal(retry_after_s(10, 0, 0, 0), 1)
    # 1/s with 500 milli-tokens: 500 ms away -> 1 s.
    assert_equal(retry_after_s(1, 500, 0, 0), 1)
    # A token already available still says at least 1.
    assert_equal(retry_after_s(1, 1000, 0, 0), 1)
    # Never below 1, even if the clock carry is behind ``now``.
    assert_equal(retry_after_s(1, 999, 0, 5_000_000_000), 1)


def test_kernel_table_decide() raises:
    assert_equal(table_decide(True, 4, 4, False), TABLE_HIT)
    assert_equal(table_decide(False, 3, 4, False), TABLE_INSERT)
    assert_equal(table_decide(False, 4, 4, True), TABLE_EVICT_INSERT)
    assert_equal(table_decide(False, 4, 4, False), TABLE_REFUSE)
    assert_equal(table_decide(False, 0, 0, True), TABLE_REFUSE)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
