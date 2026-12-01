"""Token-bucket decision kernel of ``PerClientRateLimit`` (pure, sans-I/O;
plain ``Int`` in and out). The refill arithmetic is the same as
``RateLimit.serve``.

A bucket is ``(tokens, last)``: milli-tokens (one token = 1000) and the
instant, in ns, up to which refill has been credited. The capacity is
``burst * 1000`` milli-tokens. Every function is exact as long as
``rate`` and ``burst * 1e9`` stay at or below 2^62 and ``0 <= last <=
now``; callers read ``now`` under the lock that guards the bucket.
"""

comptime TABLE_HIT: Int = 0
"""The key already has a bucket."""
comptime TABLE_INSERT: Int = 1
"""New key, free slot: insert a fresh bucket."""
comptime TABLE_EVICT_INSERT: Int = 2
"""New key, table full, LRU bucket refilled: replace it."""
comptime TABLE_REFUSE: Int = 3
"""New key, table full, LRU bucket not refilled: refuse, store nothing."""


@always_inline
def bucket_refill(
    rate: Int, burst: Int, tokens: Int, last: Int, now: Int
) -> Tuple[Int, Int]:
    """Credit the refill accrued between ``last`` and ``now``.

    Returns:
        ``(tokens, last)`` after the refill, tokens clamped to the
        capacity. The clock advances only by the time the whole
        milli-tokens took (no remainder lost), or to ``now`` when the
        bucket is full.
    """
    var elapsed = now - last
    if elapsed < 0:
        elapsed = 0
    # An empty bucket is full after ``burst * 1e9 / rate`` ns, so any
    # longer idle time credits the same. Clamp before multiplying:
    # ``elapsed * rate`` wrapped Int64 after 9223 s idle at 1e6/s and
    # stored a negative token count that never recovered.
    var max_elapsed = (burst * 1000 * 1_000_000) // rate + 1
    if elapsed > max_elapsed:
        elapsed = max_elapsed
    # milli-tokens accrued: elapsed_ns * rate / 1e6 (1 token = 1000 milli).
    var refill = (elapsed * rate) // 1_000_000
    # Advance the clock only by the time those whole milli-tokens
    # took. Setting it to ``now`` threw away the remainder, so with
    # requests arriving faster than one milli-token accrues (under
    # load, at low rates) the bucket never refilled at all.
    var new_last = last
    if refill > 0:
        new_last += (refill * 1_000_000) // rate
    var cap = burst * 1000
    var new_tokens = tokens + refill
    if new_tokens >= cap:
        new_tokens = cap
        new_last = now
    return (new_tokens, new_last)


@always_inline
def bucket_step(
    rate: Int, burst: Int, tokens: Int, last: Int, now: Int
) -> Tuple[Int, Int, Bool]:
    """Refill, then spend one token if there is one.

    Returns:
        ``(tokens, last, allow)``.
    """
    var r = bucket_refill(rate, burst, tokens, last, now)
    var new_tokens = r[0]
    var allow = new_tokens >= 1000
    if allow:
        new_tokens -= 1000
    return (new_tokens, r[1], allow)


@always_inline
def bucket_is_full(
    rate: Int, burst: Int, tokens: Int, last: Int, now: Int
) -> Bool:
    """Whether the refill at ``now`` reaches the capacity. A full bucket
    steps exactly like a fresh one stamped ``now``, so dropping it is
    unobservable."""
    return bucket_refill(rate, burst, tokens, last, now)[0] >= burst * 1000


@always_inline
def retry_after_s(rate: Int, tokens: Int, last: Int, now: Int) -> Int:
    """Whole seconds, rounded up and at least 1, until a bucket that was
    just refilled to ``(tokens, last)`` at ``now`` holds one token."""
    var need = 1000 - tokens
    if need <= 0:
        return 1
    # Each milli-token takes 1e6 / rate ns; ``need * 1e6 <= 1e9``.
    var ready = last + (need * 1_000_000 + rate - 1) // rate
    var wait = ready - now
    var s = (wait + 999_999_999) // 1_000_000_000
    return s if s >= 1 else 1


@always_inline
def table_decide(
    found: Bool, entries: Int, max_keys: Int, head_full: Bool
) -> Int:
    """What the bounded bucket table does for one request.

    Args:
        found: The key already has a bucket.
        entries: Buckets held.
        max_keys: Table capacity.
        head_full: The least recently used bucket has refilled.

    Returns:
        One of ``TABLE_HIT``, ``TABLE_INSERT``, ``TABLE_EVICT_INSERT``,
        ``TABLE_REFUSE``. Only a refilled bucket is ever evicted, so
        table pressure never hands a client a second burst.
    """
    if found:
        return TABLE_HIT
    if entries < max_keys:
        return TABLE_INSERT
    if entries > 0 and head_full:
        return TABLE_EVICT_INSERT
    return TABLE_REFUSE
