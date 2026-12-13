"""Property: RFC 9111 §1.2.2 delta-seconds parsing never wraps Int64.

``parse_cache_control`` must parse all-digit values for ``max-age``,
``s-maxage``, ``stale-while-revalidate`` and ``stale-if-error`` with
saturation at ``2^31 - 1`` (2_147_483_647) and reject any string with
non-digit bytes.

Run:
    pixi run -e fuzz prop-http-cache-control-delta-seconds
"""

from mozz import FuzzConfig, fuzz

from std.collections import List, Optional

from flare.http.cache.control import parse_cache_control


comptime _MAX_DELTA: Int = 2_147_483_647


def _ref_delta(s: String) -> Optional[Int]:
    var b = s.as_bytes()
    var n = len(b)
    if n == 0:
        return Optional[Int]()
    var acc = 0
    for i in range(n):
        var c = b[i]
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            return Optional[Int]()
        var d = Int(c) - ord("0")
        if acc > (_MAX_DELTA - d) // 10:
            acc = _MAX_DELTA
        else:
            acc = acc * 10 + d
    return Optional[Int](acc)


def _check(cond: Bool, msg: String) raises:
    if not cond:
        raise Error("assertion failed: " + msg)


def _digit_string(data: List[UInt8], inject_junk: Bool) -> String:
    var n = min(len(data), 48)
    var out = String(capacity_bytes=n + 1)
    for i in range(n):
        var c = Int(data[i])
        if inject_junk and i == n - 1:
            out += chr(ord("a") + (c % 26))
        else:
            out += chr(ord("0") + (c % 10))
    return out^


def _run(data: List[UInt8]) raises:
    if len(data) < 2:
        return
    var mode = Int(data[0]) % 3
    var body = List[UInt8]()
    for i in range(1, len(data)):
        body.append(data[i])
    var val: String
    if mode == 0:
        val = _digit_string(body, False)
    elif mode == 1:
        val = _digit_string(body, True)
    else:
        # Raw printable subset (no comma/quote/whitespace so the value stays intact).
        var out = String(capacity_bytes=min(len(body), 48))
        for i in range(min(len(body), 48)):
            var c = 0x30 + (Int(body[i]) % 40)
            out += chr(c)
        val = out^

    var expected = _ref_delta(val)
    var cc = parse_cache_control(
        String("max-age=")
        + val
        + String(", s-maxage=")
        + val
        + String(", stale-while-revalidate=")
        + val
        + String(", stale-if-error=")
        + val
    )

    var fields = List[Optional[Int]]()
    fields.append(cc.max_age)
    fields.append(cc.s_maxage)
    fields.append(cc.stale_while_revalidate)
    fields.append(cc.stale_if_error)

    for i in range(len(fields)):
        var got = fields[i]
        _check(
            Bool(got) == Bool(expected),
            "presence mismatch on val=" + val,
        )
        if expected:
            _check(got.value() >= 0, "negative delta-seconds on val=" + val)
            _check(
                got.value() <= _MAX_DELTA,
                "exceeded ceiling on val=" + val,
            )
            _check(
                got.value() == expected.value(),
                "value mismatch on val=" + val,
            )


def target(data: List[UInt8]) raises:
    try:
        _run(data)
    except e:
        var msg = String(e)
        if msg.startswith("assertion failed: "):
            raise Error(msg)
        raise Error("assertion failed: unexpected raise: " + msg)


def _seed(s: String) -> List[UInt8]:
    var b = s.as_bytes()
    var out = List[UInt8](capacity=len(b))
    for i in range(len(b)):
        out.append(b[i])
    return out^


def main() raises:
    var seeds = List[List[UInt8]]()
    seeds.append(_seed("\x0099999999999999999999"))
    seeds.append(_seed("\x002147483647"))
    seeds.append(_seed("\x002147483648"))
    seeds.append(_seed("\x009223372036854775808"))
    seeds.append(_seed("\x01999999999999999999999"))
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0,
        verbose=True,
        crash_dir=".mozz_crashes/prop_http_cache_control_delta_seconds",
        corpus_dir="fuzz/corpus/prop_http_cache_control_delta_seconds",
        max_input_len=64,
    )
    fuzz(target, cfg, seeds)
