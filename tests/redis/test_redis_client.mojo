"""The async Redis client without a server.

Nothing here needs a Redis, a socket or a server: every check drives the
sans-I/O pieces (``flare.redis.resp``, ``flare.redis.session``) and the
no-I/O parts of the public surface (``RedisConfig.check``,
``RedisPool.get/set/delete``, ``RedisPool.stats``).

What is checked:

- ``decode_reply``: every legal scalar (``+``, ``-``, ``:``, ``$n``,
  ``$-1``; RESP3 ``_`` and ``!n`` only with ``resp3=True``), decoding at an
  offset, CR/LF inside a bulk payload, and one case per malformed shape
  (bad type byte, bare LF/CR, CR/LF inside a line, the
  integer grammar, ``$n`` with n < -1, a payload not followed by CRLF,
  every aggregate and RESP3-only type) as ``PROTOCOL``;
- limits: ``$n`` / ``!n`` over ``max_payload`` is ``LIMIT`` from the header
  alone, ``n == max_payload`` is accepted; a line over ``MAX_LINE`` is
  ``LIMIT`` with or without its CRLF (so a slow peer cannot grow the
  buffer);
- truncation at every byte offset of recorded valid replies: every strict
  prefix is ``NEED_MORE``, never an error and never another reply;
- ``reply_accept``: the whole legal-reply table, every command x reply-kind
  cell; ``conn_end_clean`` over all of its inputs;
- the encoders: append to the caller's buffer, and parse back (with a
  strict test-side RESP array parser) into exactly the intended
  arguments, so a key or value can never inject a second command;
- ``RedisConfig.check`` fails closed at construction on every bound,
  including TLS without verification;
- ``RedisPool.get/set/delete`` refuse bad keys, values and TTLs before any
  I/O, and building or dropping a call does no I/O;
- property tests (seeded, deterministic): a reply round trip through
  random splits in both modes, arbitrary bytes never break the decoder's
  bounds, every strict prefix of a valid reply is ``NEED_MORE``, an
  oversized header is ``LIMIT`` whatever follows, and the encoders are
  binary-safe for arbitrary keys and values.

Notes: the payload of
``RespReply`` is compared only for bulk strings (``$n`` / ``!n``); simple,
error and integer lines are checked for bounds, not for where their payload
points. The command name's case is not fixed (Redis is case-insensitive).
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.net import SocketAddr
from flare.redis import (
    RedisCall,
    RedisConfig,
    RedisErrorKind,
    RedisPool,
    RedisPoolStats,
)
from flare.redis.resp import (
    MAX_LINE,
    R_BULK,
    R_ERROR,
    R_INT,
    R_NEED_MORE,
    R_NIL,
    R_SIMPLE,
    RespReply,
    decode_reply,
    encode_auth,
    encode_del,
    encode_get,
    encode_set,
)
from flare.redis.session import (
    ACC_AUTH,
    ACC_OK,
    ACC_PROTOCOL,
    ACC_SERVER,
    CMD_AUTH,
    CMD_DEL,
    CMD_GET,
    CMD_SET,
    conn_end_clean,
    reply_accept,
)
from flare.tls import TlsConfig, TlsVerify


comptime _MIB = 1 << 20


# ── Bytes ────────────────────────────────────────────────────────────────────


def _b(s: String) -> List[UInt8]:
    return List[UInt8](s.as_bytes())


def _sub(src: List[UInt8], a: Int, b: Int) -> List[UInt8]:
    var o = List[UInt8](capacity=max(0, b - a))
    for i in range(a, b):
        o.append(src[i])
    return o^


def _cat(mut dst: List[UInt8], src: List[UInt8]):
    for i in range(len(src)):
        dst.append(src[i])


def _eq(a: List[UInt8], b: List[UInt8]) -> Bool:
    if len(a) != len(b):
        return False
    for i in range(len(a)):
        if a[i] != b[i]:
            return False
    return True


def _show(a: List[UInt8]) -> String:
    """Printable form for assertion messages."""
    var s = String()
    for i in range(min(len(a), 80)):
        var c = a[i]
        if c == 13:
            s += "\\r"
        elif c == 10:
            s += "\\n"
        elif c >= 32 and c < 127:
            s += chr(Int(c))
        else:
            s += "\\x" + String(Int(c))
    if len(a) > 80:
        s += "...(" + String(len(a)) + " bytes)"
    return s^


def _rep(c: String, n: Int) -> String:
    var s = String()
    for _ in range(n):
        s += c
    return s^


# ── The decoder, as a value ─────────────────────────────────────────────────


@fieldwise_init
struct _D(Copyable, ImplicitlyCopyable):
    var err: Int  # 0, or the RedisErrorKind raised
    var kind: Int
    var consumed: Int
    var ps: Int
    var pe: Int
    var iv: Int


def _dec(
    buf: List[UInt8], pos: Int = 0, maxp: Int = _MIB, resp3: Bool = False
) -> _D:
    try:
        var r = decode_reply(Span[UInt8, _](buf), pos, maxp, resp3)
        return _D(
            0, r.kind, r.consumed, r.payload_start, r.payload_end, r.int_value
        )
    except e:
        return _D(e.kind, -1, 0, 0, 0, 0)


def _bounds(d: _D, buf: List[UInt8], pos: Int, maxp: Int, what: String) raises:
    """A reply and its payload lie inside the buffer and the cap."""
    if d.err != 0 or d.kind == R_NEED_MORE:
        return
    assert_true(d.consumed > 0, what + ": a reply consumes bytes")
    assert_true(pos <= d.ps, what + ": pos <= payload_start")
    assert_true(d.ps <= d.pe, what + ": payload_start <= payload_end")
    assert_true(d.pe <= pos + d.consumed, what + ": payload inside the reply")
    assert_true(pos + d.consumed <= len(buf), what + ": consumed <= len")
    if d.kind == R_BULK or d.kind == R_ERROR:
        assert_true(d.pe - d.ps <= max(maxp, MAX_LINE), what + ": payload cap")
    if d.kind == R_BULK:
        assert_true(d.pe - d.ps <= maxp, what + ": bulk payload <= max")


def _ok(
    raw: String, kind: Int, resp3: Bool = False, maxp: Int = _MIB
) raises -> _D:
    var buf = _b(raw)
    var d = _dec(buf, 0, maxp, resp3)
    assert_equal(d.err, 0, "accepted: " + _show(buf))
    assert_equal(d.kind, kind, "kind of " + _show(buf))
    assert_equal(d.consumed, len(buf), "whole reply consumed: " + _show(buf))
    _bounds(d, buf, 0, maxp, _show(buf))
    return d


def _bulk_is(raw: String, want: String, resp3: Bool = False) raises:
    var buf = _b(raw)
    var d = _dec(buf, 0, _MIB, resp3)
    assert_equal(d.err, 0, _show(buf))
    assert_true(
        _eq(_sub(buf, d.ps, d.pe), _b(want)), "payload of " + _show(buf)
    )


def _err_of(buf: List[UInt8], resp3: Bool = False, maxp: Int = _MIB) -> Int:
    return _dec(buf, 0, maxp, resp3).err


def _protocol(raw: String, resp3: Bool = False) raises:
    var buf = _b(raw)
    assert_equal(
        _err_of(buf, resp3),
        RedisErrorKind.PROTOCOL,
        "PROTOCOL expected (resp3=" + String(resp3) + "): " + _show(buf),
    )


def _limit(buf: List[UInt8], maxp: Int, resp3: Bool = False) raises:
    assert_equal(
        _err_of(buf, resp3, maxp),
        RedisErrorKind.LIMIT,
        "LIMIT expected: " + _show(buf),
    )


def _need_more(buf: List[UInt8], resp3: Bool = False, maxp: Int = _MIB) raises:
    var d = _dec(buf, 0, maxp, resp3)
    assert_equal(d.err, 0, "a prefix must not fail: " + _show(buf))
    assert_equal(d.kind, R_NEED_MORE, "NEED_MORE expected: " + _show(buf))


# ═════════════════════════════════════════════════════════════════════════════
# decode_reply: legal replies
# ═════════════════════════════════════════════════════════════════════════════


def test_constants() raises:
    assert_equal(MAX_LINE, 1024)
    assert_equal(R_NEED_MORE, 0)
    var ks: List[Int] = [R_SIMPLE, R_ERROR, R_INT, R_BULK, R_NIL]
    for i in range(len(ks)):
        assert_true(ks[i] != R_NEED_MORE)
        for j in range(i + 1, len(ks)):
            assert_true(ks[i] != ks[j], "reply kinds are distinct")
    var cs: List[Int] = [CMD_AUTH, CMD_GET, CMD_SET, CMD_DEL]
    for i in range(len(cs)):
        for j in range(i + 1, len(cs)):
            assert_true(cs[i] != cs[j], "command codes are distinct")
    var acc: List[Int] = [ACC_OK, ACC_SERVER, ACC_AUTH, ACC_PROTOCOL]
    for i in range(len(acc)):
        for j in range(i + 1, len(acc)):
            assert_true(acc[i] != acc[j], "verdict codes are distinct")
    var ek: List[Int] = [
        RedisErrorKind.SERVER,
        RedisErrorKind.UNAVAILABLE,
        RedisErrorKind.AUTH,
        RedisErrorKind.PROTOCOL,
        RedisErrorKind.LIMIT,
        RedisErrorKind.INTERNAL,
    ]
    for i in range(len(ek)):
        assert_true(ek[i] != 0, "error kinds are non-zero")
        for j in range(i + 1, len(ek)):
            assert_true(ek[i] != ek[j], "error kinds are distinct")


def test_decode_legal_scalars_both_modes() raises:
    for m in range(2):
        var r3 = m == 1
        _ = _ok("+OK\r\n", R_SIMPLE, r3)
        _ = _ok("+QUEUED\r\n", R_SIMPLE, r3)
        _ = _ok("-ERR unknown command\r\n", R_ERROR, r3)
        _ = _ok("-WRONGTYPE Operation against a key\r\n", R_ERROR, r3)
        assert_equal(_ok(":0\r\n", R_INT, r3).iv, 0)
        assert_equal(_ok(":1\r\n", R_INT, r3).iv, 1)
        assert_equal(_ok(":-7\r\n", R_INT, r3).iv, -7)
        assert_equal(_ok(":1234567890\r\n", R_INT, r3).iv, 1234567890)
        assert_equal(
            _ok(":9223372036854775807\r\n", R_INT, r3).iv, 9223372036854775807
        )
        _ = _ok("$5\r\nhello\r\n", R_BULK, r3)
        _bulk_is("$5\r\nhello\r\n", "hello", r3)
        _ = _ok("$0\r\n\r\n", R_BULK, r3)
        _bulk_is("$0\r\n\r\n", "", r3)
        _ = _ok("$-1\r\n", R_NIL, r3)
        # CR, LF and RESP type bytes inside a bulk payload are just bytes
        _bulk_is("$8\r\na\r\nb*$+-\r\n", "a\r\nb*$+-", r3)
        _bulk_is("$4\r\n\r\n\r\n\r\n", "\r\n\r\n", r3)


def test_decode_binary_bulk_payload() raises:
    var buf = _b("$256\r\n")
    for i in range(256):
        buf.append(UInt8(i))
    _cat(buf, _b("\r\n"))
    var d = _dec(buf)
    assert_equal(d.err, 0)
    assert_equal(d.kind, R_BULK)
    assert_equal(d.consumed, len(buf))
    assert_equal(d.pe - d.ps, 256)
    for i in range(256):
        assert_equal(Int(buf[d.ps + i]), i, "binary payload byte")


def test_decode_at_offset_one_reply_at_a_time() raises:
    var buf = _b("+OK\r\n$3\r\nabc\r\n:1\r\n$-1\r\n-ERR x\r\n")
    var kinds: List[Int] = [R_SIMPLE, R_BULK, R_INT, R_NIL, R_ERROR]
    var pos = 0
    for i in range(len(kinds)):
        var d = _dec(buf, pos)
        assert_equal(d.err, 0)
        assert_equal(d.kind, kinds[i], "reply " + String(i))
        _bounds(d, buf, pos, _MIB, "reply " + String(i))
        if d.kind == R_BULK:
            assert_true(_eq(_sub(buf, d.ps, d.pe), _b("abc")))
        pos += d.consumed
    assert_equal(pos, len(buf))
    _need_more(_sub(buf, 0, 0))
    var d = _dec(buf, len(buf))
    assert_equal(d.err, 0)
    assert_equal(d.kind, R_NEED_MORE, "nothing left at the end")


def test_decode_resp3_scalars_only_with_resp3() raises:
    _ = _ok("_\r\n", R_NIL, True)
    _ = _ok("!3\r\nERR\r\n", R_ERROR, True)
    _bulk_is("!9\r\nERR a\r\nb!\r\n", "ERR a\r\nb!", True)
    # RESP2: the RESP3-only scalars are PROTOCOL    _protocol("_\r\n", False)
    _protocol("!3\r\nERR\r\n", False)


# ═════════════════════════════════════════════════════════════════════════════
# decode_reply: malformed input fails closed
# ═════════════════════════════════════════════════════════════════════════════


def test_decode_bad_type_bytes() raises:
    for m in range(2):
        var r3 = m == 1
        _protocol("?x\r\n", r3)
        _protocol("x\r\n", r3)
        _protocol(" +OK\r\n", r3)
        _protocol("\r\n", r3)
        _protocol("OK\r\n", r3)
        var z = List[UInt8]()
        z.append(0)
        _cat(z, _b("\r\n"))
        assert_equal(_err_of(z, r3), RedisErrorKind.PROTOCOL, "NUL type byte")
        var hi = List[UInt8]()
        hi.append(0xFF)
        _cat(hi, _b("\r\n"))
        assert_equal(_err_of(hi, r3), RedisErrorKind.PROTOCOL, "0xFF type byte")


def test_decode_aggregates_and_other_resp3_types_refused_both_modes() raises:
    for m in range(2):
        var r3 = m == 1
        _protocol("*1\r\n$1\r\nx\r\n", r3)
        _protocol("*0\r\n", r3)
        _protocol("*-1\r\n", r3)
        _protocol("%1\r\n+a\r\n+b\r\n", r3)
        _protocol("~1\r\n+a\r\n", r3)
        _protocol(">1\r\n+a\r\n", r3)
        _protocol("|1\r\n+a\r\n+b\r\n", r3)
        _protocol("#t\r\n", r3)
        _protocol(",1.5\r\n", r3)
        _protocol("(12345678901234567890\r\n", r3)
        _protocol("=8\r\ntxt:abcd\r\n", r3)


def test_decode_line_endings_strict() raises:
    for m in range(2):
        var r3 = m == 1
        _protocol("+OK\n", r3)
        _protocol("+OK\nx\r\n", r3)
        _protocol("+O\rK\r\n", r3)
        _protocol("+O\nK\r\n", r3)
        _protocol("-ERR a\rb\r\n", r3)
        _protocol("-ERR a\nb\r\n", r3)
        _protocol(":1\n", r3)
        _protocol(":1\rx", r3)
        _protocol("$1\nx\r\n", r3)
        _protocol("$1\rx\r\n", r3)
        _protocol("$-1\n", r3)
        _protocol("+OK\r\r\n", r3)


def test_decode_integer_grammar() raises:
    for m in range(2):
        var r3 = m == 1
        _protocol(":\r\n", r3)
        _protocol(":-\r\n", r3)
        _protocol(":+1\r\n", r3)
        _protocol(":01\r\n", r3)
        _protocol(":00\r\n", r3)
        _protocol(":-01\r\n", r3)
        _protocol(":1a\r\n", r3)
        _protocol(": 1\r\n", r3)
        _protocol(":1 \r\n", r3)
        _protocol(":--1\r\n", r3)
        _protocol(":0x10\r\n", r3)
        _protocol(":9223372036854775808\r\n", r3)  # overflow
        _protocol(":99999999999999999999\r\n", r3)  # 20 digits
        _protocol(":12345678901234567890\r\n", r3)


def test_decode_bulk_header_grammar() raises:
    for m in range(2):
        var r3 = m == 1
        _protocol("$\r\n", r3)
        _protocol("$-2\r\n", r3)
        _protocol("$-100\r\n", r3)
        _protocol("$01\r\nx\r\n", r3)
        _protocol("$+1\r\nx\r\n", r3)
        _protocol("$1a\r\nx\r\n", r3)
        _protocol("$ 1\r\nx\r\n", r3)
        _protocol("$-\r\n", r3)
        _protocol("$-01\r\n", r3)
        # the payload must be followed by CRLF exactly
        _protocol("$1\r\nxyz\r\n", r3)
        _protocol("$1\r\nx\n\r\n", r3)
        _protocol("$1\r\nx\rx", r3)
        _protocol("$3\r\nabcd\r\n", r3)
        _protocol("$0\r\nx\r\n", r3)
    _protocol("!-1\r\n", True)
    _protocol("!01\r\nx\r\n", True)
    _protocol("!3\r\nERRx\r\n", True)


# ═════════════════════════════════════════════════════════════════════════════
# decode_reply: limits
# ═════════════════════════════════════════════════════════════════════════════


def test_bulk_limit_decided_from_header() raises:
    comptime M = 1024
    # n == max is accepted, n == max + 1 is LIMIT
    var ok = _b("$" + String(M) + "\r\n" + _rep("a", M) + "\r\n")
    var d = _dec(ok, 0, M)
    assert_equal(d.err, 0)
    assert_equal(d.kind, R_BULK)
    assert_equal(d.pe - d.ps, M)
    _limit(_b("$" + String(M + 1) + "\r\n"), M)
    # decided from the header alone: no payload byte is needed ...
    _limit(_b("$999999999\r\n"), M)
    _limit(_b("$536870913\r\n"), 512 * _MIB)
    # ... whatever follows it
    _limit(_b("$2000\r\nxyz"), M)
    _limit(_b("$2000\r\n\r\n"), M)
    # before the header line is complete it is NEED_MORE, not a guess
    _need_more(_b("$2000"), False, M)
    _need_more(_b("$2000\r"), False, M)
    # a short payload still arriving is NEED_MORE
    _need_more(_b("$5\r\nab"), False, M)
    # RESP3 blob error: the same bound
    _limit(_b("!2000\r\n"), M, True)
    var e_ok = _b("!" + String(M) + "\r\n" + _rep("e", M) + "\r\n")
    assert_equal(_dec(e_ok, 0, M, True).kind, R_ERROR)
    # max_payload = 0: only the empty bulk string fits
    assert_equal(_dec(_b("$0\r\n\r\n"), 0, 0).kind, R_BULK)
    _limit(_b("$1\r\n"), 0)
    assert_equal(_dec(_b("$-1\r\n"), 0, 0).kind, R_NIL, "nil is never LIMIT")


def test_line_limit_fires_while_bytes_arrive() raises:
    for m in range(2):
        var r3 = m == 1
        # well under MAX_LINE: accepted
        _ = _ok("+" + _rep("a", 1000) + "\r\n", R_SIMPLE, r3)
        _ = _ok("-ERR " + _rep("b", 990) + "\r\n", R_ERROR, r3)
        # over MAX_LINE without a CRLF: LIMIT, before the CRLF ever arrives
        _limit(_b("+" + _rep("a", 1100)), _MIB, r3)
        _limit(_b("-" + _rep("a", 1100)), _MIB, r3)
        _limit(_b("+" + _rep("a", 4096)), _MIB, r3)
        # over MAX_LINE with its CRLF: still LIMIT
        _limit(_b("+" + _rep("a", 1100) + "\r\n"), _MIB, r3)
        _limit(_b("-ERR " + _rep("b", 2000) + "\r\n"), _MIB, r3)
        # a long line that is still short of the limit asks for more
        _need_more(_b("+" + _rep("a", 900)), r3)


# ═════════════════════════════════════════════════════════════════════════════
# Truncation at every byte offset
# ═════════════════════════════════════════════════════════════════════════════


def _recorded(resp3: Bool) -> List[String]:
    var v: List[String] = [
        "+OK\r\n",
        "-ERR wrong number of arguments for 'get' command\r\n",
        "-NOAUTH Authentication required.\r\n",
        ":0\r\n",
        ":1\r\n",
        ":-42\r\n",
        "$-1\r\n",
        "$0\r\n\r\n",
        "$5\r\nhello\r\n",
        "$13\r\nv\r\nwith\r\ncrlf\r\n",
    ]
    if resp3:
        v.append("_\r\n")
        v.append("!21\r\nSYNTAX invalid syntax\r\n")
    return v^


def test_truncation_every_offset() raises:
    for m in range(2):
        var r3 = m == 1
        for raw in _recorded(r3):
            var full = _b(raw)
            var whole = _dec(full, 0, _MIB, r3)
            assert_equal(whole.err, 0, _show(full))
            assert_true(whole.kind != R_NEED_MORE)
            assert_equal(whole.consumed, len(full))
            for cut in range(len(full)):
                _need_more(_sub(full, 0, cut), r3)
            # the same reply behind another one, cut at every offset
            var two = _b("+OK\r\n")
            _cat(two, full)
            for cut in range(5, len(two)):
                var d = _dec(_sub(two, 0, cut), 5, _MIB, r3)
                assert_equal(d.err, 0, "offset prefix " + String(cut))
                assert_equal(
                    d.kind, R_NEED_MORE, "offset prefix " + String(cut)
                )


# ═════════════════════════════════════════════════════════════════════════════
# reply_accept: the legal-reply table, every cell
# ═════════════════════════════════════════════════════════════════════════════


def _acc(cmd: Int, kind: Int, is_ok: Bool, iv: Int, auth: Bool) -> Int:
    return reply_accept(cmd, kind, is_ok, iv, auth)


def test_reply_accept_auth_setup() raises:
    assert_equal(_acc(CMD_AUTH, R_SIMPLE, True, 0, False), ACC_OK, "AUTH +OK")
    assert_equal(
        _acc(CMD_AUTH, R_SIMPLE, False, 0, False), ACC_PROTOCOL, "AUTH +other"
    )
    # an AUTH error is AUTH, never SERVER (auth_gate)
    assert_equal(_acc(CMD_AUTH, R_ERROR, False, 0, False), ACC_AUTH)
    assert_equal(_acc(CMD_AUTH, R_ERROR, False, 0, True), ACC_AUTH)
    for iv in range(-1, 3):
        assert_equal(_acc(CMD_AUTH, R_INT, False, iv, False), ACC_PROTOCOL)
    assert_equal(_acc(CMD_AUTH, R_BULK, False, 0, False), ACC_PROTOCOL)
    assert_equal(_acc(CMD_AUTH, R_NIL, False, 0, False), ACC_PROTOCOL)


def test_reply_accept_get() raises:
    assert_equal(_acc(CMD_GET, R_BULK, False, 0, False), ACC_OK, "GET hit")
    assert_equal(_acc(CMD_GET, R_NIL, False, 0, False), ACC_OK, "GET nil")
    assert_equal(_acc(CMD_GET, R_ERROR, False, 0, False), ACC_SERVER)
    assert_equal(_acc(CMD_GET, R_ERROR, False, 0, True), ACC_AUTH)
    assert_equal(_acc(CMD_GET, R_SIMPLE, True, 0, False), ACC_PROTOCOL)
    assert_equal(_acc(CMD_GET, R_SIMPLE, False, 0, False), ACC_PROTOCOL)
    for iv in range(-1, 3):
        assert_equal(_acc(CMD_GET, R_INT, False, iv, False), ACC_PROTOCOL)


def test_reply_accept_set() raises:
    assert_equal(_acc(CMD_SET, R_SIMPLE, True, 0, False), ACC_OK, "SET +OK")
    assert_equal(
        _acc(CMD_SET, R_SIMPLE, False, 0, False), ACC_PROTOCOL, "+not OK"
    )
    assert_equal(_acc(CMD_SET, R_ERROR, False, 0, False), ACC_SERVER)
    assert_equal(_acc(CMD_SET, R_ERROR, False, 0, True), ACC_AUTH)
    assert_equal(_acc(CMD_SET, R_NIL, False, 0, False), ACC_PROTOCOL, "SET $-1")
    assert_equal(_acc(CMD_SET, R_BULK, False, 0, False), ACC_PROTOCOL)
    for iv in range(-1, 3):
        assert_equal(_acc(CMD_SET, R_INT, False, iv, False), ACC_PROTOCOL)


def test_reply_accept_del() raises:
    assert_equal(_acc(CMD_DEL, R_INT, False, 0, False), ACC_OK, "DEL :0")
    assert_equal(_acc(CMD_DEL, R_INT, False, 1, False), ACC_OK, "DEL :1")
    var bad: List[Int] = [
        -1,
        2,
        3,
        100,
        -9223372036854775807,
        9223372036854775807,
    ]
    for i in range(len(bad)):
        assert_equal(
            _acc(CMD_DEL, R_INT, False, bad[i], False),
            ACC_PROTOCOL,
            "DEL :" + String(bad[i]),
        )
    assert_equal(_acc(CMD_DEL, R_ERROR, False, 0, False), ACC_SERVER)
    assert_equal(_acc(CMD_DEL, R_ERROR, False, 0, True), ACC_AUTH)
    assert_equal(_acc(CMD_DEL, R_SIMPLE, True, 0, False), ACC_PROTOCOL)
    assert_equal(_acc(CMD_DEL, R_SIMPLE, False, 0, False), ACC_PROTOCOL)
    assert_equal(_acc(CMD_DEL, R_BULK, False, 0, False), ACC_PROTOCOL)
    assert_equal(_acc(CMD_DEL, R_NIL, False, 0, False), ACC_PROTOCOL)


def test_reply_accept_everything_else_is_protocol() raises:
    """Unknown commands and NEED_MORE never yield OK, SERVER or AUTH."""
    var kinds: List[Int] = [
        R_NEED_MORE,
        R_SIMPLE,
        R_ERROR,
        R_INT,
        R_BULK,
        R_NIL,
    ]
    var cmds: List[Int] = [0, 5, 99, -1]
    for ci in range(len(cmds)):
        for ki in range(len(kinds)):
            for f in range(4):
                assert_equal(
                    _acc(cmds[ci], kinds[ki], (f & 1) == 1, 0, (f & 2) == 2),
                    ACC_PROTOCOL,
                    "cmd " + String(cmds[ci]) + " kind " + String(kinds[ki]),
                )
    var real: List[Int] = [CMD_AUTH, CMD_GET, CMD_SET, CMD_DEL]
    for ci in range(len(real)):
        assert_equal(_acc(real[ci], R_NEED_MORE, False, 0, False), ACC_PROTOCOL)


def test_reply_accept_ok_only_where_the_table_says() raises:
    """Over a grid of inputs, ACC_OK appears exactly in the table's cells."""
    var kinds: List[Int] = [
        R_NEED_MORE,
        R_SIMPLE,
        R_ERROR,
        R_INT,
        R_BULK,
        R_NIL,
    ]
    var cmds: List[Int] = [CMD_AUTH, CMD_GET, CMD_SET, CMD_DEL]
    var ivs: List[Int] = [-2, -1, 0, 1, 2, 7]
    for ci in range(len(cmds)):
        for ki in range(len(kinds)):
            for ii in range(len(ivs)):
                for f in range(4):
                    var c = cmds[ci]
                    var k = kinds[ki]
                    var iv = ivs[ii]
                    var is_ok = (f & 1) == 1 and k == R_SIMPLE
                    var auth = (f & 2) == 2 and k == R_ERROR
                    var got = _acc(c, k, is_ok, iv, auth)
                    var want_ok = (
                        (c == CMD_AUTH and k == R_SIMPLE and is_ok)
                        or (c == CMD_GET and (k == R_BULK or k == R_NIL))
                        or (c == CMD_SET and k == R_SIMPLE and is_ok)
                        or (
                            c == CMD_DEL and k == R_INT and (iv == 0 or iv == 1)
                        )
                    )
                    var want = ACC_PROTOCOL
                    if want_ok:
                        want = ACC_OK
                    elif k == R_ERROR:
                        want = ACC_AUTH if (
                            c == CMD_AUTH or auth
                        ) else ACC_SERVER
                    assert_equal(
                        got,
                        want,
                        "cmd "
                        + String(c)
                        + " kind "
                        + String(k)
                        + " iv "
                        + String(iv)
                        + " f "
                        + String(f),
                    )


def test_conn_end_clean_all_inputs() raises:
    var accs: List[Int] = [ACC_OK, ACC_SERVER, ACC_AUTH, ACC_PROTOCOL]
    var rems: List[Int] = [0, 1, 5, 4096]
    for ai in range(len(accs)):
        for ri in range(len(rems)):
            for w in range(2):
                var a = accs[ai]
                var r = rems[ri]
                var written = w == 1
                var want = (
                    written and (a == ACC_OK or a == ACC_SERVER) and r == 0
                )
                assert_equal(
                    conn_end_clean(a, r, written),
                    want,
                    "acc "
                    + String(a)
                    + " remainder "
                    + String(r)
                    + " written "
                    + String(written),
                )


# ═════════════════════════════════════════════════════════════════════════════
# Encoders
# ═════════════════════════════════════════════════════════════════════════════


def _line_at(b: List[UInt8], mut i: Int) raises -> String:
    var s = String()
    while i + 1 < len(b) and not (b[i] == 13 and b[i + 1] == 10):
        if b[i] == 13 or b[i] == 10:
            raise Error("bare CR/LF in a header line")
        s += chr(Int(b[i]))
        i += 1
    if i + 1 >= len(b):
        raise Error("unterminated header line")
    i += 2
    return s^


def _parse_cmd(b: List[UInt8], start: Int = 0) raises -> List[List[UInt8]]:
    """A strict RESP array of bulk strings that must use every byte."""
    var i = start
    if i >= len(b) or b[i] != UInt8(ord("*")):
        raise Error("command must be a RESP array")
    i += 1
    var n = atol(_line_at(b, i))
    var args = List[List[UInt8]]()
    for _ in range(n):
        if i >= len(b) or b[i] != UInt8(ord("$")):
            raise Error("argument must be a bulk string")
        i += 1
        var l = atol(_line_at(b, i))
        if l < 0 or i + l + 2 > len(b):
            raise Error("bad bulk length")
        args.append(_sub(b, i, i + l))
        i += l
        if b[i] != 13 or b[i + 1] != 10:
            raise Error("bulk not followed by CRLF")
        i += 2
    if i != len(b):
        raise Error("bytes after the command (a second command?)")
    return args^


def _upper(a: List[UInt8]) -> String:
    var s = String()
    for i in range(len(a)):
        var c = a[i]
        if c >= UInt8(ord("a")) and c <= UInt8(ord("z")):
            c -= 32
        s += chr(Int(c))
    return s^


def _is(a: List[UInt8], s: String) -> Bool:
    return _eq(a, _b(s))


def test_encoders_parse_back_exactly() raises:
    var out = List[UInt8]()
    encode_get("user:1".as_bytes(), out)
    var a = _parse_cmd(out)
    assert_equal(len(a), 2)
    assert_equal(_upper(a[0]), "GET")
    assert_true(_is(a[1], "user:1"))

    out.clear()
    encode_set("k".as_bytes(), "v".as_bytes(), 500, 0, out)
    a = _parse_cmd(out)
    assert_equal(len(a), 5, "SET key value PX n")
    assert_equal(_upper(a[0]), "SET")
    assert_true(_is(a[1], "k"))
    assert_true(_is(a[2], "v"))
    assert_equal(_upper(a[3]), "PX")
    assert_true(_is(a[4], "500"))

    out.clear()
    encode_set("k".as_bytes(), "".as_bytes(), 0, 315360000, out)
    a = _parse_cmd(out)
    assert_equal(len(a), 5)
    assert_true(_is(a[2], ""), "empty value is an empty bulk string")
    assert_equal(_upper(a[3]), "EX")
    assert_true(_is(a[4], "315360000"))

    out.clear()
    encode_set("k".as_bytes(), "v".as_bytes(), 315360000000, 0, out)
    a = _parse_cmd(out)
    assert_true(_is(a[4], "315360000000"))

    out.clear()
    encode_del("gone".as_bytes(), out)
    a = _parse_cmd(out)
    assert_equal(len(a), 2, "DEL of exactly one key")
    assert_equal(_upper(a[0]), "DEL")
    assert_true(_is(a[1], "gone"))

    out.clear()
    encode_auth("".as_bytes(), "s3cret".as_bytes(), out)
    a = _parse_cmd(out)
    assert_equal(len(a), 2, "AUTH <password> for the default user")
    assert_equal(_upper(a[0]), "AUTH")
    assert_true(_is(a[1], "s3cret"))

    out.clear()
    encode_auth("app".as_bytes(), "s3cret".as_bytes(), out)
    a = _parse_cmd(out)
    assert_equal(len(a), 3, "AUTH <user> <password>")
    assert_true(_is(a[1], "app"))
    assert_true(_is(a[2], "s3cret"))


def test_encoders_append_to_the_callers_buffer() raises:
    var out = _b("PREFIX")
    encode_get("a".as_bytes(), out)
    assert_true(_eq(_sub(out, 0, 6), _b("PREFIX")), "encoders append")
    var first = len(out)
    encode_del("b".as_bytes(), out)
    var a = _parse_cmd(_sub(out, first, len(out)))
    assert_equal(_upper(a[0]), "DEL")
    var g = _parse_cmd(_sub(out, 6, first))
    assert_equal(_upper(g[0]), "GET")


def test_encoders_injection_safe() raises:
    var evil = "k\r\n*1\r\n$8\r\nFLUSHALL\r\n"
    var evil_v = evil
    var out = List[UInt8]()
    encode_set(evil.as_bytes(), evil_v.as_bytes(), 1000, 0, out)
    var a = _parse_cmd(out)  # raises on any second command
    assert_equal(len(a), 5)
    assert_true(_is(a[1], evil))
    assert_true(_is(a[2], evil))
    out.clear()
    encode_get(evil.as_bytes(), out)
    a = _parse_cmd(out)
    assert_equal(len(a), 2)
    assert_true(_is(a[1], evil))


# ═════════════════════════════════════════════════════════════════════════════
# RedisConfig.check: fail closed at construction
# ═════════════════════════════════════════════════════════════════════════════


def _cfg(
    user: String = "",
    password: String = "",
    tls: Optional[TlsConfig] = None,
    max_connections: Int = 4,
    max_reply_bytes: Int = _MIB,
    max_wait_ms: Int = 10_000,
    max_waiters: Int = 1024,
) raises -> RedisConfig:
    return RedisConfig(
        addr=SocketAddr.parse("127.0.0.1:6379"),
        user=user,
        password=password,
        tls=tls.copy(),
        max_connections=max_connections,
        max_reply_bytes=max_reply_bytes,
        max_wait_ms=max_wait_ms,
        max_waiters=max_waiters,
    )


def _refused(var c: RedisConfig) -> Bool:
    var a = False
    try:
        c.check()
    except:
        a = True
    var b = False
    try:
        _ = RedisPool(c^)
    except:
        b = True
    return a and b


def _accepted(var c: RedisConfig) -> Bool:
    try:
        c.check()
        _ = RedisPool(c^)
    except:
        return False
    return True


def _good_tls() -> TlsConfig:
    return TlsConfig(
        verify=TlsVerify.REQUIRED,
        ca_bundle="tests/certs/ca.crt",
        server_name="cache.internal",
    )


def test_config_defaults() raises:
    var c = RedisConfig(addr=SocketAddr.parse("127.0.0.1:6379"))
    assert_equal(c.user, "")
    assert_equal(c.password, "")
    assert_true(not c.tls, "plaintext unless asked")
    assert_equal(c.max_connections, 4)
    assert_equal(c.max_reply_bytes, 1 << 20)
    assert_equal(c.max_wait_ms, 10_000)
    assert_equal(c.max_waiters, 1024)
    c.check()


def test_config_check_fail_closed() raises:
    assert_true(_accepted(_cfg()))
    assert_true(_accepted(_cfg(password="pw")), "default-user AUTH")
    assert_true(_accepted(_cfg(user="app", password="pw")))
    # credentials
    var s1024 = _rep("a", 1024)
    var s1025 = _rep("a", 1025)
    assert_true(_accepted(_cfg(user=s1024, password=s1024)))
    assert_true(_refused(_cfg(user=s1025, password="pw")), "user > 1024")
    assert_true(_refused(_cfg(password=s1025)), "password > 1024")
    assert_true(
        _refused(_cfg(user="app", password="")), "user needs a password"
    )
    var bads: List[String] = ["a\r\nb", "a\nb", "a\rb", "a" + chr(0) + "b"]
    for b in bads:
        assert_true(_refused(_cfg(user=b, password="pw")), "CR/LF/NUL in user")
        assert_true(_refused(_cfg(password=b)), "CR/LF/NUL in password")
    # pool bounds
    assert_true(_accepted(_cfg(max_connections=1)))
    assert_true(_accepted(_cfg(max_connections=1024)))
    assert_true(_refused(_cfg(max_connections=0)))
    assert_true(_refused(_cfg(max_connections=-1)))
    assert_true(_refused(_cfg(max_connections=1025)))
    assert_true(_accepted(_cfg(max_reply_bytes=1024)))
    assert_true(_accepted(_cfg(max_reply_bytes=512 * _MIB)))
    assert_true(_refused(_cfg(max_reply_bytes=1023)))
    assert_true(_refused(_cfg(max_reply_bytes=0)))
    assert_true(_refused(_cfg(max_reply_bytes=512 * _MIB + 1)))
    assert_true(_accepted(_cfg(max_wait_ms=0)))
    assert_true(_accepted(_cfg(max_wait_ms=600_000)))
    assert_true(_refused(_cfg(max_wait_ms=-1)))
    assert_true(_refused(_cfg(max_wait_ms=600_001)))
    assert_true(_accepted(_cfg(max_waiters=0)))
    assert_true(_accepted(_cfg(max_waiters=1_000_000)))
    assert_true(_refused(_cfg(max_waiters=-1)))
    assert_true(_refused(_cfg(max_waiters=1_000_001)))


def test_config_tls_requires_verification() raises:
    assert_true(_accepted(_cfg(tls=_good_tls())), "verified TLS")
    assert_true(
        _refused(_cfg(tls=TlsConfig.insecure())), "verify=NONE is refused"
    )
    var t = _good_tls()
    t.verify = TlsVerify.NONE
    assert_true(_refused(_cfg(tls=t^)), "verify=NONE is refused")
    t = _good_tls()
    t.server_name = ""
    assert_true(_refused(_cfg(tls=t^)), "TLS needs a server_name")
    t = _good_tls()
    t.cert_file = "tests/certs/server.crt"
    t.key_file = "tests/certs/server.key"
    assert_true(_refused(_cfg(tls=t^)), "no client certificate")
    t = _good_tls()
    t.alpn.append("redis")
    assert_true(_refused(_cfg(tls=t^)), "no ALPN")


# ═════════════════════════════════════════════════════════════════════════════
# RedisPool.get / set / delete: refused before any I/O
# ═════════════════════════════════════════════════════════════════════════════


def _pool(max_reply_bytes: Int = 1024) raises -> RedisPool:
    # port 9 (discard): nothing here may connect anyway
    return RedisPool(
        RedisConfig(
            addr=SocketAddr.parse("127.0.0.1:9"),
            password="pw",
            max_reply_bytes=max_reply_bytes,
        )
    )


def _get_raises(p: RedisPool, key: String) -> Bool:
    try:
        _ = p.get(key)
    except:
        return True
    return False


def _del_raises(p: RedisPool, key: String) -> Bool:
    try:
        _ = p.delete(key)
    except:
        return True
    return False


def _set_raises(
    p: RedisPool, key: String, value: String, px: Int = 0, ex: Int = 0
) -> Bool:
    try:
        _ = p.set(key, value, px_ms=px, ex_s=ex)
    except:
        return True
    return False


def _zero(st: RedisPoolStats, what: String) raises:
    assert_equal(st.open, 0, what)
    assert_equal(st.idle, 0, what)
    assert_equal(st.leased, 0, what)
    assert_equal(st.waiting, 0, what)
    assert_equal(st.peak_open, 0, what)
    assert_equal(st.opened, 0, what)
    assert_equal(st.closed, 0, what)
    assert_equal(st.calls_ok, 0, what)
    assert_equal(st.calls_failed, 0, what)
    assert_equal(st.broken, 0, what)


def test_pool_key_rules() raises:
    var p = _pool()
    assert_true(_get_raises(p, ""), "empty key")
    assert_true(_del_raises(p, ""), "empty key")
    assert_true(_set_raises(p, "", "v", px=10), "empty key")
    var k1024 = _rep("k", 1024)
    var k1025 = _rep("k", 1025)
    assert_false(_get_raises(p, k1024), "1024-byte key")
    assert_false(_del_raises(p, k1024))
    assert_false(_set_raises(p, k1024, "v", px=10))
    assert_true(_get_raises(p, k1025), "key > 1024")
    assert_true(_del_raises(p, k1025))
    assert_true(_set_raises(p, k1025, "v", px=10))
    # binary keys are fine: they are bulk strings
    assert_false(_get_raises(p, "a\r\nb c*$"), "binary-safe key")


def test_pool_set_ttl_rules() raises:
    var p = _pool()
    assert_true(_set_raises(p, "k", "v"), "SET always carries a TTL")
    assert_true(_set_raises(p, "k", "v", px=10, ex=10), "both TTLs")
    assert_true(_set_raises(p, "k", "v", px=-1))
    assert_true(_set_raises(p, "k", "v", ex=-1))
    assert_false(_set_raises(p, "k", "v", px=1))
    assert_false(_set_raises(p, "k", "v", ex=1))
    assert_false(_set_raises(p, "k", "v", px=315_360_000_000))
    assert_false(_set_raises(p, "k", "v", ex=315_360_000))
    assert_true(_set_raises(p, "k", "v", px=315_360_000_001), "px > 10 years")
    assert_true(_set_raises(p, "k", "v", ex=315_360_001), "ex > 10 years")


def test_pool_value_bounded_by_max_reply_bytes() raises:
    var p = _pool(1024)
    assert_false(_set_raises(p, "k", _rep("v", 1024), px=10))
    assert_true(_set_raises(p, "k", _rep("v", 1025), px=10), "value > max")
    assert_false(_set_raises(p, "k", "", px=10), "empty value")
    # the Span overload, with binary bytes
    var raw = List[UInt8]()
    for i in range(256):
        raw.append(UInt8(i))
    _ = p.set("bin", Span[UInt8, _](raw), px_ms=10)
    var raw_v = raw.copy()
    _ = p.set(Span[UInt8, _](raw), Span[UInt8, _](raw_v), px_ms=10)
    _ = p.get(Span[UInt8, _](raw))
    _ = p.delete(Span[UInt8, _](raw))
    var big = List[UInt8](length=1025, fill=0)
    var raised = False
    try:
        _ = p.set("bin", Span[UInt8, _](big), px_ms=10)
    except:
        raised = True
    assert_true(raised, "Span value > max_reply_bytes")


def test_pool_calls_do_no_io_and_share_the_pool() raises:
    var p = _pool()
    _zero(p.stats(), "fresh pool")
    var q = p.copy()
    var held = p.get("held")
    for i in range(10):
        var g: RedisCall = p.get("k" + String(i))
        var s = q.set("k" + String(i), "v", px_ms=100)
        var d = q.delete("k" + String(i))
        _zero(p.stats(), "building calls connects nothing")
        _ = g^
        _ = s^
        _ = d^
    _zero(p.stats(), "dropping unpolled calls")
    _ = held^
    _zero(q.stats(), "a copy reaches the same (untouched) sub-pool")


# ═════════════════════════════════════════════════════════════════════════════
# Property tests (seeded, deterministic)
# ═════════════════════════════════════════════════════════════════════════════


struct _Rng(Movable):
    var x: UInt64

    def __init__(out self, seed: UInt64):
        self.x = seed | 1

    def next(mut self) -> UInt64:
        self.x ^= self.x << 13
        self.x ^= self.x >> 7
        self.x ^= self.x << 17
        return self.x

    def below(mut self, n: Int) -> Int:
        if n <= 1:
            return 0
        return Int(self.next() % UInt64(n))


@fieldwise_init
struct _Exp(Copyable):
    var kind: Int
    var payload: List[UInt8]  # bulk / blob error only
    var iv: Int
    var raw: List[UInt8]


def _gen(mut rng: _Rng, resp3: Bool) -> _Exp:
    var alpha = (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _:-"
    )
    var pick = rng.below(9 if resp3 else 7)
    if pick == 0 or pick == 1:
        var t = String()
        for _ in range(1 + rng.below(60)):
            t += String(alpha[byte=rng.below(alpha.byte_length())])
        var lead = "+" if pick == 0 else "-ERR "
        return _Exp(
            R_SIMPLE if pick == 0 else R_ERROR,
            List[UInt8](),
            0,
            _b(lead + t + "\r\n"),
        )
    if pick == 2:
        var v = rng.below(2_000_000_000_000) - 1_000_000_000_000
        return _Exp(R_INT, List[UInt8](), v, _b(":" + String(v) + "\r\n"))
    if pick == 3 or pick == 4:
        var p = List[UInt8]()
        var n = rng.below(3000) if pick == 3 else rng.below(4)
        for _ in range(n):
            p.append(UInt8(rng.below(256)))
        var raw = _b("$" + String(n) + "\r\n")
        _cat(raw, p)
        _cat(raw, _b("\r\n"))
        return _Exp(R_BULK, p^, 0, raw^)
    if pick == 5 or pick == 6:
        return _Exp(R_NIL, List[UInt8](), 0, _b("$-1\r\n"))
    if pick == 7:
        return _Exp(R_NIL, List[UInt8](), 0, _b("_\r\n"))
    var p = List[UInt8]()
    var n = rng.below(200)
    for _ in range(n):
        p.append(UInt8(rng.below(256)))
    var raw = _b("!" + String(n) + "\r\n")
    _cat(raw, p)
    _cat(raw, _b("\r\n"))
    return _Exp(R_ERROR, p^, 0, raw^)


def test_prop_roundtrip_random_splits() raises:
    """Replies arrive in random chunks, like the driver reads them: the
    decoder yields exactly the encoded replies, in order, with their
    payloads, and NEED_MORE in between."""
    var rng = _Rng(0x9E3779B97F4A7C15)
    for trial in range(400):
        var r3 = (trial & 1) == 1
        var exp = List[_Exp]()
        var stream = List[UInt8]()
        for _ in range(1 + rng.below(6)):
            var e = _gen(rng, r3)
            _cat(stream, e.raw)
            exp.append(e^)
        var buf = List[UInt8]()
        var pos = 0
        var idx = 0
        var i = 0
        while i < len(stream):
            var n = 1 + rng.below(min(200, len(stream) - i))
            for j in range(i, i + n):
                buf.append(stream[j])
            i += n
            while True:
                var d = _dec(buf, pos, _MIB, r3)
                assert_equal(d.err, 0, "trial " + String(trial))
                if d.kind == R_NEED_MORE:
                    break
                assert_true(idx < len(exp), "more replies than encoded")
                assert_equal(d.kind, exp[idx].kind, "trial " + String(trial))
                assert_equal(d.consumed, len(exp[idx].raw), "consumed")
                _bounds(d, buf, pos, _MIB, "trial " + String(trial))
                if d.kind == R_INT:
                    assert_equal(d.iv, exp[idx].iv)
                if exp[idx].kind == R_BULK or (
                    exp[idx].kind == R_ERROR
                    and exp[idx].raw[0] == UInt8(ord("!"))
                ):
                    assert_true(
                        _eq(_sub(buf, d.ps, d.pe), exp[idx].payload),
                        "payload, trial " + String(trial),
                    )
                pos += d.consumed
                idx += 1
        assert_equal(idx, len(exp), "every reply decoded")
        assert_equal(pos, len(stream), "every byte consumed")


def test_prop_arbitrary_bytes_stay_in_bounds() raises:
    """Arbitrary bytes, both modes, any max_payload and offset: never a
    crash, a reply only within the buffer and the payload cap, an error only
    PROTOCOL or LIMIT."""
    var rng = _Rng(0xD1B54A32D192ED03)
    var alpha = _b("+-:$*_!%~>|#,(=\r\n0123456789-xOK")
    for trial in range(20_000):
        var r3 = rng.below(2) == 1
        var maxp = rng.below(4096)
        var n = rng.below(160)
        var buf = List[UInt8](capacity=n)
        for _ in range(n):
            if rng.below(4) == 0:
                buf.append(UInt8(rng.below(256)))
            else:
                buf.append(alpha[rng.below(len(alpha))])
        var pos = rng.below(n + 1) if rng.below(3) == 0 else 0
        var d = _dec(buf, pos, maxp, r3)
        if d.err != 0:
            assert_true(
                d.err == RedisErrorKind.PROTOCOL
                or d.err == RedisErrorKind.LIMIT,
                "decoder error kind, trial " + String(trial),
            )
            continue
        _bounds(d, buf, pos, maxp, "trial " + String(trial) + " " + _show(buf))
        var ks: List[Int] = [
            R_NEED_MORE,
            R_SIMPLE,
            R_ERROR,
            R_INT,
            R_BULK,
            R_NIL,
        ]
        var known = False
        for k in ks:
            known = known or d.kind == k
        assert_true(known, "known reply kind")
        if not r3 and d.kind != R_NEED_MORE:
            var t = buf[pos]
            assert_true(
                t != UInt8(ord("_")) and t != UInt8(ord("!")),
                "RESP3 scalar accepted on RESP2",
            )


def test_prop_every_strict_prefix_needs_more() raises:
    var rng = _Rng(0xA0761D6478BD642F)
    for trial in range(600):
        var r3 = (trial & 1) == 1
        var e = _gen(rng, r3)
        var buf = List[UInt8](capacity=len(e.raw))
        for cut in range(len(e.raw)):
            var d = _dec(buf, 0, _MIB, r3)
            assert_equal(d.err, 0, "prefix error, trial " + String(trial))
            assert_equal(
                d.kind, R_NEED_MORE, "prefix reply, trial " + String(trial)
            )
            buf.append(e.raw[cut])
        var full = _dec(buf, 0, _MIB, r3)
        assert_equal(full.err, 0, "whole reply, trial " + String(trial))
        assert_equal(
            full.kind, e.kind, "whole reply kind, trial " + String(trial)
        )
        assert_equal(full.consumed, len(e.raw), "whole reply consumed")


def test_prop_oversized_header_is_limit_whatever_follows() raises:
    var rng = _Rng(0xE7037ED1A0B428DB)
    for trial in range(3000):
        var maxp = rng.below(1 << 16)
        var n = maxp + 1 + rng.below(1_000_000)
        var r3 = rng.below(2) == 1
        var lead = "!" if (r3 and rng.below(2) == 1) else "$"
        var buf = _b(lead + String(n) + "\r\n")
        for _ in range(rng.below(64)):
            buf.append(UInt8(rng.below(256)))
        assert_equal(
            _err_of(buf, r3, maxp),
            RedisErrorKind.LIMIT,
            "trial " + String(trial) + " " + _show(buf),
        )


def test_prop_encoders_binary_safe() raises:
    var rng = _Rng(0x8EBC6AF09C88C6E3)
    for trial in range(2000):
        var key = List[UInt8]()
        for _ in range(1 + rng.below(64)):
            key.append(UInt8(rng.below(256)))
        var val = List[UInt8]()
        for _ in range(rng.below(300)):
            val.append(UInt8(rng.below(256)))
        var px = 1 + rng.below(1_000_000)
        var out = List[UInt8]()
        if rng.below(2) == 0:
            encode_set(Span[UInt8, _](key), Span[UInt8, _](val), px, 0, out)
        else:
            encode_set(Span[UInt8, _](key), Span[UInt8, _](val), 0, px, out)
        var a = _parse_cmd(out)
        assert_equal(len(a), 5, "trial " + String(trial))
        assert_true(_eq(a[1], key), "key, trial " + String(trial))
        assert_true(_eq(a[2], val), "value, trial " + String(trial))
        assert_true(_is(a[4], String(px)))
        out.clear()
        encode_get(Span[UInt8, _](key), out)
        a = _parse_cmd(out)
        assert_equal(len(a), 2)
        assert_true(_eq(a[1], key))
        out.clear()
        encode_del(Span[UInt8, _](key), out)
        a = _parse_cmd(out)
        assert_equal(len(a), 2)
        assert_true(_eq(a[1], key))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
