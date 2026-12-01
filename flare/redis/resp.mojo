"""RESP reply decoder and command encoders. Sans-I/O.

``decode_reply`` decodes one scalar reply at an offset of a buffer the
caller owns: ``+`` simple string, ``-`` error, ``:`` integer, ``$n`` bulk
string and ``$-1`` nil, plus the RESP3 scalars ``_`` (null) and ``!n``
(blob error) when ``resp3`` is set. Aggregates and every other type byte
are refused. It keeps no state: the caller runs it again from the same
offset once more bytes have arrived. Only the header line is scanned,
never the payload.

The encoders append one command, as a RESP array of bulk strings, to a
caller-owned buffer. Arguments are length-prefixed, so no key or value can
start a second command.
"""

from .error import RedisError, RedisErrorKind, _limit, _protocol

comptime MAX_LINE = 1024
"""Longest accepted line (simple string, error, or a header), in content
bytes, without its type byte and CRLF."""

comptime R_NEED_MORE = 0
"""Not a whole reply yet: read more and decode again."""
comptime R_SIMPLE = 1
comptime R_ERROR = 2
comptime R_INT = 3
comptime R_BULK = 4
comptime R_NIL = 5

comptime _CR = UInt8(13)
comptime _LF = UInt8(10)
comptime _INT_MAX = 9223372036854775807


struct RespReply(Copyable, ImplicitlyCopyable):
    """One decoded reply. ``pos <= payload_start <= payload_end <= pos +
    consumed <= len(buf)``. The payload is the line's content for simple,
    error and integer replies, the bulk bytes for bulk strings and blob
    errors, and empty for nil."""

    var kind: Int
    var consumed: Int
    """Bytes of the reply, 0 for ``R_NEED_MORE``."""
    var payload_start: Int
    var payload_end: Int
    var int_value: Int
    """The value of an ``R_INT`` reply, else 0."""

    def __init__(
        out self,
        kind: Int = R_NEED_MORE,
        consumed: Int = 0,
        payload_start: Int = 0,
        payload_end: Int = 0,
        int_value: Int = 0,
    ):
        self.kind = kind
        self.consumed = consumed
        self.payload_start = payload_start
        self.payload_end = payload_end
        self.int_value = int_value


def _parse_int(
    buf: Span[UInt8, _], start: Int, end: Int
) raises RedisError -> Int:
    """An optional ``-`` then 1 to 19 digits: no leading zero, no ``-0``,
    magnitude at most 2^63 - 1."""
    var i = start
    var neg = i < end and buf[i] == UInt8(ord("-"))
    if neg:
        i += 1
    var digits = end - i
    if digits < 1 or digits > 19:
        raise _protocol("malformed integer in a reply")
    if buf[i] == UInt8(ord("0")) and (digits > 1 or neg):
        raise _protocol("malformed integer in a reply")
    var v = 0
    while i < end:
        var c = buf[i]
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            raise _protocol("malformed integer in a reply")
        var d = Int(c) - 48
        if v > (_INT_MAX - d) // 10:
            raise _protocol("integer out of range in a reply")
        v = v * 10 + d
        i += 1
    return -v if neg else v


def decode_reply(
    buf: Span[UInt8, _], pos: Int, max_payload: Int, resp3: Bool
) raises RedisError -> RespReply:
    """Decode the reply that starts at ``buf[pos]``.

    Args:
        buf: The bytes read so far.
        pos: Where the reply starts; ``pos >= len(buf)`` needs more.
        max_payload: Cap on a bulk string or blob error payload.
        resp3: Also accept ``_`` and ``!n``.

    Returns:
        The reply, or one of kind ``R_NEED_MORE`` when ``buf`` ends
        before the reply does.

    Raises:
        RedisError: ``PROTOCOL`` for anything that is not a legal scalar
            reply; ``LIMIT`` for a payload over ``max_payload`` (decided
            from the header alone) or a line over ``MAX_LINE`` (decided
            as soon as the bytes are there, with or without the CRLF).
    """
    var n = len(buf)
    if pos < 0:
        raise RedisError(RedisErrorKind.INTERNAL, "negative reply offset")
    if pos >= n:
        return RespReply()
    var t = buf[pos]
    var known = (
        t == UInt8(ord("+"))
        or t == UInt8(ord("-"))
        or t == UInt8(ord(":"))
        or t == UInt8(ord("$"))
        or (resp3 and (t == UInt8(ord("_")) or t == UInt8(ord("!"))))
    )
    if not known:
        raise _protocol("unexpected reply type")
    var start = pos + 1
    var i = start
    while i < n and buf[i] != _CR:
        if buf[i] == _LF:
            raise _protocol("bare LF in a reply line")
        if i - start >= MAX_LINE:
            raise _limit("reply line over 1024 bytes")
        i += 1
    if i >= n or i + 1 >= n:
        return RespReply()
    if buf[i + 1] != _LF:
        raise _protocol("CR without LF in a reply line")
    var after = i + 2
    if t == UInt8(ord("+")):
        return RespReply(R_SIMPLE, after - pos, start, i)
    if t == UInt8(ord("-")):
        return RespReply(R_ERROR, after - pos, start, i)
    if t == UInt8(ord("_")):
        if i != start:
            raise _protocol("malformed null reply")
        return RespReply(R_NIL, after - pos, after, after)
    var v = _parse_int(buf, start, i)
    if t == UInt8(ord(":")):
        return RespReply(R_INT, after - pos, start, i, v)
    var blob_error = t == UInt8(ord("!"))
    if v == -1 and not blob_error:
        return RespReply(R_NIL, after - pos, after, after)
    if v < 0:
        raise _protocol("negative length in a reply")
    if v > max_payload:
        raise _limit("reply over max_reply_bytes")
    # ``v <= n - after`` before it is added to an offset, so nothing here
    # overflows whatever ``max_payload`` is.
    var extra = n - after - v
    if extra >= 1 and buf[after + v] != _CR:
        raise _protocol("payload not followed by CRLF")
    if extra < 2:
        return RespReply()
    if buf[after + v + 1] != _LF:
        raise _protocol("payload not followed by CRLF")
    return RespReply(
        R_ERROR if blob_error else R_BULK,
        after + v + 2 - pos,
        after,
        after + v,
    )


# ── Encoders ────────────────────────────────────────────────────────────────


def _put(mut out: List[UInt8], s: StaticString):
    out.extend(s.as_bytes())


def _put_int(mut out: List[UInt8], v: Int):
    """Decimal digits of a non-negative ``v``."""
    var div = 1
    while v // div >= 10:
        div *= 10
    while div > 0:
        out.append(UInt8(48 + (v // div) % 10))
        div //= 10


def _put_bulk(mut out: List[UInt8], b: Span[UInt8, _]):
    out.append(UInt8(ord("$")))
    _put_int(out, len(b))
    _put(out, "\r\n")
    out.extend(b)
    _put(out, "\r\n")


def encode_get(key: Span[UInt8, _], mut out: List[UInt8]):
    """Append ``GET key``."""
    _put(out, "*2\r\n$3\r\nGET\r\n")
    _put_bulk(out, key)


def encode_del(key: Span[UInt8, _], mut out: List[UInt8]):
    """Append ``DEL key`` (exactly one key)."""
    _put(out, "*2\r\n$3\r\nDEL\r\n")
    _put_bulk(out, key)


def encode_set(
    key: Span[UInt8, _],
    value: Span[UInt8, _],
    px_ms: Int,
    ex_s: Int,
    mut out: List[UInt8],
):
    """Append ``SET key value PX px_ms`` when ``px_ms > 0``, else ``SET
    key value EX ex_s``. The caller has checked the TTL range."""
    _put(out, "*5\r\n$3\r\nSET\r\n")
    _put_bulk(out, key)
    _put_bulk(out, value)
    var px = px_ms > 0
    if px:
        _put(out, "$2\r\nPX\r\n$")
    else:
        _put(out, "$2\r\nEX\r\n$")
    var ttl = px_ms if px else max(ex_s, 0)
    var width = 1
    var x = ttl // 10
    while x > 0:
        width += 1
        x //= 10
    _put_int(out, width)
    _put(out, "\r\n")
    _put_int(out, ttl)
    _put(out, "\r\n")


def encode_auth(
    user: Span[UInt8, _], password: Span[UInt8, _], mut out: List[UInt8]
):
    """Append ``AUTH password`` for the default user (empty ``user``),
    else ``AUTH user password``."""
    if len(user) == 0:
        _put(out, "*2\r\n$4\r\nAUTH\r\n")
    else:
        _put(out, "*3\r\n$4\r\nAUTH\r\n")
        _put_bulk(out, user)
    _put_bulk(out, password)
