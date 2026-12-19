"""PostgreSQL v3 wire codec (sans-I/O)."""

from .error import PgError, PgErrorKind, _limit, _protocol

comptime MAX_COLUMNS = 1664
comptime MAX_PARAMS = 65_535
comptime PROTOCOL_3_0 = 196608


# ── Big-endian helpers ──────────────────────────────────────────────────────


@always_inline
def _put32(mut out: List[UInt8], v: Int):
    out.append(UInt8((v >> 24) & 0xFF))
    out.append(UInt8((v >> 16) & 0xFF))
    out.append(UInt8((v >> 8) & 0xFF))
    out.append(UInt8(v & 0xFF))


@always_inline
def _put16(mut out: List[UInt8], v: Int):
    out.append(UInt8((v >> 8) & 0xFF))
    out.append(UInt8(v & 0xFF))


@always_inline
def _patch32(mut out: List[UInt8], at: Int, v: Int):
    out[at] = UInt8((v >> 24) & 0xFF)
    out[at + 1] = UInt8((v >> 16) & 0xFF)
    out[at + 2] = UInt8((v >> 8) & 0xFF)
    out[at + 3] = UInt8(v & 0xFF)


@always_inline
def _cstr(mut out: List[UInt8], s: Span[UInt8, _]):
    out.extend(s)
    out.append(0)


@always_inline
def get_i32(b: Span[UInt8, _], i: Int) -> Int:
    """Signed big-endian Int32 at ``i``; the caller checked ``i + 4 <= len``."""
    var u = (
        (Int(b[i]) << 24)
        | (Int(b[i + 1]) << 16)
        | (Int(b[i + 2]) << 8)
        | Int(b[i + 3])
    )
    if u >= 0x80000000:
        u -= 0x100000000
    return u


@always_inline
def get_i16(b: Span[UInt8, _], i: Int) -> Int:
    var u = (Int(b[i]) << 8) | Int(b[i + 1])
    if u >= 0x8000:
        u -= 0x10000
    return u


def find_nul(b: Span[UInt8, _], start: Int, end: Int) -> Int:
    """Index of the first NUL in ``b[start:end]``, or -1."""
    for i in range(start, end):
        if b[i] == 0:
            return i
    return -1


struct PgParams(Movable):
    """Positional parameters ``$1..$n`` in Bind's text format."""

    var buf: List[UInt8]
    var count: Int

    def __init__(out self):
        self.buf = List[UInt8]()
        self.count = 0

    def add(mut self, v: Int):
        var s = String(v)
        _put32(self.buf, s.byte_length())
        self.buf.extend(s.as_bytes())
        self.count += 1

    def add(mut self, v: StringSpan):
        _put32(self.buf, v.byte_length())
        self.buf.extend(v.as_bytes())
        self.count += 1

    def add(mut self, v: String):
        self.add(StringSpan(v))

    def add(mut self, v: Bool):
        self.add(StringSpan("t") if v else StringSpan("f"))

    def add(mut self, v: Float64):
        var s = String(v)
        _put32(self.buf, s.byte_length())
        self.buf.extend(s.as_bytes())
        self.count += 1

    def add(mut self, v: Span[UInt8, _]):
        _put32(self.buf, len(v))
        self.buf.extend(v)
        self.count += 1

    def add_null(mut self):
        _put32(self.buf, -1)
        self.count += 1


def encode_ssl_request(mut out: List[UInt8]):
    _put32(out, 8)
    _put32(out, 80877103)


def encode_startup(
    user: Span[UInt8, _], database: Span[UInt8, _], mut out: List[UInt8]
):
    """StartupMessage, protocol 3.0."""
    var at = len(out)
    _put32(out, 0)
    _put32(out, PROTOCOL_3_0)
    _cstr(out, "user".as_bytes())
    _cstr(out, user)
    _cstr(out, "database".as_bytes())
    _cstr(out, database)
    _cstr(out, "client_encoding".as_bytes())
    _cstr(out, "UTF8".as_bytes())
    out.append(0)
    _patch32(out, at, len(out) - at)


@always_inline
def _begin_msg(tag: StaticString, mut out: List[UInt8]) -> Int:
    out.append(tag.as_bytes()[0])
    var at = len(out)
    _put32(out, 0)
    return at


@always_inline
def _end_msg(mut out: List[UInt8], at: Int):
    _patch32(out, at, len(out) - at)


def encode_sasl_initial(data: Span[UInt8, _], mut out: List[UInt8]):
    var at = _begin_msg("p", out)
    _cstr(out, "SCRAM-SHA-256".as_bytes())
    _put32(out, len(data))
    out.extend(data)
    _end_msg(out, at)


def encode_sasl_response(data: Span[UInt8, _], mut out: List[UInt8]):
    var at = _begin_msg("p", out)
    out.extend(data)
    _end_msg(out, at)


def encode_parse(
    name: Span[UInt8, _], sql: Span[UInt8, _], mut out: List[UInt8]
):
    """Parse with no parameter types: the server infers each one."""
    var at = _begin_msg("P", out)
    _cstr(out, name)
    _cstr(out, sql)
    _put16(out, 0)
    _end_msg(out, at)


def encode_bind(
    name: Span[UInt8, _], params: PgParams, mut out: List[UInt8]
) raises PgError:
    """Bind to the unnamed portal: all parameters and results in text."""
    if params.count > MAX_PARAMS:
        raise _limit("more than 65535 parameters")
    var at = _begin_msg("B", out)
    out.append(0)  # unnamed portal
    _cstr(out, name)
    _put16(out, 0)  # parameter formats: all text
    _put16(out, params.count)
    out.extend(Span[UInt8, _](params.buf))
    _put16(out, 0)  # result formats: all text
    _end_msg(out, at)


def encode_describe_portal(mut out: List[UInt8]):
    var at = _begin_msg("D", out)
    out.append(UInt8(ord("P")))
    out.append(0)
    _end_msg(out, at)


def encode_execute(mut out: List[UInt8]):
    """Execute the unnamed portal with no row limit."""
    var at = _begin_msg("E", out)
    out.append(0)
    _put32(out, 0)
    _end_msg(out, at)


def encode_sync(mut out: List[UInt8]):
    var at = _begin_msg("S", out)
    _end_msg(out, at)


def encode_terminate(mut out: List[UInt8]):
    var at = _begin_msg("X", out)
    _end_msg(out, at)


@fieldwise_init
struct PgFrame(Copyable, ImplicitlyCopyable):
    """One backend message in a buffer: ``tag``, and the body as ``[body_start, body_end)``.
    """

    var tag: UInt8
    var body_start: Int
    var body_end: Int
    var complete: Bool


def split_message(
    buf: Span[UInt8, _], pos: Int, max_len: Int
) raises PgError -> PgFrame:
    """Frame the backend message starting at ``buf[pos]``."""
    if pos < 0 or pos + 5 > len(buf):
        return PgFrame(0, 0, 0, False)
    var l = get_i32(buf, pos + 1)
    if l < 4:
        raise _protocol("message length below 4")
    if l > max_len:
        raise _limit("message over the size limit")
    var end = pos + 1 + l
    if end > len(buf):
        return PgFrame(buf[pos], pos + 5, end, False)
    return PgFrame(buf[pos], pos + 5, end, True)


def decode_row_description(
    body: Span[UInt8, _], mut names: List[Int]
) raises PgError -> Int:
    """Validate a RowDescription body; returns its column count."""
    if len(body) < 2:
        raise _protocol("RowDescription without a count")
    var n = get_i16(body, 0)
    if n < 0:
        raise _protocol("negative column count")
    if n > MAX_COLUMNS:
        raise _limit("too many columns")
    var i = 2
    for _ in range(n):
        var z = find_nul(body, i, len(body))
        if z < 0:
            raise _protocol("column name without NUL")
        try:
            _ = StringSpan(from_utf8=body[i:z])
        except:
            raise _protocol("column name is not UTF-8")
        names.append(i)
        names.append(z - i)
        i = z + 1
        if i + 18 > len(body):
            raise _protocol("truncated field description")
        if get_i16(body, i + 16) != 0:
            raise _protocol("binary result column")
        i += 18
    if i != len(body):
        raise _protocol("bytes after RowDescription")
    return n


def decode_data_row(
    body: Span[UInt8, _], ncols: Int, mut cells: List[Int]
) raises PgError:
    """Validate a DataRow body against ``ncols`` columns."""
    if len(body) < 2:
        raise _protocol("DataRow without a count")
    var n = get_i16(body, 0)
    if n < 0 or n != ncols:
        raise _protocol("DataRow column count mismatch")
    var i = 2
    for _ in range(n):
        if i + 4 > len(body):
            raise _protocol("truncated DataRow")
        var l = get_i32(body, i)
        i += 4
        if l == -1:
            cells.append(i)
            cells.append(-1)
            continue
        if l < 0 or l > len(body) - i:
            raise _protocol("DataRow cell past the body")
        cells.append(i)
        cells.append(l)
        i += l
    if i != len(body):
        raise _protocol("bytes after DataRow")


@always_inline
def decode_data_row_at(
    body: Span[UInt8, _], ncols: Int, mut cells: List[Int], base: Int
) raises PgError:
    """Like ``decode_data_row``, adding ``base`` directly to each cell offset
    so callers skip a separate rebasing pass."""
    if len(body) < 2:
        raise _protocol("short DataRow")
    var n = get_i16(body, 0)
    if n != ncols:
        raise _protocol("DataRow column count does not match RowDescription")
    var c0 = len(cells)
    cells.resize(unsafe_uninit_length=c0 + 2 * n)
    var cptr = cells.unsafe_ptr().unsafe_offset(c0)
    var i = 2
    for col in range(n):
        if i + 4 > len(body):
            cells.shrink(c0)
            raise _protocol("truncated DataRow cell length")
        var l = get_i32(body, i)
        i += 4
        if l == -1:
            cptr[unsafe_offset=2 * col] = base
            cptr[unsafe_offset=2 * col + 1] = -1
            continue
        if l < 0 or l > len(body) - i:
            cells.shrink(c0)
            raise _protocol("DataRow cell past the body")
        cptr[unsafe_offset=2 * col] = base + i
        cptr[unsafe_offset=2 * col + 1] = l
        i += l
    if i != len(body):
        cells.shrink(c0)
        raise _protocol("bytes after DataRow")


@fieldwise_init
struct PgErrorFields(Copyable):
    """Validated ErrorResponse / NoticeResponse fields: ``fatal`` for severity FATAL or PANIC, the ``C`` code, and the ``M`` message as
    """

    var fatal: Bool
    var sqlstate: String
    var msg_start: Int
    var msg_end: Int


def _is_sqlstate(b: Span[UInt8, _]) -> Bool:
    if len(b) != 5:
        return False
    for c in b:
        if not ((c >= 48 and c <= 57) or (c >= 65 and c <= 90)):
            return False
    return True


def _eq(b: Span[UInt8, _], s: StaticString) -> Bool:
    var t = s.as_bytes()
    if len(b) != len(t):
        return False
    for i in range(len(b)):
        if b[i] != t[i]:
            return False
    return True


def decode_error_fields(body: Span[UInt8, _]) raises PgError -> PgErrorFields:
    """Validate an ErrorResponse or NoticeResponse body."""
    var i = 0
    var sev_s = -1
    var sev_e = -1
    var v_seen = False
    var code = String()
    var ms = 0
    var me = 0
    while True:
        if i >= len(body):
            raise _protocol("field list without terminator")
        var t = body[i]
        if t == 0:
            if i + 1 != len(body):
                raise _protocol("bytes after the field list")
            break
        var z = find_nul(body, i + 1, len(body))
        if z < 0:
            raise _protocol("field without NUL")
        var v = body[i + 1 : z]
        if t == UInt8(ord("V")) or (t == UInt8(ord("S")) and not v_seen):
            sev_s = i + 1
            sev_e = z
            v_seen = v_seen or t == UInt8(ord("V"))
        elif t == UInt8(ord("C")):
            if not _is_sqlstate(v):
                raise _protocol("invalid SQLSTATE")
            code = String(unsafe_from_utf8=v)
        elif t == UInt8(ord("M")):
            ms = i + 1
            me = z
        i = z + 1
    if sev_s < 0 or code.byte_length() == 0:
        raise _protocol("error without severity or code")
    var sev = body[sev_s:sev_e]
    return PgErrorFields(_eq(sev, "FATAL") or _eq(sev, "PANIC"), code^, ms, me)


comptime _MAX_COUNT_DIGITS = 18


def _digits(b: Span[UInt8, _]) raises PgError -> Int:
    if len(b) == 0 or len(b) > _MAX_COUNT_DIGITS:
        raise _protocol("bad count in command tag")
    var v = 0
    for c in b:
        if c < 48 or c > 57:
            raise _protocol("bad count in command tag")
        v = v * 10 + Int(c - 48)
    return v


def decode_command_complete(body: Span[UInt8, _]) raises PgError -> Int:
    """Rows affected from a CommandComplete tag; -1 when it has no count."""
    if len(body) < 2 or body[len(body) - 1] != 0:
        raise _protocol("bad command tag")
    var t = body[: len(body) - 1]
    if find_nul(t, 0, len(t)) >= 0:
        raise _protocol("bad command tag")
    # Split on single spaces without heap allocation (fast path for <= 3 words,
    # validated identically for any word count).
    var w0s = 0
    var w0e = 0
    var w1s = 0
    var w1e = 0
    var wls = 0
    var wle = 0
    var nw = 0
    var s = 0
    var tn = len(t)
    var all_upper_words = True
    for i in range(tn + 1):
        if i == tn or t[i] == 32:
            if i == s:
                raise _protocol("bad command tag")
            if nw == 0:
                w0s = s
                w0e = i
            elif nw == 1:
                w1s = s
                w1e = i
            wls = s
            wle = i
            nw += 1
            for k in range(s, i):
                var ck = t[k]
                if ck < 65 or ck > 90:
                    all_upper_words = False
                    break
            s = i + 1
    var first = t[w0s:w0e]
    for c in first:
        if c < 65 or c > 90:
            raise _protocol("bad command tag")
    var last = t[wls:wle]
    if last[0] < 48 or last[0] > 57:
        if last[0] == 43 or last[0] == 45:
            raise _protocol("bad command tag")
        if not all_upper_words:
            raise _protocol("bad command tag")
        return -1
    if _eq(first, "INSERT"):
        if nw != 3 or not _eq(t[w1s:w1e], "0"):
            raise _protocol("bad INSERT tag")
        return _digits(last)
    if nw != 2:
        raise _protocol("bad command tag")
    return _digits(last)
