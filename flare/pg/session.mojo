"""``PgSession``: one PostgreSQL v3 connection as a state machine (sans-I/O)."""

from std.collections import Optional
from std.memory import unsafe_memcpy

from .error import PgError, PgErrorKind, _auth, _limit, _protocol
from .scram import ScramClient
from .wire import (
    MAX_PARAMS,
    PgParams,
    _eq,
    decode_command_complete,
    decode_data_row,
    decode_data_row_at,
    decode_error_fields,
    decode_row_description,
    encode_bind,
    encode_describe_portal,
    encode_execute,
    encode_parse,
    encode_sasl_initial,
    encode_sasl_response,
    encode_ssl_request,
    encode_startup,
    encode_sync,
    find_nul,
    get_i32,
    split_message,
)

comptime MAX_STATEMENTS = 256

comptime ST_NEW = 0
comptime ST_SSL_WAIT = 1
comptime ST_TLS_HS = 2
comptime ST_STARTUP = 3
comptime ST_SASL_CONT = 4
comptime ST_SASL_FINAL = 5
comptime ST_AWAIT_OK = 6
comptime ST_AWAIT_READY = 7
comptime ST_IDLE = 8
comptime ST_FAILED = 9
comptime ST_BUSY = 10
comptime _B_PARSE = 10
comptime _B_BIND = 11
comptime _B_DESC = 12
comptime _B_ROWS = 13
comptime _B_CMD = 14
comptime _B_READY = 15
comptime _B_ERR = 16

comptime STEP_PROTOCOL = -1
comptime STEP_AUTH = -2
comptime STEP_UNAVAILABLE = -3

comptime ERR_FATAL = 1
comptime ERR_CLASS_28 = 2


def session_step(node: Int, tag: Int, arg: Int) -> Int:
    """The accepted-message table: the node after message ``tag`` arrives in ``node``, or ``STEP_PROTOCOL`` / ``STEP_AUTH`` /
    """
    if node == ST_SSL_WAIT:
        if tag == ord("S"):
            return ST_TLS_HS if arg == 0 else STEP_PROTOCOL
        if tag == ord("N") or tag == ord("E"):
            return STEP_UNAVAILABLE
        return STEP_PROTOCOL
    if node >= ST_STARTUP and node <= ST_AWAIT_READY:
        if tag == ord("E"):
            return STEP_AUTH if (arg & ERR_CLASS_28) != 0 else STEP_UNAVAILABLE
    if node >= ST_STARTUP and node <= ST_AWAIT_OK:
        if tag != ord("R"):
            return STEP_PROTOCOL
        var want = 10
        if node == ST_SASL_CONT:
            want = 11
        elif node == ST_SASL_FINAL:
            want = 12
        elif node == ST_AWAIT_OK:
            want = 0
        if arg == want:
            return node + 1
        if arg == 10 or arg == 11 or arg == 12:
            return STEP_PROTOCOL
        return STEP_AUTH
    if node == ST_AWAIT_READY:
        if tag == ord("S") or tag == ord("N"):
            return node
        if tag == ord("K"):
            return node if arg == 8 else STEP_PROTOCOL
        if tag == ord("Z"):
            return ST_IDLE if arg == ord("I") else STEP_PROTOCOL
        return STEP_PROTOCOL
    if node >= _B_PARSE and node <= _B_ERR:
        if tag == ord("S") or tag == ord("N"):
            return node
        if tag == ord("E"):
            if (arg & ERR_FATAL) != 0:
                return STEP_UNAVAILABLE
            return _B_ERR if node != _B_ERR else STEP_PROTOCOL
        if tag == ord("1"):
            return _B_BIND if node == _B_PARSE else STEP_PROTOCOL
        if tag == ord("2"):
            return _B_DESC if node == _B_BIND else STEP_PROTOCOL
        if tag == ord("T"):
            return _B_ROWS if node == _B_DESC else STEP_PROTOCOL
        if tag == ord("n"):
            return _B_CMD if node == _B_DESC else STEP_PROTOCOL
        if tag == ord("D"):
            return node if node == _B_ROWS else STEP_PROTOCOL
        if tag == ord("C") or tag == ord("I"):
            if node == _B_ROWS or node == _B_CMD:
                return _B_READY
            return STEP_PROTOCOL
        if tag == ord("Z"):
            var known = arg == ord("I") or arg == ord("T") or arg == ord("E")
            if not known:
                return STEP_PROTOCOL
            if node == _B_READY:
                return ST_IDLE
            if node == _B_ERR:
                return ST_IDLE if arg == ord("I") else ST_FAILED
            return STEP_PROTOCOL
        return STEP_PROTOCOL
    # NEW, TLS_HS, IDLE and FAILED accept nothing.
    return STEP_PROTOCOL


def session_accept(node: Int, tag: Int, arg: Int, allow_trust: Bool) -> Int:
    """``session_step`` behind the opt-in: with ``allow_trust`` an empty AuthenticationOk in ``ST_STARTUP`` (a ``trust`` server) is accepted.
    """
    if allow_trust and node == ST_STARTUP and tag == ord("R") and arg == 0:
        return ST_AWAIT_READY
    return session_step(node, tag, arg)


def exchange_room(used: Int, max_bytes: Int) -> Int:
    """The largest length field the next message may carry so that the exchange stays within ``max_bytes`` (the tag byte is counted too).
    """
    return max_bytes - used - 1


struct PgResult(Movable):
    """The rows of one statement: one byte buffer plus (offset, length) per column name and per cell, with length -1 for NULL.
    """

    var _buf: List[UInt8]
    var _names: List[Int]
    var _cells: List[Int]
    var _ncols: Int
    var _nrows: Int
    var _affected: Int

    def __init__(out self):
        self._buf = List[UInt8]()
        self._names = List[Int]()
        self._cells = List[Int]()
        self._ncols = 0
        self._nrows = 0
        self._affected = -1

    def rows(self) -> Int:
        return self._nrows

    def columns(self) -> Int:
        return self._ncols

    def rows_affected(self) -> Int:
        """From CommandComplete (``UPDATE n``, ``SELECT n``, ...); -1 when the tag has no count.
        """
        return self._affected

    def column_name(self, c: Int) raises -> StringSpan[origin_of(self._buf)]:
        if c < 0 or c >= self._ncols:
            raise Error("PgResult: column out of range")
        var at = self._names[2 * c]
        var n = self._names[2 * c + 1]
        return StringSpan(
            unsafe_from_utf8=Span(self._buf)[at : at + n].unsafe_origin_cast[
                origin_of(self._buf)
            ]()
        )

    def _cell(self, r: Int, c: Int) raises -> Int:
        if r < 0 or r >= self._nrows or c < 0 or c >= self._ncols:
            raise Error("PgResult: cell out of range")
        return 2 * (r * self._ncols + c)

    def is_null(self, r: Int, c: Int) raises -> Bool:
        return self._cells[self._cell(r, c) + 1] < 0

    def bytes(self, r: Int, c: Int) raises -> Span[UInt8, origin_of(self._buf)]:
        """The cell's bytes as sent. Raises for NULL."""
        var i = self._cell(r, c)
        var n = self._cells[i + 1]
        if n < 0:
            raise Error("PgResult: NULL cell")
        var at = self._cells[i]
        return Span(self._buf)[at : at + n].unsafe_origin_cast[
            origin_of(self._buf)
        ]()

    def text(self, r: Int, c: Int) raises -> StringSpan[origin_of(self._buf)]:
        """The cell as UTF-8 text (checked). Raises for NULL."""
        var b = self.bytes(r, c)
        if _is_all_ascii(b):
            return StringSpan(unsafe_from_utf8=b)
        return StringSpan(from_utf8=b)

    def int(self, r: Int, c: Int) raises -> Int:
        """The cell as a decimal integer: ``[-]digits`` only. Raises for NULL, any other byte and overflow.
        """
        var b = self.bytes(r, c)
        var neg = len(b) > 0 and b[0] == UInt8(ord("-"))
        var i = 1 if neg else 0
        # 19 digits always fit a UInt64.
        if len(b) == i or len(b) - i > 19:
            raise Error("PgResult: not an integer")
        var u = UInt64(0)
        while i < len(b):
            if b[i] < 48 or b[i] > 57:
                raise Error("PgResult: not an integer")
            u = u * 10 + UInt64(b[i] - 48)
            i += 1
        var top = UInt64(1) << 63
        if neg:
            if u > top:
                raise Error("PgResult: integer overflow")
            if u == top:
                return -9223372036854775807 - 1
            return -Int(u)
        if u >= top:
            raise Error("PgResult: integer overflow")
        return Int(u)

    def bool(self, r: Int, c: Int) raises -> Bool:
        """The cell as a PostgreSQL text-format boolean (``t``/``true`` vs ``f``/``false``).
        """
        var b = self.bytes(r, c)
        if len(b) == 1:
            if b[0] == UInt8(ord("t")) or b[0] == UInt8(ord("1")):
                return True
            if b[0] == UInt8(ord("f")) or b[0] == UInt8(ord("0")):
                return False
        if _eq(b, "true"):
            return True
        if _eq(b, "false"):
            return False
        raise Error("PgResult: not a boolean")

    def float(self, r: Int, c: Int) raises -> Float64:
        """The cell as a floating-point number. Raises for NULL or invalid syntax.
        """
        var s = String(self.text(r, c))
        return Float64(s)

    def int_opt(self, r: Int, c: Int) raises -> Optional[Int]:
        """The cell as an ``Optional[Int]`` (``None`` for SQL NULL)."""
        if self.is_null(r, c):
            return None
        return Optional[Int](self.int(r, c))

    def bool_opt(self, r: Int, c: Int) raises -> Optional[Bool]:
        """The cell as an ``Optional[Bool]`` (``None`` for SQL NULL)."""
        if self.is_null(r, c):
            return None
        return Optional[Bool](self.bool(r, c))

    def text_opt(
        self, r: Int, c: Int
    ) raises -> Optional[StringSpan[origin_of(self._buf)]]:
        """The cell as an ``Optional[StringSpan]`` (``None`` for SQL NULL)."""
        if self.is_null(r, c):
            return None
        return Optional[StringSpan[origin_of(self._buf)]](self.text(r, c))

    def bytes_opt(
        self, r: Int, c: Int
    ) raises -> Optional[Span[UInt8, origin_of(self._buf)]]:
        """The cell as an ``Optional[Span[UInt8]]`` (``None`` for SQL NULL)."""
        if self.is_null(r, c):
            return None
        return Optional[Span[UInt8, origin_of(self._buf)]](self.bytes(r, c))

    @always_inline
    def cell_bytes(self, r: Int, c: Int) -> Span[UInt8, origin_of(self._buf)]:
        """Non-raising zero-copy cell bytes (empty span when out of range or NULL).
        """
        if r < 0 or r >= self._nrows or c < 0 or c >= self._ncols:
            return Span(self._buf)[0:0].unsafe_origin_cast[
                origin_of(self._buf)
            ]()
        var i = 2 * (r * self._ncols + c)
        var n = self._cells[i + 1]
        if n <= 0:
            return Span(self._buf)[0:0].unsafe_origin_cast[
                origin_of(self._buf)
            ]()
        var at = self._cells[i]
        return Span(self._buf)[at : at + n].unsafe_origin_cast[
            origin_of(self._buf)
        ]()

    @staticmethod
    @always_inline
    def compare_bytes(a: Span[UInt8, _], b: Span[UInt8, _]) -> Int:
        """Fast unsigned lexicographical byte comparison (``<0``, ``0``, ``>0``).
        """
        var an = len(a)
        var bn = len(b)
        var n = an if an < bn else bn
        var ap = a.unsafe_ptr()
        var bp = b.unsafe_ptr()
        var i = 0
        while i + 8 <= n:
            var wa = (
                ap.unsafe_offset(i)
                .unsafe_bitcast[UInt64]()
                .unsafe_load[alignment=1]()
            )
            var wb = (
                bp.unsafe_offset(i)
                .unsafe_bitcast[UInt64]()
                .unsafe_load[alignment=1]()
            )
            if wa != wb:
                break
            i += 8
        while i < n:
            var ca = Int(ap[unsafe_offset=i])
            var cb = Int(bp[unsafe_offset=i])
            if ca != cb:
                return ca - cb
            i += 1
        return an - bn

    def sorted_row_indices(self, col: Int) -> List[Int]:
        """Return row indices ``[0, nrows)`` sorted ascending by unsigned byte
        order of column ``col`` (zero-unsafe fast helper for template/JSON rows).
        """
        var n = self._nrows
        var idx = List[Int](capacity=n)
        for r in range(n):
            idx.append(r)
        if n <= 1 or col < 0 or col >= self._ncols:
            return idx^
        # Insertion sort is optimal for small/medium result sets (e.g. Fortunes)
        # and uses zero extra heap allocations; fall back to mergesort-like
        # heapsort for large n to stay O(n log n) worst-case.
        if n <= 64:
            for i in range(1, n):
                var key = idx[i]
                var kb = self.cell_bytes(key, col)
                var j = i - 1
                while (
                    j >= 0
                    and Self.compare_bytes(self.cell_bytes(idx[j], col), kb) > 0
                ):
                    idx[j + 1] = idx[j]
                    j -= 1
                idx[j + 1] = key
            return idx^
        # In-place heapsort for n > 64 (guaranteed O(n log n), zero extra alloc).
        for start in range(n // 2 - 1, -1, -1):
            var root = start
            while True:
                var child = 2 * root + 1
                if child >= n:
                    break
                if (
                    child + 1 < n
                    and Self.compare_bytes(
                        self.cell_bytes(idx[child], col),
                        self.cell_bytes(idx[child + 1], col),
                    )
                    < 0
                ):
                    child += 1
                if (
                    Self.compare_bytes(
                        self.cell_bytes(idx[root], col),
                        self.cell_bytes(idx[child], col),
                    )
                    < 0
                ):
                    var tmp = idx[root]
                    idx[root] = idx[child]
                    idx[child] = tmp
                    root = child
                else:
                    break
        for end in range(n - 1, 0, -1):
            var tmp = idx[0]
            idx[0] = idx[end]
            idx[end] = tmp
            var root = 0
            while True:
                var child = 2 * root + 1
                if child >= end:
                    break
                if (
                    child + 1 < end
                    and Self.compare_bytes(
                        self.cell_bytes(idx[child], col),
                        self.cell_bytes(idx[child + 1], col),
                    )
                    < 0
                ):
                    child += 1
                if (
                    Self.compare_bytes(
                        self.cell_bytes(idx[root], col),
                        self.cell_bytes(idx[child], col),
                    )
                    < 0
                ):
                    var t2 = idx[root]
                    idx[root] = idx[child]
                    idx[child] = t2
                    root = child
                else:
                    break
        return idx^


struct PgSession(Movable):
    var _node: Int
    var _tls: Bool
    var _max: Int
    var _used: Int
    var _user: String
    var _database: String
    var _scram: ScramClient
    var _prepared: List[Bool]
    var _stmt: Int
    var _status: UInt8
    var _res: PgResult
    var _has_err: Bool
    var _err: PgError
    var _skip: Int
    var _allow_trust: Bool
    var _last_buf_cap: Int
    var _last_cells_cap: Int

    def __init__(
        out self,
        user: String,
        password: String,
        database: String,
        tls: Bool,
        max_result_bytes: Int,
        client_nonce: String,
        allow_trust: Bool = False,
    ):
        """``client_nonce`` must be fresh random printable ASCII per connection.
        """
        self._node = ST_NEW
        self._tls = tls
        self._max = max_result_bytes
        self._used = 0
        self._user = user
        self._database = database
        self._scram = ScramClient("", password, client_nonce)
        self._prepared = List[Bool](length=MAX_STATEMENTS, fill=False)
        self._stmt = 0
        self._status = 0
        self._res = PgResult()
        self._has_err = False
        self._err = PgError(PgErrorKind.SERVER, "")
        self._skip = 0
        self._allow_trust = allow_trust
        self._last_buf_cap = 0
        self._last_cells_cap = 0

    def is_prepared(self, stmt_idx: Int) -> Bool:
        return (
            stmt_idx >= 0
            and stmt_idx < MAX_STATEMENTS
            and self._prepared[stmt_idx]
        )

    def in_ready_tx(self) -> Bool:
        """True when the connection's last ReadyForQuery was idle ('I')."""
        return self._status == UInt8(ord("I"))

    def _fresh_result(mut self):
        self._res = PgResult()
        if self._last_buf_cap > 0:
            self._res._buf.reserve(self._last_buf_cap)
        if self._last_cells_cap > 0:
            self._res._cells.reserve(self._last_cells_cap)

    def state(self) -> Int:
        return self._node if self._node < ST_BUSY else ST_BUSY

    def reusable(self) -> Bool:
        """Idle outside any transaction block: the only state in which a connection may serve another statement.
        """
        return self._node == ST_IDLE and self._status == UInt8(ord("I"))

    def start(mut self, mut out: List[UInt8]):
        """Append the first message: SSLRequest with TLS, else StartupMessage.
        """
        if self._node != ST_NEW:
            self._node = ST_FAILED
            return
        if self._tls:
            encode_ssl_request(out)
            self._node = ST_SSL_WAIT
        else:
            self._startup(out)

    def on_tls_ready(mut self, mut out: List[UInt8]):
        """The TLS handshake finished, verification included: append the StartupMessage.
        """
        if self._node != ST_TLS_HS:
            self._node = ST_FAILED
            return
        self._startup(out)

    def _startup(mut self, mut out: List[UInt8]):
        encode_startup(self._user.as_bytes(), self._database.as_bytes(), out)
        self._node = ST_STARTUP

    def take_result(mut self) -> PgResult:
        var blen = len(self._res._buf)
        if blen > self._last_buf_cap and blen <= 128 * 1024:
            self._last_buf_cap = blen
        var clen = len(self._res._cells)
        if clen > self._last_cells_cap and clen <= 16 * 1024:
            self._last_cells_cap = clen
        var out = PgResult()
        swap(out, self._res)
        return out^

    def begin_pipelined(
        self, stmt_idx: Int, params: PgParams, mut out: List[UInt8]
    ) raises PgError:
        """Append Bind+Describe+Execute+Sync for an already-prepared statement
        while another query is already in flight on this connection."""
        if not self.is_prepared(stmt_idx):
            raise _protocol("pipelined statement is not prepared")
        if params.count > MAX_PARAMS:
            raise _limit("more than 65535 parameters")
        var nbuf = Array[UInt8, 4](fill=0)
        var nlen = _format_stmt_name(stmt_idx, nbuf)
        var name = Span[UInt8, _](unsafe_ptr=nbuf.unsafe_ptr(), length=nlen)
        var mark = len(out)
        try:
            encode_bind(name, params, out)
        except e:
            out.resize(unsafe_uninit_length=mark)
            raise e^
        encode_describe_portal(out)
        encode_execute(out)
        encode_sync(out)

    def resume_pipelined(mut self, stmt_idx: Int):
        """Advance an idle session to receive the next already-sent pipelined
        query's BindComplete..ReadyForQuery sequence."""
        self._stmt = stmt_idx
        self._used = 0
        self._fresh_result()
        self._has_err = False
        self._node = _B_BIND

    def begin(
        mut self,
        stmt_idx: Int,
        sql: Span[UInt8, _],
        params: PgParams,
        mut out: List[UInt8],
    ) raises PgError:
        """Append one execution of statement ``stmt_idx``: Parse (only until this connection has seen its ParseComplete), Bind,
        """
        if not self.reusable():
            raise _protocol("connection is not ready for a statement")
        if stmt_idx < 0 or stmt_idx >= MAX_STATEMENTS:
            raise _limit("statement index out of range")
        if params.count > MAX_PARAMS:
            raise _limit("more than 65535 parameters")
        var nbuf = Array[UInt8, 4](fill=0)
        var nlen = _format_stmt_name(stmt_idx, nbuf)
        var name = Span[UInt8, _](unsafe_ptr=nbuf.unsafe_ptr(), length=nlen)
        var parse = not self._prepared[stmt_idx]
        if parse:
            if len(sql) == 0 or find_nul(sql, 0, len(sql)) >= 0:
                raise _protocol("SQL is empty or contains NUL")
            encode_parse(name, sql, out)
        encode_bind(name, params, out)
        encode_describe_portal(out)
        encode_execute(out)
        encode_sync(out)
        self._stmt = stmt_idx
        self._used = 0
        self._fresh_result()
        self._has_err = False
        self._node = _B_PARSE if parse else _B_BIND

    def begin(
        mut self,
        stmt_idx: Int,
        sql: StringSpan,
        params: PgParams,
        mut out: List[UInt8],
    ) raises PgError:
        self.begin(stmt_idx, sql.as_bytes(), params, out)

    def begin(
        mut self,
        stmt_idx: Int,
        sql: String,
        params: PgParams,
        mut out: List[UInt8],
    ) raises PgError:
        self.begin(stmt_idx, sql.as_bytes(), params, out)

    def feed(
        mut self, data: Span[UInt8, _], mut out: List[UInt8]
    ) raises PgError -> Int:
        """Consume complete messages from ``data``; returns the bytes consumed (0: need more).
        """
        if self._skip > 0:
            var n = min(self._skip, len(data))
            self._skip = 0
            return n
        try:
            return self._feed(data, out)
        except e:
            if e.kind != PgErrorKind.SERVER:
                self._node = ST_FAILED
            raise e^

    def _feed(
        mut self, data: Span[UInt8, _], mut out: List[UInt8]
    ) raises PgError -> Int:
        if self._node == ST_SSL_WAIT:
            if len(data) == 0:
                return 0
            self._node = self._check(
                session_accept(
                    self._node, Int(data[0]), len(data) - 1, self._allow_trust
                )
            )
            return 1
        var pos = 0
        while pos < len(data):
            if self._node < ST_STARTUP or self._node == ST_IDLE:
                raise _protocol("unexpected bytes from the server")
            if self._node == ST_FAILED:
                raise _protocol("connection has failed")
            var f = split_message(
                data, pos, exchange_room(self._used, self._max)
            )
            if not f.complete:
                break
            self._used += f.body_end - pos
            if self._node == _B_ROWS and f.tag == UInt8(ord("D")):
                var body = data[f.body_start : f.body_end]
                var base = len(self._res._buf)
                decode_data_row_at(
                    body, self._res._ncols, self._res._cells, base
                )
                var blen = len(body)
                if blen > 0:
                    self._res._buf.resize(unsafe_uninit_length=base + blen)
                    unsafe_memcpy(
                        dest=self._res._buf.unsafe_ptr().unsafe_offset(base),
                        src=body.unsafe_ptr(),
                        count=blen,
                    )
                self._res._nrows += 1
                pos = f.body_end
                continue
            var was = self._node
            self._message(f.tag, data[f.body_start : f.body_end], out)
            pos = f.body_end
            if was == _B_ERR and f.tag == UInt8(ord("Z")):
                self._has_err = False
                if self._node == ST_IDLE:
                    self._skip = pos
                raise self._err.copy()
            if self._node == ST_IDLE:
                break
        return pos

    def _check(self, next: Int) raises PgError -> Int:
        if next == STEP_PROTOCOL:
            raise _protocol("unexpected message from the server")
        if next == STEP_AUTH:
            raise _auth("server asked for a refused authentication method")
        if next == STEP_UNAVAILABLE:
            raise PgError(PgErrorKind.UNAVAILABLE, "server refused TLS")
        return next

    def _message(
        mut self, tag: UInt8, body: Span[UInt8, _], mut out: List[UInt8]
    ) raises PgError:
        var arg = 0
        if tag == UInt8(ord("R")):
            if len(body) < 4:
                raise _protocol("short authentication message")
            arg = get_i32(body, 0)
        elif tag == UInt8(ord("Z")):
            if len(body) != 1:
                raise _protocol("bad ReadyForQuery")
            arg = Int(body[0])
        elif tag == UInt8(ord("K")):
            arg = len(body)
        elif tag == UInt8(ord("E")):
            var ef = decode_error_fields(body)
            if ef.fatal:
                arg |= ERR_FATAL
            if _eq(ef.sqlstate.as_bytes()[0:2], "28"):
                arg |= ERR_CLASS_28
            var next = session_accept(
                self._node, Int(tag), arg, self._allow_trust
            )
            var msg = body[ef.msg_start : ef.msg_end]
            if next == STEP_AUTH:
                raise PgError(PgErrorKind.AUTH, msg, "")
            if next == STEP_UNAVAILABLE:
                raise PgError(PgErrorKind.UNAVAILABLE, msg, "")
            self._node = self._check(next)
            self._has_err = True
            self._err = PgError(PgErrorKind.SERVER, msg, ef.sqlstate)
            return
        var next = self._check(
            session_accept(self._node, Int(tag), arg, self._allow_trust)
        )
        if tag == UInt8(ord("R")):
            self._on_auth(arg, body[4:], out)
        elif tag == UInt8(ord("Z")):
            self._status = body[0]
        elif tag == UInt8(ord("S")):
            _parameter_status(body)
        elif tag == UInt8(ord("N")):
            _ = decode_error_fields(body)
        elif tag == UInt8(ord("T")):
            var base = len(self._res._buf)
            self._res._ncols = decode_row_description(body, self._res._names)
            _rebase(self._res._names, 0, base)
            var blen = len(body)
            if blen > 0:
                self._res._buf.resize(unsafe_uninit_length=base + blen)
                unsafe_memcpy(
                    dest=self._res._buf.unsafe_ptr().unsafe_offset(base),
                    src=body.unsafe_ptr(),
                    count=blen,
                )
        elif tag == UInt8(ord("D")):
            var base = len(self._res._buf)
            decode_data_row_at(body, self._res._ncols, self._res._cells, base)
            var blen = len(body)
            if blen > 0:
                self._res._buf.resize(unsafe_uninit_length=base + blen)
                unsafe_memcpy(
                    dest=self._res._buf.unsafe_ptr().unsafe_offset(base),
                    src=body.unsafe_ptr(),
                    count=blen,
                )
            self._res._nrows += 1
        elif tag == UInt8(ord("C")):
            self._res._affected = decode_command_complete(body)
        elif tag == UInt8(ord("1")):
            if len(body) != 0:
                raise _protocol("bad ParseComplete")
            self._prepared[self._stmt] = True
        elif len(body) != 0 and tag != UInt8(ord("K")):
            # '2' BindComplete, 'n' NoData, 'I' EmptyQueryResponse.
            raise _protocol("unexpected message body")
        self._node = next

    def _on_auth(
        mut self, code: Int, data: Span[UInt8, _], mut out: List[UInt8]
    ) raises PgError:
        if code == 10:
            if not _offers_scram(data):
                raise _auth("server does not offer SCRAM-SHA-256")
            var first = List[UInt8]()
            self._scram.client_first(first)
            encode_sasl_initial(Span[UInt8, _](first), out)
        elif code == 11:
            self._scram.on_server_first(data)
            var final = List[UInt8]()
            self._scram.client_final(final)
            encode_sasl_response(Span[UInt8, _](final), out)
        elif code == 12:
            self._scram.verify_server_final(data)
        elif len(data) != 0:
            raise _protocol("bad AuthenticationOk")
        else:
            self._scram.forget()


@always_inline
def _is_all_ascii(b: Span[UInt8, _]) -> Bool:
    var n = len(b)
    var p = b.unsafe_ptr()
    var i = 0
    while i + 32 <= n:
        var v = p.unsafe_load[width=32, alignment=1](i)
        if (v & SIMD[DType.uint8, 32](0x80)).reduce_or() != UInt8(0):
            return False
        i += 32
    if i + 16 <= n:
        var v16 = p.unsafe_load[width=16, alignment=1](i)
        if (v16 & SIMD[DType.uint8, 16](0x80)).reduce_or() != UInt8(0):
            return False
        i += 16
    while i < n:
        if (p[unsafe_offset=i] & UInt8(0x80)) != UInt8(0):
            return False
        i += 1
    return True


@always_inline
def _format_stmt_name(stmt_idx: Int, mut buf: Array[UInt8, 4]) -> Int:
    """Write ``"s" + decimal(stmt_idx)`` (0 <= stmt_idx < 256) into ``buf``."""
    buf[0] = UInt8(ord("s"))
    if stmt_idx < 10:
        buf[1] = UInt8(48 + stmt_idx)
        return 2
    if stmt_idx < 100:
        buf[1] = UInt8(48 + stmt_idx // 10)
        buf[2] = UInt8(48 + stmt_idx % 10)
        return 3
    buf[1] = UInt8(48 + stmt_idx // 100)
    buf[2] = UInt8(48 + (stmt_idx // 10) % 10)
    buf[3] = UInt8(48 + stmt_idx % 10)
    return 4


def _rebase(mut pairs: List[Int], start: Int, base: Int):
    for i in range(start, len(pairs), 2):
        pairs[i] += base


def _offers_scram(list: Span[UInt8, _]) raises PgError -> Bool:
    """Whether a SASL mechanism list (NUL-terminated names, then an empty name as the last byte) has ``SCRAM-SHA-256``.
    """
    var found = False
    var i = 0
    while True:
        var z = find_nul(list, i, len(list))
        if z < 0:
            raise _protocol("mechanism list without terminator")
        if z == i:
            if z + 1 != len(list):
                raise _protocol("bytes after the mechanism list")
            return found
        if _eq(list[i:z], "SCRAM-SHA-256"):
            found = True
        i = z + 1


def _parameter_status(body: Span[UInt8, _]) raises PgError:
    """Validate a ParameterStatus: two NUL-terminated strings, exact fit; ``client_encoding`` must be ``UTF8``.
    """
    var k = find_nul(body, 0, len(body))
    if k < 0 or find_nul(body, k + 1, len(body)) != len(body) - 1:
        raise _protocol("bad ParameterStatus")
    if _eq(body[0:k], "client_encoding") and not _eq(
        body[k + 1 : len(body) - 1], "UTF8"
    ):
        raise _protocol("client_encoding is not UTF8")
