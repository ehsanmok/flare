"""Tiny tag-based template engine."""

from std.format import Writable, Writer
from std.memory import unsafe_memcpy

from .proto.utf8 import utf8_lossy_string

# TODO(2026-12-11 split this module below the 1000-line bar): the parser
# and renderer both need ``TemplateError`` / ``TemplateNode`` /
# ``TemplateContext`` and ``Template`` needs both, so no split here is
# acyclic at the current API shape.

# Hard caps. The public ``Template.MAX_*`` fields alias these so the
# parser and renderer (which cannot forward-reference the struct) read
# the same numbers the caller sees.
comptime _MAX_SOURCE_BYTES: Int = 1 << 20
comptime _MAX_NESTING_DEPTH: Int = 64
comptime _MAX_OUTPUT_BYTES: Int = 1 << 20


@fieldwise_init
struct TemplateError(Copyable, Equatable, ImplicitlyCopyable, Writable):
    """Typed error raised by :func:`Template.compile` / :func:`Template.render`.
    """

    var _variant: Int
    var detail: String

    comptime UNTERMINATED_VAR = TemplateError(_variant=1, detail=String(""))
    comptime UNTERMINATED_TAG = TemplateError(_variant=2, detail=String(""))
    comptime UNKNOWN_FILTER = TemplateError(_variant=3, detail=String(""))
    comptime EMPTY_VAR = TemplateError(_variant=4, detail=String(""))
    comptime EMPTY_TAG = TemplateError(_variant=5, detail=String(""))
    comptime MALFORMED_IF = TemplateError(_variant=6, detail=String(""))
    comptime MALFORMED_FOR = TemplateError(_variant=7, detail=String(""))
    comptime UNMATCHED_END = TemplateError(_variant=8, detail=String(""))
    comptime UNKNOWN_TAG = TemplateError(_variant=9, detail=String(""))
    comptime UNBOUND_VARIABLE = TemplateError(_variant=10, detail=String(""))
    comptime UNBOUND_ITERABLE = TemplateError(_variant=11, detail=String(""))
    comptime UNKNOWN_NODE = TemplateError(_variant=12, detail=String(""))
    comptime UNKNOWN_FIELD = TemplateError(_variant=13, detail=String(""))
    comptime TEMPLATE_TOO_LARGE = TemplateError(_variant=14, detail=String(""))
    comptime NESTING_TOO_DEEP = TemplateError(_variant=15, detail=String(""))
    comptime OUTPUT_TOO_LARGE = TemplateError(_variant=16, detail=String(""))

    def __eq__(self, other: TemplateError) -> Bool:
        """Compare on the ``_variant`` tag only — ``detail`` is human-readable context, not part of the identity.
        """
        return self._variant == other._variant

    def __ne__(self, other: TemplateError) -> Bool:
        return self._variant != other._variant

    @staticmethod
    def unknown_field(detail: String) -> TemplateError:
        """Construct an ``UNKNOWN_FIELD`` error with human-readable ``detail``.
        """
        return TemplateError(_variant=13, detail=detail)

    def with_detail(self, detail: String) -> TemplateError:
        """Return a copy of this error variant with ``detail`` attached."""
        return TemplateError(_variant=self._variant, detail=detail)

    def variant_name(self) -> String:
        if self._variant == 1:
            return String("UNTERMINATED_VAR")
        elif self._variant == 2:
            return String("UNTERMINATED_TAG")
        elif self._variant == 3:
            return String("UNKNOWN_FILTER")
        elif self._variant == 4:
            return String("EMPTY_VAR")
        elif self._variant == 5:
            return String("EMPTY_TAG")
        elif self._variant == 6:
            return String("MALFORMED_IF")
        elif self._variant == 7:
            return String("MALFORMED_FOR")
        elif self._variant == 8:
            return String("UNMATCHED_END")
        elif self._variant == 9:
            return String("UNKNOWN_TAG")
        elif self._variant == 10:
            return String("UNBOUND_VARIABLE")
        elif self._variant == 11:
            return String("UNBOUND_ITERABLE")
        elif self._variant == 12:
            return String("UNKNOWN_NODE")
        elif self._variant == 13:
            return String("UNKNOWN_FIELD")
        elif self._variant == 14:
            return String("TEMPLATE_TOO_LARGE")
        elif self._variant == 15:
            return String("NESTING_TOO_DEEP")
        elif self._variant == 16:
            return String("OUTPUT_TOO_LARGE")
        return String("UNKNOWN")

    def write_to[W: Writer](self, mut writer: W):
        writer.write("TemplateError(", self.variant_name(), ")")
        if self.detail.byte_length() > 0:
            writer.write(": ", self.detail)


comptime _ESC_AMP = String("&amp;")
comptime _ESC_LT = String("&lt;")
comptime _ESC_GT = String("&gt;")
comptime _ESC_QUOT = String("&quot;")
comptime _ESC_APOS = String("&#x27;")


@always_inline
def _escapable(b: UInt8) -> Bool:
    """True for the five HTML-significant bytes (OWASP XSS rule #1/#2): ``& < > " '``.
    """
    return b == 0x26 or b == 0x3C or b == 0x3E or b == 0x22 or b == 0x27


@always_inline
def _append_span_fast(
    bytes: Span[UInt8, _], mut out: List[UInt8], mut remaining: Int
) -> Bool:
    var n = len(bytes)
    if n > remaining:
        return False
    if n > 0:
        var start = len(out)
        out.resize(unsafe_uninit_length=start + n)
        unsafe_memcpy(
            dest=out.unsafe_ptr().unsafe_offset(start),
            src=bytes.unsafe_ptr(),
            count=n,
        )
        remaining -= n
    return True


def _append_raw(
    value: String, mut out: List[UInt8], mut remaining: Int
) -> Bool:
    return _append_span_fast(value.as_bytes(), out, remaining)


def _append_escaped_span(
    bytes: Span[UInt8, _], mut out: List[UInt8], mut remaining: Int
) -> Bool:
    """Append ``bytes`` HTML-escaped using SIMD-32/16 scanning for the five
    OWASP XSS bytes ``& < > " '``."""
    var n = len(bytes)
    if n == 0:
        return True
    var p = bytes.unsafe_ptr()
    var v_amp = SIMD[DType.uint8, 32](0x26)
    var v_lt = SIMD[DType.uint8, 32](0x3C)
    var v_gt = SIMD[DType.uint8, 32](0x3E)
    var v_quot = SIMD[DType.uint8, 32](0x22)
    var v_apos = SIMD[DType.uint8, 32](0x27)
    var v16_amp = SIMD[DType.uint8, 16](0x26)
    var v16_lt = SIMD[DType.uint8, 16](0x3C)
    var v16_gt = SIMD[DType.uint8, 16](0x3E)
    var v16_quot = SIMD[DType.uint8, 16](0x22)
    var v16_apos = SIMD[DType.uint8, 16](0x27)
    var i = 0
    while i < n:
        var run_start = i
        while i + 32 <= n:
            var chunk = p.unsafe_load[width=32, alignment=1](i)
            var hit = (
                chunk.eq(v_amp)
                | chunk.eq(v_lt)
                | chunk.eq(v_gt)
                | chunk.eq(v_quot)
                | chunk.eq(v_apos)
            )
            if hit.reduce_or():
                break
            i += 32
        if i + 16 <= n:
            var c16 = p.unsafe_load[width=16, alignment=1](i)
            var h16 = (
                c16.eq(v16_amp)
                | c16.eq(v16_lt)
                | c16.eq(v16_gt)
                | c16.eq(v16_quot)
                | c16.eq(v16_apos)
            )
            if not h16.reduce_or():
                i += 16
        while i < n and not _escapable(p[unsafe_offset=i]):
            i += 1
        if i > run_start:
            var run_len = i - run_start
            if run_len > remaining:
                return False
            var start = len(out)
            out.resize(unsafe_uninit_length=start + run_len)
            unsafe_memcpy(
                dest=out.unsafe_ptr().unsafe_offset(start),
                src=p.unsafe_offset(run_start),
                count=run_len,
            )
            remaining -= run_len
        if i < n:
            var b = p[unsafe_offset=i]
            var ok: Bool
            if b == 0x26:
                ok = _append_raw(_ESC_AMP, out, remaining)
            elif b == 0x3C:
                ok = _append_raw(_ESC_LT, out, remaining)
            elif b == 0x3E:
                ok = _append_raw(_ESC_GT, out, remaining)
            elif b == 0x22:
                ok = _append_raw(_ESC_QUOT, out, remaining)
            else:
                ok = _append_raw(_ESC_APOS, out, remaining)
            if not ok:
                return False
            i += 1
    return True


def _append_escaped(
    value: String, mut out: List[UInt8], mut remaining: Int
) -> Bool:
    """Append ``value`` HTML-escaped, scanning it in bulk with SIMD-32."""
    return _append_escaped_span(value.as_bytes(), out, remaining)


def html_escape_into(value: Span[UInt8, _], mut out: List[UInt8]):
    """Append ``value`` HTML-escaped directly into ``out`` using SIMD-32."""
    var remaining = len(value) * 6 + 1
    _ = _append_escaped_span(value, out, remaining)


def html_escape(s: String) -> String:
    """Escape ``s`` for safe inclusion in HTML body text or attribute values, per OWASP XSS Prevention Cheat Sheet rule
    """
    var out = List[UInt8](capacity=s.byte_length() + 8)
    # Worst case is six output bytes per input byte (``&#x27;``).
    var remaining = s.byte_length() * 6 + 1
    _ = _append_escaped(s, out, remaining)
    return String(unsafe_from_utf8=Span[UInt8, _](out))


comptime _NODE_TEXT: Int = 0
comptime _NODE_VAR: Int = 1
comptime _NODE_VAR_SAFE: Int = 2
comptime _NODE_IF: Int = 3
comptime _NODE_FOR: Int = 4
comptime _NODE_BLOCK: Int = 5


@fieldwise_init
struct TemplateNode(Copyable, Deinitable):
    """Single node in the parsed template tree."""

    var kind: Int
    var text: String
    var name: String
    var loop_var: String
    var children: List[TemplateNode]

    def __deinit__(deinit self):
        pass


@fieldwise_init
struct TemplateRecord(Copyable):
    """One row of named string fields, iterated by ``{% for f in rows %}`` and read with ``{{ f.field }}`` /
    """

    var fields: Dict[String, String]

    def __init__(out self):
        self.fields = Dict[String, String]()

    def set(mut self, name: String, value: String):
        """Add or overwrite a field on this row."""
        self.fields[name.copy()] = value.copy()


@fieldwise_init
struct TemplateContext(Copyable, Defaultable):
    """Variable bag for :func:`Template.render`."""

    var strings: Dict[String, String]
    var lists: Dict[String, List[String]]
    var records: Dict[String, List[TemplateRecord]]

    def __init__(out self):
        self.strings = Dict[String, String]()
        self.lists = Dict[String, List[String]]()
        self.records = Dict[String, List[TemplateRecord]]()

    def set(mut self, name: String, value: String):
        """Add or overwrite a string-typed binding."""
        self.strings[name.copy()] = value.copy()

    def set_list(mut self, name: String, value: List[String]):
        """Add or overwrite a list-typed binding."""
        self.lists[name.copy()] = value.copy()

    def set_records(mut self, name: String, rows: List[TemplateRecord]):
        """Add or overwrite a record-list binding (the rows are copied into the context, matching :meth:`set_list`).
        """
        self.records[name.copy()] = rows.copy()

    def _record_rows(
        self, iterable: String
    ) raises TemplateError -> ref[self] List[TemplateRecord]:
        try:
            return Pointer(to=self.records[iterable]).unsafe_origin_cast[
                origin_of(self)
            ]()[]
        except _e:
            raise TemplateError(_variant=11, detail=iterable.copy())

    def _record_count(self, iterable: String) raises TemplateError -> Int:
        ref rows = self._record_rows(iterable)
        return len(rows)

    def _record_has_field(
        self, iterable: String, index: Int, field: String
    ) raises TemplateError -> Bool:
        ref rows = self._record_rows(iterable)
        if index < 0 or index >= len(rows):
            raise TemplateError(
                _variant=12, detail=String("record index out of range")
            )
        return rows[index].fields.__contains__(field)

    def _record_field_ref(
        self, iterable: String, index: Int, field: String
    ) raises TemplateError -> ref[self] String:
        try:
            return Pointer(
                to=self.records[iterable][index].fields[field]
            ).unsafe_origin_cast[origin_of(self)]()[]
        except _e:
            raise TemplateError(
                _variant=12, detail=String("internal: record field read failed")
            )


def _dict_get_blocks(
    d: Dict[String, List[TemplateNode]], name: String
) raises TemplateError -> List[TemplateNode]:
    try:
        return d[name].copy()
    except _e:
        raise TemplateError(
            _variant=12,
            detail=String("internal: block-override read failed for '")
            + name
            + String("'"),
        )


def _dict_get_string(
    d: Dict[String, String], name: String
) raises TemplateError -> String:
    try:
        return d[name].copy()
    except _e:
        raise TemplateError(
            _variant=12,
            detail=String("internal: dict-string lookup of ") + name,
        )


def _dict_get_list(
    d: Dict[String, List[String]], name: String
) raises TemplateError -> List[String]:
    try:
        return d[name].copy()
    except _e:
        raise TemplateError(
            _variant=12,
            detail=String("internal: dict-list lookup of ") + name,
        )


def _dict_set_string(mut d: Dict[String, String], name: String, value: String):
    """``Dict[String, String].__setitem__`` is non-raising; this helper exists for symmetry with ``_dict_get_string`` so renderer
    """
    d[name.copy()] = value.copy()


def _dict_pop_string(
    mut d: Dict[String, String], name: String
) raises TemplateError:
    """``Dict.pop`` raises ``DictKeyError`` on miss; the renderer only calls this after the corresponding ``__setitem__`` so a
    """
    try:
        _ = d.pop(name)
    except _e:
        raise TemplateError(
            _variant=12,
            detail=String("internal: dict-string pop of ") + name,
        )


def _parse_segment(
    src: String, mut pos: Int, until_tags: List[String], depth: Int
) raises TemplateError -> List[TemplateNode]:
    """Parse template body from ``pos`` until one of ``until_tags`` is encountered.
    """
    if depth > _MAX_NESTING_DEPTH:
        raise TemplateError(
            _variant=15, detail=String("depth ") + String(depth)
        )
    var out = List[TemplateNode]()
    var n = src.byte_length()
    var p = src.unsafe_ptr()
    while pos < n:
        var open_pos = -1
        var i = pos
        while i + 1 < n:
            if Int(p[unsafe_offset=i]) == ord("{") and (
                Int(p[unsafe_offset=i + 1]) == ord("{")
                or Int(p[unsafe_offset=i + 1]) == ord("%")
            ):
                open_pos = i
                break
            i += 1
        if open_pos < 0:
            if pos < n:
                var t = _slice(src, pos, n)
                out.append(
                    TemplateNode(
                        _NODE_TEXT,
                        t^,
                        String(""),
                        String(""),
                        List[TemplateNode](),
                    )
                )
            pos = n
            return out^
        if open_pos > pos:
            var t = _slice(src, pos, open_pos)
            out.append(
                TemplateNode(
                    _NODE_TEXT,
                    t^,
                    String(""),
                    String(""),
                    List[TemplateNode](),
                )
            )
        var second = Int(p[unsafe_offset=open_pos + 1])
        if second == ord("{"):
            var close = _find_close(src, open_pos + 2, "}}")
            if close < 0:
                raise TemplateError(
                    _variant=1,
                    detail=String("opened at byte ") + String(open_pos),
                )
            var inside = _slice(src, open_pos + 2, close)
            var trimmed = _strip(inside)
            var safe = False
            var name_part = trimmed
            var pipe_off = _find_byte(trimmed, ord("|"))
            if pipe_off >= 0:
                var filt = _strip(
                    _slice(trimmed, pipe_off + 1, trimmed.byte_length())
                )
                if filt != String("safe"):
                    raise TemplateError(_variant=3, detail=filt^)
                safe = True
                name_part = _strip(_slice(trimmed, 0, pipe_off))
            if name_part.byte_length() == 0:
                raise TemplateError(
                    _variant=4,
                    detail=String("at byte ") + String(open_pos),
                )
            var kind = _NODE_VAR_SAFE if safe else _NODE_VAR
            out.append(
                TemplateNode(
                    kind,
                    String(""),
                    name_part^,
                    String(""),
                    List[TemplateNode](),
                )
            )
            pos = close + 2
        else:
            var close = _find_close(src, open_pos + 2, "%}")
            if close < 0:
                raise TemplateError(
                    _variant=2,
                    detail=String("opened at byte ") + String(open_pos),
                )
            var raw = _strip(_slice(src, open_pos + 2, close))
            pos = close + 2
            var tokens = _split_ws(raw)
            if len(tokens) == 0:
                raise TemplateError(
                    _variant=5,
                    detail=String("at byte ") + String(open_pos),
                )
            var head = tokens[0]
            if _matches(until_tags, head):
                pos = open_pos
                return out^
            if head == String("if"):
                if len(tokens) != 2:
                    raise TemplateError(
                        _variant=6,
                        detail=String("expected one operand, got ")
                        + String(len(tokens) - 1),
                    )
                var children = _parse_segment(
                    src, pos, _list("endif"), depth + 1
                )
                pos = _skip_tag(src, pos)
                out.append(
                    TemplateNode(
                        _NODE_IF,
                        String(""),
                        tokens[1].copy(),
                        String(""),
                        children^,
                    )
                )
            elif head == String("for"):
                if len(tokens) != 4 or tokens[2] != String("in"):
                    raise TemplateError(_variant=7, detail=raw^)
                var loop_v = tokens[1].copy()
                var iter_n = tokens[3].copy()
                var children = _parse_segment(
                    src, pos, _list("endfor"), depth + 1
                )
                pos = _skip_tag(src, pos)
                out.append(
                    TemplateNode(
                        _NODE_FOR,
                        String(""),
                        iter_n^,
                        loop_v^,
                        children^,
                    )
                )
            elif head == String("block"):
                if len(tokens) != 2:
                    raise TemplateError(
                        _variant=6,
                        detail=String("block: expected one operand, got ")
                        + String(len(tokens) - 1),
                    )
                var block_name = tokens[1].copy()
                var children = _parse_segment(
                    src, pos, _list("endblock"), depth + 1
                )
                pos = _skip_tag(src, pos)
                out.append(
                    TemplateNode(
                        _NODE_BLOCK,
                        String(""),
                        block_name^,
                        String(""),
                        children^,
                    )
                )
            elif (
                head == String("endif")
                or head == String("endfor")
                or head == String("endblock")
            ):
                raise TemplateError(_variant=8, detail=head.copy())
            else:
                raise TemplateError(_variant=9, detail=head.copy())
    return out^


def _list(s: String) -> List[String]:
    """Build a single-element ``List[String]`` literal — Mojo's list-literal-from-comprehension story isn't consistent yet.
    """
    var out = List[String]()
    out.append(s)
    return out^


def _matches(tags: List[String], head: String) -> Bool:
    for i in range(len(tags)):
        if tags[i] == head:
            return True
    return False


def _find_close(src: String, start: Int, marker: String) -> Int:
    var n = src.byte_length()
    var p = src.unsafe_ptr()
    var m = marker.byte_length()
    var mp = marker.unsafe_ptr()
    var i = start
    while i + m <= n:
        var hit = True
        for j in range(m):
            if p[unsafe_offset=i + j] != mp[unsafe_offset=j]:
                hit = False
                break
        if hit:
            return i
        i += 1
    return -1


def _find_byte(s: String, target: Int) -> Int:
    var n = s.byte_length()
    var p = s.unsafe_ptr()
    for i in range(n):
        if Int(p[unsafe_offset=i]) == target:
            return i
    return -1


def _slice(s: String, start: Int, end: Int) -> String:
    return utf8_lossy_string(s.as_bytes()[start:end])


def _strip(s: String) -> String:
    var n = s.byte_length()
    var p = s.unsafe_ptr()
    var i = 0
    while i < n and (
        Int(p[unsafe_offset=i]) == ord(" ")
        or Int(p[unsafe_offset=i]) == ord("\t")
        or Int(p[unsafe_offset=i]) == ord("\n")
        or Int(p[unsafe_offset=i]) == ord("\r")
    ):
        i += 1
    var j = n - 1
    while j >= i and (
        Int(p[unsafe_offset=j]) == ord(" ")
        or Int(p[unsafe_offset=j]) == ord("\t")
        or Int(p[unsafe_offset=j]) == ord("\n")
        or Int(p[unsafe_offset=j]) == ord("\r")
    ):
        j -= 1
    return _slice(s, i, j + 1)


def _split_ws(s: String) -> List[String]:
    var out = List[String]()
    var n = s.byte_length()
    var p = s.unsafe_ptr()
    var i = 0
    while i < n:
        while i < n and (
            Int(p[unsafe_offset=i]) == ord(" ")
            or Int(p[unsafe_offset=i]) == ord("\t")
        ):
            i += 1
        if i >= n:
            break
        var j = i
        while (
            j < n
            and Int(p[unsafe_offset=j]) != ord(" ")
            and Int(p[unsafe_offset=j]) != ord("\t")
        ):
            j += 1
        out.append(_slice(s, i, j))
        i = j
    return out^


def _skip_tag(src: String, pos: Int) raises TemplateError -> Int:
    """Given ``pos`` pointing at the start of a ``{% TAG %}`` end tag (validated by ``_parse_segment``), return the byte
    """
    var close = _find_close(src, pos + 2, "%}")
    if close < 0:
        raise TemplateError(
            _variant=2,
            detail=String("end-tag opened at byte ") + String(pos),
        )
    return close + 2


def _contains_str(names: List[String], name: String) -> Bool:
    for i in range(len(names)):
        if names[i] == name:
            return True
    return False


def _validate_fields(
    mut nodes: List[TemplateNode], declared: List[String]
) raises TemplateError:
    """Rewrite dotted expressions into a base + field pair and reject any field not declared to :func:`Template.compile`.
    """
    for i in range(len(nodes)):
        ref node = nodes[i]
        if (
            node.kind == _NODE_VAR
            or node.kind == _NODE_VAR_SAFE
            or node.kind == _NODE_IF
        ):
            var dot = _find_byte(node.name, ord("."))
            if dot >= 0:
                var base = _slice(node.name, 0, dot)
                var field = _slice(node.name, dot + 1, node.name.byte_length())
                if (
                    base.byte_length() == 0
                    or field.byte_length() == 0
                    or not _contains_str(declared, field)
                ):
                    raise TemplateError(_variant=13, detail=field.copy())
                node.name = base^
                node.loop_var = field^
        if (
            node.kind == _NODE_IF
            or node.kind == _NODE_FOR
            or node.kind == _NODE_BLOCK
        ):
            _validate_fields(node.children, declared)


@fieldwise_init
struct _RecordFrames:
    """Active record-loop frames, innermost last."""

    var names: List[String]
    var iterables: List[String]
    var indices: List[Int]

    def __init__(out self):
        self.names = List[String]()
        self.iterables = List[String]()
        self.indices = List[Int]()

    def truncate(mut self, depth: Int):
        """Drop every frame at or past ``depth`` (restores the frame state a loop found on entry, on success and on error).
        """
        self.names.shrink(depth)
        self.iterables.shrink(depth)
        self.indices.shrink(depth)


def _record_frame_index(frames: _RecordFrames, name: String) -> Int:
    var i = len(frames.names) - 1
    while i >= 0:
        if frames.names[i] == name:
            return i
        i -= 1
    return -1


def _emit_record_field(
    ctx: TemplateContext,
    frames: _RecordFrames,
    base: String,
    field: String,
    safe: Bool,
    mut out: List[UInt8],
    mut remaining: Int,
) raises TemplateError:
    var fi = _record_frame_index(frames, base)
    if fi < 0:
        raise TemplateError(_variant=10, detail=base.copy())
    ref iterable = frames.iterables[fi]
    var index = frames.indices[fi]
    if not ctx._record_has_field(iterable, index, field):
        return
    var ok: Bool
    if safe:
        ref value = ctx._record_field_ref(iterable, index, field)
        ok = _append_raw(value, out, remaining)
    else:
        ref value = ctx._record_field_ref(iterable, index, field)
        ok = _append_escaped(value, out, remaining)
    if not ok:
        raise TemplateError(_variant=16, detail=String(""))


def _record_field_truthy(
    ctx: TemplateContext, frames: _RecordFrames, base: String, field: String
) raises TemplateError -> Bool:
    var fi = _record_frame_index(frames, base)
    if fi < 0:
        raise TemplateError(_variant=10, detail=base.copy())
    ref iterable = frames.iterables[fi]
    var index = frames.indices[fi]
    if not ctx._record_has_field(iterable, index, field):
        return False
    ref value = ctx._record_field_ref(iterable, index, field)
    return value.byte_length() > 0


def _render_nodes_into(
    nodes: List[TemplateNode],
    mut ctx: TemplateContext,
    child_blocks: Dict[String, List[TemplateNode]],
    mut out: List[UInt8],
    mut remaining: Int,
    mut frames: _RecordFrames,
) raises TemplateError:
    for i in range(len(nodes)):
        ref node = nodes[i]
        if node.kind == _NODE_TEXT:
            if not _append_raw(node.text, out, remaining):
                raise TemplateError(_variant=16, detail=String(""))
        elif node.kind == _NODE_VAR:
            if node.loop_var.byte_length() > 0:
                _emit_record_field(
                    ctx, frames, node.name, node.loop_var, False, out, remaining
                )
            else:
                var value = _lookup_string(ctx, node.name)
                if not _append_escaped(value, out, remaining):
                    raise TemplateError(_variant=16, detail=String(""))
        elif node.kind == _NODE_VAR_SAFE:
            if node.loop_var.byte_length() > 0:
                _emit_record_field(
                    ctx, frames, node.name, node.loop_var, True, out, remaining
                )
            else:
                var value = _lookup_string(ctx, node.name)
                if not _append_raw(value, out, remaining):
                    raise TemplateError(_variant=16, detail=String(""))
        elif node.kind == _NODE_IF:
            var yes: Bool
            if node.loop_var.byte_length() > 0:
                yes = _record_field_truthy(
                    ctx, frames, node.name, node.loop_var
                )
            else:
                yes = _truthy(ctx, node.name)
            if yes:
                _render_nodes_into(
                    node.children, ctx, child_blocks, out, remaining, frames
                )
        elif node.kind == _NODE_FOR:
            if ctx.records.__contains__(node.name):
                var count = ctx._record_count(node.name)
                var depth0 = len(frames.names)
                frames.names.append(node.loop_var.copy())
                frames.iterables.append(node.name.copy())
                frames.indices.append(0)
                try:
                    for k in range(count):
                        frames.indices[depth0] = k
                        _render_nodes_into(
                            node.children,
                            ctx,
                            child_blocks,
                            out,
                            remaining,
                            frames,
                        )
                except e:
                    frames.truncate(depth0)
                    raise e
                frames.truncate(depth0)
            elif ctx.lists.__contains__(node.name):
                var seq = _dict_get_list(ctx.lists, node.name)
                for k in range(len(seq)):
                    var prior_present = ctx.strings.__contains__(node.loop_var)
                    var prior_value = String("")
                    if prior_present:
                        prior_value = _dict_get_string(
                            ctx.strings, node.loop_var
                        )
                    _dict_set_string(ctx.strings, node.loop_var, seq[k])
                    try:
                        _render_nodes_into(
                            node.children,
                            ctx,
                            child_blocks,
                            out,
                            remaining,
                            frames,
                        )
                    except e:
                        if prior_present:
                            _dict_set_string(
                                ctx.strings, node.loop_var, prior_value
                            )
                        else:
                            _dict_pop_string(ctx.strings, node.loop_var)
                        raise e
                    if prior_present:
                        _dict_set_string(
                            ctx.strings, node.loop_var, prior_value
                        )
                    else:
                        _dict_pop_string(ctx.strings, node.loop_var)
            else:
                raise TemplateError(_variant=11, detail=node.name.copy())
        elif node.kind == _NODE_BLOCK:
            if child_blocks.__contains__(node.name):
                var override = _dict_get_blocks(child_blocks, node.name)
                var empty = Dict[String, List[TemplateNode]]()
                _render_nodes_into(override, ctx, empty, out, remaining, frames)
            else:
                var empty2 = Dict[String, List[TemplateNode]]()
                _render_nodes_into(
                    node.children, ctx, empty2, out, remaining, frames
                )
        else:
            raise TemplateError(
                _variant=12,
                detail=String("kind=") + String(node.kind),
            )


def _detect_extends(src: String, mut pos: Int) raises TemplateError -> String:
    var n = src.byte_length()
    var scan = 0
    while scan < n:
        var b = Int(src.as_bytes()[scan])
        if b != 0x20 and b != 0x09 and b != 0x0A and b != 0x0D:
            break
        scan += 1
    if scan >= n:
        return String("")
    # Must start with ``{%`` to be a candidate tag.
    if scan + 2 > n:
        return String("")
    var open2 = _slice(src, scan, scan + 2)
    if open2 != String("{%"):
        return String("")
    var close = _find_close(src, scan + 2, "%}")
    if close < 0:
        return String("")
    var raw = _strip(_slice(src, scan + 2, close))
    var tokens = _split_ws(raw)
    if len(tokens) == 0 or tokens[0] != String("extends"):
        return String("")
    if len(tokens) != 2:
        raise TemplateError(
            _variant=7,
            detail=String("extends: expected one operand, got ")
            + String(len(tokens) - 1),
        )
    var target = tokens[1].copy()
    var tlen = target.byte_length()
    if tlen >= 2:
        var first = _slice(target, 0, 1)
        var last = _slice(target, tlen - 1, tlen)
        if (first == String('"') and last == String('"')) or (
            first == String("'") and last == String("'")
        ):
            target = _slice(target, 1, tlen - 1)
    pos = close + 2
    return target^


def _collect_blocks(
    nodes: List[TemplateNode],
    mut out: Dict[String, List[TemplateNode]],
):
    """Walk a parsed tree and populate ``out`` with every ``{% block %}`` definition encountered (top-level + nested).
    """
    for i in range(len(nodes)):
        var node = nodes[i].copy()
        if node.kind == _NODE_BLOCK:
            out[node.name.copy()] = node.children.copy()
            _collect_blocks(node.children, out)
        elif node.kind == _NODE_IF or node.kind == _NODE_FOR:
            _collect_blocks(node.children, out)


def _lookup_string(
    ctx: TemplateContext, name: String
) raises TemplateError -> String:
    if ctx.strings.__contains__(name):
        return _dict_get_string(ctx.strings, name)
    raise TemplateError(_variant=10, detail=name.copy())


def _truthy(ctx: TemplateContext, name: String) raises TemplateError -> Bool:
    """Truthiness rule: a string is truthy iff non-empty; a list is truthy iff len > 0; an unbound name is False.
    """
    if ctx.strings.__contains__(name):
        return _dict_get_string(ctx.strings, name).byte_length() > 0
    if ctx.lists.__contains__(name):
        return len(_dict_get_list(ctx.lists, name)) > 0
    return False


struct TemplateFieldWriter[o: MutOrigin]:
    """Auto-escaping byte sink handed to :trait:`TemplateRows` by
    :meth:`Template.render_rows_into`."""

    var out: Pointer[List[UInt8], Self.o]
    var remaining: Int
    var safe: Bool

    @always_inline
    def __init__(
        out self,
        out_ptr: Pointer[List[UInt8], Self.o],
        remaining: Int,
        safe: Bool,
    ):
        self.out = out_ptr
        self.remaining = remaining
        self.safe = safe

    @always_inline
    def write_bytes(mut self, bytes: Span[UInt8, _]) raises TemplateError:
        """Append ``bytes``, HTML-escaped unless the template used ``| safe``.
        """
        if self.safe:
            if not _append_span_fast(bytes, self.out[], self.remaining):
                raise TemplateError(_variant=16, detail=String(""))
        else:
            if not _append_escaped_span(bytes, self.out[], self.remaining):
                raise TemplateError(_variant=16, detail=String(""))

    @always_inline
    def write_str(mut self, s: StringSpan) raises TemplateError:
        """Append ``s``, HTML-escaped unless the template used ``| safe``."""
        self.write_bytes(s.as_bytes())

    @always_inline
    def write_str(mut self, s: String) raises TemplateError:
        """Append ``s``, HTML-escaped unless the template used ``| safe``."""
        self.write_bytes(s.as_bytes())

    @always_inline
    def write_int(mut self, value: Int) raises TemplateError:
        """Append decimal ``value`` (digits and ``-`` never need HTML escaping).
        """
        var buf = Array[UInt8, 24](fill=0)
        var pos = 24
        var v = value
        var neg = v < 0
        if neg:
            v = -v
        if v == 0:
            pos -= 1
            buf[pos] = UInt8(48)
        else:
            while v > 0:
                pos -= 1
                buf[pos] = UInt8(48 + (v % 10))
                v //= 10
        if neg:
            pos -= 1
            buf[pos] = UInt8(45)
        var n = 24 - pos
        if n > self.remaining:
            raise TemplateError(_variant=16, detail=String(""))
        var start = len(self.out[])
        self.out[].resize(unsafe_uninit_length=start + n)
        var dst = self.out[].unsafe_ptr().unsafe_offset(start)
        for i in range(n):
            dst[unsafe_offset=i] = buf[pos + i]
        self.remaining -= n


trait TemplateRows:
    """Zero-copy typed row provider for :meth:`Template.render_rows_into`."""

    def row_count(self) -> Int:
        ...

    def write_field[
        o: MutOrigin
    ](
        self,
        row: Int,
        field: String,
        mut writer: TemplateFieldWriter[o],
    ) raises TemplateError:
        ...


def _render_nodes_rows[
    R: TemplateRows
](
    nodes: List[TemplateNode],
    iterable: String,
    rows: R,
    loop_var: String,
    row_idx: Int,
    mut out: List[UInt8],
    mut remaining: Int,
) raises TemplateError:
    for i in range(len(nodes)):
        ref node = nodes[i]
        if node.kind == _NODE_TEXT:
            if not _append_raw(node.text, out, remaining):
                raise TemplateError(_variant=16, detail=String(""))
        elif node.kind == _NODE_VAR or node.kind == _NODE_VAR_SAFE:
            if (
                row_idx >= 0
                and node.loop_var.byte_length() > 0
                and node.name == loop_var
            ):
                var w = TemplateFieldWriter(
                    Pointer(to=out),
                    remaining,
                    node.kind == _NODE_VAR_SAFE,
                )
                rows.write_field(row_idx, node.loop_var, w)
                remaining = w.remaining
            else:
                raise TemplateError(_variant=10, detail=node.name.copy())
        elif node.kind == _NODE_FOR:
            if node.name != iterable:
                raise TemplateError(_variant=11, detail=node.name.copy())
            var count = rows.row_count()
            for k in range(count):
                _render_nodes_rows(
                    node.children,
                    iterable,
                    rows,
                    node.loop_var,
                    k,
                    out,
                    remaining,
                )
        else:
            raise TemplateError(
                _variant=12,
                detail=String("kind=") + String(node.kind),
            )


@fieldwise_init
struct _RowsPlan(Copyable):
    """Pre-compiled flat loop plan for single-``FOR`` ``render_rows_into`` templates.

    Stores static prefix/suffix bytes and alternating per-row literal byte
    segments + field names so rendering ``N`` rows avoids recursive AST walks
    and repeated ``List[UInt8]`` reallocations while preserving full HTML
    auto-escaping and output-size bounds.
    """

    var valid: Bool
    var iterable: String
    var prefix: List[UInt8]
    var suffix: List[UInt8]
    var row_lits: List[List[UInt8]]
    var row_fields: List[String]
    var row_safe: List[Bool]
    var row_lit_total: Int

    @staticmethod
    def empty() -> _RowsPlan:
        return _RowsPlan(
            False,
            String(""),
            List[UInt8](),
            List[UInt8](),
            List[List[UInt8]](),
            List[String](),
            List[Bool](),
            0,
        )


def _compile_rows_plan(nodes: List[TemplateNode]) -> _RowsPlan:
    """Compile a flat loop plan if ``nodes`` is ``TEXT* FOR(TEXT|VAR)* TEXT*``.
    """
    var prefix = List[UInt8]()
    var suffix = List[UInt8]()
    var seen_for = False
    var for_idx = -1
    for i in range(len(nodes)):
        ref node = nodes[i]
        if node.kind == _NODE_TEXT:
            if not seen_for:
                prefix.extend(node.text.as_bytes())
            else:
                suffix.extend(node.text.as_bytes())
        elif node.kind == _NODE_FOR and not seen_for:
            seen_for = True
            for_idx = i
        else:
            return _RowsPlan.empty()
    if not seen_for:
        return _RowsPlan.empty()

    ref loop = nodes[for_idx]
    var row_lits = List[List[UInt8]]()
    var row_fields = List[String]()
    var row_safe = List[Bool]()
    var cur_lit = List[UInt8]()
    var lit_total = 0
    for j in range(len(loop.children)):
        ref child = loop.children[j]
        if child.kind == _NODE_TEXT:
            var cb = child.text.as_bytes()
            cur_lit.extend(cb)
            lit_total += len(cb)
        elif (
            (child.kind == _NODE_VAR or child.kind == _NODE_VAR_SAFE)
            and child.loop_var.byte_length() > 0
            and child.name == loop.loop_var
        ):
            row_lits.append(cur_lit^)
            cur_lit = List[UInt8]()
            row_fields.append(child.loop_var.copy())
            row_safe.append(child.kind == _NODE_VAR_SAFE)
        else:
            return _RowsPlan.empty()
    row_lits.append(cur_lit^)
    return _RowsPlan(
        True,
        loop.name.copy(),
        prefix^,
        suffix^,
        row_lits^,
        row_fields^,
        row_safe^,
        lit_total,
    )


def _render_rows_plan[
    R: TemplateRows
](
    plan: _RowsPlan,
    rows: R,
    mut out: List[UInt8],
    mut remaining: Int,
) raises TemplateError:
    var count = rows.row_count()
    var est = (
        len(out)
        + len(plan.prefix)
        + len(plan.suffix)
        + count * (plan.row_lit_total + 56)
    )
    var cap_hint = (
        est if est < _MAX_OUTPUT_BYTES + 4096 else _MAX_OUTPUT_BYTES + 4096
    )
    if out.capacity() < cap_hint:
        out.reserve(cap_hint)
    if not _append_span_fast(Span[UInt8, _](plan.prefix), out, remaining):
        raise TemplateError(_variant=16, detail=String(""))
    var n_fields = len(plan.row_fields)
    var w = TemplateFieldWriter(Pointer(to=out), remaining, False)
    for k in range(count):
        for s in range(n_fields):
            ref lit = plan.row_lits[s]
            if len(lit) > 0:
                if not _append_span_fast(
                    Span[UInt8, _](lit), w.out[], w.remaining
                ):
                    raise TemplateError(_variant=16, detail=String(""))
            w.safe = plan.row_safe[s]
            rows.write_field(k, plan.row_fields[s], w)
        ref tail = plan.row_lits[n_fields]
        if len(tail) > 0:
            if not _append_span_fast(
                Span[UInt8, _](tail), w.out[], w.remaining
            ):
                raise TemplateError(_variant=16, detail=String(""))
    remaining = w.remaining
    if not _append_span_fast(Span[UInt8, _](plan.suffix), out, remaining):
        raise TemplateError(_variant=16, detail=String(""))


@fieldwise_init
struct Template(Copyable):
    """Compiled template ready to render against a :class:`TemplateContext`."""

    comptime MAX_SOURCE_BYTES = _MAX_SOURCE_BYTES
    comptime MAX_NESTING_DEPTH = _MAX_NESTING_DEPTH
    comptime MAX_OUTPUT_BYTES = _MAX_OUTPUT_BYTES

    var nodes: List[TemplateNode]

    var extends_target: String

    var blocks: Dict[String, List[TemplateNode]]

    var _rows_plan: _RowsPlan

    @staticmethod
    def compile(
        src: String, fields: List[String] = List[String]()
    ) raises TemplateError -> Template:
        """Parse ``src`` into a render-ready :class:`Template`."""
        if src.byte_length() > _MAX_SOURCE_BYTES:
            raise TemplateError(
                _variant=14,
                detail=String("source bytes ") + String(src.byte_length()),
            )
        var pos = 0
        var extends_target: String
        extends_target = _detect_extends(src, pos)
        var nodes = _parse_segment(src, pos, List[String](), 0)
        _validate_fields(nodes, fields)
        var blocks = Dict[String, List[TemplateNode]]()
        _collect_blocks(nodes, blocks)
        var rows_plan = _compile_rows_plan(nodes)
        return Template(nodes^, extends_target^, blocks^, rows_plan^)

    def render(self, mut ctx: TemplateContext) raises TemplateError -> String:
        """Walk the parsed tree against ``ctx``, returning the rendered output as a ``String``.
        """
        var empty = Dict[String, List[TemplateNode]]()
        var out = List[UInt8]()
        var remaining = _MAX_OUTPUT_BYTES
        var frames = _RecordFrames()
        _render_nodes_into(self.nodes, ctx, empty, out, remaining, frames)
        return String(unsafe_from_utf8=Span[UInt8, _](out))

    def render_into(
        self, mut ctx: TemplateContext, mut out: List[UInt8]
    ) raises TemplateError:
        """Append the rendered page to the caller-owned ``out``."""
        var start = len(out)
        try:
            var empty = Dict[String, List[TemplateNode]]()
            var remaining = _MAX_OUTPUT_BYTES
            var frames = _RecordFrames()
            _render_nodes_into(self.nodes, ctx, empty, out, remaining, frames)
        except e:
            out.shrink(start)
            raise e

    def render_rows_into[
        R: TemplateRows
    ](
        self,
        iterable: String,
        rows: R,
        mut out: List[UInt8],
    ) raises TemplateError:
        """Render this template against a zero-copy :trait:`TemplateRows`
        provider, appending auto-escaped HTML directly into ``out``."""
        var start = len(out)
        try:
            var remaining = _MAX_OUTPUT_BYTES
            if self._rows_plan.valid and self._rows_plan.iterable == iterable:
                _render_rows_plan(self._rows_plan, rows, out, remaining)
            else:
                _render_nodes_rows(
                    self.nodes, iterable, rows, String(""), -1, out, remaining
                )
        except e:
            out.shrink(start)
            raise e

    def render_extending(
        self, mut ctx: TemplateContext, parent: Template
    ) raises TemplateError -> String:
        """Render this child template against the parent's surrounding markup.
        """
        var out = List[UInt8]()
        var remaining = _MAX_OUTPUT_BYTES
        var frames = _RecordFrames()
        _render_nodes_into(
            parent.nodes, ctx, self.blocks, out, remaining, frames
        )
        return String(unsafe_from_utf8=Span[UInt8, _](out))
