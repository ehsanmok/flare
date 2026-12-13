"""Tiny tag-based template engine."""

from std.format import Writable, Writer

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


# ── TemplateError ──────────────────────────────────────────────────────────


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


# ── HTML escape ─────────────────────────────────────────────────────────────

# ``String`` literals for the five replacements; held as ``comptime``
# so a run of escapable bytes does not build a fresh ``String`` per
# byte.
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


def _append_raw(
    value: String, mut out: List[UInt8], mut remaining: Int
) -> Bool:
    """Append ``value`` verbatim if it fits in ``remaining``."""
    var n = value.byte_length()
    if n > remaining:
        return False
    out.extend(value.as_bytes())
    remaining -= n
    return True


def _append_escaped(
    value: String, mut out: List[UInt8], mut remaining: Int
) -> Bool:
    """Append ``value`` HTML-escaped, scanning it once in bulk: each maximal run of bytes outside the five escapable bytes is copied
    """
    var n = value.byte_length()
    if n == 0:
        return True
    var p = value.unsafe_ptr()
    var bytes = value.as_bytes()
    var i = 0
    while i < n:
        var run_start = i
        while i < n and not _escapable(p[unsafe_offset=i]):
            i += 1
        if i > run_start:
            var run_len = i - run_start
            if run_len > remaining:
                return False
            out.extend(bytes[run_start:i])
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


def html_escape(s: String) -> String:
    """Escape ``s`` for safe inclusion in HTML body text or attribute values, per OWASP XSS Prevention Cheat Sheet rule
    """
    var out = List[UInt8](capacity=s.byte_length() + 8)
    # Worst case is six output bytes per input byte (``&#x27;``).
    var remaining = s.byte_length() * 6 + 1
    _ = _append_escaped(s, out, remaining)
    return String(unsafe_from_utf8=Span[UInt8, _](out))


# ── Node types ──────────────────────────────────────────────────────────────


comptime _NODE_TEXT: Int = 0
comptime _NODE_VAR: Int = 1
comptime _NODE_VAR_SAFE: Int = 2
comptime _NODE_IF: Int = 3
comptime _NODE_FOR: Int = 4
comptime _NODE_BLOCK: Int = 5
"""``{% block <name> %}...{% endblock %}`` placeholder."""


@fieldwise_init
struct TemplateNode(Copyable, Deinitable):
    """Single node in the parsed template tree."""

    var kind: Int
    var text: String
    var name: String
    var loop_var: String
    var children: List[TemplateNode]

    def __deinit__(deinit self):
        # Explicit (no-op) deinit breaks the self-referential
        # `List[TemplateNode]` field's `Deinitable` completeness check;
        # fields are still destroyed automatically after this runs.
        pass


# ── Records ────────────────────────────────────────────────────────────────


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


# ── Context ────────────────────────────────────────────────────────────────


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

    # Read helpers for the renderer. Each returns a borrowed view so a
    # field read does not copy the row. A ``ref`` returned from a
    # raising ``Dict`` lookup is re-origined onto ``self`` so the
    # caller can hold it while it works with unrelated buffers.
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


# ── Internal: typed-error wrappers around Dict access ──────────────────────
#
# ``Dict[String, T].__getitem__`` raises ``DictKeyError[String]`` (typed).
# Inside a function declared ``raises TemplateError``, calling that
# directly fails to compile per the Mojo doc § "Don't mix error
# types in a single try block". Every Dict access goes through one
# of these two wrappers, both of which absorb the DictKeyError and
# either return the value (if the key was checked first via
# ``__contains__``) or convert to a TemplateError.UNKNOWN_NODE
# internal error.


def _dict_get_blocks(
    d: Dict[String, List[TemplateNode]], name: String
) raises TemplateError -> List[TemplateNode]:
    """Look up a block override list after a ``__contains__`` check."""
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
    """Look up a string from ``d`` after a ``__contains__`` check."""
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


# ── Parser ─────────────────────────────────────────────────────────────────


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
                # ``{% block <name> %}...{% endblock %}`` -- one
                # operand (the block name); the body is the
                # default content rendered when no child template
                # overrides this block.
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
    """Byte slice of ``s``; lossy only if the cut falls mid-character."""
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


# ── Renderer ───────────────────────────────────────────────────────────────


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
    """Append one field of the current row."""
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
    """Walk ``nodes`` appending rendered bytes to ``out``."""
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
            # ``_NODE_BLOCK``: render the child's override if
            # present, else fall back to the block's default
            # content (its own ``children``). The block placeholder
            # name resolution is single-pass; we deliberately do
            # not recurse into child-of-child overrides because
            # the inheritance model is single-level (per the
            # struct docstring).
            if child_blocks.__contains__(node.name):
                # Render the child's override with an *empty*
                # blocks map so any block tags nested inside the
                # override resolve to their own defaults instead
                # of looping back into the child registry.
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


# ── Inheritance helpers ───────────────────────────────────────────


def _detect_extends(src: String, mut pos: Int) raises TemplateError -> String:
    """Look for a leading ``{% extends "<name>" %}`` tag."""
    # Skip leading whitespace bytes only; any actual content
    # (non-whitespace literal text) means no extends.
    var n = src.byte_length()
    var scan = 0
    while scan < n:
        var b = ord(_slice(src, scan, scan + 1))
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
    # Strip surrounding quotes if present (``"name"`` -> ``name``);
    # both single and double quotes are accepted to match common
    # editor / linter expectations. Mismatched quotes are left as
    # part of the name (the caller's registry lookup will fail
    # with a clearer error than a parser-level guess).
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


# ── Template ───────────────────────────────────────────────────────────────


@fieldwise_init
struct Template(Copyable):
    """Compiled template ready to render against a :class:`TemplateContext`."""

    comptime MAX_SOURCE_BYTES = _MAX_SOURCE_BYTES
    """Largest template source accepted by :func:`compile`."""
    comptime MAX_NESTING_DEPTH = _MAX_NESTING_DEPTH
    """Deepest ``{% if %}`` / ``{% for %}`` / ``{% block %}`` nesting."""
    comptime MAX_OUTPUT_BYTES = _MAX_OUTPUT_BYTES
    """Largest rendered output, per render call."""

    var nodes: List[TemplateNode]
    """Top-level parse tree."""

    var extends_target: String
    """Name of the parent template if ``{% extends "..." %}`` was present, else the empty string."""

    var blocks: Dict[String, List[TemplateNode]]
    """Named-block override map."""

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
        # If extends was detected, ``pos`` advanced past the
        # ``{% extends %}`` tag inside the helper.
        var nodes = _parse_segment(src, pos, List[String](), 0)
        _validate_fields(nodes, fields)
        var blocks = Dict[String, List[TemplateNode]]()
        _collect_blocks(nodes, blocks)
        return Template(nodes^, extends_target^, blocks^)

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
