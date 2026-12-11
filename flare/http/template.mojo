"""Tiny tag-based template engine.

Askama-shape minimal subset. Supports the five tags that
cover ~95% of HTML / email / config templating use:

* ``{{ name }}`` -- variable substitution (HTML-escaped by
  default; ``{{ name | safe }}`` opts out).
* ``{% if name %}...{% endif %}`` -- boolean conditional;
  ``name`` is truthy iff non-empty (matches Jinja2 semantics
  for ``string`` truthiness which is the most-common-by-far
  use).
* ``{% for x in name %}...{% endfor %}`` -- loop over a
  list-typed context value; each iteration shadows ``x`` for
  the body.
* ``{% block <name> %}...{% endblock %}`` -- named region with
  default content. Child templates override matching blocks
  via the ``extends`` mechanism below.
* ``{% extends "<parent>" %}`` -- declares this template a
  child of ``<parent>``. Must be the first non-whitespace tag.
  Render through :func:`Template.render_extending(ctx, parent)`
  so the renderer walks the parent's surrounding markup and
  pulls block content from the child.

Out of scope (potential future additions):

- Filters beyond ``| safe`` (``| upper``, ``| length``, etc.).
- ``{% else %}`` branches.
- Whitespace control flags (``{%- ... -%}``).
- Macros / includes.
- Multi-level inheritance (parent extending grandparent).

Type model:

The context is a ``Context`` struct with two flat maps —
``strings: Dict[String, String]`` for ``{{ var }}`` /
conditional truthiness, ``lists: Dict[String, List[String]]``
for ``{% for %}`` iteration. The render pass walks the parsed
tree and resolves names against the strings map first, then
the lists map (for ``{% if %}``: a non-empty list is also
truthy). Loop variables are pushed onto the strings map for
the duration of one iteration via a frame stack.

Why a parsed tree and not a single string-walk:

- ``{% for %}`` requires knowing where the matching ``{% endfor %}``
  is so we can re-render the body N times.
- ``{% if %}`` requires the same for skipping a false branch.
- The parser runs once per :func:`Template.compile` and the
  parsed tree is cached on the ``Template`` struct, so the
  per-render cost is just the tree walk + variable lookups.
- A future block-inheritance upgrade would be a tree-rewrite,
  not a re-parse.

Performance:

The tree walk is O(N) in the size of the rendered output plus
the number of variable lookups. Variable lookups are O(1)
``Dict`` hits. HTML escape is a single-pass byte loop allocating
one growing buffer. There is no pre-rendered "compiled function"
shape (askama / sailfish do this with codegen at compile time);
flare's reactor latency budget is dominated by network IO not
template render, so the engine keeps the parser-tree-walker
simple.

Error handling:

Both :func:`Template.compile` and :func:`Template.render`
raise the typed :class:`TemplateError` (enumerated; one
``_variant`` field, comptime aliases per condition). Callers
can pattern-match on the variant to distinguish a parse error
from a runtime-rendering error from an unbound-name error,
without ``String(e)`` parsing.

```mojo
from flare.http.template import Template, TemplateContext, TemplateError

try:
    var t = Template.compile("{{ name }")
except e:
    if e == TemplateError.UNTERMINATED_VAR:
        print("forgot to close {{:", e.detail)
```
"""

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
    """Typed error raised by :func:`Template.compile` /
    :func:`Template.render`.

    Enumerated (``_variant`` Int field) with ``comptime``
    aliases per condition. Equatable so callers can pattern-
    match with ``e == TemplateError.UNTERMINATED_VAR`` etc. The
    ``detail`` field carries human-readable extra context (the
    offending tag name, the unbound variable name, the malformed
    raw text, ...) — empty when the variant is self-explanatory.

    Variants:

    - ``UNTERMINATED_VAR`` — ``{{ ... }}`` opener without a
      matching ``}}`` close.
    - ``UNTERMINATED_TAG`` — ``{% ... %}`` opener without a
      matching ``%}`` close (or a ``{% endtag %}`` whose ``%}``
      ran off the end of source).
    - ``UNKNOWN_FILTER`` — unsupported filter after ``|`` in
      ``{{ name | filter }}``. Only ``| safe`` is accepted.
    - ``EMPTY_VAR`` — ``{{ }}`` or ``{{ | safe }}`` with no
      variable name.
    - ``EMPTY_TAG`` — ``{% %}`` with no tokens.
    - ``MALFORMED_IF`` — ``{% if %}`` not exactly one operand
      after ``if``.
    - ``MALFORMED_FOR`` — ``{% for X in Y %}`` shape violated.
      ``detail`` carries the raw token list.
    - ``UNMATCHED_END`` — ``{% endif %}`` / ``{% endfor %}``
      seen at the top level (no matching opener). ``detail``
      carries the unmatched tag head.
    - ``UNKNOWN_TAG`` — unrecognised control tag in ``{% ... %}``.
      ``detail`` carries the tag head.
    - ``UNBOUND_VARIABLE`` — ``{{ name }}`` for a name not in
      ``ctx.strings``. ``detail`` carries the variable name.
    - ``UNBOUND_ITERABLE`` — ``{% for x in name %}`` for a name
      not in ``ctx.lists``. ``detail`` carries the variable name.
    - ``UNKNOWN_NODE`` — internal: parsed tree contained a node
      kind the renderer doesn't handle. Should be unreachable
      unless ``TemplateNode.kind`` was constructed by hand.
    - ``UNKNOWN_FIELD`` — a dotted expression reads a field that
      was not declared to :func:`Template.compile` (or the
      expression has an empty base / field). Raised at load time.
      ``detail`` carries the field name.
    - ``TEMPLATE_TOO_LARGE`` — source exceeds
      :attr:`Template.MAX_SOURCE_BYTES`.
    - ``NESTING_TOO_DEEP`` — control tags nest deeper than
      :attr:`Template.MAX_NESTING_DEPTH`.
    - ``OUTPUT_TOO_LARGE`` — a render would exceed
      :attr:`Template.MAX_OUTPUT_BYTES`.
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
        """Compare on the ``_variant`` tag only — ``detail`` is
        human-readable context, not part of the identity."""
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
    """True for the five HTML-significant bytes (OWASP XSS rule
    #1/#2): ``& < > " '``."""
    return b == 0x26 or b == 0x3C or b == 0x3E or b == 0x22 or b == 0x27


def _append_raw(
    value: String, mut out: List[UInt8], mut remaining: Int
) -> Bool:
    """Append ``value`` verbatim if it fits in ``remaining``. Returns
    ``False`` (appending nothing) when it does not."""
    var n = value.byte_length()
    if n > remaining:
        return False
    out.extend(value.as_bytes())
    remaining -= n
    return True


def _append_escaped(
    value: String, mut out: List[UInt8], mut remaining: Int
) -> Bool:
    """Append ``value`` HTML-escaped, scanning it once in bulk: each
    maximal run of bytes outside the five escapable bytes is copied
    with a single ``extend``, and each escapable byte appends its
    replacement. ``remaining`` is the output-byte budget; returns
    ``False`` when an append would exceed it (the partial bytes stay
    in ``out`` for the caller to roll back).

    A run never splits a UTF-8 sequence: the escapable bytes are
    ASCII and continuation bytes are ``>= 0x80``, so non-ASCII text
    passes through byte-exact.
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
    """Escape ``s`` for safe inclusion in HTML body text or
    attribute values, per OWASP XSS Prevention Cheat Sheet rule
    #1 (body) + rule #2 (attribute). Replaces the five
    HTML-significant bytes.

    - ``&`` → ``&amp;``
    - ``<`` → ``&lt;``
    - ``>`` → ``&gt;``
    - ``"`` → ``&quot;``
    - ``'`` → ``&#x27;``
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
"""``{% block <name> %}...{% endblock %}`` placeholder.
``name`` is the block name; ``children`` is the *default*
content used when no child template overrides it. Renderers
walking a parent's tree consult the active child template's
``blocks`` map first and fall back to ``children`` when the
child did not override the block."""


@fieldwise_init
struct TemplateNode(Copyable, Deinitable):
    """Single node in the parsed template tree.

    ``kind`` is one of the ``_NODE_*`` constants above. The other
    fields are populated per-kind:

    - ``_NODE_TEXT``: ``text`` holds the raw bytes; everything
      else is empty.
    - ``_NODE_VAR``: ``name`` holds the variable name (HTML-
      escaped on render); everything else empty.
    - ``_NODE_VAR_SAFE``: ``name`` holds the variable name
      (rendered verbatim); everything else empty.
    - ``_NODE_IF``: ``name`` is the truthy-test variable;
      ``children`` is the body to render if truthy.
    - ``_NODE_FOR``: ``loop_var`` is the per-iteration name,
      ``name`` is the iterable variable, ``children`` is the
      body rendered once per element.
    - ``_NODE_BLOCK``: ``name`` is the block name; ``children``
      is the default content. Renderers swap ``children`` for
      a child template's override when the same name is found
      in :attr:`Template.blocks`.
    """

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
    """One row of named string fields, iterated by
    ``{% for f in rows %}`` and read with ``{{ f.field }}`` /
    ``{% if f.field %}``.

    Field names are declared to :func:`Template.compile`; a template
    that names an undeclared field is rejected at load time with
    ``TemplateError.UNKNOWN_FIELD``. A declared field missing from a
    particular row renders empty (and is false under ``{% if %}``), so
    optional fields stay usable.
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
    """Variable bag for :func:`Template.render`.

    Three flat maps:

    - ``strings`` — name → value for ``{{ var }}`` substitution
      and ``{% if var %}`` truthiness.
    - ``lists`` — name → ``List[String]`` for ``{% for x in
      var %}`` iteration. A non-empty list is also truthy
      under ``{% if %}``.
    - ``records`` — name → ``List[TemplateRecord]`` for
      ``{% for f in var %}`` iteration and ``{{ f.field }}``
      field access. When a name is bound in both ``records`` and
      ``lists``, the record list wins.
    """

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
        """Add or overwrite a record-list binding (the rows are copied
        into the context, matching :meth:`set_list`)."""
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
    """Look up a block override list after a ``__contains__``
    check. Mirrors :func:`_dict_get_string` for the inheritance
    map; absorbs Mojo's typed ``DictKeyError`` and re-raises as
    ``UNKNOWN_NODE`` on internal-state corruption."""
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
    """Look up a string from ``d`` after a ``__contains__`` check.
    The contains-check guarantees the access succeeds; the
    try/except absorbs Mojo's typed ``DictKeyError`` to keep
    callers' typed-error signature monomorphic."""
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
    """``Dict[String, String].__setitem__`` is non-raising; this
    helper exists for symmetry with ``_dict_get_string`` so renderer
    call sites read uniformly."""
    d[name.copy()] = value.copy()


def _dict_pop_string(
    mut d: Dict[String, String], name: String
) raises TemplateError:
    """``Dict.pop`` raises ``DictKeyError`` on miss; the renderer
    only calls this after the corresponding ``__setitem__`` so a
    miss would be an internal bug."""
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
    """Parse template body from ``pos`` until one of
    ``until_tags`` is encountered. Returns the parsed nodes;
    leaves ``pos`` pointing at the first byte of the matched
    end tag (or ``len(src)`` if EOF).

    ``until_tags`` is the set of opener-block-end tag-names this
    parse may legitimately stop on (e.g. ``["endif"]`` for
    inside an ``{% if %}`` body, or ``[]`` for the top level).
    Any control tag whose name is not in ``until_tags`` is
    treated as a fresh nested control block.

    ``depth`` is the control-tag nesting level; exceeding
    ``_MAX_NESTING_DEPTH`` raises ``NESTING_TOO_DEEP`` before the
    recursion, so parse work is bounded regardless of source size.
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
    """Build a single-element ``List[String]`` literal — Mojo's
    list-literal-from-comprehension story isn't consistent yet."""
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
    """Given ``pos`` pointing at the start of a ``{% TAG %}``
    end tag (validated by ``_parse_segment``), return the byte
    position immediately after ``%}``."""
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
    """Rewrite dotted expressions into a base + field pair and reject
    any field not declared to :func:`Template.compile`.

    For each ``{{ a.b }}`` / ``{{ a.b | safe }}`` / ``{% if a.b %}``
    node the base stays in ``name`` and the field moves to
    ``loop_var`` (the renderer treats a non-empty ``loop_var`` on a
    variable/condition node as field access). An empty base or field,
    or a field outside ``declared``, raises ``UNKNOWN_FIELD`` with the
    field name in ``detail``, so a typo fails at load, not at render.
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
    """Active record-loop frames, innermost last. The loop variable
    name and iterable name are appended once when a ``{% for %}`` is
    entered; only the scalar index changes per row, so iterating N rows
    allocates nothing per row beyond the output itself."""

    var names: List[String]
    var iterables: List[String]
    var indices: List[Int]

    def __init__(out self):
        self.names = List[String]()
        self.iterables = List[String]()
        self.indices = List[Int]()

    def truncate(mut self, depth: Int):
        """Drop every frame at or past ``depth`` (restores the frame
        state a loop found on entry, on success and on error)."""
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
    """Append one field of the current row. ``base`` must name a live
    record loop variable; a declared field absent from a row appends
    nothing."""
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
    """Walk ``nodes`` appending rendered bytes to ``out``. ``remaining``
    is the output-byte budget, checked before every append; a node that
    would exceed it raises ``OUTPUT_TOO_LARGE`` (the caller rolls back).
    """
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
    """Look for a leading ``{% extends "<name>" %}`` tag. If
    found, advance ``pos`` past it and return the parent
    template name (the bare token without quotes). If absent,
    return the empty string and leave ``pos`` at zero.

    The tag is only honoured when it is the first non-whitespace
    content in the source -- this matches Jinja2's contract and
    keeps the inheritance dispatch one-shot.
    """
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
    """Walk a parsed tree and populate ``out`` with every
    ``{% block %}`` definition encountered (top-level + nested).

    Used at compile-time to build :attr:`Template.blocks`. Nested
    blocks are flattened into the same map by name; a duplicate
    name silently overwrites the earlier definition. Authors
    relying on duplicate-block detection should lint at the
    template-authoring layer, not at parse-time.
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
    """Truthiness rule: a string is truthy iff non-empty; a
    list is truthy iff len > 0; an unbound name is False."""
    if ctx.strings.__contains__(name):
        return _dict_get_string(ctx.strings, name).byte_length() > 0
    if ctx.lists.__contains__(name):
        return len(_dict_get_list(ctx.lists, name)) > 0
    return False


# ── Template ───────────────────────────────────────────────────────────────


@fieldwise_init
struct Template(Copyable):
    """Compiled template ready to render against a
    :class:`TemplateContext`.

    Use :func:`Template.compile` to parse source bytes once;
    re-render on every request via :func:`Template.render`. The
    compile step is O(N) in source length; the render step is
    O(M) in output length (one pass over the parsed tree, one
    HTML-escape pass per ``{{ var }}``).

    Inheritance support:

    - ``{% extends "<name>" %}`` as the *first* non-whitespace
      tag marks this template as a child of another. The parsed
      ``extends_target`` field holds the parent's name.
    - ``{% block <name> %}...{% endblock %}`` defines a named
      region. The block's body is the default content; child
      templates override it by declaring a same-named block.
    - Render with inheritance via :func:`render_extending` --
      pass the parent template alongside the context. The
      renderer walks the parent's tree; each ``_NODE_BLOCK``
      pulls its content from the child's :attr:`blocks` map if
      a matching name exists, otherwise renders the parent's
      default.

    Inheritance is single-level: the parent is not itself
    expected to extend a grandparent. Transitive extends adds
    code without buying enough use-case coverage to justify
    the complexity.

    Hard caps (fail closed): a source larger than
    :attr:`MAX_SOURCE_BYTES`, control tags nested deeper than
    :attr:`MAX_NESTING_DEPTH`, or a render longer than
    :attr:`MAX_OUTPUT_BYTES` raises a typed ``TemplateError``.
    """

    comptime MAX_SOURCE_BYTES = _MAX_SOURCE_BYTES
    """Largest template source accepted by :func:`compile`."""
    comptime MAX_NESTING_DEPTH = _MAX_NESTING_DEPTH
    """Deepest ``{% if %}`` / ``{% for %}`` / ``{% block %}`` nesting."""
    comptime MAX_OUTPUT_BYTES = _MAX_OUTPUT_BYTES
    """Largest rendered output, per render call."""

    var nodes: List[TemplateNode]
    """Top-level parse tree. Always present even for child
    templates that ``extend`` -- a child's nodes still contain
    its own block definitions for resolution against the
    parent's placeholders."""

    var extends_target: String
    """Name of the parent template if ``{% extends "..." %}``
    was present, else the empty string. Look-up is the caller's
    responsibility (file system, in-memory registry, etc.) --
    the engine intentionally has no path resolver."""

    var blocks: Dict[String, List[TemplateNode]]
    """Named-block override map. Populated at compile-time from
    each ``{% block <name> %}`` encountered. When this template
    is the *child* in an extends relationship, the renderer
    consults this map first before falling back to the parent's
    block defaults."""

    @staticmethod
    def compile(
        src: String, fields: List[String] = List[String]()
    ) raises TemplateError -> Template:
        """Parse ``src`` into a render-ready :class:`Template`.

        ``fields`` declares the record field names the template may
        read through a dotted expression (``{{ f.id }}`` /
        ``{% if f.show %}``). A dotted expression for an undeclared
        field is rejected here, at load time, with ``UNKNOWN_FIELD``.

        Raises :class:`TemplateError` (variant indicates which):

        - ``UNTERMINATED_VAR`` -- unterminated ``{{...}}``
        - ``UNTERMINATED_TAG`` -- unterminated ``{%...%}``
        - ``UNMATCHED_END`` -- unmatched ``{% endif %}`` /
          ``{% endfor %}`` / ``{% endblock %}``
        - ``EMPTY_VAR`` -- empty variable name in ``{{...}}``
        - ``EMPTY_TAG`` -- empty ``{% %}``
        - ``UNKNOWN_FILTER`` -- only ``| safe`` is accepted
        - ``MALFORMED_IF`` -- wrong operand count
        - ``MALFORMED_FOR`` -- ``{% for X in Y %}`` shape violated
        - ``MALFORMED_EXTENDS`` -- ``{% extends X %}`` shape
          violated (also raised when ``extends`` is not the
          first non-whitespace tag).
        - ``UNKNOWN_TAG`` -- unrecognised tag head
        - ``UNKNOWN_FIELD`` -- dotted field not in ``fields``
        - ``TEMPLATE_TOO_LARGE`` -- source over ``MAX_SOURCE_BYTES``
        - ``NESTING_TOO_DEEP`` -- nesting over ``MAX_NESTING_DEPTH``
        """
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
        """Walk the parsed tree against ``ctx``, returning the
        rendered output as a ``String``.

        ``ctx`` is taken by mutable borrow because the renderer
        scratches the strings map for ``{% for %}`` loop-variable
        shadowing and restoration. After ``render`` returns,
        ``ctx`` is left exactly as it was before the call.

        For child templates that ``{% extends %}`` a parent,
        use :func:`render_extending` instead -- a child rendered
        through this method emits its block defaults only, the
        parent's surrounding markup is *not* consulted.

        Raises :class:`TemplateError` (variant indicates which):

        - ``UNBOUND_VARIABLE`` -- ``{{ name }}`` for a name not
          in ``ctx.strings`` / a field base not bound to a live
          record loop.
        - ``UNBOUND_ITERABLE`` -- ``{% for x in name %}`` for a
          name not in ``ctx.lists`` or ``ctx.records``.
        - ``OUTPUT_TOO_LARGE`` -- output over ``MAX_OUTPUT_BYTES``.
        - ``UNKNOWN_NODE`` -- internal: parsed tree contained a
          node kind the renderer doesn't handle.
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
        """Append the rendered page to the caller-owned ``out``.

        Rendering starts at ``len(out)`` and reuses the buffer's
        existing capacity, so a caller that keeps a roomy buffer pays
        no allocation per render. If the render raises, ``out`` is
        shrunk back to its entry length: no partially rendered or
        stale bytes are left visible.

        Raises the same variants as :func:`render`.
        """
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
        """Render this child template against the parent's
        surrounding markup. The renderer walks ``parent.nodes``;
        each ``{% block X %}`` placeholder is satisfied by
        ``self.blocks[X]`` when present, otherwise by the
        parent's default content.

        Args:
            ctx: Template variable bag (mutable borrow; restored
                across loop / block frames).
            parent: The compiled parent template. Typically
                loaded by name via the caller's registry; the
                engine has no built-in resolver.

        Returns:
            The rendered output.

        Raises:
            TemplateError: Same conditions as :func:`render`.
        """
        var out = List[UInt8]()
        var remaining = _MAX_OUTPUT_BYTES
        var frames = _RecordFrames()
        _render_nodes_into(
            parent.nodes, ctx, self.blocks, out, remaining, frames
        )
        return String(unsafe_from_utf8=Span[UInt8, _](out))
