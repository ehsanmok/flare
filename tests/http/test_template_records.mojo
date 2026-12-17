"""Tests for record loops, field access, escaping and ``render_into``
in :mod:`flare.http.template`.

A record is a row of named string fields
(:class:`TemplateRecord`), bound per name with
:meth:`TemplateContext.set_records`. ``{% for f in rows %}`` iterates
the rows and ``{{ f.field }}`` / ``{% if f.field %}`` read a named
field. The field names a template may use are declared to
:meth:`Template.compile`, so a template that reads a field the
records do not have is rejected when the template is loaded, with
``TemplateError.UNKNOWN_FIELD``, not when it is rendered.

Field values are HTML-escaped by default; ``| safe`` remains the
explicit raw form. Escaping is exercised over long runs of safe
bytes mixed with every escapable byte and multi-byte UTF-8.

:meth:`Template.render_into` appends the page to a caller-owned
``List[UInt8]``. Reusing that buffer across render calls must not
reallocate it, must not expose bytes from an earlier render, and
must leave the buffer untouched when the render fails.

Template source size, control-tag nesting depth and rendered output
size are capped. Exceeding a cap raises a typed ``TemplateError``
instead of parsing or emitting a truncated result.
"""

from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_true,
)

from flare.http import HttpClient, HttpServer, Request, Response, ok
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server

from flare.http.template import (
    Template,
    TemplateContext,
    TemplateError,
    TemplateRecord,
    html_escape,
)


# ── helpers ────────────────────────────────────────────────────────────────


def _fields() -> List[String]:
    var names = List[String]()
    names.append(String("id"))
    names.append(String("message"))
    names.append(String("show"))
    return names^


def _fortune(id: String, message: String) -> TemplateRecord:
    var row = TemplateRecord()
    row.set(String("id"), id)
    row.set(String("message"), message)
    return row^


def _flagged(id: String, message: String, show: String) -> TemplateRecord:
    var row = _fortune(id, message)
    row.set(String("show"), show)
    return row^


def _to_string(buf: List[UInt8]) -> String:
    return String(unsafe_from_utf8=Span[UInt8, _](buf))


def _repeat(byte: UInt8, count: Int) -> String:
    var out = String(capacity_bytes=count)
    for _ in range(count):
        out += chr(Int(byte))
    return out^


def _sort_by_message(mut rows: List[TemplateRecord]) raises:
    """Insertion sort, mirroring what a caller does with a query
    result before rendering it."""
    for i in range(1, len(rows)):
        var j = i
        while (
            j > 0 and rows[j].fields["message"] < rows[j - 1].fields["message"]
        ):
            var held = rows[j].copy()
            rows[j] = rows[j - 1].copy()
            rows[j - 1] = held^
            j -= 1


def _fortunes_source() -> String:
    return String(
        "<table>"
        "{% for f in fortunes %}"
        "<tr><td>{{ f.id }}</td><td>{{ f.message }}</td></tr>"
        "{% endfor %}"
        "</table>"
    )


def _fortunes_rows() -> List[TemplateRecord]:
    var rows = List[TemplateRecord]()
    rows.append(_fortune(String("12"), String("<script>alert('x')</script>")))
    rows.append(_fortune(String("7"), String("Apple pie")))
    rows.append(_fortune(String("3"), String('Lemon & "lime"')))
    return rows^


def _fortunes_context() raises -> TemplateContext:
    var rows = _fortunes_rows()
    _sort_by_message(rows)
    var ctx = TemplateContext()
    ctx.set_records(String("fortunes"), rows)
    return ctx^


def _expected_fortunes_page() -> String:
    return String(
        "<table>"
        "<tr><td>12</td>"
        "<td>&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;</td></tr>"
        "<tr><td>7</td><td>Apple pie</td></tr>"
        "<tr><td>3</td><td>Lemon &amp; &quot;lime&quot;</td></tr>"
        "</table>"
    )


def _next(mut state: UInt32) -> UInt32:
    state ^= state << 13
    state ^= state >> 17
    state ^= state << 5
    return state


# ── record loops and field access ──────────────────────────────────────────


def test_record_loop_renders_named_fields() raises:
    var t = Template.compile(
        String(
            "{% for f in fortunes %}{{ f.id }}={{ f.message }};{% endfor %}"
        ),
        _fields(),
    )
    var rows = List[TemplateRecord]()
    rows.append(_fortune(String("1"), String("one")))
    rows.append(_fortune(String("2"), String("two")))
    var ctx = TemplateContext()
    ctx.set_records(String("fortunes"), rows)
    assert_equal(t.render(ctx), String("1=one;2=two;"))


def test_record_field_access_is_html_escaped_by_default() raises:
    var t = Template.compile(
        String("{% for f in rows %}{{ f.message }}{% endfor %}"), _fields()
    )
    var rows = List[TemplateRecord]()
    rows.append(
        _fortune(
            String("1"),
            String("<script>alert(\"x\")</script> & 'q'"),
        )
    )
    var ctx = TemplateContext()
    ctx.set_records(String("rows"), rows)
    assert_equal(
        t.render(ctx),
        String(
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp;"
            " &#x27;q&#x27;"
        ),
    )


def test_record_field_safe_filter_emits_raw_markup() raises:
    var t = Template.compile(
        String("{% for f in rows %}{{ f.message | safe }}{% endfor %}"),
        _fields(),
    )
    var rows = List[TemplateRecord]()
    rows.append(_fortune(String("1"), String("<b>bold</b>")))
    var ctx = TemplateContext()
    ctx.set_records(String("rows"), rows)
    assert_equal(t.render(ctx), String("<b>bold</b>"))


def test_record_field_condition_uses_value_truthiness() raises:
    var t = Template.compile(
        String(
            "{% for f in rows %}"
            "{% if f.show %}{{ f.message }};{% endif %}"
            "{% endfor %}"
        ),
        _fields(),
    )
    var rows = List[TemplateRecord]()
    rows.append(_flagged(String("1"), String("shown"), String("yes")))
    rows.append(_flagged(String("2"), String("hidden"), String("")))
    var ctx = TemplateContext()
    ctx.set_records(String("rows"), rows)
    assert_equal(t.render(ctx), String("shown;"))


def test_unknown_field_fails_when_the_template_is_loaded() raises:
    var variant = 0
    var detail = String("")
    try:
        var _t = Template.compile(
            String("{% for f in rows %}{{ f.missing_field }}{% endfor %}"),
            _fields(),
        )
    except e:
        variant = e._variant
        detail = e.detail.copy()
    assert_equal(variant, TemplateError.UNKNOWN_FIELD._variant)
    assert_true("missing_field" in detail)


def test_declared_field_loads_without_a_context() raises:
    var t = Template.compile(
        String("{% for f in rows %}{{ f.id }}{{ f.message }}{% endfor %}"),
        _fields(),
    )
    var ctx = TemplateContext()
    var rows = List[TemplateRecord]()
    ctx.set_records(String("rows"), rows)
    assert_equal(t.render(ctx), String(""))


def test_unbound_records_iterable_raises() raises:
    var t = Template.compile(
        String("{% for f in fortunes %}{{ f.id }}{% endfor %}"), _fields()
    )
    var ctx = TemplateContext()
    var variant = 0
    try:
        var _s = t.render(ctx)
    except e:
        variant = e._variant
    assert_equal(variant, TemplateError.UNBOUND_ITERABLE._variant)


def test_string_list_loop_still_renders() raises:
    var t = Template.compile(String("[{% for x in xs %}{{ x }};{% endfor %}]"))
    var ctx = TemplateContext()
    var xs = List[String]()
    xs.append(String("a"))
    xs.append(String("b"))
    ctx.set_list(String("xs"), xs)
    assert_equal(t.render(ctx), String("[a;b;]"))


# ── fortunes-style page ────────────────────────────────────────────────────


def test_fortunes_page_renders_sorted_escaped_rows() raises:
    var t = Template.compile(_fortunes_source(), _fields())
    var ctx = _fortunes_context()
    assert_equal(t.render(ctx), _expected_fortunes_page())


def test_fortunes_page_served_over_http() raises:
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = Int(srv.local_addr().port)
    var pid = fork_server(srv^, _serve_fortunes)
    var body: String
    var status: Int
    try:
        var resp = HttpClient().send(
            Request(
                method="GET",
                url="http://127.0.0.1:" + String(port) + "/fortunes",
            )
        )
        status = Int(resp.status)
        body = resp.text()
    except e:
        status = 0
        body = String(e)
    kill_forked_server(pid)
    assert_equal(status, 200)
    assert_equal(body, _expected_fortunes_page())


def _serve_fortunes(req: Request) raises -> Response:
    var t = Template.compile(_fortunes_source(), _fields())
    var ctx = _fortunes_context()
    var out = List[UInt8]()
    t.render_into(ctx, out)
    return ok(_to_string(out))


# ── render_into ────────────────────────────────────────────────────────────


def test_render_into_appends_to_existing_buffer() raises:
    var t = Template.compile(_fortunes_source(), _fields())
    var ctx = _fortunes_context()
    var out = List[UInt8]()
    for c in "PRE:".as_bytes():
        out.append(c)
    t.render_into(ctx, out)
    assert_equal(_to_string(out), String("PRE:") + _expected_fortunes_page())


def test_render_matches_render_into() raises:
    var t = Template.compile(_fortunes_source(), _fields())
    var ctx = _fortunes_context()
    var expected = t.render(ctx)
    var out = List[UInt8]()
    t.render_into(ctx, out)
    assert_equal(_to_string(out), expected)


def test_render_into_reuses_caller_buffer() raises:
    var t = Template.compile(_fortunes_source(), _fields())
    var ctx = _fortunes_context()
    var expected = t.render(ctx)
    var roomy = expected.byte_length() * 2 + 64
    var out = List[UInt8](capacity=roomy)
    var capacity_before = out.capacity()
    var addr_before = Int(out.unsafe_ptr())

    t.render_into(ctx, out)
    assert_equal(_to_string(out), expected)
    # The caller supplied enough room, so the render must not grow it.
    assert_equal(out.capacity(), capacity_before)

    var capacity_after_first = out.capacity()
    out.clear()
    t.render_into(ctx, out)
    assert_equal(_to_string(out), expected)
    assert_equal(out.capacity(), capacity_after_first)
    assert_true(Int(out.unsafe_ptr()) == addr_before)


def test_render_into_does_not_expose_stale_buffer_bytes() raises:
    var t = Template.compile(_fortunes_source(), _fields())
    var ctx = _fortunes_context()
    var out = List[UInt8](capacity=4096)
    for c in "STALE-SECRET-PREVIOUS-RESPONSE".as_bytes():
        out.append(c)
    out.clear()
    t.render_into(ctx, out)
    var rendered = _to_string(out)
    assert_equal(rendered, _expected_fortunes_page())
    assert_false("STALE-SECRET" in rendered)


# ── escaping over runs of safe bytes ───────────────────────────────────────


def test_bulk_escape_matches_html_escape_over_long_mixed_value() raises:
    var value = String(capacity_bytes=8192)
    for _ in range(8):
        for _ in range(256):
            value += "safe-run-"
        value += String("<>&\"'")
        value += String("é世")
    var t = Template.compile(
        String("{% for f in rows %}{{ f.message }}{% endfor %}"), _fields()
    )
    var rows = List[TemplateRecord]()
    rows.append(_fortune(String("1"), value))
    var ctx = TemplateContext()
    ctx.set_records(String("rows"), rows)
    var rendered = t.render(ctx)
    assert_equal(rendered, html_escape(value))
    assert_false("<" in rendered)
    assert_false(">" in rendered)
    assert_false('"' in rendered)
    assert_true("é世" in rendered)


def test_field_value_utf8_survives_escaping() raises:
    var t = Template.compile(
        String("{% for f in rows %}{{ f.message }}{% endfor %}"), _fields()
    )
    var rows = List[TemplateRecord]()
    rows.append(_fortune(String("1"), String("Grüße, 世界 <ok>")))
    var ctx = TemplateContext()
    ctx.set_records(String("rows"), rows)
    assert_equal(t.render(ctx), String("Grüße, 世界 &lt;ok&gt;"))


# ── bounded template, nesting and output ───────────────────────────────────


def test_template_source_size_limit_fails_closed() raises:
    var size = Template.MAX_SOURCE_BYTES + 1
    var src = _repeat(UInt8(ord("a")), size)
    var variant = 0
    try:
        var _t = Template.compile(src)
    except e:
        variant = e._variant
    assert_equal(variant, TemplateError.TEMPLATE_TOO_LARGE._variant)


def test_nesting_depth_limit_fails_closed() raises:
    var modest = String(capacity_bytes=256)
    for _ in range(8):
        modest += "{% if x %}"
    modest += "ok"
    for _ in range(8):
        modest += "{% endif %}"
    var compiled = Template.compile(modest)
    var ctx = TemplateContext()
    ctx.set(String("x"), String("yes"))
    assert_equal(compiled.render(ctx), String("ok"))

    var depth = Template.MAX_NESTING_DEPTH + 1
    var deep = String(capacity_bytes=depth * 32 + 16)
    for _ in range(depth):
        deep += "{% if x %}"
    deep += "ok"
    for _ in range(depth):
        deep += "{% endif %}"
    var variant = 0
    try:
        var _t = Template.compile(deep)
    except e:
        variant = e._variant
    assert_equal(variant, TemplateError.NESTING_TOO_DEEP._variant)


def _oversized_rows() -> List[TemplateRecord]:
    var chunk = Template.MAX_OUTPUT_BYTES // 2 + 1
    var rows = List[TemplateRecord]()
    for _ in range(2):
        rows.append(_fortune(String("1"), _repeat(UInt8(ord("a")), chunk)))
    return rows^


def test_output_size_limit_fails_closed() raises:
    var t = Template.compile(
        String("{% for f in fortunes %}{{ f.message | safe }}{% endfor %}"),
        _fields(),
    )
    var ctx = TemplateContext()
    ctx.set_records(String("fortunes"), _oversized_rows())

    var render_variant = 0
    try:
        var _s = t.render(ctx)
    except e:
        render_variant = e._variant
    assert_equal(render_variant, TemplateError.OUTPUT_TOO_LARGE._variant)

    var out = List[UInt8]()
    var into_variant = 0
    try:
        t.render_into(ctx, out)
    except e:
        into_variant = e._variant
    assert_equal(into_variant, TemplateError.OUTPUT_TOO_LARGE._variant)


def test_failed_render_into_leaves_caller_buffer_unchanged() raises:
    var t = Template.compile(
        String(
            "<p>{% for f in fortunes %}{{ f.message | safe }}{% endfor %}</p>"
        ),
        _fields(),
    )
    var ctx = TemplateContext()
    ctx.set_records(String("fortunes"), _oversized_rows())
    var out = List[UInt8]()
    for c in "PREFIX".as_bytes():
        out.append(c)
    var variant = 0
    try:
        t.render_into(ctx, out)
    except e:
        variant = e._variant
    assert_equal(variant, TemplateError.OUTPUT_TOO_LARGE._variant)
    assert_equal(_to_string(out), String("PREFIX"))


# ── adversarial input ──────────────────────────────────────────────────────


def test_arbitrary_template_bytes_never_crash() raises:
    """Arbitrary bytes either load and render or raise a typed
    template error; they never abort the process."""
    var fields = _fields()
    var alphabet = List[UInt8]()
    for c in "{}%<>/&\"' iforendlab\n\t.-_0123456789".as_bytes():
        alphabet.append(c)
    var state = UInt32(2463534242)
    var rendered = 0
    var over_cap = False
    for _ in range(400):
        var size = Int(_next(state) % UInt32(96))
        var src = String(capacity_bytes=size + 1)
        for _ in range(size):
            src += chr(Int(alphabet[Int(_next(state)) % len(alphabet)]))
        try:
            var t = Template.compile(src, fields)
            var ctx = TemplateContext()
            ctx.set(String("x"), String("yes"))
            var rows = List[TemplateRecord]()
            rows.append(_flagged(String("1"), String("a<b"), String("yes")))
            ctx.set_records(String("fortunes"), rows)
            var out = List[UInt8]()
            t.render_into(ctx, out)
            rendered += 1
            over_cap = len(out) > Template.MAX_OUTPUT_BYTES
            _ = t.render(ctx)
        except:
            pass
    assert_false(over_cap)

    var seeds = List[String]()
    seeds.append(String("plain"))
    seeds.append(String("{{ x }}"))
    seeds.append(
        String("{% for f in fortunes %}{{ f.id }}{{ f.message }}{% endfor %}")
    )
    seeds.append(String("{% if x %}{{ x }}{% endif %}"))
    for i in range(len(seeds)):
        var t = Template.compile(seeds[i], fields)
        var ctx = TemplateContext()
        ctx.set(String("x"), String("yes"))
        var rows = List[TemplateRecord]()
        rows.append(_fortune(String("1"), String("a<b")))
        ctx.set_records(String("fortunes"), rows)
        var out = List[UInt8]()
        t.render_into(ctx, out)
        rendered += 1
        assert_equal(_to_string(out), t.render(ctx))
    assert_true(rendered > 0)


def test_arbitrary_field_values_render_escaped() raises:
    var fields = _fields()
    var fragments = List[String]()
    fragments.append(String("a"))
    fragments.append(String("Z"))
    fragments.append(String("0"))
    fragments.append(String(" "))
    fragments.append(String("<"))
    fragments.append(String(">"))
    fragments.append(String("&"))
    fragments.append(String('"'))
    fragments.append(String("'"))
    fragments.append(String("é"))
    fragments.append(String("世"))
    fragments.append(String("\n"))
    fragments.append(String("-"))
    var t = Template.compile(
        String("{% for f in rows %}{{ f.message }}{% endfor %}"), fields
    )
    var raw_src = Template.compile(
        String("{% for f in rows %}{{ f.message | safe }}{% endfor %}"), fields
    )
    var state = UInt32(991948530)
    for _ in range(200):
        var value = String(capacity_bytes=64)
        var n = Int(_next(state) % UInt32(48))
        for _ in range(n):
            value += fragments[Int(_next(state)) % len(fragments)]
        var rows = List[TemplateRecord]()
        rows.append(_fortune(String("1"), value))
        var ctx = TemplateContext()
        ctx.set_records(String("rows"), rows)
        var rendered = t.render(ctx)
        assert_equal(rendered, html_escape(value))
        assert_equal(raw_src.render(ctx), value)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
