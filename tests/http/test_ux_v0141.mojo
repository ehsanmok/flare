"""Unit and integration tests for Flare v0.14.1 idiomatic zero-unsafe Mojo UX APIs."""

from std.collections import List, Optional
from std.collections.span import Span
from std.testing import assert_equal, assert_false, assert_true

from flare.http import (
    Delay,
    Extracted,
    Handler,
    HttpServer,
    Method,
    PathInt,
    Request,
    Response,
    Router,
    SharedState,
    Template,
    TemplateError,
    TemplateFieldWriter,
    TemplateRows,
    TlsReloader,
    defer_after,
    ok,
    ok_html,
)
from flare.http.handler import HandlerExtractor
from flare.net import IpAddr, SocketAddr
from flare.pg import (
    PgConfig,
    PgError,
    PgErrorKind,
    PgParams,
    PgPool,
    PgResult,
    PgResultHandler,
    defer_pg,
    pg_error_response,
)
from flare.runtime.shared_cache import SharedCache
from flare.tls.acceptor import TlsServerConfig


@fieldwise_init
struct _EchoUrlHandler(Copyable, Handler):
    var tag: String

    def serve(self, req: Request) raises -> Response:
        return Response.text(self.tag + ":" + req.method + ":" + req.url)


@fieldwise_init
struct _NonDefaultDep(Copyable):
    var label: String


@fieldwise_init
struct _SharedStateHandler(HandlerExtractor):
    var id: PathInt["id"]
    var dep: SharedState[_NonDefaultDep]

    def __init__(out self):
        self.id = PathInt["id"]()
        self.dep = SharedState[_NonDefaultDep]()

    def serve(self, req: Request) raises -> Response:
        return Response.text(self.dep.get().label + ":" + String(self.id.value))


def test_router_mount_handler_fallback_any_route() raises:
    var r = Router()
    r.mount_handler("/static", _EchoUrlHandler("strip"), strip_prefix=True)
    r.mount_handler(
        "/benchmark.BenchmarkService",
        _EchoUrlHandler("keep"),
        strip_prefix=False,
    )
    r.any("/health", _EchoUrlHandler("any"))
    r.route(Method.PUT, "/item/:id", _EchoUrlHandler("route"))
    r.fallback(_EchoUrlHandler("fb"))

    var r1 = r.serve(Request.test_get("/static/js/app.js?v=1"))
    assert_equal(r1.text(), "strip:GET:/js/app.js?v=1")

    var r2 = r.serve(
        Request(method=Method.POST, url="/benchmark.BenchmarkService/GetSum")
    )
    assert_equal(r2.text(), "keep:POST:/benchmark.BenchmarkService/GetSum")

    var r3 = r.serve(Request(method=Method.DELETE, url="/health"))
    assert_equal(r3.text(), "any:DELETE:/health")

    var r4 = r.serve(Request(method=Method.PUT, url="/item/42"))
    assert_equal(r4.text(), "route:PUT:/item/42")

    var r5 = r.serve(Request.test_get("/missing"))
    assert_equal(r5.text(), "fb:GET:/missing")


def test_shared_state_non_defaultable() raises:
    var proto = _SharedStateHandler()
    proto.dep = SharedState[_NonDefaultDep](_NonDefaultDep("pool-ok"))
    var r = Router()
    r.get("/items/:id", Extracted[_SharedStateHandler](proto^))
    var resp = r.serve(Request.test_get("/items/99"))
    assert_equal(resp.status, 200)
    assert_equal(resp.text(), "pool-ok:99")


def test_request_and_response_helpers() raises:
    var req = Request.test_get("/search?limit=25&bad=xyz&neg=-7#frag")
    assert_equal(String(req.path()), "/search")
    assert_equal(String(req.query_string()), "limit=25&bad=xyz&neg=-7")
    assert_equal(req.query_int("limit").value(), 25)
    assert_equal(req.query_int("neg").value(), -7)
    assert_false(Bool(req.query_int("bad")))
    assert_false(Bool(req.query_int("absent")))
    assert_equal(req.query_int_or("bad", 10), 10)
    assert_equal(req.query_int_or("limit", 10), 25)

    req.params_mut()["id"] = "123"
    assert_equal(req.param_opt("id").value(), "123")
    assert_equal(req.param_or("missing", "def"), "def")
    assert_equal(req.param_int("id").value(), 123)
    assert_false(Bool(req.param_int("missing")))

    # Valid UTF-8 (ASCII + 2/3/4-byte sequences)
    var valid_body = String("hello \u00e9 \u4e16 \U0001F600")
    var req_u = Request.test_post("/echo", valid_body)
    assert_equal(len(req_u.body_span()), valid_body.byte_length())
    assert_equal(String(req_u.body_utf8()), valid_body)
    assert_equal(req_u.text_strict(), valid_body)

    # Invalid UTF-8 (overlong C0 80 and UTF-16 surrogate ED A0 80)
    var bad1 = List[UInt8]()
    bad1.append(0xC0)
    bad1.append(0x80)
    var req_b1 = Request(method=Method.POST, url="/", body=bad1^)
    var raised1 = False
    try:
        _ = req_b1.body_utf8()
    except:
        raised1 = True
    assert_true(raised1)

    var bad2 = List[UInt8]()
    bad2.append(0xED)
    bad2.append(0xA0)
    bad2.append(0x80)
    var req_b2 = Request(method=Method.POST, url="/", body=bad2^)
    var raised2 = False
    try:
        _ = req_b2.text_strict()
    except:
        raised2 = True
    assert_true(raised2)

    # Response factories
    var e404 = Response.empty(404)
    assert_equal(e404.status, 404)
    assert_equal(e404.reason, "Not Found")
    assert_equal(Response.no_content().status, 204)
    var rt = Response.text("hi", status=201)
    assert_equal(rt.status, 201)
    assert_equal(rt.headers.get("Content-Type"), "text/plain; charset=utf-8")
    assert_equal(rt.text(), "hi")
    var rh = Response.html("<b>x</b>")
    assert_equal(rh.headers.get("Content-Type"), "text/html; charset=utf-8")
    assert_equal(rh.text(), "<b>x</b>")
    assert_equal(ok_html("<p>ok</p>").text(), "<p>ok</p>")

    var hb = List[UInt8]()
    hb.extend("<hr>".as_bytes())
    assert_equal(Response.html_bytes(hb^).text(), "<hr>")
    var jb = List[UInt8]()
    jb.extend('{"ok":true}'.as_bytes())
    var rj = Response.json_bytes(jb^)
    assert_equal(rj.headers.get("Content-Type"), "application/json")
    assert_equal(rj.text(), '{"ok":true}')
    var bb = List[UInt8]()
    bb.extend("bin".as_bytes())
    var rb = Response.bytes(bb^, "application/custom", status=202)
    assert_equal(rb.status, 202)
    assert_equal(rb.headers.get("Content-Type"), "application/custom")

    # defer_after
    var imm = defer_after(0, Response.text("now"))
    assert_false(imm.is_deferred())
    assert_equal(imm.text(), "now")
    var defr = defer_after(5, Response.text("later"))
    assert_true(defr.is_deferred())


def test_shared_cache_span_and_get_bytes() raises:
    var cache = SharedCache(max_entries=64, max_bytes=4096)
    var k = "key-1".as_bytes()
    var v = "val-1".as_bytes()
    assert_true(cache.put(k, v, 5000))
    var got = cache.get_bytes(k)
    assert_true(Bool(got))
    assert_equal(len(got.value()), 5)
    var got2 = cache.get_bytes("key-1")
    assert_true(Bool(got2))
    assert_true(cache.invalidate(k))
    assert_false(Bool(cache.get_bytes("key-1")))


struct _SampleRows(TemplateRows):
    def __init__(out self):
        pass

    def row_count(self) -> Int:
        return 1

    def write_field[
        o: MutOrigin
    ](
        self,
        row: Int,
        field: String,
        mut w: TemplateFieldWriter[o],
    ) raises TemplateError:
        if field == "name":
            w.write_str("<Ada>")
            return
        raise TemplateError.unknown_field(field)


def test_template_error_factories_and_write_str() raises:
    var fields = List[String]()
    fields.append("name")
    var tpl = Template.compile(
        "{% for r in rows %}{{ r.name }}{% endfor %}", fields
    )
    var out = List[UInt8]()
    tpl.render_rows_into("rows", _SampleRows(), out)
    assert_equal(String(unsafe_from_utf8=Span[UInt8, _](out)), "&lt;Ada&gt;")

    var err = TemplateError.unknown_field("missing_col")
    assert_equal(err, TemplateError.UNKNOWN_FIELD)
    assert_equal(err.detail, "missing_col")
    var err2 = TemplateError.UNBOUND_VARIABLE.with_detail("x")
    assert_equal(err2, TemplateError.UNBOUND_VARIABLE)
    assert_equal(err2.detail, "x")


def _make_pg_result(rows: List[Tuple[String, String]]) -> PgResult:
    var res = PgResult()
    res._ncols = 2
    res._nrows = len(rows)
    for i in range(len(rows)):
        var a = rows[i][0].as_bytes()
        var b = rows[i][1].as_bytes()
        var at0 = len(res._buf)
        res._buf.extend(a)
        res._cells.append(at0)
        res._cells.append(len(a))
        var at1 = len(res._buf)
        res._buf.extend(b)
        res._cells.append(at1)
        res._cells.append(len(b))
    return res^


def test_pg_ux_helpers() raises:
    # PgConfig.from_url
    var c1 = PgConfig.from_url("postgres://bench:secret@127.0.0.1:5433/mydb")
    assert_equal(c1.user, "bench")
    assert_equal(c1.password, "secret")
    assert_equal(c1.database, "mydb")
    assert_true(c1.allow_trust)
    assert_equal(Int(c1.addr.port), 5433)

    var c2 = PgConfig.from_url(
        "postgresql://u:pw@db.internal/appdb?sslmode=require",
        max_connections=8,
        pipeline_depth=4,
    )
    assert_equal(c2.host, "db.internal")
    assert_equal(Int(c2.port), 5432)
    assert_equal(c2.database, "appdb")
    assert_true(Bool(c2.tls))
    assert_equal(c2.max_connections, 8)
    assert_equal(c2.pipeline_depth, 4)

    # Password redaction on error
    var bad_msg = String("")
    try:
        _ = PgConfig.from_url("http://user:TOP_SECRET_PW@localhost/db")
    except e:
        bad_msg = String(e)
    assert_true(bad_msg.byte_length() > 0)
    assert_false("TOP_SECRET_PW" in bad_msg)

    # PgParams overloads
    var p = PgParams()
    p.add(True)
    p.add(False)
    p.add(3.5)
    p.add("raw".as_bytes())
    assert_equal(p.count, 4)

    # PgResult typed + sorted accessors
    var rows = List[Tuple[String, String]]()
    rows.append(Tuple[String, String]("t", "zebra"))
    rows.append(Tuple[String, String]("f", "apple"))
    rows.append(Tuple[String, String]("3.25", "mango"))
    var res = _make_pg_result(rows)
    assert_true(res.bool(0, 0))
    assert_false(res.bool(1, 0))
    assert_equal(res.float(2, 0), 3.25)
    assert_equal(res.bool_opt(0, 0).value(), True)
    assert_equal(String(res.text_opt(1, 1).value()), "apple")
    var order = res.sorted_row_indices(1)
    assert_equal(len(order), 3)
    assert_equal(order[0], 1)  # apple
    assert_equal(order[1], 2)  # mango
    assert_equal(order[2], 0)  # zebra

    # PgError.http_status & pg_error_response
    assert_equal(PgError(PgErrorKind.UNAVAILABLE, "down").http_status(), 503)
    assert_equal(PgError(PgErrorKind.LIMIT, "full").http_status(), 503)
    assert_equal(PgError(PgErrorKind.SERVER, "sql").http_status(), 500)
    assert_equal(PgError(PgErrorKind.AUTH, "denied").http_status(), 502)
    assert_equal(
        pg_error_response(PgError(PgErrorKind.UNAVAILABLE, "down")).status, 503
    )


struct _DummyPgHandler(PgResultHandler):
    def __init__(out self):
        pass

    def on_result(mut self, var res: PgResult) raises -> Response:
        return Response.ok_inline_int(res.rows())


def test_pg_pending_instantiates() raises:
    var cfg = PgConfig.from_url("postgres://u:p@127.0.0.1:5432/db")
    var pool = PgPool(cfg^)
    var stmt = pool.prepare("SELECT 1")
    var resp = defer_pg(pool.call(stmt), _DummyPgHandler())
    assert_true(resp.is_deferred())


def test_tls_config_watch_and_reloader() raises:
    var cfg = TlsServerConfig(
        cert_file="tests/tls/fixtures/rustls-quic-client/cert.pem",
        key_file="tests/tls/fixtures/rustls-quic-client/key.pem",
        watch_interval_ms=250,
    )
    assert_equal(cfg.watch_interval_ms, 250)
    var srv = HttpServer.bind_tls(
        SocketAddr(IpAddr.localhost(), UInt16(0)), cfg^
    )
    var reloader = srv.tls_reloader()
    reloader.reload()
    srv.reload_tls()
    srv.close()


def main() raises:
    test_router_mount_handler_fallback_any_route()
    test_shared_state_non_defaultable()
    test_request_and_response_helpers()
    test_shared_cache_span_and_get_bytes()
    test_template_error_factories_and_write_str()
    test_pg_ux_helpers()
    test_pg_pending_instantiates()
    test_tls_config_watch_and_reloader()
    print("test_ux_v0141: 8 passed")
