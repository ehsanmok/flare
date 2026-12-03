"""Tests for how a default ``FileServer`` treats ``.br``/``.gz`` siblings.

A ``FileServer`` built with ``FileServer.new(root)`` serves the identity
file whatever the request's ``Accept-Encoding`` says, even when
``<file>.br`` and ``<file>.gz`` sit next to it:

- GET and HEAD return the identity bytes and length, the identity
  ``Content-Type``, no ``Content-Encoding`` and no ``Vary``.
- ``Range`` slices the identity file.
- A sibling is served only when requested by its own name, as an opaque
  ``application/octet-stream`` file without ``Content-Encoding``.
- A sibling never stands in for a missing identity file, and a sibling
  symlinked out of root stays unreachable.
- Large and small bodies served back to back by the same handler carry
  exactly their own bytes.
"""

from std.ffi import c_int, external_call
from std.os import mkdir, path as os_path
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import FileServer, Method, Request


comptime _BR_GZIP_AE = "br;q=1, gzip;q=0.8"


def _tmpdir(name: String) raises -> String:
    var dir = String("/tmp/flare_fs_siblings_") + name
    if not os_path.exists(dir):
        mkdir(dir)
    return dir^


def _write(path: String, body: String) raises:
    with open(path, "w") as f:
        f.write(body)


def _site(name: String) raises -> String:
    """A root holding ``app.css`` with distinct ``.br`` and ``.gz`` files."""
    var dir = _tmpdir(name)
    _write(dir + "/app.css", "body{color:red}")
    _write(dir + "/app.css.br", "BR-SIBLING-BYTES")
    _write(dir + "/app.css.gz", "GZ-SIBLING-BYTES-LONGER")
    return dir^


def _get(url: String, accept_encoding: String) raises -> Request:
    var req = Request(method=Method.GET, url=url)
    if accept_encoding.byte_length() > 0:
        req.headers.set("Accept-Encoding", accept_encoding)
    return req^


def _assert_identity_css(resp_status: Int, text: String, ct: String) raises:
    assert_equal(resp_status, 200)
    assert_equal(text, "body{color:red}")
    assert_equal(ct, "text/css; charset=utf-8")


def test_get_with_br_and_gzip_accepted_serves_identity() raises:
    var fs = FileServer.new(_site("a1"))
    var resp = fs.serve(_get("/app.css", _BR_GZIP_AE))
    _assert_identity_css(
        resp.status, resp.text(), resp.headers.get("content-type")
    )
    assert_equal(resp.headers.get("content-length"), "15")
    assert_false(resp.headers.contains("content-encoding"))
    assert_false(resp.headers.contains("vary"))
    assert_equal(resp.headers.get("accept-ranges"), "bytes")


def test_each_accept_encoding_form_serves_identity() raises:
    var fs = FileServer.new(_site("a2"))
    var forms = List[String]()
    forms.append("gzip")
    forms.append("br")
    forms.append("*")
    forms.append("gzip, deflate, br, zstd")
    forms.append("identity;q=0, br")
    forms.append("identity;q=0, *;q=0")
    forms.append("br;q=0, gzip;q=0")
    forms.append("BR;Q=1")
    forms.append("")
    for i in range(len(forms)):
        var resp = fs.serve(_get("/app.css", forms[i]))
        _assert_identity_css(
            resp.status, resp.text(), resp.headers.get("content-type")
        )
        assert_equal(resp.headers.get("content-length"), "15")
        assert_false(resp.headers.contains("content-encoding"))
        assert_false(resp.headers.contains("vary"))


def test_head_reports_identity_length() raises:
    var fs = FileServer.new(_site("a3"))
    var req = Request(method=Method.HEAD, url="/app.css")
    req.headers.set("Accept-Encoding", _BR_GZIP_AE)
    var resp = fs.serve(req)
    assert_equal(resp.status, 200)
    assert_equal(len(resp.body), 0)
    assert_equal(resp.headers.get("content-length"), "15")
    assert_equal(resp.headers.get("content-type"), "text/css; charset=utf-8")
    assert_false(resp.headers.contains("content-encoding"))


def test_range_with_accept_encoding_slices_identity() raises:
    var fs = FileServer.new(_site("a4"))
    var req = _get("/app.css", _BR_GZIP_AE)
    req.headers.set("Range", "bytes=0-3")
    var resp = fs.serve(req)
    assert_equal(resp.status, 206)
    assert_equal(resp.text(), "body")
    assert_equal(resp.headers.get("content-range"), "bytes 0-3/15")
    assert_equal(resp.headers.get("content-length"), "4")
    assert_false(resp.headers.contains("content-encoding"))


def test_suffix_range_with_accept_encoding_slices_identity() raises:
    var fs = FileServer.new(_site("a5"))
    var req = _get("/app.css", "gzip")
    req.headers.set("Range", "bytes=-4")
    var resp = fs.serve(req)
    assert_equal(resp.status, 206)
    assert_equal(resp.text(), "red}")
    assert_equal(resp.headers.get("content-range"), "bytes 11-14/15")


def test_unsatisfiable_range_with_accept_encoding_uses_identity_size() raises:
    var fs = FileServer.new(_site("a6"))
    var req = _get("/app.css", _BR_GZIP_AE)
    req.headers.set("Range", "bytes=15-20")
    var resp = fs.serve(req)
    assert_equal(resp.status, 416)
    assert_equal(resp.headers.get("content-range"), "bytes */15")
    assert_false(resp.headers.contains("content-encoding"))


def test_sibling_by_name_is_an_opaque_file() raises:
    var fs = FileServer.new(_site("a7"))
    var resp = fs.serve(_get("/app.css.gz", _BR_GZIP_AE))
    assert_equal(resp.status, 200)
    assert_equal(resp.text(), "GZ-SIBLING-BYTES-LONGER")
    assert_equal(resp.headers.get("content-type"), "application/octet-stream")
    assert_false(resp.headers.contains("content-encoding"))
    var br = fs.serve(_get("/app.css.br", "br"))
    assert_equal(br.status, 200)
    assert_equal(br.text(), "BR-SIBLING-BYTES")
    assert_equal(br.headers.get("content-type"), "application/octet-stream")
    assert_false(br.headers.contains("content-encoding"))


def test_sibling_does_not_stand_in_for_missing_file() raises:
    var dir = _tmpdir("a8")
    _write(dir + "/only.js.br", "BR")
    _write(dir + "/only.js.gz", "GZ")
    var fs = FileServer.new(dir)
    assert_equal(fs.serve(_get("/only.js", _BR_GZIP_AE)).status, 404)
    var head = Request(method=Method.HEAD, url="/only.js")
    head.headers.set("Accept-Encoding", "gzip")
    assert_equal(fs.serve(head).status, 404)


def test_sibling_symlinked_out_of_root_stays_unreachable() raises:
    var outside = _tmpdir("a9_outside")
    _write(outside + "/secret.br", "SECRET")
    var dir = _tmpdir("a9")
    _write(dir + "/page.html", "<p>page</p>")
    var link = dir + "/page.html.br"
    if not os_path.exists(link):
        var target = outside + "/secret.br"
        var link_c = link.copy()
        _ = external_call["symlink", c_int](
            target.as_c_string_span(), link_c.as_c_string_span()
        )
    var fs = FileServer.new(dir)
    var resp = fs.serve(_get("/page.html", "br"))
    assert_equal(resp.status, 200)
    assert_equal(resp.text(), "<p>page</p>")
    assert_false(resp.headers.contains("content-encoding"))
    assert_equal(fs.serve(_get("/page.html.br", "br")).status, 404)


def test_index_file_with_siblings_serves_identity() raises:
    var dir = _tmpdir("a10")
    _write(dir + "/index.html", "<h1>i</h1>")
    _write(dir + "/index.html.br", "BRBRBR")
    _write(dir + "/index.html.gz", "GZGZGZ")
    var fs = FileServer.new(dir)
    var resp = fs.serve(_get("/", _BR_GZIP_AE))
    assert_equal(resp.status, 200)
    assert_equal(resp.text(), "<h1>i</h1>")
    assert_equal(resp.headers.get("content-type"), "text/html; charset=utf-8")
    assert_false(resp.headers.contains("content-encoding"))


def test_query_string_with_siblings_serves_identity() raises:
    var fs = FileServer.new(_site("a11"))
    var resp = fs.serve(_get("/app.css?v=2", _BR_GZIP_AE))
    assert_equal(resp.status, 200)
    assert_equal(resp.text(), "body{color:red}")
    assert_false(resp.headers.contains("content-encoding"))


def test_non_get_with_accept_encoding_is_405() raises:
    var fs = FileServer.new(_site("a12"))
    var req = Request(method=Method.POST, url="/app.css")
    req.headers.set("Accept-Encoding", _BR_GZIP_AE)
    var resp = fs.serve(req)
    assert_equal(resp.status, 405)
    assert_equal(resp.headers.get("allow"), "GET, HEAD")
    assert_false(resp.headers.contains("content-encoding"))


def test_large_then_small_bodies_carry_only_their_own_bytes() raises:
    var dir = _tmpdir("a13")
    var big = String(capacity_bytes=256 * 1024)
    for i in range(256 * 1024):
        big += chr(65 + (i * 7 + i // 251) % 26)
    _write(dir + "/big.js", big)
    _write(dir + "/big.js.gz", "tiny")
    _write(dir + "/big.js.br", "tinier")
    _write(dir + "/small.js", "s")
    _write(dir + "/small.js.br", "SMALL-BR-LONGER-THAN-IDENTITY")
    var fs = FileServer.new(dir)
    for _ in range(3):
        var b = fs.serve(_get("/big.js", _BR_GZIP_AE))
        assert_equal(b.status, 200)
        assert_equal(len(b.body), 256 * 1024)
        assert_true(b.text() == big)
        assert_equal(b.headers.get("content-length"), String(256 * 1024))
        assert_equal(b.headers.get("content-type"), "application/javascript")
        assert_false(b.headers.contains("content-encoding"))
        var s = fs.serve(_get("/small.js", _BR_GZIP_AE))
        assert_equal(s.status, 200)
        assert_equal(len(s.body), 1)
        assert_equal(s.text(), "s")
        assert_equal(s.headers.get("content-length"), "1")
        assert_false(s.headers.contains("content-encoding"))


def test_tail_range_of_large_file_is_exact() raises:
    var dir = _tmpdir("a14")
    var big = String(capacity_bytes=100_000)
    for i in range(100_000):
        big += chr(48 + i % 10)
    _write(dir + "/data.json", big)
    _write(dir + "/data.json.gz", "z")
    var fs = FileServer.new(dir)
    var req = _get("/data.json", "gzip")
    req.headers.set("Range", "bytes=99990-")
    var resp = fs.serve(req)
    assert_equal(resp.status, 206)
    assert_equal(resp.text(), "0123456789")
    assert_equal(resp.headers.get("content-range"), "bytes 99990-99999/100000")
    assert_equal(resp.headers.get("content-type"), "application/json")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
