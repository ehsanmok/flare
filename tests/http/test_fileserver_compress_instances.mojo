"""``FileServer`` and ``Compress`` answer the same however they were built.

What every request must see, whichever way the handler was constructed
or copied:

- ``FileServer.new(root)``, a default ``FileServer()`` with its fields
  assigned afterwards, and copies of either (taken before or after the
  first request) give the same status, headers and bytes for 200, HEAD,
  206, 416, 404 and 405.
- ``Compress`` picks ``br`` exactly when brotli is linkable in this
  process and falls back to ``gzip`` otherwise; every encoded body
  decodes back to the original bytes, ``Content-Length`` matches the
  body and ``Vary`` appears exactly once. Copies and instances with
  different settings agree.
- ``Compress(FileServer)`` stacks: precompressed siblings and ranges
  pass through untouched, large identity files are encoded live, and a
  small response after a large one carries only its own bytes.
- The same handlers behave identically when served from a live server,
  over HTTP/1.1 and h2c, with one worker and with several workers (each
  worker runs its own copy on its own thread).
"""

from std.ffi import c_int, external_call
from std.os import listdir, mkdir, path as os_path, remove, rmdir
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import (
    Compress,
    FileServer,
    Handler,
    HeaderMap,
    HttpClient,
    HttpServer,
    Method,
    Request,
    Response,
    compress_brotli,
    decompress_brotli,
    decompress_gzip,
)
from flare.net import SocketAddr
from flare.testing import H2cTestClient, TestClient, kill_forked_server
from flare.utils import exit, fork, usleep


# ── Filesystem helpers ─────────────────────────────────────────────────────


def _rmtree(path: String) raises:
    """Remove ``path`` and everything under it without following links."""
    if os_path.islink(path):
        remove(path)
        return
    if not os_path.exists(path):
        return
    if os_path.isdir(path):
        for name in listdir(path):
            _rmtree(path + "/" + name)
        rmdir(path)
        return
    remove(path)


def _fresh(name: String) raises -> String:
    """A new empty directory, unique to this process and ``name``."""
    var pid = Int(external_call["getpid", c_int]())
    var dir = String("/tmp/flare_fscompress_") + String(pid) + "_" + name
    _rmtree(dir)
    mkdir(dir)
    return dir^


def _write(path: String, body: String) raises:
    with open(path, "w") as f:
        f.write(body)


def _write_bytes(path: String, data: List[UInt8]) raises:
    with open(path, "w") as f:
        f.write_bytes(Span[UInt8, _](data))


def _text_body(n: Int) -> String:
    """``n`` bytes of compressible text."""
    var s = String(capacity_bytes=n)
    var words = String("flare serves static files and json. ")
    var i = 0
    while i < n:
        s += chr(Int(words.unsafe_ptr()[unsafe_offset=i % words.byte_length()]))
        i += 1
    return s^


def _pattern(n: Int) -> List[UInt8]:
    """``n`` bytes covering every byte value, including NUL."""
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8((i * 31 + (i >> 8)) & 0xFF))
    return out^


def _tree(name: String) raises -> String:
    """A root with a small file, a large text file, a binary file, an
    index page and precompressed siblings of ``app.js``."""
    var root = _fresh(name)
    mkdir(root + "/sub")
    _write(root + "/a.txt", "hello world")
    _write(root + "/sub/index.html", "<p>sub</p>")
    _write(root + "/big.txt", _text_body(20_000))
    _write_bytes(root + "/bin.dat", _pattern(70_000))
    _write(root + "/app.js", _text_body(5_000))
    _write(root + "/app.js.gz", "GZ-SIBLING")
    _write(root + "/app.js.br", "BR-SIBLING")
    return root^


def _brotli_linkable() -> Bool:
    """Whether brotli encoding works in this process."""
    try:
        var data = List[UInt8](length=64, fill=UInt8(97))
        var enc = compress_brotli(Span[UInt8, _](data))
        return len(enc) > 0
    except:
        return False


def _req(
    method: String, url: String, accept: String = "", rng: String = ""
) raises -> Request:
    var req = Request(method=method, url=url)
    if accept.byte_length() > 0:
        req.headers.set("Accept-Encoding", accept)
    if rng.byte_length() > 0:
        req.headers.set("Range", rng)
    return req^


def _same(a: Response, b: Response, what: String) raises:
    """Status, the headers that carry meaning, and the body bytes match."""
    assert_equal(a.status, b.status, what + ": status")
    var names = List[String]()
    names.append("content-type")
    names.append("content-length")
    names.append("content-range")
    names.append("content-encoding")
    names.append("accept-ranges")
    names.append("last-modified")
    names.append("allow")
    for i in range(len(names)):
        assert_equal(
            a.headers.get(names[i]),
            b.headers.get(names[i]),
            what + ": " + names[i],
        )
    assert_equal(
        len(a.headers.get_all("vary")),
        len(b.headers.get_all("vary")),
        what + ": vary count",
    )
    assert_equal(len(a.body), len(b.body), what + ": body length")
    for i in range(len(a.body)):
        if a.body[i] != b.body[i]:
            assert_equal(
                Int(a.body[i]), Int(b.body[i]), what + " @" + String(i)
            )


def _cases() raises -> List[Request]:
    var out = List[Request]()
    out.append(_req("GET", "/a.txt"))
    out.append(_req("HEAD", "/a.txt"))
    out.append(_req("GET", "/a.txt?v=1#frag"))
    out.append(_req("GET", "/sub/"))
    out.append(_req("GET", "/bin.dat"))
    out.append(_req("GET", "/bin.dat", rng="bytes=100-299"))
    out.append(_req("GET", "/bin.dat", rng="bytes=-10"))
    out.append(_req("GET", "/bin.dat", rng="bytes=69990-"))
    out.append(_req("HEAD", "/bin.dat", rng="bytes=0-9"))
    out.append(_req("GET", "/bin.dat", rng="bytes=70000-70001"))
    out.append(_req("GET", "/bin.dat", rng="bytes=0-1,5-6"))
    out.append(_req("GET", "/bin.dat", rng="items=0-1"))
    out.append(_req("GET", "/missing.txt"))
    out.append(_req("GET", "/../etc/passwd"))
    out.append(_req("GET", "/sub"))
    out.append(_req("POST", "/a.txt"))
    out.append(_req("DELETE", "/a.txt"))
    out.append(_req("GET", "/app.js", accept="br, gzip"))
    out.append(_req("GET", "/app.js", accept="gzip"))
    out.append(_req("GET", "/app.js", accept="br, gzip", rng="bytes=0-3"))
    out.append(_req("HEAD", "/app.js", accept="br"))
    return out^


def _check_reference(fs: FileServer, root: String, precompressed: Bool) raises:
    """Pin the answers themselves, so a construction form that differs
    from the others in the same way is still caught."""
    var r = fs.serve(_req("GET", "/a.txt"))
    assert_equal(r.status, 200)
    assert_equal(r.text(), "hello world")
    assert_equal(r.headers.get("content-length"), "11")
    assert_equal(r.headers.get("content-type"), "text/plain; charset=utf-8")
    assert_equal(r.headers.get("accept-ranges"), "bytes")
    var h = fs.serve(_req("HEAD", "/a.txt"))
    assert_equal(h.status, 200)
    assert_equal(len(h.body), 0)
    assert_equal(h.headers.get("content-length"), "11")
    var p = fs.serve(_req("GET", "/bin.dat", rng="bytes=100-299"))
    assert_equal(p.status, 206)
    assert_equal(len(p.body), 200)
    assert_equal(p.headers.get("content-range"), "bytes 100-299/70000")
    var pat = _pattern(70_000)
    for i in range(200):
        assert_equal(Int(p.body[i]), Int(pat[100 + i]))
    var bad = fs.serve(_req("GET", "/bin.dat", rng="bytes=70000-70001"))
    assert_equal(bad.status, 416)
    assert_equal(bad.headers.get("content-range"), "bytes */70000")
    assert_equal(fs.serve(_req("GET", "/missing.txt")).status, 404)
    assert_equal(fs.serve(_req("GET", "/../etc/passwd")).status, 404)
    var m = fs.serve(_req("POST", "/a.txt"))
    assert_equal(m.status, 405)
    assert_equal(m.headers.get("allow"), "GET, HEAD")
    var s = fs.serve(_req("GET", "/app.js", accept="br, gzip"))
    assert_equal(s.status, 200)
    if precompressed:
        assert_equal(s.headers.get("content-encoding"), "br")
        assert_equal(s.text(), "BR-SIBLING")
        assert_equal(len(s.headers.get_all("vary")), 1)
    else:
        assert_false(s.headers.contains("content-encoding"))
        assert_equal(len(s.body), 5_000)
        assert_equal(len(s.headers.get_all("vary")), 0)


# ── FileServer construction forms ──────────────────────────────────────────


def test_fileserver_every_construction_form_answers_the_same() raises:
    var root = _tree("forms")
    for pc in range(2):
        var precompressed = pc == 1
        var made = FileServer.new(root, precompressed=precompressed)
        var copy_before = made.copy()
        var assigned = FileServer()
        assigned.root = root
        assigned.precompressed = precompressed
        var assigned_copy_before = assigned.copy()
        _check_reference(made, root, precompressed)
        _check_reference(assigned, root, precompressed)
        var copy_after = made.copy()
        var assigned_copy_after = assigned.copy()
        var moved = copy_after.copy()
        var moved_to = moved^
        var cases = _cases()
        for i in range(len(cases)):
            var what = String("case ") + String(i) + " pc=" + String(pc)
            var ref_resp = made.serve(cases[i])
            _same(ref_resp, assigned.serve(cases[i]), what + " assigned")
            _same(ref_resp, copy_before.serve(cases[i]), what + " copy before")
            _same(ref_resp, copy_after.serve(cases[i]), what + " copy after")
            _same(
                ref_resp,
                assigned_copy_before.serve(cases[i]),
                what + " assigned copy before",
            )
            _same(
                ref_resp,
                assigned_copy_after.serve(cases[i]),
                what + " assigned copy after",
            )
            _same(ref_resp, moved_to.serve(cases[i]), what + " moved")
        _check_reference(copy_before, root, precompressed)
        _check_reference(assigned_copy_after, root, precompressed)
    _rmtree(root)


def test_fileserver_default_root_is_the_working_directory() raises:
    """A default ``FileServer()`` serves from ``.``: a path that cannot
    exist there is 404, never a 500 or a leak."""
    var fs = FileServer()
    assert_equal(fs.root, ".")
    assert_equal(fs.index_file, "index.html")
    assert_false(fs.precompressed)
    assert_equal(fs.serve(_req("GET", "/no-such-file-here.txt")).status, 404)
    assert_equal(fs.serve(_req("GET", "/../x")).status, 404)
    assert_equal(fs.serve(_req("PUT", "/x")).status, 405)


def test_fileserver_many_instances_keep_their_own_roots() raises:
    var r1 = _fresh("own1")
    var r2 = _fresh("own2")
    _write(r1 + "/f.txt", "one")
    _write(r2 + "/f.txt", "two-two")
    var servers = List[FileServer]()
    for i in range(16):
        if i % 2 == 0:
            servers.append(FileServer.new(r1))
        else:
            var fs = FileServer()
            fs.root = r2
            servers.append(fs^)
    for round in range(3):
        for i in range(len(servers)):
            var r = servers[i].serve(_req("GET", "/f.txt"))
            assert_equal(r.status, 200, String(round))
            if i % 2 == 0:
                assert_equal(r.text(), "one")
                assert_equal(r.headers.get("content-length"), "3")
            else:
                assert_equal(r.text(), "two-two")
                assert_equal(r.headers.get("content-length"), "7")
    _rmtree(r1)
    _rmtree(r2)


def test_fileserver_large_then_small_bodies_carry_only_their_own_bytes() raises:
    var root = _tree("reuse")
    var fs = FileServer.new(root)
    var pat = _pattern(70_000)
    for _ in range(3):
        var big = fs.serve(_req("GET", "/bin.dat"))
        assert_equal(len(big.body), 70_000)
        for i in range(70_000):
            if big.body[i] != pat[i]:
                assert_equal(Int(big.body[i]), Int(pat[i]), String(i))
        var small = fs.serve(_req("GET", "/a.txt"))
        assert_equal(small.text(), "hello world")
        assert_equal(len(small.body), 11)
        var tail = fs.serve(_req("GET", "/bin.dat", rng="bytes=-3"))
        assert_equal(len(tail.body), 3)
        assert_equal(Int(tail.body[0]), Int(pat[69_997]))
        assert_equal(Int(tail.body[2]), Int(pat[69_999]))
    _rmtree(root)


# ── Compress ──────────────────────────────────────────────────────────────


struct _Text(Copyable, Handler):
    """Answers every request with ``size`` bytes of compressible text."""

    var size: Int

    def __init__(out self, size: Int):
        self.size = size

    def serve(self, req: Request) raises -> Response:
        var resp = Response(status=200)
        resp.headers.set("Content-Type", "application/json")
        resp.body = List[UInt8](_text_body(self.size).as_bytes())
        resp.headers.set("Content-Length", String(self.size))
        return resp^


def _accepts() -> List[String]:
    var out = List[String]()
    out.append("br")
    out.append("br, gzip")
    out.append("gzip, br;q=0.5")
    out.append("gzip;q=0.5, br")
    out.append("*")
    out.append("br;q=0")
    out.append("br;q=0, *")
    out.append("gzip;q=0, *")
    out.append("gzip")
    out.append("identity")
    out.append("deflate")
    out.append("br;q=0, gzip;q=0, identity;q=0.5")
    out.append("")
    return out^


def _expected(accept: String, brotli: Bool) -> String:
    """The coding ``Compress`` must pick for ``accept``."""
    if accept == "br":
        return "br" if brotli else ""
    if accept == "br, gzip":
        return "br" if brotli else "gzip"
    if accept == "gzip, br;q=0.5":
        return "gzip"
    if accept == "gzip;q=0.5, br":
        return "br" if brotli else "gzip"
    if accept == "*":
        return "br" if brotli else "gzip"
    if accept == "br;q=0, *":
        return "gzip"
    if accept == "gzip;q=0, *":
        return "br" if brotli else ""
    if accept == "gzip":
        return "gzip"
    return ""


def _decode(resp: Response) raises -> List[UInt8]:
    var enc = resp.headers.get("content-encoding")
    if enc == "br":
        return decompress_brotli(Span[UInt8, _](resp.body))
    if enc == "gzip":
        return decompress_gzip(Span[UInt8, _](resp.body))
    return resp.body.copy()


def _check_compress[
    H: Handler
](c: H, size: Int, brotli: Bool, what: String) raises:
    var plain = _text_body(size)
    var accepts = _accepts()
    for i in range(len(accepts)):
        var tag = what + " accept='" + accepts[i] + "'"
        var resp = c.serve(_req("GET", "/data", accept=accepts[i])).lower()
        assert_equal(resp.status, 200, tag)
        assert_equal(
            resp.headers.get("content-encoding"),
            _expected(accepts[i], brotli),
            tag,
        )
        assert_equal(
            resp.headers.get("content-length"), String(len(resp.body)), tag
        )
        assert_equal(len(resp.headers.get_all("vary")), 1, tag)
        assert_equal(resp.headers.get("vary").lower(), "accept-encoding", tag)
        assert_equal(resp.headers.get("content-type"), "application/json", tag)
        var dec = _decode(resp)
        assert_equal(len(dec), size, tag)
        assert_true(String(unsafe_from_utf8=Span[UInt8, _](dec)) == plain, tag)
        if resp.headers.get("content-encoding").byte_length() > 0:
            assert_true(len(resp.body) < size, tag + ": encoded is smaller")


def test_compress_picks_br_exactly_when_brotli_is_linkable() raises:
    var brotli = _brotli_linkable()
    var c = Compress(_Text(8_000), enable_brotli=True)
    _check_compress(c, 8_000, brotli, "fresh")
    # Again on the same instance: the answer does not drift per request.
    _check_compress(c, 8_000, brotli, "again")
    # Default Compress prefers fast gzip unless enable_brotli=True is opted in.
    var default_c = Compress(_Text(8_000))
    _check_compress(default_c, 8_000, False, "default-gzip")


def test_compress_copies_and_settings_agree() raises:
    var brotli = _brotli_linkable()
    var c = Compress(_Text(4_096), min_size_bytes=1024, enable_brotli=True)
    var before = c.copy()
    _ = c.serve(_req("GET", "/data", accept="br, gzip"))
    var after = c.copy()
    _check_compress(before, 4_096, brotli, "copy before")
    _check_compress(after, 4_096, brotli, "copy after")
    var tuned = Compress(
        _Text(4_096),
        min_size_bytes=16,
        brotli_quality=11,
        gzip_level=9,
        enable_brotli=True,
    )
    _check_compress(tuned, 4_096, brotli, "tuned")
    var fast = Compress(
        _Text(4_096),
        min_size_bytes=4_096,
        brotli_quality=0,
        gzip_level=1,
        enable_brotli=True,
    )
    _check_compress(fast, 4_096, brotli, "fast")
    var moved = after^
    _check_compress(moved, 4_096, brotli, "moved")


def test_compress_small_body_untouched_without_vary() raises:
    var c = Compress(_Text(1_023), min_size_bytes=1024)
    var accepts = _accepts()
    for i in range(len(accepts)):
        var resp = c.serve(_req("GET", "/data", accept=accepts[i]))
        assert_false(resp.headers.contains("content-encoding"), accepts[i])
        assert_equal(len(resp.headers.get_all("vary")), 0, accepts[i])
        assert_equal(len(resp.body), 1_023)


def test_compress_large_then_small_carry_only_their_own_bytes() raises:
    var big = Compress(_Text(50_000), min_size_bytes=1024)
    var small = Compress(_Text(2_000), min_size_bytes=1024)
    for accept in ["br", "gzip", "identity"]:
        for _ in range(2):
            var a = big.serve(_req("GET", "/data", accept=accept))
            assert_equal(len(_decode(a)), 50_000, accept)
            var b = small.serve(_req("GET", "/data", accept=accept))
            var dec = _decode(b)
            assert_equal(len(dec), 2_000, accept)
            assert_true(
                String(unsafe_from_utf8=Span[UInt8, _](dec))
                == _text_body(2_000),
                accept,
            )


# ── Compress over FileServer ──────────────────────────────────────────────


def test_compress_over_fileserver() raises:
    var root = _tree("stack")
    var stacked = Compress(FileServer.new(root, precompressed=True))
    var copy = stacked.copy()
    for k in range(2):
        var c = stacked.copy() if k == 0 else copy.copy()
        # A precompressed sibling is already encoded: passed through.
        var sib = c.serve(_req("GET", "/app.js", accept="br, gzip"))
        assert_equal(sib.status, 200)
        assert_equal(sib.headers.get("content-encoding"), "br")
        assert_equal(sib.text(), "BR-SIBLING")
        var gz = c.serve(_req("GET", "/app.js", accept="gzip"))
        assert_equal(gz.headers.get("content-encoding"), "gzip")
        assert_equal(gz.text(), "GZ-SIBLING")
        # A range slices the identity file and stays untouched.
        var part = c.serve(
            _req("GET", "/big.txt", accept="br, gzip", rng="bytes=10-2009")
        )
        assert_equal(part.status, 206)
        assert_false(part.headers.contains("content-encoding"))
        assert_equal(len(part.body), 2_000)
        assert_equal(part.headers.get("content-range"), "bytes 10-2009/20000")
        # A large identity file is encoded live (default Compress prefers gzip).
        var live = c.serve(_req("GET", "/big.txt", accept="br, gzip"))
        assert_equal(live.status, 200)
        assert_equal(live.headers.get("content-encoding"), "gzip")
        assert_equal(live.headers.get("content-length"), String(len(live.body)))
        var dec = _decode(live)
        assert_equal(len(dec), 20_000)
        assert_true(
            String(unsafe_from_utf8=Span[UInt8, _](dec)) == _text_body(20_000)
        )
        # Small files and errors pass through.
        var small = c.serve(_req("GET", "/a.txt", accept="br, gzip"))
        assert_equal(small.text(), "hello world")
        assert_false(small.headers.contains("content-encoding"))
        assert_equal(c.serve(_req("GET", "/nope", accept="gzip")).status, 404)
        assert_equal(c.serve(_req("POST", "/a.txt", accept="gzip")).status, 405)
    _rmtree(root)


def test_in_process_h1_and_h2c_clients() raises:
    var root = _tree("inproc")
    var h1 = TestClient(Compress(FileServer.new(root)))
    var h2 = H2cTestClient(Compress(FileServer.new(root)))
    for accept in ["br, gzip", "gzip", ""]:
        var hdrs = HeaderMap()
        if String(accept).byte_length() > 0:
            hdrs.set("accept-encoding", accept)
        var a = h1.get("/big.txt", hdrs.copy())
        var b = h2.get("/big.txt", hdrs^)
        assert_equal(a.status, 200)
        assert_equal(b.status, 200)
        var want = _expected(accept, False) if String(
            accept
        ).byte_length() > 0 else String("")
        assert_equal(a.headers.get("content-encoding"), want, accept)
        assert_equal(b.headers.get("content-encoding"), want, accept)
        assert_equal(len(_decode(a)), 20_000)
        assert_equal(len(_decode(b)), 20_000)
    var r = h2.get("/bin.dat")
    assert_equal(len(r.body), 70_000)
    assert_equal(h1.get("/missing").status, 404)
    assert_equal(h2.get("/../x").status, 404)
    _rmtree(root)


# ── Live servers ──────────────────────────────────────────────────────────


def _fork_serve[
    H: Handler & Copyable
](var srv: HttpServer, var handler: H, workers: Int) raises -> Int:
    """Serve ``handler`` with ``workers`` workers in a forked child."""
    var pid = fork()
    if pid < 0:
        raise Error("fork failed")
    if pid == 0:
        try:
            if workers > 1:
                srv.serve(handler^, num_workers=workers, pin_cores=False)
            else:
                srv.serve(handler^)
        except:
            pass
        exit()
    usleep(300_000)
    return pid


def _live_get(
    c: HttpClient, url: String, accept: String, rng: String = ""
) raises -> Response:
    var req = Request(method=Method.GET, url=url)
    if accept.byte_length() > 0:
        req.headers.set("Accept-Encoding", accept)
    else:
        req.headers.set("Accept-Encoding", "identity")
    if rng.byte_length() > 0:
        req.headers.set("Range", rng)
    return c.send(req)


def _drive_live(port: Int, brotli: Bool) raises:
    var base = String("http://127.0.0.1:") + String(port)
    var pat = _pattern(70_000)
    for h2c in range(2):
        with HttpClient(prefer_h2c=h2c == 1, auto_decompress=False) as c:
            for round in range(4):
                var tag = (
                    String("h2c=") + String(h2c) + " round " + String(round)
                )
                for accept in ["br, gzip", "gzip", "identity"]:
                    var r = _live_get(c, base + "/big.txt", accept)
                    assert_equal(r.status, 200, tag)
                    var want = _expected(accept, brotli)
                    assert_equal(r.headers.get("content-encoding"), want, tag)
                    var dec = _decode(r)
                    assert_equal(len(dec), 20_000, tag + " " + accept)
                    assert_true(
                        String(unsafe_from_utf8=Span[UInt8, _](dec))
                        == _text_body(20_000),
                        tag,
                    )
                var b = _live_get(c, base + "/bin.dat", "")
                assert_equal(b.status, 200, tag)
                assert_equal(len(b.body), 70_000, tag)
                for i in range(70_000):
                    if b.body[i] != pat[i]:
                        assert_equal(Int(b.body[i]), Int(pat[i]), String(i))
                var p = _live_get(c, base + "/bin.dat", "", rng="bytes=5-14")
                assert_equal(p.status, 206, tag)
                assert_equal(len(p.body), 10, tag)
                assert_equal(Int(p.body[0]), Int(pat[5]), tag)
                var s = _live_get(c, base + "/a.txt", "br, gzip")
                assert_equal(s.status, 200, tag)
                assert_equal(s.text(), "hello world", tag)
                var sib = _live_get(c, base + "/app.js", "br, gzip")
                assert_equal(sib.headers.get("content-encoding"), "br", tag)
                assert_equal(sib.text(), "BR-SIBLING", tag)
                assert_equal(
                    _live_get(c, base + "/missing.txt", "gzip").status, 404, tag
                )
                assert_equal(
                    _live_get(
                        c, base + "/bin.dat", "", rng="bytes=90000-"
                    ).status,
                    416,
                    tag,
                )


def test_live_server_one_and_several_workers() raises:
    var root = _tree("live")
    for workers in [1, 3]:
        var srv = HttpServer.bind(SocketAddr.localhost(0))
        var port = Int(srv.local_addr().port)
        # Built in the parent, copied into each worker in the child.
        var handler = Compress(FileServer.new(root, precompressed=True))
        var pid = _fork_serve(srv^, handler^, workers)
        try:
            _drive_live(port, False)
        finally:
            kill_forked_server(pid)
    _rmtree(root)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
