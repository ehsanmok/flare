"""``FileServer`` across many requests on one long-lived instance.

What each request must still decide on its own, however the server's
root is handled internally:

- Every request path is resolved and checked against the root again:
  a symlink created, retargeted or removed between requests takes
  effect on the next request, and anything that leaves the root
  (including a sibling directory that only shares the root's name as a
  prefix) is 404.
- Files are read fresh: changed, deleted and recreated files are seen.
- Several servers (and copies of one) in a process keep their own roots.
- Roots given in non-canonical forms (through a symlink, with a
  trailing slash, ``.`` or ``..``) serve the same bytes; the root ``/``
  serves absolute paths.
- A root that is replaced or removed after first use never serves the
  bytes of the directory it used to name.
- Path buffers carry no bytes from an earlier, longer path; overlong
  URLs and components are 404.
- Descriptors are closed on every outcome (200, 206, 416, 404, HEAD).
- Bodies are exact bytes, over HTTP/1.1 and over h2.
"""

from std.ffi import c_int, external_call
from std.os import listdir, mkdir, path as os_path, remove, rmdir
from std.testing import TestSuite, assert_equal, assert_true

from flare.http import (
    FileServer,
    HeaderMap,
    HttpClient,
    HttpServer,
    Method,
    Request,
    Response,
)
from flare.net import SocketAddr
from flare.testing import (
    H2cTestClient,
    TestClient,
    fork_server,
    kill_forked_server,
)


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
    var dir = String("/tmp/flare_fsroot_") + String(pid) + "_" + name
    _rmtree(dir)
    mkdir(dir)
    return dir^


def _write(path: String, body: String) raises:
    with open(path, "w") as f:
        f.write(body)


def _write_bytes(path: String, data: List[UInt8]) raises:
    with open(path, "w") as f:
        f.write_bytes(Span[UInt8, _](data))


def _symlink(target: String, link: String) raises:
    var t = target.copy()
    var l = link.copy()
    var rc = external_call["symlink", c_int](
        t.as_c_string_span(), l.as_c_string_span()
    )
    assert_equal(Int(rc), 0, "symlink " + link + " -> " + target)


def _relink(target: String, link: String) raises:
    """Point ``link`` at ``target``, replacing what was there."""
    if os_path.islink(link) or os_path.exists(link):
        remove(link)
    _symlink(target, link)


def _open_fds() raises -> Int:
    """Open descriptors in this process, or -1 when not observable."""
    if not os_path.exists("/proc/self/fd"):
        return -1
    return len(listdir("/proc/self/fd"))


def _get(fs: FileServer, url: String) raises -> Response:
    return fs.serve(Request(method=Method.GET, url=url))


def _get_range(fs: FileServer, url: String, rng: String) raises -> Response:
    var req = Request(method=Method.GET, url=url)
    req.headers.set("Range", rng)
    return fs.serve(req)


def _assert_body(resp: Response, status: Int, body: String) raises:
    assert_equal(resp.status, status)
    assert_equal(resp.text(), body)
    assert_equal(resp.headers.get("content-length"), String(body.byte_length()))


# ── Several servers, copies ────────────────────────────────────────────────


def test_two_servers_with_different_roots_stay_separate() raises:
    var a = _fresh("sep_a")
    var b = _fresh("sep_b")
    _write(a + "/only_a.txt", "from a")
    _write(b + "/only_b.txt", "from b")
    _write(a + "/both.txt", "a both")
    _write(b + "/both.txt", "b both")
    var fa = FileServer.new(a)
    var fb = FileServer.new(b)
    for _ in range(3):
        _assert_body(_get(fa, "/only_a.txt"), 200, "from a")
        assert_equal(_get(fb, "/only_a.txt").status, 404)
        _assert_body(_get(fb, "/only_b.txt"), 200, "from b")
        assert_equal(_get(fa, "/only_b.txt").status, 404)
        _assert_body(_get(fa, "/both.txt"), 200, "a both")
        _assert_body(_get(fb, "/both.txt"), 200, "b both")
    _rmtree(a)
    _rmtree(b)


def test_copies_serve_the_same_root_as_the_original() raises:
    var a = _fresh("copy_a")
    var b = _fresh("copy_b")
    _write(a + "/f.txt", "A")
    _write(b + "/f.txt", "B")
    var fa = FileServer.new(a)
    _assert_body(_get(fa, "/f.txt"), 200, "A")
    var fa2 = fa.copy()
    var fb = FileServer.new(b)
    var fb2 = fb.copy()
    _assert_body(_get(fa2, "/f.txt"), 200, "A")
    _assert_body(_get(fb2, "/f.txt"), 200, "B")
    _assert_body(_get(fb, "/f.txt"), 200, "B")
    _assert_body(_get(fa, "/f.txt"), 200, "A")
    _rmtree(a)
    _rmtree(b)


# ── Prefix boundary and root forms ─────────────────────────────────────────


def test_symlink_into_sibling_sharing_the_root_prefix_is_404() raises:
    var base = _fresh("prefix")
    var root = base + "/pub"
    var evil = base + "/pub_evil"
    mkdir(root)
    mkdir(evil)
    _write(root + "/ok.txt", "ok")
    _write(evil + "/secret.txt", "secret")
    _symlink(evil + "/secret.txt", root + "/leak.txt")
    _symlink(evil, root + "/leakdir")
    _symlink(root + "/ok.txt", root + "/alias.txt")
    var fs = FileServer.new(root)
    for _ in range(2):
        _assert_body(_get(fs, "/ok.txt"), 200, "ok")
        _assert_body(_get(fs, "/alias.txt"), 200, "ok")
        assert_equal(_get(fs, "/leak.txt").status, 404)
        assert_equal(_get(fs, "/leakdir/secret.txt").status, 404)
    # The sibling itself as a root serves its own file.
    _assert_body(_get(FileServer.new(evil), "/secret.txt"), 200, "secret")
    _rmtree(base)


def test_filesystem_root_serves_absolute_paths() raises:
    var dir = _fresh("slash")
    _write(dir + "/abs.txt", "absolute")
    var fs = FileServer.new("/")
    _assert_body(_get(fs, dir + "/abs.txt"), 200, "absolute")
    assert_equal(_get(fs, dir + "/missing.txt").status, 404)
    _assert_body(_get(fs, dir + "/abs.txt"), 200, "absolute")
    _rmtree(dir)


def test_non_canonical_roots_serve_the_same_bytes() raises:
    var base = _fresh("forms")
    var real = base + "/real"
    mkdir(real)
    mkdir(real + "/sub")
    _write(real + "/f.txt", "same bytes")
    _symlink(real, base + "/link")
    var roots = List[String]()
    roots.append(real)
    roots.append(real + "/")
    roots.append(real + "/.")
    roots.append(real + "/sub/..")
    roots.append(base + "/link")
    roots.append(base + "/link/")
    roots.append(base + "/./real")
    for i in range(len(roots)):
        var fs = FileServer.new(roots[i])
        for _ in range(2):
            _assert_body(_get(fs, "/f.txt"), 200, "same bytes")
            assert_equal(_get(fs, "/../real/f.txt").status, 404)
            assert_equal(_get(fs, "/nope.txt").status, 404)
    _rmtree(base)


def test_root_that_is_a_regular_file_serves_nothing() raises:
    var dir = _fresh("filroot")
    _write(dir + "/plain", "plain")
    var fs = FileServer.new(dir + "/plain")
    assert_equal(_get(fs, "/").status, 404)
    assert_equal(_get(fs, "/x").status, 404)
    assert_equal(_get(fs, "/x").status, 404)
    _rmtree(dir)


# ── Per-request re-checks on one instance ──────────────────────────────────


def test_symlink_retargeted_between_requests_is_rechecked() raises:
    var base = _fresh("retarget")
    var root = base + "/root"
    var outside = base + "/outside"
    mkdir(root)
    mkdir(outside)
    _write(root + "/in.txt", "inside")
    _write(outside + "/out.txt", "outside")
    var fs = FileServer.new(root)
    # Absent before the link exists.
    assert_equal(_get(fs, "/l.txt").status, 404)
    _symlink(root + "/in.txt", root + "/l.txt")
    _assert_body(_get(fs, "/l.txt"), 200, "inside")
    _relink(outside + "/out.txt", root + "/l.txt")
    assert_equal(_get(fs, "/l.txt").status, 404)
    _relink(root + "/in.txt", root + "/l.txt")
    _assert_body(_get(fs, "/l.txt"), 200, "inside")
    # Same for a directory link.
    mkdir(root + "/sub")
    _write(root + "/sub/s.txt", "sub inside")
    _write(outside + "/s.txt", "sub outside")
    _symlink(root + "/sub", root + "/d")
    _assert_body(_get(fs, "/d/s.txt"), 200, "sub inside")
    _relink(outside, root + "/d")
    assert_equal(_get(fs, "/d/s.txt").status, 404)
    remove(root + "/d")
    assert_equal(_get(fs, "/d/s.txt").status, 404)
    _assert_body(_get(fs, "/sub/s.txt"), 200, "sub inside")
    _rmtree(base)


def test_file_changes_between_requests_are_seen() raises:
    var root = _fresh("changes")
    var fs = FileServer.new(root)
    assert_equal(_get(fs, "/c.txt").status, 404)
    _write(root + "/c.txt", "first version")
    _assert_body(_get(fs, "/c.txt"), 200, "first version")
    _write(root + "/c.txt", "v2")
    _assert_body(_get(fs, "/c.txt"), 200, "v2")
    remove(root + "/c.txt")
    assert_equal(_get(fs, "/c.txt").status, 404)
    mkdir(root + "/c.txt")
    assert_equal(_get(fs, "/c.txt").status, 404)
    rmdir(root + "/c.txt")
    _write(root + "/c.txt", "third, and longer than both before")
    _assert_body(_get(fs, "/c.txt"), 200, "third, and longer than both before")
    var r = _get_range(fs, "/c.txt", "bytes=0-4")
    assert_equal(r.status, 206)
    assert_equal(r.text(), "third")
    assert_equal(r.headers.get("content-range"), "bytes 0-4/34")
    _rmtree(root)


def test_root_removed_after_first_use_never_serves_stale_bytes() raises:
    var base = _fresh("rootgone")
    var root = base + "/root"
    mkdir(root)
    _write(root + "/f.txt", "before")
    var fs = FileServer.new(root)
    _assert_body(_get(fs, "/f.txt"), 200, "before")
    _rmtree(root)
    assert_equal(_get(fs, "/f.txt").status, 404)
    assert_equal(_get(fs, "/").status, 404)
    # Recreated at the same path: either still 404 or the new bytes.
    mkdir(root)
    _write(root + "/f.txt", "after")
    var r = _get(fs, "/f.txt")
    assert_true(r.status == 404 or r.status == 200, String(r.status))
    if r.status == 200:
        assert_equal(r.text(), "after")
    _rmtree(base)


def test_root_missing_at_construction() raises:
    var base = _fresh("rootlate")
    var root = base + "/later"
    var fs = FileServer.new(root)
    assert_equal(_get(fs, "/f.txt").status, 404)
    assert_equal(_get(fs, "/").status, 404)
    # A root that could not be resolved yet is not remembered as missing:
    # once it exists, the same server serves it.
    mkdir(root)
    _write(root + "/f.txt", "late")
    _assert_body(_get(fs, "/f.txt"), 200, "late")
    assert_equal(_get(fs, "/nope.txt").status, 404)
    # A fresh server on the now-existing root serves it too.
    _assert_body(_get(FileServer.new(root), "/f.txt"), 200, "late")
    _rmtree(base)


def test_root_symlink_repointed_never_serves_the_old_directory() raises:
    var base = _fresh("rootswap")
    var a = base + "/a"
    var b = base + "/b"
    mkdir(a)
    mkdir(b)
    _write(a + "/f.txt", "AAAA")
    _write(b + "/f.txt", "BB")
    _write(a + "/only_a.txt", "only a")
    var link = base + "/root"
    _symlink(a, link)
    var fs = FileServer.new(link)
    _assert_body(_get(fs, "/f.txt"), 200, "AAAA")
    _relink(b, link)
    for _ in range(2):
        var r = _get(fs, "/f.txt")
        assert_true(r.status == 404 or r.status == 200, String(r.status))
        if r.status == 200:
            assert_equal(r.text(), "BB")
        assert_equal(_get(fs, "/only_a.txt").status, 404)
    _rmtree(base)


# ── Path buffers ───────────────────────────────────────────────────────────


def test_shorter_path_after_a_longer_one() raises:
    var root = _fresh("paths")
    _write(root + "/abXYZ.txt", "long name")
    _write(root + "/ab", "short name")
    var fs = FileServer.new(root)
    for _ in range(3):
        _assert_body(_get(fs, "/abXYZ.txt"), 200, "long name")
        _assert_body(_get(fs, "/ab"), 200, "short name")
        assert_equal(_get(fs, "/abXYZ").status, 404)
        assert_equal(_get(fs, "/a").status, 404)
        _assert_body(_get(fs, "/abXYZ.txt"), 200, "long name")
        assert_equal(_get(fs, "/abX").status, 404)
    _rmtree(root)


def test_utf8_and_long_file_names() raises:
    var root = _fresh("names")
    _write(root + "/héllo wörld ✓.txt", "unicode")
    var name = String("")
    for _ in range(250):
        name += "n"
    _write(root + "/" + name, "250 bytes")
    var fs = FileServer.new(root)
    _assert_body(_get(fs, "/héllo wörld ✓.txt"), 200, "unicode")
    assert_equal(_get(fs, "/héllo wörld ✓.tx").status, 404)
    _assert_body(_get(fs, "/" + name), 200, "250 bytes")
    # A component over NAME_MAX and a URL over PATH_MAX are 404.
    assert_equal(_get(fs, "/" + name + "nnnnnnnnnn").status, 404)
    var huge = String("")
    for _ in range(600):
        huge += "/abcdefgh"
    assert_equal(_get(fs, huge).status, 404)
    var long_dirs = String("")
    for _ in range(1200):
        long_dirs += "/."
    # A long URL that resolves to a short path is served whole.
    _assert_body(_get(fs, long_dirs + "/" + name), 200, "250 bytes")
    _assert_body(_get(fs, "/" + name), 200, "250 bytes")
    _rmtree(root)


# ── Descriptors ────────────────────────────────────────────────────────────


def test_descriptors_are_closed_on_every_outcome() raises:
    var root = _fresh("fds")
    _write(root + "/f.txt", "0123456789")
    mkdir(root + "/dir")
    var fs = FileServer.new(root)
    _ = _get(fs, "/f.txt")
    var before = _open_fds()
    var head = Request(method=Method.HEAD, url="/f.txt")
    for i in range(3000):
        var k = i % 6
        if k == 0:
            _assert_body(_get(fs, "/f.txt"), 200, "0123456789")
        elif k == 1:
            assert_equal(_get_range(fs, "/f.txt", "bytes=2-4").status, 206)
        elif k == 2:
            assert_equal(_get_range(fs, "/f.txt", "bytes=50-60").status, 416)
        elif k == 3:
            assert_equal(_get(fs, "/missing.txt").status, 404)
        elif k == 4:
            assert_equal(fs.serve(head).status, 200)
        else:
            assert_equal(_get(fs, "/dir").status, 404)
    _assert_body(_get(fs, "/f.txt"), 200, "0123456789")
    var after = _open_fds()
    if before >= 0:
        assert_equal(after, before)
    _rmtree(root)


# ── Response bytes ─────────────────────────────────────────────────────────


def _pattern(n: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8((i * 7 + i // 256) % 256))
    return out^


def test_binary_bodies_are_exact() raises:
    var root = _fresh("binary")
    var all_bytes = List[UInt8](capacity=256)
    for i in range(256):
        all_bytes.append(UInt8(i))
    _write_bytes(root + "/all.bin", all_bytes)
    var big = _pattern(300_000)
    _write_bytes(root + "/big.bin", big)
    var fs = FileServer.new(root)
    var r = _get(fs, "/all.bin")
    assert_equal(r.status, 200)
    assert_equal(len(r.body), 256)
    for i in range(256):
        assert_equal(Int(r.body[i]), i)
    assert_equal(r.headers.get("content-type"), "application/octet-stream")
    var rb = _get(fs, "/big.bin")
    assert_equal(rb.status, 200)
    assert_equal(rb.headers.get("content-length"), "300000")
    assert_equal(len(rb.body), 300_000)
    for i in range(300_000):
        if rb.body[i] != big[i]:
            assert_equal(Int(rb.body[i]), Int(big[i]), "byte " + String(i))
    var rr = _get_range(fs, "/big.bin", "bytes=131070-131075")
    assert_equal(rr.status, 206)
    assert_equal(len(rr.body), 6)
    for i in range(6):
        assert_equal(Int(rr.body[i]), Int(big[131070 + i]))
    assert_equal(rr.headers.get("content-range"), "bytes 131070-131075/300000")
    # A small file after the big one carries none of its bytes.
    var again = _get(fs, "/all.bin")
    assert_equal(len(again.body), 256)
    assert_equal(again.headers.get("content-length"), "256")
    _rmtree(root)


def test_empty_file() raises:
    var root = _fresh("empty")
    _write(root + "/e.txt", "")
    var fs = FileServer.new(root)
    var r = _get(fs, "/e.txt")
    assert_equal(r.status, 200)
    assert_equal(len(r.body), 0)
    assert_equal(r.headers.get("content-length"), "0")
    var rr = _get_range(fs, "/e.txt", "bytes=0-")
    assert_equal(rr.status, 416)
    assert_equal(rr.headers.get("content-range"), "bytes */0")
    var rs = _get_range(fs, "/e.txt", "bytes=-5")
    assert_equal(rs.status, 416)
    assert_equal(rs.headers.get("content-range"), "bytes */0")
    _rmtree(root)


def test_ranges_and_head_with_range() raises:
    var root = _fresh("ranges")
    _write(root + "/r.txt", "abcdefghij")
    var fs = FileServer.new(root)
    var suffix = _get_range(fs, "/r.txt", "bytes=-3")
    assert_equal(suffix.status, 206)
    assert_equal(suffix.text(), "hij")
    assert_equal(suffix.headers.get("content-range"), "bytes 7-9/10")
    var big_suffix = _get_range(fs, "/r.txt", "bytes=-100")
    assert_equal(big_suffix.status, 206)
    assert_equal(big_suffix.text(), "abcdefghij")
    assert_equal(big_suffix.headers.get("content-range"), "bytes 0-9/10")
    var open_end = _get_range(fs, "/r.txt", "bytes=8-")
    assert_equal(open_end.status, 206)
    assert_equal(open_end.text(), "ij")
    assert_equal(open_end.headers.get("content-length"), "2")
    var last = _get_range(fs, "/r.txt", "bytes=9-9")
    assert_equal(last.text(), "j")
    var head = Request(method=Method.HEAD, url="/r.txt")
    head.headers.set("Range", "bytes=2-5")
    var hr = fs.serve(head)
    assert_equal(hr.status, 206)
    assert_equal(len(hr.body), 0)
    assert_equal(hr.headers.get("content-length"), "4")
    assert_equal(hr.headers.get("content-range"), "bytes 2-5/10")
    var bad = _get_range(fs, "/r.txt", "bytes=0-1,3-4")
    assert_equal(bad.status, 416)
    assert_equal(bad.headers.get("content-range"), "bytes */10")
    _rmtree(root)


# ── Through the HTTP/1.1 and h2 stacks ─────────────────────────────────────


def test_in_process_clients_serve_and_recheck() raises:
    var base = _fresh("clients")
    var root = base + "/root"
    var outside = base + "/outside"
    mkdir(root)
    mkdir(outside)
    _write(root + "/index.html", "<p>home</p>")
    _write(root + "/r.txt", "0123456789")
    _write(outside + "/x.txt", "outside")
    _symlink(outside + "/x.txt", root + "/leak.txt")

    var h1 = TestClient(FileServer.new(root))
    var r1 = h1.get("/")
    assert_equal(r1.status, 200)
    assert_equal(r1.text(), "<p>home</p>")
    assert_equal(h1.get("/leak.txt").status, 404)
    assert_equal(h1.get("/../outside/x.txt").status, 404)

    var h2 = H2cTestClient(FileServer.new(root))
    var g = h2.get("/r.txt")
    assert_equal(g.status, 200)
    assert_equal(g.text(), "0123456789")
    var hdrs = HeaderMap()
    hdrs.set("range", "bytes=3-5")
    var rg = h2.get("/r.txt", hdrs^)
    assert_equal(rg.status, 206)
    assert_equal(rg.text(), "345")
    assert_equal(h2.get("/leak.txt").status, 404)
    _relink(root + "/r.txt", root + "/leak.txt")
    var now_in = h2.get("/leak.txt")
    assert_equal(now_in.status, 200)
    assert_equal(now_in.text(), "0123456789")
    assert_equal(h2.get("/missing").status, 404)
    _rmtree(base)


def test_live_h2c_server_rechecks_paths_between_requests() raises:
    var base = _fresh("live")
    var root = base + "/root"
    var outside = base + "/outside"
    mkdir(root)
    mkdir(outside)
    _write(root + "/a.txt", "alpha")
    _write(outside + "/s.txt", "secret")
    var big = _pattern(200_000)
    _write_bytes(root + "/big.bin", big)

    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = Int(srv.local_addr().port)
    var pid = fork_server(srv^, FileServer.new(root))
    var url = String("http://127.0.0.1:") + String(port)
    try:
        with HttpClient(prefer_h2c=True) as c:
            var r = c.get(url + "/a.txt")
            assert_equal(r.status, 200)
            assert_equal(r.text(), "alpha")
            assert_equal(c.get(url + "/l.txt").status, 404)
            _symlink(outside + "/s.txt", root + "/l.txt")
            assert_equal(c.get(url + "/l.txt").status, 404)
            _relink(root + "/a.txt", root + "/l.txt")
            var r2 = c.get(url + "/l.txt")
            assert_equal(r2.status, 200)
            assert_equal(r2.text(), "alpha")
            _write(root + "/a.txt", "alpha, rewritten")
            assert_equal(c.get(url + "/a.txt").text(), "alpha, rewritten")
            var rb = c.get(url + "/big.bin")
            assert_equal(rb.status, 200)
            assert_equal(len(rb.body), 200_000)
            for i in range(200_000):
                if rb.body[i] != big[i]:
                    assert_equal(Int(rb.body[i]), Int(big[i]), String(i))
    finally:
        kill_forked_server(pid)
    _rmtree(base)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
