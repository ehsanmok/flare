"""``FileServer`` path confinement through symlinks, and instance lifetime.

The rule is the one realpath(3) gives: a request is served when the file
it finally names is a regular file under the root, however the path got
there. So:

- Links that stay in the root are served with the target's bytes and
  metadata, including absolute targets, targets that climb out of the
  root and back in, links through ``/proc/self/root`` and roots given
  through a symlink.
- Anything that ends outside the root (relative ``..`` targets,
  absolute targets, multi-hop chains, ``/proc`` links, ``/dev/null``),
  loops, dangling links and non-regular files are 404 with an empty
  body.
- Precompressed siblings follow the same rule.
- A root renamed away and replaced serves the new directory, never the
  old one.
- Copies of a server keep serving their root after the original and
  other servers are dropped, and building and dropping many servers
  holds no descriptors.
"""

from std.ffi import c_int, external_call
from std.os import listdir, mkdir, path as os_path, remove, rmdir
from std.testing import TestSuite, assert_equal, assert_true

from flare.http import FileServer, Method, Request, Response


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
    var dir = String("/tmp/flare_fslink_") + String(pid) + "_" + name
    _rmtree(dir)
    mkdir(dir)
    return dir^


def _write(path: String, body: String) raises:
    with open(path, "w") as f:
        f.write(body)


def _symlink(target: String, link: String) raises:
    var t = target.copy()
    var l = link.copy()
    var rc = external_call["symlink", c_int](
        t.as_c_string_span(), l.as_c_string_span()
    )
    assert_equal(Int(rc), 0, "symlink " + link + " -> " + target)


def _rename(src: String, dst: String) raises:
    var s = src.copy()
    var d = dst.copy()
    var rc = external_call["rename", c_int](
        s.as_c_string_span(), d.as_c_string_span()
    )
    assert_equal(Int(rc), 0, "rename " + src + " -> " + dst)


def _set_mtime(path: String, secs: Int) raises:
    """Set the access and modification time of ``path`` (following links)."""
    var p = path.copy()
    var times = List[Int64](length=2, fill=Int64(secs))
    var rc = external_call["utime", c_int](
        p.as_c_string_span(), times.unsafe_ptr()
    )
    _ = times^
    assert_equal(Int(rc), 0, "utime " + path)


def _open_fds() raises -> Int:
    """Open descriptors in this process, or -1 when not observable."""
    if not os_path.exists("/proc/self/fd"):
        return -1
    return len(listdir("/proc/self/fd"))


def _get(fs: FileServer, url: String) raises -> Response:
    return fs.serve(Request(method=Method.GET, url=url))


def _get_ae(fs: FileServer, url: String, ae: String) raises -> Response:
    var req = Request(method=Method.GET, url=url)
    req.headers.set("Accept-Encoding", ae)
    return fs.serve(req)


def _assert_body(resp: Response, status: Int, body: String) raises:
    assert_equal(resp.status, status)
    assert_equal(resp.text(), body)
    assert_equal(resp.headers.get("content-length"), String(body.byte_length()))


def _assert_404(resp: Response, what: String) raises:
    assert_equal(resp.status, 404, what)
    assert_equal(len(resp.body), 0, what)


# ── Links that stay in the root ────────────────────────────────────────────


def test_absolute_symlink_to_a_file_in_root_is_served() raises:
    var root = _fresh("abs_file")
    _write(root + "/a.txt", "file a")
    _symlink(root + "/a.txt", root + "/abs.txt")
    var fs = FileServer.new(root)
    for _ in range(3):
        _assert_body(_get(fs, "/abs.txt"), 200, "file a")
        _assert_body(_get(fs, "/a.txt"), 200, "file a")
    _rmtree(root)


def test_absolute_symlink_to_a_directory_in_root_is_served() raises:
    var root = _fresh("abs_dir")
    mkdir(root + "/real")
    _write(root + "/real/b.txt", "file b")
    _write(root + "/real/index.html", "<p>idx</p>")
    _symlink(root + "/real", root + "/alias")
    var fs = FileServer.new(root)
    _assert_body(_get(fs, "/alias/b.txt"), 200, "file b")
    _assert_body(_get(fs, "/alias/"), 200, "<p>idx</p>")
    _assert_404(_get(fs, "/alias"), "a directory link is not a file")
    _assert_404(_get(fs, "/alias/missing.txt"), "missing behind a link")
    _rmtree(root)


def test_relative_links_inside_root_are_served() raises:
    var root = _fresh("rel_in")
    mkdir(root + "/sub")
    _write(root + "/a.txt", "top")
    _write(root + "/sub/b.txt", "below")
    # ``sub/up`` names the root itself; ``sub/a.txt`` reaches a sibling
    # level through ``..``; ``hop1 -> hop2 -> sub/b.txt`` is a chain.
    _symlink("..", root + "/sub/up")
    _symlink("../a.txt", root + "/sub/a.txt")
    _symlink("hop2", root + "/hop1")
    _symlink("sub/b.txt", root + "/hop2")
    var fs = FileServer.new(root)
    _assert_body(_get(fs, "/sub/up/a.txt"), 200, "top")
    _assert_body(_get(fs, "/sub/up/sub/up/sub/b.txt"), 200, "below")
    _assert_body(_get(fs, "/sub/a.txt"), 200, "top")
    _assert_body(_get(fs, "/hop1"), 200, "below")
    _assert_404(_get(fs, "/sub/up"), "the root itself")
    _rmtree(root)


def test_link_that_climbs_out_and_back_in_is_served() raises:
    var base = _fresh("outback")
    var root = base + "/site"
    mkdir(root)
    _write(root + "/a.txt", "inside")
    _symlink("../site/a.txt", root + "/round.txt")
    _symlink("../site", root + "/again")
    var fs = FileServer.new(root)
    _assert_body(_get(fs, "/round.txt"), 200, "inside")
    _assert_body(_get(fs, "/again/a.txt"), 200, "inside")
    _assert_body(_get(fs, "/again/again/round.txt"), 200, "inside")
    _rmtree(base)


def test_root_through_a_symlink_with_links_through_it() raises:
    var base = _fresh("rootlink")
    var real = base + "/real"
    mkdir(real)
    _write(real + "/a.txt", "via link")
    var link = base + "/current"
    _symlink(real, link)
    # Absolute targets spelled through the root link and through the
    # real directory both stay in the root.
    _symlink(link + "/a.txt", real + "/through_link.txt")
    _symlink(real + "/a.txt", real + "/through_real.txt")
    var fs = FileServer.new(link)
    _assert_body(_get(fs, "/a.txt"), 200, "via link")
    _assert_body(_get(fs, "/through_link.txt"), 200, "via link")
    _assert_body(_get(fs, "/through_real.txt"), 200, "via link")
    var fs_slash = FileServer.new(link + "/")
    _assert_body(_get(fs_slash, "/through_link.txt"), 200, "via link")
    _rmtree(base)


def test_proc_self_root_link_into_root_is_served() raises:
    if not os_path.exists("/proc/self/root"):
        return
    var root = _fresh("procin")
    _write(root + "/a.txt", "proc path")
    _symlink("/proc/self/root" + root + "/a.txt", root + "/magic.txt")
    var fs = FileServer.new(root)
    _assert_body(_get(fs, "/magic.txt"), 200, "proc path")
    _rmtree(root)


def test_redundant_slashes_and_dots_serve_the_same_file() raises:
    var root = _fresh("dots")
    mkdir(root + "/sub")
    _write(root + "/a.txt", "aaa")
    _write(root + "/sub/b.txt", "bbb")
    var fs = FileServer.new(root)
    _assert_body(_get(fs, "//a.txt"), 200, "aaa")
    _assert_body(_get(fs, "/./a.txt"), 200, "aaa")
    _assert_body(_get(fs, "/sub//./b.txt"), 200, "bbb")
    _assert_body(_get(fs, "/./sub/./b.txt"), 200, "bbb")
    _assert_404(_get(fs, "/a.txt/"), "a file used as a directory")
    _assert_404(_get(fs, "/a.txt/."), "a file used as a directory")
    _assert_404(_get(fs, "/%2e%2e/a.txt"), "percent-encoded dots")
    _assert_404(_get(fs, "/sub/%2e%2e/a.txt"), "percent-encoded dots")
    _assert_404(_get(fs, "/sub/../a.txt"), "dot-dot")
    _rmtree(root)


def test_symlinked_file_reports_the_target_metadata() raises:
    var root = _fresh("meta")
    _write(root + "/t.txt", "0123456789abcdef")
    _set_mtime(root + "/t.txt", 1_000_000_000)
    _symlink(root + "/t.txt", root + "/abs.txt")
    _symlink("t.txt", root + "/rel.txt")
    var fs = FileServer.new(root)
    for url in ["/t.txt", "/abs.txt", "/rel.txt"]:
        var r = _get(fs, url)
        _assert_body(r, 200, "0123456789abcdef")
        assert_equal(
            r.headers.get("last-modified"), "Sun, 09 Sep 2001 01:46:40 GMT"
        )
        assert_equal(r.headers.get("content-type"), "text/plain; charset=utf-8")
    # Content-Type comes from the URL, not the target name.
    _symlink(root + "/t.txt", root + "/page.html")
    assert_equal(
        _get(fs, "/page.html").headers.get("content-type"),
        "text/html; charset=utf-8",
    )
    var rr = Request(method=Method.GET, url="/abs.txt")
    rr.headers.set("Range", "bytes=10-")
    var part = fs.serve(rr)
    assert_equal(part.status, 206)
    assert_equal(part.text(), "abcdef")
    assert_equal(part.headers.get("content-range"), "bytes 10-15/16")
    _rmtree(root)


# ── Links that leave the root, and non-regular targets ─────────────────────


def test_links_that_leave_the_root_are_404() raises:
    var base = _fresh("escape")
    var root = base + "/site"
    var outside = base + "/outside"
    mkdir(root)
    mkdir(outside)
    _write(outside + "/s.txt", "secret")
    mkdir(root + "/sub")
    _symlink("../outside/s.txt", root + "/rel.txt")
    _symlink(outside + "/s.txt", root + "/abs.txt")
    _symlink("../../outside", root + "/sub/out")
    _symlink("..", root + "/parent")
    _symlink("hopb", root + "/hopa")
    _symlink("sub/hopc", root + "/hopb")
    _symlink("../../outside/s.txt", root + "/sub/hopc")
    # A directory next to the root whose name starts with the root's.
    var twin = base + "/site2"
    mkdir(twin)
    _write(twin + "/t.txt", "twin")
    _symlink("../site2/t.txt", root + "/twin.txt")
    var fs = FileServer.new(root)
    for _ in range(2):
        _assert_404(_get(fs, "/rel.txt"), "relative escape")
        _assert_404(_get(fs, "/abs.txt"), "absolute escape")
        _assert_404(_get(fs, "/sub/out/s.txt"), "directory escape")
        _assert_404(_get(fs, "/parent/outside/s.txt"), "parent escape")
        _assert_404(_get(fs, "/parent/site/../outside/s.txt"), "dot-dot")
        _assert_404(_get(fs, "/hopa"), "chain escape")
        _assert_404(_get(fs, "/twin.txt"), "prefix twin")
    _rmtree(base)


def test_loops_dangling_and_special_targets_are_404() raises:
    var root = _fresh("special")
    _write(root + "/a.txt", "a")
    _symlink("loop2", root + "/loop1")
    _symlink("loop1", root + "/loop2")
    _symlink("self", root + "/self")
    _symlink("nowhere.txt", root + "/dangling")
    _symlink("/nonexistent/flare/x", root + "/dangling_abs")
    _symlink("/dev/null", root + "/null")
    mkdir(root + "/d")
    _symlink("d", root + "/dlink")
    var fs = FileServer.new(root)
    _assert_404(_get(fs, "/loop1"), "loop")
    _assert_404(_get(fs, "/self"), "self loop")
    _assert_404(_get(fs, "/loop1/a.txt"), "loop as a directory")
    _assert_404(_get(fs, "/dangling"), "dangling")
    _assert_404(_get(fs, "/dangling_abs"), "dangling absolute")
    _assert_404(_get(fs, "/null"), "device")
    _assert_404(_get(fs, "/dlink"), "directory link")
    _assert_body(_get(fs, "/a.txt"), 200, "a")
    _rmtree(root)


def test_proc_links_that_leave_the_root_are_404() raises:
    if not os_path.exists("/proc/self/root"):
        return
    var root = _fresh("procout")
    _write(root + "/a.txt", "a")
    _symlink("/proc/self/root/etc/passwd", root + "/passwd")
    _symlink("/proc/self/root/etc", root + "/etc")
    _symlink("/proc/self/fd/0", root + "/stdin")
    _symlink("/proc/self/cwd", root + "/cwd")
    _symlink("/proc/self/exe", root + "/exe")
    var fs = FileServer.new(root)
    _assert_404(_get(fs, "/passwd"), "proc root escape")
    _assert_404(_get(fs, "/etc/passwd"), "proc root directory escape")
    _assert_404(_get(fs, "/stdin"), "fd link")
    _assert_404(_get(fs, "/cwd/pixi.toml"), "cwd link")
    _assert_404(_get(fs, "/exe"), "exe link")
    _assert_body(_get(fs, "/a.txt"), 200, "a")
    _rmtree(root)


def test_unreadable_file_is_404() raises:
    if Int(external_call["getuid", UInt32]()) == 0:
        return  # root reads mode 000 files
    var root = _fresh("unreadable")
    _write(root + "/private.txt", "private")
    _symlink("private.txt", root + "/via.txt")
    var p = String(root + "/private.txt")
    _ = external_call["chmod", c_int](p.as_c_string_span(), UInt32(0))
    var fs = FileServer.new(root)
    _assert_404(_get(fs, "/private.txt"), "unreadable")
    _assert_404(_get(fs, "/via.txt"), "unreadable through a link")
    _ = external_call["chmod", c_int](p.as_c_string_span(), UInt32(0o644))
    _assert_body(_get(fs, "/private.txt"), 200, "private")
    _rmtree(root)


def test_index_file_is_confined_like_a_url() raises:
    var base = _fresh("index")
    var root = base + "/site"
    mkdir(root)
    mkdir(base + "/outside")
    _write(base + "/outside/s.txt", "secret")
    _write(root + "/home.txt", "home")
    var leaves = FileServer.new(root, index_file="../outside/s.txt")
    _assert_404(_get(leaves, "/"), "index leaving the root")
    var back_in = FileServer.new(root, index_file="../site/home.txt")
    _assert_body(_get(back_in, "/"), 200, "home")
    mkdir(root + "/dirindex")
    mkdir(root + "/dirindex/index.html")
    _assert_404(_get(FileServer.new(root), "/dirindex/"), "directory index")
    _rmtree(base)


# ── Precompressed siblings ─────────────────────────────────────────────────


def test_sibling_links_follow_the_same_rule() raises:
    var base = _fresh("siblings")
    var root = base + "/site"
    mkdir(root)
    mkdir(base + "/outside")
    _write(base + "/outside/evil.br", "EVIL")
    _write(root + "/real.br", "BR-IN-ROOT")
    _write(root + "/a.css", "identity a")
    _symlink(root + "/real.br", root + "/a.css.br")
    _write(root + "/b.css", "identity b")
    _symlink("../outside/evil.br", root + "/b.css.br")
    _write(root + "/c.css", "identity c")
    mkdir(root + "/c.css.br")
    _write(root + "/d.css", "identity d")
    _symlink("d.css.br", root + "/d.css.br")
    _write(root + "/e.css", "identity e")
    _symlink("gone.gz", root + "/e.css.gz")
    _write(root + "/e.css.br", "BR-E")
    var fs = FileServer.new(root, precompressed=True)
    var a = _get_ae(fs, "/a.css", "br")
    _assert_body(a, 200, "BR-IN-ROOT")
    assert_equal(a.headers.get("content-encoding"), "br")
    assert_equal(a.headers.get("content-type"), "text/css; charset=utf-8")
    for url in ["/b.css", "/c.css", "/d.css"]:
        var r = _get_ae(fs, url, "br")
        assert_equal(r.status, 200, url)
        assert_equal(r.headers.get("content-encoding"), "", url)
        assert_equal(r.headers.get("vary"), "Accept-Encoding", url)
    _assert_body(_get_ae(fs, "/b.css", "br"), 200, "identity b")
    _assert_body(_get_ae(fs, "/c.css", "br"), 200, "identity c")
    _assert_body(_get_ae(fs, "/d.css", "br"), 200, "identity d")
    _assert_body(_get_ae(fs, "/e.css", "gzip"), 200, "identity e")
    _assert_body(_get_ae(fs, "/e.css", "br, gzip"), 200, "BR-E")
    # A link that leaves the root is 404 even when a sibling is in root.
    _write(root + "/f.css.br", "BR-F")
    _symlink("../outside/evil.br", root + "/f.css")
    _assert_404(_get_ae(fs, "/f.css", "br"), "identity outside the root")
    _rmtree(base)


# ── Root replaced on disk ──────────────────────────────────────────────────


def test_root_renamed_away_and_replaced_serves_the_new_directory() raises:
    var base = _fresh("renamed")
    var root = base + "/www"
    mkdir(root)
    _write(root + "/f.txt", "old")
    _write(root + "/only_old.txt", "only old")
    var fs = FileServer.new(root)
    _assert_body(_get(fs, "/f.txt"), 200, "old")
    _rename(root, base + "/www.prev")
    _assert_404(_get(fs, "/f.txt"), "root renamed away")
    _assert_404(_get(fs, "/only_old.txt"), "root renamed away")
    mkdir(root)
    _write(root + "/f.txt", "new")
    for _ in range(2):
        _assert_body(_get(fs, "/f.txt"), 200, "new")
        _assert_404(_get(fs, "/only_old.txt"), "old directory")
    # Swapped back: the first directory is the root again.
    _rename(root, base + "/www.next")
    _rename(base + "/www.prev", root)
    _assert_body(_get(fs, "/only_old.txt"), 200, "only old")
    _assert_body(_get(fs, "/f.txt"), 200, "old")
    _rmtree(base)


# ── Instance lifetime ──────────────────────────────────────────────────────


def test_copy_outlives_the_original_and_other_servers() raises:
    var ra = _fresh("life_a")
    var rb = _fresh("life_b")
    _write(ra + "/f.txt", "root A")
    _write(rb + "/f.txt", "root B")
    _write(rb + "/only_b.txt", "only B")
    var original = FileServer.new(ra)
    _assert_body(_get(original, "/f.txt"), 200, "root A")
    var copy = original.copy()
    _ = original^
    var others = List[FileServer]()
    for _ in range(8):
        others.append(FileServer.new(rb))
    for _ in range(3):
        _assert_body(_get(copy, "/f.txt"), 200, "root A")
        _assert_404(_get(copy, "/only_b.txt"), "other root")
    _assert_body(_get(others[3], "/f.txt"), 200, "root B")
    # The other way round: drop the copies, keep one server on B.
    var keep = others[5].copy()
    others.clear()
    var more = List[FileServer]()
    for _ in range(8):
        more.append(FileServer.new(ra))
    _assert_body(_get(keep, "/only_b.txt"), 200, "only B")
    _assert_body(_get(keep, "/f.txt"), 200, "root B")
    _assert_body(_get(copy, "/f.txt"), 200, "root A")
    _assert_body(_get(more[7], "/f.txt"), 200, "root A")
    _rmtree(ra)
    _rmtree(rb)


def test_many_servers_built_and_dropped_hold_no_descriptors() raises:
    var root = _fresh("many")
    _write(root + "/f.txt", "many")
    _ = _get(FileServer.new(root), "/f.txt")
    var before = _open_fds()
    for i in range(2000):
        var fs = FileServer.new(root)
        if i % 250 == 0:
            var c = fs.copy()
            _assert_body(_get(c, "/f.txt"), 200, "many")
        _ = fs^
    var last = FileServer.new(root)
    _assert_body(_get(last, "/f.txt"), 200, "many")
    _ = last^
    var after = _open_fds()
    if before >= 0:
        assert_equal(after, before)
    _rmtree(root)


def test_descriptors_are_closed_on_link_outcomes() raises:
    var base = _fresh("linkfds")
    var root = base + "/site"
    mkdir(root)
    mkdir(base + "/outside")
    _write(base + "/outside/s.txt", "secret")
    _write(root + "/a.css", "identity")
    _write(root + "/real.br", "BR")
    _symlink(root + "/real.br", root + "/a.css.br")
    _symlink(root + "/a.css", root + "/abs.css")
    _symlink("../outside/s.txt", root + "/esc.txt")
    _symlink("loop", root + "/loop")
    mkdir(root + "/sub")
    _symlink("..", root + "/sub/up")
    var fs = FileServer.new(root, precompressed=True)
    _ = _get(fs, "/a.css")
    var before = _open_fds()
    for i in range(3000):
        var k = i % 6
        if k == 0:
            _assert_body(_get_ae(fs, "/a.css", "br"), 200, "BR")
        elif k == 1:
            _assert_body(_get_ae(fs, "/abs.css", "gzip"), 200, "identity")
        elif k == 2:
            _assert_404(_get(fs, "/esc.txt"), "escape")
        elif k == 3:
            _assert_404(_get(fs, "/loop"), "loop")
        elif k == 4:
            _assert_body(_get(fs, "/sub/up/a.css"), 200, "identity")
        else:
            _assert_404(_get_ae(fs, "/missing.css", "br"), "missing")
    var after = _open_fds()
    if before >= 0:
        assert_equal(after, before)
    _rmtree(base)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
