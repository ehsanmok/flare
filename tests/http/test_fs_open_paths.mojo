"""The two ``libflare_fs`` open paths agree on every link shape.

``flare_fs_open_under`` opens a link-free path with
``openat2(RESOLVE_NO_SYMLINKS)`` where the kernel has it and falls back to
``flare_fs_open_under_realpath``, the
user-space realpath-under-root check. Whatever the path, both must give
the same answer: the same file (size and mtime) or the same refusal.
"""

from std.ffi import c_int, external_call
from std.os import listdir, mkdir, path as os_path, remove, rmdir
from std.testing import TestSuite, assert_equal, assert_true

from flare.http.fs import _OpenFn, _fs_realpath
from flare.net.cstr import EMPTY_PASS, c_str_addr
from flare.utils.dylib import dl_sym, pinned_flare_lib


# ── Helpers ────────────────────────────────────────────────────────────────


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
    var pid = Int(external_call["getpid", c_int]())
    var dir = String("/tmp/flare_fsopen_") + String(pid) + "_" + name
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


def _open_fds() raises -> Int:
    if not os_path.exists("/proc/self/fd"):
        return -1
    return len(listdir("/proc/self/fd"))


@fieldwise_init
struct _Opened(Equatable, ImplicitlyCopyable, Writable):
    var served: Bool
    var size: Int
    var mtime: Int

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.served, " ", self.size, " ", self.mtime)


def _call(
    open_fn: _OpenFn, path: String, real_root: String, root: String
) raises -> _Opened:
    """Open through ``open_fn``; close what it returns."""
    var cp = path
    var crr = real_root
    var cr = root
    var cp_addr = c_str_addr(cp, EMPTY_PASS, String("path"))
    var crr_addr = c_str_addr(crr, EMPTY_PASS, String("real_root"))
    var cr_addr = c_str_addr(cr, EMPTY_PASS, String("root"))
    var out = List[Int64](length=2, fill=Int64(0))
    var fd = Int(
        open_fn(
            cp_addr,
            crr_addr,
            cr_addr,
            Int(out.unsafe_ptr()),
            Int(out.unsafe_ptr()) + 8,
        )
    )
    _ = cp^
    _ = crr^
    _ = cr^
    if fd < 0:
        return _Opened(False, 0, 0)
    _ = external_call["close", c_int](c_int(fd))
    return _Opened(True, Int(out[0]), Int(out[1]))


def _fns() raises -> Tuple[_OpenFn, _OpenFn]:
    ref lib = pinned_flare_lib["fs"]()[]
    return (
        dl_sym[_OpenFn](lib, "flare_fs_open_under"),
        dl_sym[_OpenFn](lib, "flare_fs_open_under_realpath"),
    )


def _real(root: String) -> String:
    var r = _fs_realpath(root)
    if len(r) == 0:
        return String("")
    return String(unsafe_from_utf8=Span[UInt8, _](r)[: len(r) - 1])


def _agree(path: String, root: String) raises -> _Opened:
    """Both entry points, with and without a resolved root, give one answer."""
    var fns = _fns()
    var real = _real(root)
    var want = _call(fns[1], path, real, root)
    assert_equal(_call(fns[0], path, real, root), want, path)
    assert_equal(_call(fns[0], path, "", root), want, path + " (no real root)")
    assert_equal(_call(fns[1], path, "", root), want, path + " (realpath)")
    return want


def _tree(base: String) raises -> String:
    """A root with links of every shape; returns the root."""
    var root = base + "/site"
    mkdir(root)
    mkdir(root + "/sub")
    mkdir(base + "/outside")
    mkdir(base + "/site2")
    _write(base + "/outside/s.txt", "secret")
    _write(base + "/site2/t.txt", "twin")
    _write(root + "/a.txt", "file a")
    _write(root + "/sub/b.txt", "file b!")
    _symlink("a.txt", root + "/rel.txt")
    _symlink(root + "/a.txt", root + "/abs.txt")
    _symlink("../site/a.txt", root + "/round.txt")
    _symlink("..", root + "/sub/up")
    _symlink(root + "/sub", root + "/alias")
    _symlink("../outside/s.txt", root + "/esc_rel.txt")
    _symlink(base + "/outside/s.txt", root + "/esc_abs.txt")
    _symlink("../../outside", root + "/sub/out")
    _symlink(base + "/site2/t.txt", root + "/twin.txt")
    _symlink("loop", root + "/loop")
    _symlink("nowhere", root + "/dangling")
    _symlink("/dev/null", root + "/null")
    _symlink("/proc/self/root" + root + "/a.txt", root + "/proc_in.txt")
    _symlink("/proc/self/root/etc/passwd", root + "/proc_out")
    _symlink("/proc/self/fd/0", root + "/stdin")
    _symlink("/proc/self/cwd", root + "/cwd")
    return root^


comptime _SERVED = [
    "/a.txt",
    "/sub/b.txt",
    "/rel.txt",
    "/abs.txt",
    "/round.txt",
    "/sub/up/a.txt",
    "/sub/up/sub/up/sub/b.txt",
    "/alias/b.txt",
    "//a.txt",
    "/./sub/./b.txt",
    "/sub/../a.txt",
    "/../site/a.txt",
]

comptime _REFUSED = [
    "/missing.txt",
    "/sub",
    "/sub/",
    "/alias",
    "/a.txt/",
    "/a.txt/x",
    "/esc_rel.txt",
    "/esc_abs.txt",
    "/sub/out/s.txt",
    "/twin.txt",
    "/loop",
    "/dangling",
    "/null",
    "/proc_out",
    "/stdin",
    "/cwd/pixi.toml",
    "/../outside/s.txt",
    "/sub/up/../../outside/s.txt",
    "/sub/../../outside/s.txt",
]


# ── Tests ──────────────────────────────────────────────────────────────────


def test_both_paths_agree_on_every_link_shape() raises:
    var base = _fresh("matrix")
    var root = _tree(base)
    for u in materialize[_SERVED]():
        assert_true(_agree(root + u, root).served, u)
    for u in materialize[_REFUSED]():
        assert_true(not _agree(root + u, root).served, u)
    var a = _agree(root + "/abs.txt", root)
    assert_equal(a.size, 6)
    assert_equal(_agree(root + "/alias/b.txt", root).size, 7)
    if os_path.exists("/proc/self/root"):
        assert_true(_agree(root + "/proc_in.txt", root).served, "proc in")
    _rmtree(base)


def test_both_paths_agree_on_other_root_spellings() raises:
    var base = _fresh("roots")
    var root = _tree(base)
    _symlink(root, base + "/link")
    # ``FileServer`` joins the root and the URL path as strings; with
    # root ``/`` the site is a URL prefix.
    var spellings = [
        base + "/link",
        root + "/",
        base + "/./site",
        base + "/outside/../site",
        "/",
    ]
    for r in spellings:
        var prefix = r + root if r == "/" else r
        for u in materialize[_SERVED]():
            assert_true(_agree(prefix + u, r).served, prefix + u)
        for u in materialize[_REFUSED]():
            _ = _agree(prefix + u, r)
    # A twin directory whose name extends the root's is not the root.
    assert_true(not _agree(base + "/site2/t.txt", root).served)
    assert_true(not _agree(root + "2/t.txt", root).served)
    # The process working directory as the root.
    _ = _agree("./pixi.toml", ".")
    _ = _agree("./missing-file", ".")
    _rmtree(base)


def test_both_paths_agree_on_overlong_paths() raises:
    var base = _fresh("long")
    var root = _tree(base)
    var dots = String("")
    for _ in range(2100):
        dots += "./"
    _ = _agree(root + "/" + dots + "a.txt", root)
    var name = String("")
    for _ in range(300):
        name += "n"
    assert_true(not _agree(root + "/" + name, root).served)
    var deep = String("")
    for _ in range(20):
        deep += "/" + name
    assert_true(not _agree(root + deep, root).served)
    _rmtree(base)


def test_root_renamed_away_and_replaced_is_followed() raises:
    var base = _fresh("renamed")
    var root = base + "/www"
    mkdir(root)
    _write(root + "/f.txt", "old")
    var real = _real(root)
    var fns = _fns()
    assert_equal(_call(fns[0], root + "/f.txt", real, root).size, 3)
    _rename(root, base + "/www.prev")
    assert_true(not _call(fns[0], root + "/f.txt", real, root).served)
    mkdir(root)
    _write(root + "/f.txt", "newer")
    assert_equal(_call(fns[0], root + "/f.txt", real, root).size, 5)
    # A root given through a symlink follows the symlink's target.
    _symlink(base + "/www.prev", base + "/cur")
    var cur = base + "/cur"
    var cur_real = _real(cur)
    assert_equal(_call(fns[0], cur + "/f.txt", cur_real, cur).size, 3)
    remove(cur)
    _symlink(root, cur)
    assert_equal(_call(fns[0], cur + "/f.txt", cur_real, cur).size, 5)
    _rmtree(base)


def test_descriptors_are_closed_on_every_outcome() raises:
    var base = _fresh("fds")
    var root = _tree(base)
    var fns = _fns()
    var real = _real(root)
    var urls = [
        "/a.txt",
        "/abs.txt",
        "/sub/up/a.txt",
        "/esc_rel.txt",
        "/loop",
        "/null",
        "/sub",
        "/missing.txt",
        "/proc_out",
    ]
    _ = _call(fns[0], root + "/a.txt", real, root)
    var before = _open_fds()
    for i in range(3000):
        var u = root + urls[i % len(urls)]
        _ = _call(fns[0] if i % 2 == 0 else fns[1], u, real, root)
    if before >= 0:
        assert_equal(_open_fds(), before)
    _rmtree(base)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
