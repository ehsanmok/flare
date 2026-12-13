"""Property tests for RFC 9110 §14.1.2 ``parse_range`` and ``FileServer`` NUL safety.

1. ``parse_range`` must accept only strict ``1*DIGIT`` byte positions (rejecting
   leading/trailing whitespace, ``+``/``-`` signs, and non-digits that ``atol``
   accepted) and never overflow ``Int64`` on huge digit strings.
2. ``FileServer`` roots containing an embedded NUL byte must never truncate
   into a valid ancestor directory in C (routed through ``flare.net.cstr``).
"""

from std.collections import Optional
from std.os import mkdir, path as os_path
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from flare.http import ByteRange, FileServer, Method, Request, parse_range


struct Rng(Movable):
    var state: UInt64

    def __init__(out self, seed: UInt64):
        self.state = seed

    def next_u64(mut self) -> UInt64:
        var x = self.state
        x ^= x << 13
        x ^= x >> 7
        x ^= x << 17
        self.state = x
        return x

    def next_int(mut self, bound: Int) -> Int:
        return Int(self.next_u64() % UInt64(bound))


def test_parse_range_rejects_atol_leniencies() raises:
    # Leading whitespace or '+' signs are invalid under RFC 9110 §14.1.2 1*DIGIT.
    var bad = List[String]()
    bad.append(String("bytes= 0-3"))
    bad.append(String("bytes=0- 3"))
    bad.append(String("bytes=\t0-3"))
    bad.append(String("bytes=+0-3"))
    bad.append(String("bytes=0-+3"))
    bad.append(String("bytes=-+5"))
    bad.append(String("bytes=- 5"))
    bad.append(String("bytes=0 -3"))
    bad.append(String("bytes=0-3 "))
    bad.append(String("bytes=-0"))
    bad.append(String("bytes=-000000"))
    bad.append(String("bytes=0-99999999999999999999999"))
    bad.append(String("bytes=99999999999999999999999-"))
    bad.append(String("bytes=-99999999999999999999999a"))

    for i in range(len(bad)):
        var raised = False
        try:
            _ = parse_range(bad[i], 100)
        except:
            raised = True
        assert_true(raised, "expected rejection for: " + bad[i])


def test_parse_range_huge_suffix_saturates_to_whole_file() raises:
    var got = parse_range("bytes=-999999999999999999999999999", 100)
    assert_true(Bool(got))
    var br = got.value().copy()
    assert_equal(br.start, 0)
    assert_equal(br.end, 99)

    with assert_raises():
        _ = parse_range("bytes=-5", 0)
    with assert_raises():
        _ = parse_range("bytes=0-0", 0)


def test_parse_range_random_valid_and_hostile() raises:
    var rng = Rng(UInt64(0x1357_9BDF_2468_ACE0))
    for _ in range(500):
        var fsize = 1 + rng.next_int(100_000)
        var mode = rng.next_int(4)
        if mode == 0:
            var s = rng.next_int(fsize)
            var e = s + rng.next_int(fsize - s)
            var hdr = String("bytes=") + String(s) + "-" + String(e)
            var got = parse_range(hdr, fsize)
            assert_true(Bool(got))
            var br = got.value().copy()
            assert_equal(br.start, s)
            assert_equal(br.end, e)
        elif mode == 1:
            var s = rng.next_int(fsize)
            var hdr = String("bytes=") + String(s) + "-"
            var got = parse_range(hdr, fsize)
            assert_true(Bool(got))
            var br = got.value().copy()
            assert_equal(br.start, s)
            assert_equal(br.end, fsize - 1)
        elif mode == 2:
            # Hostile sign / space injection must always raise.
            var prefix_chars = List[String]()
            prefix_chars.append(String(" "))
            prefix_chars.append(String("\t"))
            prefix_chars.append(String("+"))
            var p = prefix_chars[rng.next_int(len(prefix_chars))]
            var s = rng.next_int(fsize)
            var e = s + rng.next_int(fsize - s)
            var hdr = String("bytes=") + p + String(s) + "-" + String(e)
            var raised = False
            try:
                _ = parse_range(hdr, fsize)
            except:
                raised = True
            assert_true(raised)
        else:
            # Suffix range
            var suf = 1 + rng.next_int(fsize * 2)
            var hdr = String("bytes=-") + String(suf)
            var got = parse_range(hdr, fsize)
            assert_true(Bool(got))
            var br = got.value().copy()
            var want_start = 0 if suf >= fsize else fsize - suf
            assert_equal(br.start, want_start)
            assert_equal(br.end, fsize - 1)


def test_fileserver_root_with_embedded_nul_refuses_to_serve() raises:
    var dir = String("/tmp/flare_fs_test_nul_root")
    if not os_path.exists(dir):
        mkdir(dir)
    with open(dir + "/secret.txt", "w") as f:
        f.write("classified")

    # Without c_str_addr, C sees ``dir`` truncated at the embedded NUL and
    # serves ``secret.txt`` out of the ancestor directory.
    var bad_root = dir + String("\0/ignored")
    var fs = FileServer.new(bad_root)
    var req = Request(method=Method.GET, url="/secret.txt")
    var resp = fs.serve(req)
    assert_equal(resp.status, 404)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
