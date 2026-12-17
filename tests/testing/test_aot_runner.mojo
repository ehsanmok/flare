"""flare's own runner, fuzz tasks and docs never JIT.

Static checks over the tree (run from the repo root, as every test
binary is):

* ``tests/tools/run_test_aggregates.sh`` -- no executable line invokes
  ``mojo`` on a source file without ``build``; the STANDALONE array is
  still a parseable list (other tools read it).
* ``pixi.toml`` -- no ``fuzz-*`` / ``prop-*`` task (nor a ``bash *.sh``
  it delegates to) JIT-runs a harness; every harness in ``fuzz/`` has a
  task.
* ``docs/build.md``, ``docs/development.md``, ``.agent/AGENT.md`` -- no
  JIT single-file instruction (``mojo [-I ..] x.mojo``, ``mojo run
  x.mojo``); each shows ``mojo build ... -o``.
* Harness counts in the docs equal the number of harnesses in ``fuzz/``.
* ``docs/build.md`` states the real STANDALONE count and names the
  EXCLUDE-only (excluded and not run) tests.

What the runner actually executes (an execve trace, equal test counts) is
checked outside this file, by running the suite.
"""

from std.pathlib import Path
from std.testing import TestSuite, assert_true, assert_equal, assert_false


# ── JIT detector ────────────────────────────────────────────────────────────


def _is_word_byte(b8: UInt8) -> Bool:
    var b = Int(b8)
    return (
        (b >= ord("a") and b <= ord("z"))
        or (b >= ord("A") and b <= ord("Z"))
        or (b >= ord("0") and b <= ord("9"))
        or b == ord("_")
        or b == ord("-")
        or b == ord(".")
        or b == ord("/")
    )


def _is_upper_var(t: String) -> Bool:
    """``$MOJO_DEFINES`` / ``${MOJO_DEFINES}`` style flag carriers."""
    var bs = t.as_bytes()
    var n = len(bs)
    var i = 0
    while i < n and (
        Int(bs[i]) == ord("$")
        or Int(bs[i]) == ord("{")
        or Int(bs[i]) == ord('"')
    ):
        i += 1
    if i == 0 or i >= n:
        return False
    if Int(bs[0]) != ord("$") and not (
        n > 1 and Int(bs[0]) == ord('"') and Int(bs[1]) == ord("$")
    ):
        return False
    return Int(bs[i]) >= ord("A") and Int(bs[i]) <= ord("Z")


def jit_invocation(line: String) -> Bool:
    """True when ``line`` invokes ``mojo`` on a source file without
    ``build`` (``mojo -I . x.mojo``, ``mojo run x.mojo``,
    ``mojo $MOJO_DEFINES -I . "$t"``)."""
    var bytes = line.as_bytes()
    var start = 0
    while True:
        var k = line.find("mojo ", start).or_else(-1)
        if k < 0:
            return False
        start = k + 5
        if k > 0 and _is_word_byte(bytes[k - 1]):
            continue
        var tail = String(line[byte = k + 5 :])
        var tick = tail.find("`").or_else(-1)
        var rest = String(tail[byte=0:tick]) if tick >= 0 else tail
        var raw = rest.split(" ")
        var toks = List[String]()
        for t in raw:
            if t.byte_length() > 0:
                toks.append(String(t))
        var j = 0
        while j < len(toks):
            var t = toks[j]
            if t.startswith("-"):
                if t == "-I" or t == "-D" or t == "-o":
                    j += 2
                else:
                    j += 1
                continue
            if _is_upper_var(t):
                j += 1
                continue
            break
        if j >= len(toks):
            continue
        var first = toks[j]
        if (
            first == "build"
            or first == "format"
            or first == "package"
            or first == "doc"
        ):
            continue
        if first == "run":
            for m in range(j + 1, len(toks)):
                if Bool(toks[m].find(".mojo")):
                    return True
                if (
                    toks[m].startswith("$") or toks[m].startswith('"$')
                ) and not _is_upper_var(toks[m]):
                    return True
            continue
        if (
            Bool(first.find(".mojo"))
            or first.startswith("$")
            or first.startswith('"$')
        ):
            return True


def _code_lines(text: String) -> List[String]:
    """Non-comment lines of a shell script."""
    var out = List[String]()
    for ln in text.split("\n"):
        var s = String(ln).strip()
        if s.byte_length() == 0 or s.startswith("#"):
            continue
        out.append(String(ln))
    return out^


def _read(path: String) raises -> String:
    var p = Path(path)
    assert_true(p.exists(), "missing file: " + path)
    var t = p.read_text()
    assert_true(t.byte_length() > 0, "empty file: " + path)
    return t


def test_jit_detector_self_check() raises:
    """The detector itself: flags the JIT forms, passes the AOT ones."""
    assert_true(
        jit_invocation("pixi run mojo -I . tests/http/test_router.mojo")
    )
    assert_true(jit_invocation("or `mojo run my_app.mojo` keeps asserts"))
    assert_true(jit_invocation('  if ! mojo $MOJO_DEFINES -I . "$t"; then'))
    assert_true(jit_invocation('fuzz-ws = "mojo -I . fuzz/fuzz_ws_frame.mojo"'))
    assert_true(jit_invocation("mojo -D ASSERT=all -I . x.mojo"))
    assert_true(jit_invocation("mojo x.mojo"))
    assert_true(jit_invocation('if ! mojo run -I . "$t"; then'))
    assert_true(jit_invocation('mojo run $MOJO_DEFINES -I . "$src"'))
    assert_false(
        jit_invocation(
            "pixi run mojo build -I . tests/http/test_router.mojo -o"
            " build/test_router"
        )
    )
    assert_false(
        jit_invocation(
            'if ! mojo build $MOJO_DEFINES -I . "$t" -o "$out"; then'
        )
    )
    assert_false(
        jit_invocation(
            'fuzz-ws = "mojo build -I . fuzz/fuzz_ws_frame.mojo -o'
            ' build/fuzz/fuzz_ws_frame && build/fuzz/fuzz_ws_frame"'
        )
    )
    assert_false(jit_invocation("does not run one `mojo` invocation per file"))
    assert_false(
        jit_invocation("The `tests` task runs one `mojo -I .` per file")
    )
    assert_false(jit_invocation("(`mojo run --sanitize address ...`) cannot"))
    assert_false(jit_invocation("see fuzz/fuzz_ws_frame.mojo for details"))
    assert_false(jit_invocation("cd x && mojo build -I . a.mojo -o b && ./b"))


# ── runner ──────────────────────────────────────────────────────────────────


comptime RUNNER = "tests/tools/run_test_aggregates.sh"
comptime GEN = "tests/tools/gen_test_aggregates.py"


def _standalone() raises -> List[String]:
    var t = _read(RUNNER)
    var a = t.find("STANDALONE=(").or_else(-1)
    assert_true(a >= 0, "STANDALONE=( array not found in " + RUNNER)
    var b = t.find(")", a).or_else(-1)
    assert_true(b > a, "STANDALONE array not closed")
    var out = List[String]()
    for ln in String(t[byte = a + 12 : b]).split("\n"):
        var s = String(String(ln).strip())
        if s.endswith(".mojo"):
            out.append(s)
    return out^


def _exclude() raises -> List[String]:
    var t = _read(GEN)
    var a = t.find("EXCLUDE = {").or_else(-1)
    assert_true(a >= 0, "EXCLUDE = { not found in " + GEN)
    var b = t.find("\n}", a).or_else(-1)
    assert_true(b > a, "EXCLUDE set not closed")
    var out = List[String]()
    for ln in String(t[byte=a:b]).split("\n"):
        var s = String(String(ln).strip())
        if s.startswith('"tests/'):
            var e = s.find('"', 1).or_else(-1)
            out.append(String(s[byte=1:e]))
    return out^


def test_runner_never_jits() raises:
    var lines = _code_lines(_read(RUNNER))
    assert_true(len(lines) > 20)
    var saw_build = False
    for ln in lines:
        assert_false(
            jit_invocation(ln), RUNNER + " JIT-invokes mojo: " + String(ln)
        )
        if Bool(ln.find("mojo build")):
            saw_build = True
    assert_true(saw_build, RUNNER + " never runs `mojo build`")


def test_standalone_list_parseable_and_in_exclude() raises:
    var sa = _standalone()
    assert_true(len(sa) >= 10, "STANDALONE parsed only " + String(len(sa)))
    var ex = _exclude()
    assert_true(len(ex) >= len(sa))
    for s in sa:
        var found = False
        for e in ex:
            if e == s:
                found = True
        assert_true(found, s + " is STANDALONE but not in EXCLUDE")
        assert_true(Path(s).exists(), "STANDALONE names missing file " + s)


# ── pixi.toml fuzz/prop tasks ───────────────────────────────────────────────


def _harnesses() raises -> List[String]:
    var out = List[String]()
    var entries = Path("fuzz").listdir()
    for i in range(len(entries)):
        var n = String(entries[i])
        if n.endswith(".mojo") and (
            n.startswith("fuzz_") or n.startswith("prop_")
        ):
            out.append(String(n[byte = 0 : n.byte_length() - 5]))
    return out^


def _fuzz_task_lines() raises -> List[String]:
    var out = List[String]()
    for ln in _read("pixi.toml").split("\n"):
        var s = String(ln)
        if not (s.startswith("fuzz-") or s.startswith("prop-")):
            continue
        var key_end = s.find("=").or_else(-1)
        var key = String(String(s[byte=0:key_end]).strip())
        if key.endswith("-all"):
            continue
        out.append(s)
    return out^


def test_fuzz_and_prop_tasks_build_then_run() raises:
    var tasks = _fuzz_task_lines()
    var hs = _harnesses()
    assert_true(len(hs) >= 60, "found only " + String(len(hs)) + " harnesses")
    assert_true(
        len(tasks) >= len(hs),
        String(len(tasks))
        + " fuzz/prop tasks for "
        + String(len(hs))
        + " harnesses",
    )
    for t in tasks:
        assert_false(jit_invocation(t), "pixi.toml JIT task: " + t)
        # A task that delegates to a script: the script must not JIT either.
        var b = t.find("bash ").or_else(-1)
        if b >= 0:
            var rest = String(String(t[byte = b + 5 :]).strip())
            var sp = rest.find(" ").or_else(-1)
            var tok = String(rest[byte=0:sp]) if sp >= 0 else rest
            var script = String(
                tok[byte = 0 : tok.byte_length() - 1]
            ) if tok.endswith('"') else tok
            if script.endswith(".sh"):
                for ln in _code_lines(_read(script)):
                    assert_false(
                        jit_invocation(ln), script + " JIT-invokes mojo: " + ln
                    )
    for h in hs:
        var found = False
        for t in tasks:
            if Bool(t.find(h)):
                found = True
        assert_true(found, "no fuzz/prop task runs fuzz/" + h + ".mojo")


# ── docs ────────────────────────────────────────────────────────────────────


def _check_doc(path: String) raises:
    var t = _read(path)
    for ln in t.split("\n"):
        assert_false(
            jit_invocation(String(ln)),
            path + " has a JIT instruction: " + String(ln),
        )
    assert_true(Bool(t.find("mojo build")), path + " shows no `mojo build`")
    assert_true(Bool(t.find(" -o ")), path + " shows no `mojo build ... -o`")


def test_build_md_single_file_is_aot() raises:
    _check_doc("docs/build.md")


def test_development_md_single_file_is_aot() raises:
    _check_doc("docs/development.md")


def test_agent_md_single_file_is_aot() raises:
    _check_doc(".agent/AGENT.md")


def _number_before(t: String, pos: Int) -> Int:
    """The decimal integer that ends right before byte ``pos`` (-1 if none)."""
    var b = t.as_bytes()
    var i = pos
    while i > 0 and Int(b[i - 1]) >= ord("0") and Int(b[i - 1]) <= ord("9"):
        i -= 1
    if i == pos:
        return -1
    var v = 0
    for k in range(i, pos):
        v = v * 10 + (Int(b[k]) - ord("0"))
    return v


def _number_after(t: String, pos: Int) -> Int:
    var b = t.as_bytes()
    var i = pos
    var v = 0
    while i < len(b) and Int(b[i]) >= ord("0") and Int(b[i]) <= ord("9"):
        v = v * 10 + (Int(b[i]) - ord("0"))
        i += 1
    return v if i > pos else -1


def test_fuzz_harness_counts_in_docs() raises:
    var hs = _harnesses()
    var n = len(hs)
    var props = 0
    for h in hs:
        if h.startswith("prop_"):
            props += 1
    var seen = 0
    var docs = List[String]()
    docs.append("docs/development.md")
    docs.append("docs/security.md")
    docs.append("docs/threat-model.md")
    docs.append("docs/build.md")
    for d in docs:
        var t = _read(d)
        var at = 0
        while True:
            var k = t.find(" harnesses", at).or_else(-1)
            if k < 0:
                break
            at = k + 1
            var v = _number_before(t, k)
            if v < 0:
                continue
            seen += 1
            assert_equal(v, n, d + ": stale harness count " + String(v))
        at = 0
        while True:
            var k = t.find(" fuzz + ", at).or_else(-1)
            if k < 0:
                break
            at = k + 1
            var f = _number_before(t, k)
            var p = _number_after(t, k + 8)
            if f < 0:
                continue
            assert_equal(f, n - props, d + ": stale fuzz breakdown")
            assert_equal(p, props, d + ": stale property breakdown")
    assert_true(
        seen >= 2, "expected harness counts in the docs, saw " + String(seen)
    )


# ── STANDALONE / EXCLUDE description ────────────────────────────────────────


def _number_word(n: Int) -> String:
    var w = List[String]()
    for s in [
        "zero",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "ten",
        "eleven",
        "twelve",
        "thirteen",
        "fourteen",
        "fifteen",
        "sixteen",
        "seventeen",
        "eighteen",
        "nineteen",
        "twenty",
    ]:
        w.append(String(s))
    return w[n] if n < len(w) else String(n)


def test_build_md_describes_standalone_and_exclude() raises:
    var t = _read("docs/build.md").lower()
    var sa = _standalone()
    var ex = _exclude()
    var n = len(sa)
    var word = _number_word(n)
    var digit = String(n)
    var ok = False
    for form in [word, digit]:
        for noun in [
            " tests",
            " test files",
            " standalone",
            " files",
            " of them",
        ]:
            if t.find(String(form) + String(noun)).or_else(-1) >= 0:
                ok = True
    assert_true(
        ok,
        "docs/build.md does not state the STANDALONE count: expected '"
        + digit
        + "' or '"
        + word
        + "' followed by ' tests', ' test files', ' standalone', ' files'"
        + " or ' of them'",
    )
    if n != 9:
        assert_true(
            not Bool(t.find("nine tests")), "docs/build.md still says nine"
        )
    for e in ex:
        var in_sa = False
        for s in sa:
            if s == e:
                in_sa = True
        if in_sa:
            continue
        var base = String(e[byte = e.rfind("/").or_else(-1) + 1 :]).lower()
        assert_true(
            Bool(t.find(base)),
            "docs/build.md does not name EXCLUDE-only test " + base,
        )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
