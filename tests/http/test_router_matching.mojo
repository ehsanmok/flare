"""Path matching rules of ``flare.http.Router``, pinned edge by edge.

Every handler here answers with a tag plus what it saw: the URL, each
known path param that is set, and whether the request carries a params
map at all. That makes a param captured by one route and left behind
for another route visible in the response text.

Covers:

- Empty segments (``//``, leading and trailing ``/``) are dropped on
  both the pattern and the request, including inside a wildcard tail.
- Literal segments compare whole segments, byte for byte: no prefix
  match, no case folding, no percent-decoding.
- Only the first ``?`` ends the path; the query never reaches a
  capture, and the handler still sees the full URL.
- Captures from a route that failed to match, or matched under another
  method, never reach the route that finally handles the request.
- First registered match wins; 405 carries ``Allow`` in registration
  order without duplicates; mounts match whole prefix segments and run
  before the parent's 405; the fallback only replaces 404.
- A property check against an independent reference matcher over
  generated route tables and request paths.
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http import Method, Request, Response, Router, Status, ok


# ── Handlers that report what they saw ──────────────────────────────────────


def _seen(tag: String, req: Request) raises -> Response:
    var names = List[String]()
    names.append("id")
    names.append("uid")
    names.append("a")
    names.append("b")
    names.append("x")
    names.append("p")
    names.append("q")
    names.append("*")
    var out = tag + " url=" + req.url
    for i in range(len(names)):
        if req.has_param(names[i]):
            out += " " + names[i] + "=" + req.param(names[i])
    if req.has_params():
        out += " has=1"
    else:
        out += " has=0"
    var tr = req.trailers.get("x-sum")
    if tr.byte_length() > 0:
        out += " trailer=" + tr
    var hd = req.headers.get("x-tag")
    if hd.byte_length() > 0:
        out += " header=" + hd
    return ok(out)


def h_a(req: Request) raises -> Response:
    return _seen("A", req)


def h_b(req: Request) raises -> Response:
    return _seen("B", req)


def h_c(req: Request) raises -> Response:
    return _seen("C", req)


def h_d(req: Request) raises -> Response:
    return _seen("D", req)


def h_fb(req: Request) raises -> Response:
    return _seen("FB", req)


def _get(r: Router, url: String) raises -> Response:
    return r.serve(Request(method=Method.GET, url=url))


def _text(r: Router, url: String) raises -> String:
    var resp = _get(r, url)
    return String(resp.status) + " " + resp.text()


# ── Empty segments ──────────────────────────────────────────────────────────


def test_double_slash_inside_path_is_dropped() raises:
    """``/users//42/`` matches ``/users/:id`` with ``id=42``."""
    var r = Router()
    r.get("/users/:id", h_a)
    assert_equal(_text(r, "/users//42/"), "200 A url=/users//42/ id=42 has=1")
    assert_equal(_text(r, "//users///42"), "200 A url=//users///42 id=42 has=1")


def test_missing_leading_slash_still_matches() raises:
    """A request path without a leading ``/`` splits the same way."""
    var r = Router()
    r.get("/users", h_a)
    assert_equal(_text(r, "users"), "200 A url=users has=0")


def test_root_matches_empty_and_slash_only_paths() raises:
    """``/`` matches ``""``, ``/``, ``//``, ``/?q`` and ``?q``."""
    var r = Router()
    r.get("/", h_a)
    assert_equal(_text(r, ""), "200 A url= has=0")
    assert_equal(_text(r, "/"), "200 A url=/ has=0")
    assert_equal(_text(r, "//"), "200 A url=// has=0")
    assert_equal(_text(r, "/?q=1"), "200 A url=/?q=1 has=0")
    assert_equal(_text(r, "?q=1"), "200 A url=?q=1 has=0")
    assert_equal(_get(r, "/x").status, Status.NOT_FOUND)


def test_pattern_with_double_slashes_compiles_like_single() raises:
    """Empty segments in the route pattern are dropped too."""
    var r = Router()
    r.get("//a///:id//", h_a)
    assert_equal(_text(r, "/a/7"), "200 A url=/a/7 id=7 has=1")


def test_wildcard_tail_is_rejoined_without_empty_segments() raises:
    """The ``*`` capture joins the remaining non-empty segments with one
    ``/``; it is not the raw rest of the URL."""
    var r = Router()
    r.get("/files/*", h_a)
    assert_equal(
        _text(r, "/files//a///b/"), "200 A url=/files//a///b/ *=a/b has=1"
    )
    assert_equal(_text(r, "/files/a/"), "200 A url=/files/a/ *=a has=1")


def test_wildcard_needs_a_non_empty_segment() raises:
    """``/files/``, ``/files//`` and ``/files?x=/y`` leave nothing for
    ``*`` and so do not match."""
    var r = Router()
    r.get("/files/*", h_a)
    assert_equal(_get(r, "/files/").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/files//").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/files?x=/y").status, Status.NOT_FOUND)


def test_root_wildcard_captures_everything() raises:
    """A bare ``/*`` captures the whole path but not the root itself."""
    var r = Router()
    r.get("/*", h_a)
    assert_equal(_text(r, "/a/b/c"), "200 A url=/a/b/c *=a/b/c has=1")
    assert_equal(_get(r, "/").status, Status.NOT_FOUND)


def test_wildcard_after_param() raises:
    """``/u/:id/*`` captures both the param and the tail."""
    var r = Router()
    r.get("/u/:id/*", h_a)
    assert_equal(_text(r, "/u/9/x/y"), "200 A url=/u/9/x/y id=9 *=x/y has=1")
    assert_equal(_get(r, "/u/9").status, Status.NOT_FOUND)


def test_long_wildcard_tail() raises:
    """A tail of many segments is captured whole."""
    var r = Router()
    r.get("/f/*", h_a)
    var url = String("/f")
    var tail = String("")
    for i in range(300):
        url += "/s" + String(i)
        if i > 0:
            tail += "/"
        tail += "s" + String(i)
    assert_equal(_text(r, url), "200 A url=" + url + " *=" + tail + " has=1")


# ── Literal segments ────────────────────────────────────────────────────────


def test_literal_is_whole_segment_not_prefix() raises:
    """``/user`` and ``/users`` do not match each other, in either
    direction, and neither matches ``/usersx``."""
    var r = Router()
    r.get("/users", h_a)
    assert_equal(_get(r, "/user").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/usersx").status, Status.NOT_FOUND)
    var r2 = Router()
    r2.get("/user", h_a)
    assert_equal(_get(r2, "/users").status, Status.NOT_FOUND)
    assert_equal(_get(r2, "/use").status, Status.NOT_FOUND)


def test_literal_is_case_sensitive() raises:
    var r = Router()
    r.get("/Users", h_a)
    assert_equal(_get(r, "/users").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/USERS").status, Status.NOT_FOUND)
    assert_equal(_text(r, "/Users"), "200 A url=/Users has=0")


def test_literal_is_not_percent_decoded() raises:
    """``%2F`` stays inside one segment and ``%61`` is not ``a``."""
    var r = Router()
    r.get("/a/b", h_a)
    r.get("/:x", h_b)
    assert_equal(_text(r, "/a%2Fb"), "200 B url=/a%2Fb x=a%2Fb has=1")
    assert_equal(_get(r, "/%61/b").status, Status.NOT_FOUND)


def test_literal_path_longer_or_shorter_than_pattern() raises:
    var r = Router()
    r.get("/a/b/c", h_a)
    assert_equal(_get(r, "/a/b").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/a/b/c/d").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/a/bc").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/a/b/cc").status, Status.NOT_FOUND)
    assert_equal(_text(r, "/a/b/c/"), "200 A url=/a/b/c/ has=0")


def test_non_ascii_segment_matches_and_captures() raises:
    var r = Router()
    r.get("/café", h_a)
    r.get("/p/:p", h_b)
    assert_equal(_text(r, "/café"), "200 A url=/café has=0")
    assert_equal(_text(r, "/p/über"), "200 B url=/p/über p=über has=1")
    assert_equal(_get(r, "/cafe").status, Status.NOT_FOUND)


# ── Query string ────────────────────────────────────────────────────────────


def test_only_first_question_mark_ends_the_path() raises:
    """Slashes and ``?`` inside the query never reach a capture."""
    var r = Router()
    r.get("/users/:id", h_a)
    assert_equal(
        _text(r, "/users/5?x=/a/b?c"), "200 A url=/users/5?x=/a/b?c id=5 has=1"
    )


def test_query_never_reaches_wildcard() raises:
    var r = Router()
    r.get("/files/*", h_a)
    assert_equal(
        _text(r, "/files/a/b?p=/c/d"), "200 A url=/files/a/b?p=/c/d *=a/b has=1"
    )


def test_empty_param_before_query_does_not_match() raises:
    """``/users/?id=5`` has no segment for ``:id``."""
    var r = Router()
    r.get("/users/:id", h_a)
    assert_equal(_get(r, "/users/?id=5").status, Status.NOT_FOUND)


def test_hash_is_an_ordinary_byte() raises:
    """``#`` is not special to the router."""
    var r = Router()
    r.get("/a/:x", h_a)
    assert_equal(_text(r, "/a/b#c"), "200 A url=/a/b#c x=b#c has=1")


def test_404_body_echoes_full_url() raises:
    var r = Router()
    r.get("/a", h_a)
    var resp = _get(r, "/b?q=1")
    assert_equal(resp.status, Status.NOT_FOUND)
    assert_equal(resp.text(), "Not Found: /b?q=1")


# ── Captures never leak between routes ──────────────────────────────────────


def test_failed_param_route_leaves_no_capture() raises:
    """``/users/:id/posts`` captures ``id`` then fails; the route that
    matches sees only its own ``uid``."""
    var r = Router()
    r.get("/users/:id/posts", h_a)
    r.get("/users/:uid/comments", h_b)
    assert_equal(
        _text(r, "/users/42/comments"),
        "200 B url=/users/42/comments uid=42 has=1",
    )


def test_failed_param_route_then_literal_has_no_params() raises:
    """A literal route reached after a param route failed gets a
    request without any params map."""
    var r = Router()
    r.get("/users/:id/x", h_a)
    r.get("/users/me", h_b)
    assert_equal(_text(r, "/users/me"), "200 B url=/users/me has=0")


def test_method_mismatch_route_leaves_no_capture() raises:
    """A route that matched the path under another method leaves no
    capture for the route that serves the request."""
    var r = Router()
    r.post("/items/:a", h_a)
    r.get("/items/:b", h_b)
    assert_equal(_text(r, "/items/5"), "200 B url=/items/5 b=5 has=1")
    r.post("/things/:a/:x", h_c)
    r.get("/things/n/m", h_d)
    assert_equal(_text(r, "/things/n/m"), "200 D url=/things/n/m has=0")


def test_wildcard_route_failing_leaves_no_capture() raises:
    """A wildcard route under another method followed by a param one."""
    var r = Router()
    r.put("/w/*", h_a)
    r.get("/w/:p", h_b)
    assert_equal(_text(r, "/w/z"), "200 B url=/w/z p=z has=1")


def test_repeated_requests_do_not_accumulate_params() raises:
    """The same router serving many requests gives each request only its
    own captures."""
    var r = Router()
    r.get("/a/:a", h_a)
    r.get("/b/:b", h_b)
    r.get("/c", h_c)
    for i in range(50):
        var s = String(i)
        assert_equal(
            _text(r, "/a/" + s), "200 A url=/a/" + s + " a=" + s + " has=1"
        )
        assert_equal(
            _text(r, "/b/" + s), "200 B url=/b/" + s + " b=" + s + " has=1"
        )
        assert_equal(_text(r, "/c"), "200 C url=/c has=0")


def test_duplicate_param_name_keeps_last_value() raises:
    var r = Router()
    r.get("/d/:x/:x", h_a)
    assert_equal(_text(r, "/d/1/2"), "200 A url=/d/1/2 x=2 has=1")


def test_preset_params_survive_a_literal_route() raises:
    """Params already on the request reach a literal route's handler."""
    var r = Router()
    r.get("/lit", h_a)
    var req = Request(method=Method.GET, url="/lit")
    req.params_mut()["q"] = "pre"
    assert_equal(r.serve(req).text(), "A url=/lit q=pre has=1")


def test_preset_params_merge_with_captures() raises:
    """A capture overwrites a preset param of the same name and keeps
    the rest."""
    var r = Router()
    r.get("/m/:p", h_a)
    var req = Request(method=Method.GET, url="/m/new")
    req.params_mut()["p"] = "old"
    req.params_mut()["q"] = "keep"
    assert_equal(r.serve(req).text(), "A url=/m/new p=new q=keep has=1")


def test_headers_and_trailers_reach_param_and_literal_routes() raises:
    var r = Router()
    r.post("/up/:id", h_a)
    r.post("/up", h_b)
    var req = Request(method=Method.POST, url="/up/3?z=1")
    req.headers.set("X-Tag", "t1")
    req.trailers.append("x-sum", "9")
    assert_equal(
        r.serve(req).text(), "A url=/up/3?z=1 id=3 has=1 trailer=9 header=t1"
    )
    var req2 = Request(method=Method.POST, url="/up")
    req2.headers.set("X-Tag", "t2")
    req2.trailers.append("x-sum", "8")
    assert_equal(r.serve(req2).text(), "B url=/up has=0 trailer=8 header=t2")


# ── Order, 405 and Allow ────────────────────────────────────────────────────


def test_first_registered_match_wins() raises:
    var r = Router()
    r.get("/users/:id", h_a)
    r.get("/users/me", h_b)
    assert_equal(_text(r, "/users/me"), "200 A url=/users/me id=me has=1")
    var r2 = Router()
    r2.get("/users/me", h_b)
    r2.get("/users/:id", h_a)
    assert_equal(_text(r2, "/users/me"), "200 B url=/users/me has=0")
    assert_equal(_text(r2, "/users/7"), "200 A url=/users/7 id=7 has=1")


def test_later_route_matches_after_several_misses() raises:
    """A request checked against several earlier routes that fail on
    the first segment, the last segment, and the segment count."""
    var r = Router()
    r.get("/plaintext", h_a)
    r.get("/json", h_a)
    r.get("/a/b/x", h_a)
    r.get("/a/:p/c/d", h_a)
    r.get("/a/b/c", h_b)
    assert_equal(_text(r, "/a/b/c"), "200 B url=/a/b/c has=0")


def test_allow_header_is_ordered_deduplicated_and_exact() raises:
    """``Allow`` lists methods of every path-matching route (literal,
    param and wildcard) in registration order, once each."""
    var r = Router()
    r.put("/r/:x", h_a)
    r.get("/r/lit", h_a)
    r.put("/r/lit", h_a)
    r.post("/other", h_a)
    r.patch("/r/*", h_a)
    r.get("/r/:y", h_a)
    var resp = r.serve(Request(method=Method.DELETE, url="/r/lit?x=1"))
    assert_equal(resp.status, Status.METHOD_NOT_ALLOWED)
    assert_equal(resp.headers.get("Allow"), "PUT, GET, PATCH")
    assert_equal(resp.text(), "Method Not Allowed")
    assert_equal(resp.headers.get("Content-Type"), "text/plain; charset=utf-8")


def test_405_after_a_capture_still_matches_later_route() raises:
    """A path matched under another method earlier does not stop a
    later route with the right method from serving."""
    var r = Router()
    r.post("/s/:id", h_a)
    r.get("/s/*", h_b)
    assert_equal(_text(r, "/s/1/2"), "200 B url=/s/1/2 *=1/2 has=1")
    assert_equal(_text(r, "/s/1"), "200 B url=/s/1 *=1 has=1")


def test_fallback_runs_on_miss_but_not_on_405() raises:
    var r = Router()
    r.get("/k/:id", h_a)
    r.fallback(h_fb)
    assert_equal(_text(r, "/k"), "200 FB url=/k has=0")
    assert_equal(_text(r, "/k/1/2"), "200 FB url=/k/1/2 has=0")
    var resp = r.serve(Request(method=Method.POST, url="/k/1"))
    assert_equal(resp.status, Status.METHOD_NOT_ALLOWED)
    assert_equal(resp.headers.get("Allow"), "GET")


# ── Mounts ──────────────────────────────────────────────────────────────────


def _sub() raises -> Router:
    var s = Router()
    s.get("/", h_c)
    s.get("/users/:id", h_d)
    s.get("/users", h_d)
    return s^


def test_mount_prefix_is_whole_segments() raises:
    """``/api/v1x`` is not under ``/api/v1``; ``/api//v1`` is."""
    var r = Router()
    r.mount("/api/v1", _sub())
    assert_equal(_get(r, "/api/v1x/users").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/api/v/users").status, Status.NOT_FOUND)
    assert_equal(_get(r, "/api").status, Status.NOT_FOUND)
    assert_equal(_text(r, "/api//v1/users/4"), "200 D url=/users/4 id=4 has=1")


def test_bare_mount_prefix_reaches_sub_root() raises:
    var r = Router()
    r.mount("/api/v1", _sub())
    assert_equal(_text(r, "/api/v1"), "200 C url=/ has=0")
    assert_equal(_text(r, "/api/v1/"), "200 C url=/ has=0")
    assert_equal(_text(r, "/api/v1?x=1"), "200 C url=/?x=1 has=0")


def test_mount_keeps_query_and_drops_empty_segments() raises:
    var r = Router()
    r.mount("/api", _sub())
    assert_equal(
        _text(r, "/api//users//9/?q=/a"), "200 D url=/users/9?q=/a id=9 has=1"
    )


def test_mount_runs_before_parent_405() raises:
    """A parent route matching the path under another method does not
    stop the mount from serving it."""
    var r = Router()
    r.post("/api/users", h_a)
    r.mount("/api", _sub())
    assert_equal(_text(r, "/api/users"), "200 D url=/users has=0")


def test_mount_sub_router_405_and_404() raises:
    var r = Router()
    r.mount("/api", _sub())
    var resp = r.serve(Request(method=Method.POST, url="/api/users/1"))
    assert_equal(resp.status, Status.METHOD_NOT_ALLOWED)
    assert_equal(resp.headers.get("Allow"), "GET")
    var nf = _get(r, "/api/nope?z")
    assert_equal(nf.status, Status.NOT_FOUND)
    assert_equal(nf.text(), "Not Found: /nope?z")


def test_first_matching_mount_wins() raises:
    """The first mount whose prefix matches owns the request, even when
    its sub-router answers 404 and a later mount would match."""
    var inner = Router()
    inner.get("/x/y", h_a)
    var r = Router()
    r.mount("/m", _sub())
    r.mount("/m/users", inner^)
    assert_equal(_get(r, "/m/users/x/y").status, Status.NOT_FOUND)
    assert_equal(_text(r, "/m/users/7"), "200 D url=/users/7 id=7 has=1")


# ── Property check against a reference matcher ──────────────────────────────


struct _Lcg(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self, n: Int) -> Int:
        self.s = self.s * 6364136223846793005 + 1442695040888963407
        return Int((self.s >> 33) % UInt64(n))


def _ref_split(path: String) -> List[String]:
    """Split on ``/`` dropping empty pieces, one byte at a time."""
    var out = List[String]()
    var cur = String("")
    for b in path.as_bytes():
        if b == 47:
            if cur.byte_length() > 0:
                out.append(cur)
            cur = String("")
        else:
            cur += chr(Int(b))
    if cur.byte_length() > 0:
        out.append(cur)
    return out^


def _ref_path(url: String) -> String:
    var out = String("")
    for b in url.as_bytes():
        if b == 63:
            break
        out += chr(Int(b))
    return out^


def _ref_match(
    url_segs: List[String], pat: List[String], mut dump: String
) -> Bool:
    """Match ``url_segs`` against raw pattern pieces; on success write
    ``p=``/``q=``/``*=`` in that order into ``dump``."""
    var p = String("")
    var q = String("")
    var star = String("")
    var has_p = False
    var has_q = False
    var has_star = False
    var i = 0
    for j in range(len(pat)):
        if pat[j] == "*":
            if i >= len(url_segs):
                return False
            for k in range(i, len(url_segs)):
                if k > i:
                    star += "/"
                star += url_segs[k]
            has_star = True
            i = len(url_segs)
            break
        if i >= len(url_segs):
            return False
        if pat[j] == ":p":
            p = url_segs[i]
            has_p = True
        elif pat[j] == ":q":
            q = url_segs[i]
            has_q = True
        elif url_segs[i] != pat[j]:
            return False
        i += 1
    if i != len(url_segs):
        return False
    dump = String("")
    if has_p:
        dump += " p=" + p
    if has_q:
        dump += " q=" + q
    if has_star:
        dump += " *=" + star
    if has_p or has_q or has_star:
        dump += " has=1"
    else:
        dump += " has=0"
    return True


def _tag_handler(i: Int) -> def(Request) raises thin -> Response:
    if i == 0:
        return h_r0
    if i == 1:
        return h_r1
    if i == 2:
        return h_r2
    if i == 3:
        return h_r3
    if i == 4:
        return h_r4
    return h_r5


def h_r0(req: Request) raises -> Response:
    return _seen("R0", req)


def h_r1(req: Request) raises -> Response:
    return _seen("R1", req)


def h_r2(req: Request) raises -> Response:
    return _seen("R2", req)


def h_r3(req: Request) raises -> Response:
    return _seen("R3", req)


def h_r4(req: Request) raises -> Response:
    return _seen("R4", req)


def h_r5(req: Request) raises -> Response:
    return _seen("R5", req)


def test_router_agrees_with_reference_matcher() raises:
    """Generated route tables and request URLs: status, handler,
    captures, ``has_params`` and ``Allow`` all agree with a reference
    matcher written independently of the router."""
    var pat_alpha = List[String]()
    pat_alpha.append("a")
    pat_alpha.append("b")
    pat_alpha.append("ab")
    pat_alpha.append(":p")
    pat_alpha.append(":q")
    pat_alpha.append("*")
    var url_alpha = List[String]()
    url_alpha.append("a")
    url_alpha.append("b")
    url_alpha.append("ab")
    url_alpha.append("A")
    url_alpha.append("")
    url_alpha.append("ba")
    url_alpha.append("%2F")
    var methods = List[String]()
    methods.append(Method.GET)
    methods.append(Method.POST)
    var rng = _Lcg(0x5EEDF1A2E)
    var checked = 0
    for _table in range(250):
        var r = Router()
        var pats = List[List[String]]()
        var pmethods = List[String]()
        var nroutes = 1 + rng.next(6)
        for ri in range(nroutes):
            var n = rng.next(4)
            var pat = List[String]()
            var path = String("")
            for k in range(n):
                var seg = pat_alpha[rng.next(len(pat_alpha))]
                if seg == "*" and k != n - 1:
                    seg = "a"
                pat.append(seg)
                path += "/" + seg
            if path.byte_length() == 0:
                path = "/"
            if rng.next(4) == 0:
                path += "/"
            var m = methods[rng.next(2)]
            if m == Method.GET:
                r.get(path, _tag_handler(ri))
            else:
                r.post(path, _tag_handler(ri))
            pats.append(pat^)
            pmethods.append(m)
        for _req in range(24):
            var n = rng.next(5)
            var url = String("")
            if rng.next(5) != 0:
                url += "/"
            for k in range(n):
                if k > 0:
                    url += "/"
                url += url_alpha[rng.next(len(url_alpha))]
            if rng.next(4) == 0:
                url += "/"
            if rng.next(3) == 0:
                url += "?z=/a/b"
            var m = methods[rng.next(2)]

            var segs = _ref_split(_ref_path(url))
            var expected = String("")
            var allowed = List[String]()
            for ri in range(len(pats)):
                var dump = String("")
                if not _ref_match(segs, pats[ri], dump):
                    continue
                if pmethods[ri] != m:
                    var dup = False
                    for k in range(len(allowed)):
                        if allowed[k] == pmethods[ri]:
                            dup = True
                    if not dup:
                        allowed.append(pmethods[ri])
                    continue
                expected = "200 R" + String(ri) + " url=" + url + dump
                break
            var allow_exp = String("")
            if expected.byte_length() == 0:
                if len(allowed) > 0:
                    expected = "405 Method Not Allowed"
                    for k in range(len(allowed)):
                        if k > 0:
                            allow_exp += ", "
                        allow_exp += allowed[k]
                else:
                    expected = "404 Not Found"
                    if url.byte_length() > 0:
                        expected += ": " + url

            var resp = r.serve(Request(method=m, url=url))
            var got = String(resp.status) + " " + resp.text()
            assert_equal(got, expected, "url=" + url + " method=" + m)
            if resp.status == Status.METHOD_NOT_ALLOWED:
                assert_equal(resp.headers.get("Allow"), allow_exp)
            checked += 1
    assert_equal(checked, 250 * 24)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
