"""HTTP redirect policy: configurable cross-origin + auth gating."""

from .url import Url


# ── Mode ────────────────────────────────────────────────────────────────────


struct RedirectMode:
    """Cross-origin policy as a small enum-shaped namespace."""

    comptime FOLLOW_ALL: Int = 0

    comptime SAME_ORIGIN_ONLY: Int = 1

    comptime DENY: Int = 2


struct RedirectAction:
    """Decision outcome from :meth:`RedirectPolicy.decide`."""

    comptime FOLLOW: Int = 0

    comptime STOP: Int = 1

    comptime REJECT: Int = 2


@fieldwise_init
struct RedirectDecision(Copyable):
    """The full output of :meth:`RedirectPolicy.decide`."""

    var action: Int
    var next_method: String
    var next_url: String
    var next_body_dropped: Bool
    var forward_authorization: Bool


def _remove_dot_segments(path: String) -> String:
    var stack = List[String]()
    var seg = String()
    var p = path.unsafe_ptr()
    var n = path.byte_length()
    var i = 1
    while i <= n:
        if i == n or Int(p[unsafe_offset=i]) == ord("/"):
            var last = i == n
            if seg == ".":
                if last:
                    stack.append(String())
            elif seg == "..":
                if len(stack) > 0:
                    _ = stack.pop()
                if last:
                    stack.append(String())
            else:
                stack.append(seg)
            seg = String()
        else:
            seg += chr(Int(p[unsafe_offset=i]))
        i += 1
    var out = String("/")
    for k in range(len(stack)):
        if k > 0:
            out += "/"
        out += stack[k]
    return out


def _resolve_location(base_url: String, location: String) raises -> String:
    if location.byte_length() == 0:
        raise Error("RedirectPolicy: empty Location header")
    if location.startswith("http://") or location.startswith("https://"):
        return location
    var base = Url.parse(base_url)
    var origin = base.scheme + "://" + base.host + ":" + String(Int(base.port))
    var first = Int(location.unsafe_ptr()[unsafe_offset=0])
    if first == ord("/") and location.startswith("//"):
        return base.scheme + ":" + location
    if first == ord("?"):
        return origin + base.path + location
    if first == ord("#"):
        return origin + base.request_target() + location
    # Split the reference into its path and its query / fragment tail.
    var lp = location.unsafe_ptr()
    var cut = location.byte_length()
    for i in range(location.byte_length()):
        var c = Int(lp[unsafe_offset=i])
        if c == ord("?") or c == ord("#"):
            cut = i
            break
    var ref_path = String(capacity_bytes=cut + 1)
    for i in range(cut):
        ref_path += chr(Int(lp[unsafe_offset=i]))
    var tail = String()
    for i in range(cut, location.byte_length()):
        tail += chr(Int(lp[unsafe_offset=i]))
    if first == ord("/"):
        return origin + _remove_dot_segments(ref_path) + tail
    # "/" (RFC 3986 §5.2.3). The base query is not part of the path.
    var bp = base.path.unsafe_ptr()
    var slash = base.path.byte_length()
    for i in range(base.path.byte_length()):
        if Int(bp[unsafe_offset=base.path.byte_length() - 1 - i]) == ord("/"):
            slash = base.path.byte_length() - i
            break
    var dir = String(capacity_bytes=slash + 1)
    for i in range(slash):
        dir += chr(Int(bp[unsafe_offset=i]))
    return origin + _remove_dot_segments(dir + ref_path) + tail


def _same_origin(a_url: String, b_url: String) raises -> Bool:
    """RFC 6454 same-origin: scheme + host + port match; the host compares case-insensitively.
    """
    var a = Url.parse(a_url)
    var b = Url.parse(b_url)
    if a.scheme != b.scheme:
        return False
    # Hosts are case-insensitive (RFC 3986 §3.2.2); ``Url.parse`` keeps the
    if a.host.lower() != b.host.lower():
        return False
    if a.port != b.port:
        return False
    return True


@fieldwise_init
struct RedirectPolicy(Copyable, Defaultable):
    """Configurable redirect-following policy."""

    var max_redirects: Int
    var mode: Int
    var forward_auth_cross_origin: Bool

    def __init__(out self):
        """Default policy: matches legacy ``HttpClient`` behaviour (FOLLOW_ALL, max_redirects=10, no auth forwarding to
        """
        self.max_redirects = 10
        self.mode = RedirectMode.FOLLOW_ALL
        self.forward_auth_cross_origin = False

    @staticmethod
    def follow_all(max_redirects: Int = 10) -> RedirectPolicy:
        """Follow every 3xx with a Location header, up to ``max_redirects`` hops.
        """
        return RedirectPolicy(
            max_redirects=max_redirects,
            mode=RedirectMode.FOLLOW_ALL,
            forward_auth_cross_origin=False,
        )

    @staticmethod
    def same_origin_only(max_redirects: Int = 10) -> RedirectPolicy:
        """Follow only same-origin redirects (scheme + host + port)."""
        return RedirectPolicy(
            max_redirects=max_redirects,
            mode=RedirectMode.SAME_ORIGIN_ONLY,
            forward_auth_cross_origin=False,
        )

    @staticmethod
    def deny() -> RedirectPolicy:
        """Never follow. Always returns ``RedirectAction.STOP``."""
        return RedirectPolicy(
            max_redirects=0,
            mode=RedirectMode.DENY,
            forward_auth_cross_origin=False,
        )

    def decide(
        self,
        current_url: String,
        current_method: String,
        status: Int,
        location: String,
        hops_so_far: Int,
    ) raises -> RedirectDecision:
        """Compute the redirect decision for one 3xx response."""
        if location.byte_length() == 0:
            return RedirectDecision(
                RedirectAction.STOP, String(""), String(""), False, True
            )

        # DENY: never follow.
        if self.mode == RedirectMode.DENY:
            return RedirectDecision(
                RedirectAction.STOP, String(""), String(""), False, True
            )

        # Hops cap.
        if hops_so_far >= self.max_redirects:
            return RedirectDecision(
                RedirectAction.STOP, String(""), String(""), False, True
            )

        var next_url = _resolve_location(current_url, location)

        # Origin gating.
        var same_origin = _same_origin(current_url, next_url)
        if self.mode == RedirectMode.SAME_ORIGIN_ONLY and not same_origin:
            return RedirectDecision(
                RedirectAction.REJECT,
                String(""),
                String(""),
                False,
                False,
            )

        # Method + body handling per RFC 9110 §15.4:
        var next_method = current_method
        var body_dropped = False
        var is_safe = current_method == "GET" or current_method == "HEAD"
        if not is_safe and (status == 301 or status == 302 or status == 303):
            next_method = String("GET")
            body_dropped = True

        # Auth forwarding: forward iff same-origin OR opt-in.
        var fwd_auth = same_origin or self.forward_auth_cross_origin

        return RedirectDecision(
            RedirectAction.FOLLOW,
            next_method^,
            next_url^,
            body_dropped,
            fwd_auth,
        )
