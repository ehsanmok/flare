"""RFC 9110 §7.2 ``Host`` and RFC 9112 §3.2 request-target validation.

Sans-I/O, zero-allocation byte-span helpers shared by ``parse.mojo``,
``parse_fast.mojo``, and ``request_view.mojo``.
"""


@fieldwise_init
struct _AbsTargetResult(Copyable, ImplicitlyCopyable):
    """Outcome of :func:`_parse_absolute_form`.

    ``kind`` values:
    - ``0``: not an absolute-form target (no ``scheme://`` prefix).
    - ``1``: valid absolute-form target; ``auth_start..auth_end`` is the
      authority and ``path_start`` is the start of the path/query suffix.
    - ``2``: malformed absolute-form target (bad authority, userinfo, etc.).
    """

    var kind: Int
    var auth_start: Int
    var auth_end: Int
    var path_start: Int


@always_inline
def _is_alpha(c: UInt8) -> Bool:
    return (c >= 65 and c <= 90) or (c >= 97 and c <= 122)


@always_inline
def _is_digit(c: UInt8) -> Bool:
    return c >= 48 and c <= 57


@always_inline
def _is_hexdig(c: UInt8) -> Bool:
    return (
        (c >= 48 and c <= 57) or (c >= 65 and c <= 70) or (c >= 97 and c <= 102)
    )


@always_inline
def _is_reg_name_char(c: UInt8) -> Bool:
    """RFC 3986 §3.2.2 reg-name character, excluding ``','`` (RFC 9110 §7.2
    forbids comma-separated Host values)."""
    if (
        (c >= 97 and c <= 122)  # a-z
        or (c >= 65 and c <= 90)  # A-Z
        or (c >= 48 and c <= 57)  # 0-9
        or c == 45  # '-'
        or c == 46  # '.'
        or c == 95  # '_'
        or c == 126  # '~'
    ):
        return True
    # RFC 3986 sub-delims excluding ',' (44): ! $ & ' ( ) * + ; =
    return (
        c == 33
        or c == 36
        or c == 38
        or c == 39
        or c == 40
        or c == 41
        or c == 42
        or c == 43
        or c == 59
        or c == 61
    )


@always_inline
def _valid_port_slice(val: Span[UInt8, _], start: Int, end: Int) -> Bool:
    """RFC 3986 §3.2.3 port: ``*DIGIT`` with numeric value ``<= 65535``."""
    var length = end - start
    if length == 0:
        return True
    if length > 5:
        return False
    var acc = 0
    for i in range(start, end):
        var c = val[i]
        if c < 48 or c > 57:
            return False
        acc = acc * 10 + Int(c - 48)
    return acc <= 65535


def _is_valid_host_bytes(val: Span[UInt8, _]) -> Bool:
    """Validate an RFC 9110 §7.2 ``Host`` field value (``uri-host [ ":" port ]``).

    Rejects userinfo (``@``), path (``/``), comma-separated hosts (``,``),
    whitespace, query/fragment delimiters, invalid IP-literals, and invalid
    ports. An empty span is permitted per RFC 9110 §7.2.
    """
    var n = len(val)
    if n == 0:
        return True

    if val[0] == 91:  # '[' IP-literal (IPv6 / IPvFuture)
        var close = -1
        for i in range(1, n):
            var c = val[i]
            if c == 93:  # ']'
                close = i
                break
            if not (
                _is_hexdig(c)
                or c == 58  # ':'
                or c == 46  # '.'
                or c == 118  # 'v'
                or c == 86  # 'V'
                or c == 45  # '-'
                or c == 95  # '_'
                or c == 126  # '~'
            ):
                return False
        if close <= 1:
            return False
        if close + 1 == n:
            return True
        if val[close + 1] != 58:  # ':'
            return False
        return _valid_port_slice(val, close + 2, n)

    var i = 0
    while i < n:
        var c = val[i]
        if c == 58:  # ':'
            if i == 0:
                return False
            return _valid_port_slice(val, i + 1, n)
        if c == 37:  # '%' pct-encoded
            if (
                i + 2 >= n
                or not _is_hexdig(val[i + 1])
                or not _is_hexdig(val[i + 2])
            ):
                return False
            i += 3
            continue
        if not _is_reg_name_char(c):
            return False
        i += 1
    return True


def _is_valid_host_port_bytes(val: Span[UInt8, _]) -> Bool:
    """Validate RFC 9112 §3.2.3 authority-form (``uri-host ":" port``) for CONNECT.
    """
    var n = len(val)
    if n < 3 or not _is_valid_host_bytes(val):
        return False
    # Must contain a non-empty ":port" suffix.
    var colon = -1
    if val[0] == 91:
        for i in range(1, n):
            if val[i] == 93:
                if i + 1 < n and val[i + 1] == 58:
                    colon = i + 1
                break
    else:
        for i in range(n):
            if val[i] == 58:
                colon = i
                break
    return colon > 0 and colon + 1 < n


def _parse_absolute_form(target: Span[UInt8, _]) -> _AbsTargetResult:
    """Inspect ``target`` for RFC 9112 §3.2.2 ``absolute-form`` (``scheme://authority...``).
    """
    var n = len(target)
    if n < 4 or target[0] == 47 or target[0] == 42:
        return _AbsTargetResult(0, 0, 0, 0)
    if not _is_alpha(target[0]):
        return _AbsTargetResult(0, 0, 0, 0)
    var colon = -1
    for i in range(1, n):
        var c = target[i]
        if c == 58:  # ':'
            colon = i
            break
        if not (
            _is_alpha(c)
            or _is_digit(c)
            or c == 43  # '+'
            or c == 45  # '-'
            or c == 46  # '.'
        ):
            return _AbsTargetResult(0, 0, 0, 0)
    if (
        colon < 1
        or colon + 2 >= n
        or target[colon + 1] != 47
        or target[colon + 2] != 47
    ):
        return _AbsTargetResult(0, 0, 0, 0)

    var auth_start = colon + 3
    var auth_end = auth_start
    while auth_end < n:
        var c = target[auth_end]
        if c == 47 or c == 63 or c == 35:  # '/', '?', '#'
            break
        auth_end += 1
    if auth_end == auth_start:
        return _AbsTargetResult(2, 0, 0, 0)
    if not _is_valid_host_bytes(target[auth_start:auth_end]):
        return _AbsTargetResult(2, 0, 0, 0)
    return _AbsTargetResult(1, auth_start, auth_end, auth_end)


def _is_valid_non_abs_target(method: String, target: Span[UInt8, _]) -> Bool:
    """Validate non-absolute-form RFC 9112 §3.2 request-target forms."""
    var n = len(target)
    if n == 0:
        return False
    if target[0] == 47:  # origin-form: "/..."
        return True
    if (
        n == 1 and target[0] == 42
    ):  # asterisk-form: "*" (OPTIONS, M-SEARCH, etc.)
        return True
    if method == "CONNECT":
        return _is_valid_host_port_bytes(target)
    return False
