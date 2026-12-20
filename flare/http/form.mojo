"""``application/x-www-form-urlencoded`` parsing (WHATWG URL Living Standard, §5.1)."""

from std.collections import Optional


@always_inline
def _hex_nibble(c: UInt8) raises -> Int:
    if c >= 48 and c <= 57:  # '0'..'9'
        return Int(c) - 48
    if c >= 97 and c <= 102:  # 'a'..'f'
        return Int(c) - 87
    if c >= 65 and c <= 70:  # 'A'..'F'
        return Int(c) - 55
    raise Error("urldecode: invalid percent-escape")


def urldecode(s: String) raises -> String:
    """Percent-decode ``s`` and convert ``+`` to space."""
    var n = s.byte_length()
    var src = s.unsafe_ptr()
    var out = List[UInt8]()
    out.reserve(n)
    var i = 0
    while i < n:
        var c = src[unsafe_offset=i]
        if c == 43:  # '+'
            out.append(UInt8(32))
            i += 1
        elif c == 37:  # '%'
            if i + 2 >= n:
                raise Error("urldecode: truncated percent-escape")
            var hi = _hex_nibble(src[unsafe_offset=i + 1])
            var lo = _hex_nibble(src[unsafe_offset=i + 2])
            out.append(UInt8(hi * 16 + lo))
            i += 3
        else:
            out.append(c)
            i += 1
    try:
        return String(from_utf8=Span[UInt8, _](out))
    except:
        raise Error("urldecode: decoded bytes are not valid UTF-8")


def urlencode(s: String) -> String:
    """Percent-encode ``s`` for use in form bodies / query strings."""
    comptime HEX = "0123456789ABCDEF"
    var n = s.byte_length()
    var src = s.unsafe_ptr()
    var hex_p = HEX.ptr()
    var out = List[UInt8]()
    out.reserve(n)
    for i in range(n):
        var c = src[unsafe_offset=i]
        var unreserved = (
            (c >= 48 and c <= 57)
            or (c >= 65 and c <= 90)
            or (c >= 97 and c <= 122)
            or c == 45
            or c == 46
            or c == 95
            or c == 126
        )
        if unreserved:
            out.append(c)
        elif c == 32:  # ' '
            out.append(UInt8(43))
        else:
            out.append(UInt8(37))  # '%'
            out.append(hex_p[unsafe_offset=Int(c) >> 4])
            out.append(hex_p[unsafe_offset=Int(c) & 15])
    return String(unsafe_from_utf8=Span[UInt8, _](out))


struct FormData(Copyable, Defaultable):
    """A name → value(s) multimap, in insertion order."""

    var _keys: List[String]
    var _values: List[String]

    def __init__(out self):
        self._keys = List[String]()
        self._values = List[String]()

    def get(self, name: String) -> String:
        """Return the first value for ``name`` (case-sensitive), else ``""``."""
        for i in range(len(self._keys)):
            if self._keys[i] == name:
                return self._values[i]
        return ""

    def get_optional(self, name: String) -> Optional[String]:
        """Return ``Some(value)`` if ``name`` is present, ``None`` otherwise."""
        for i in range(len(self._keys)):
            if self._keys[i] == name:
                return Optional[String](self._values[i])
        return Optional[String]()

    def get_all(self, name: String) -> List[String]:
        """Return every value bound to ``name`` in insertion order."""
        var out = List[String]()
        for i in range(len(self._keys)):
            if self._keys[i] == name:
                out.append(self._values[i])
        return out^

    def append(mut self, name: String, value: String):
        """Append ``(name, value)``; existing bindings are preserved."""
        self._keys.append(name)
        self._values.append(value)

    def contains(self, name: String) -> Bool:
        """Return ``True`` if any binding for ``name`` exists."""
        for i in range(len(self._keys)):
            if self._keys[i] == name:
                return True
        return False

    def len(self) -> Int:
        """Return the total number of bindings (counting duplicate keys)."""
        return len(self._keys)

    def keys(self) -> List[String]:
        """Return the list of keys (with duplicates) in insertion order."""
        return self._keys.copy()

    def values(self) -> List[String]:
        """Return the list of values in insertion order, parallel to ``keys()``.
        """
        return self._values.copy()

    def to_urlencoded(self) -> String:
        """Serialise back to ``application/x-www-form-urlencoded``."""
        var out = String(capacity_bytes=len(self._keys) * 16)
        for i in range(len(self._keys)):
            if i > 0:
                out += "&"
            out += urlencode(self._keys[i])
            out += "="
            out += urlencode(self._values[i])
        return out^


def parse_form_urlencoded(
    body: String, max_fields: Int = 1000
) raises -> FormData:
    """Parse ``application/x-www-form-urlencoded`` bytes into a ``FormData``.

    Rejects bodies with more than ``max_fields`` entries (default 1000) to
    protect against hash-flood / field-count DoS attacks. Pass ``max_fields=0``
    to disable the cap.
    """
    var out = FormData()
    var n = body.byte_length()
    if n == 0:
        return out^
    var src = body.unsafe_ptr()
    var pos = 0
    var count = 0
    while pos < n:
        var pair_end = n
        for i in range(pos, n):
            var c = src[unsafe_offset=i]
            if c == 38 or c == 59:  # '&' or ';'
                pair_end = i
                break
        if pair_end > pos:
            count += 1
            if max_fields > 0 and count > max_fields:
                raise Error("form: too many fields")
            var eq = pair_end
            for i in range(pos, pair_end):
                if src[unsafe_offset=i] == 61:  # '='
                    eq = i
                    break
            var raw_name = String(unsafe_from_utf8=body.as_bytes()[pos:eq])
            var raw_value: String
            if eq < pair_end:
                raw_value = String(
                    unsafe_from_utf8=body.as_bytes()[eq + 1 : pair_end]
                )
            else:
                raw_value = ""
            out.append(urldecode(raw_name), urldecode(raw_value))
        pos = pair_end + 1
    return out^
