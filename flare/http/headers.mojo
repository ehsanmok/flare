"""HTTP header collection with case-insensitive key lookup."""

from std.format import Writable, Writer
from std.memory import unsafe_memcpy

from .proto.ascii import ascii_unchecked_string


@always_inline
def _eq_icase(a: String, b: String) -> Bool:
    if a.byte_length() != b.byte_length():
        return False
    var ap = a.unsafe_ptr()
    var bp = b.unsafe_ptr()
    for i in range(a.byte_length()):
        var ac = ap[unsafe_offset=i]
        var bc = bp[unsafe_offset=i]
        if ac >= 65 and ac <= 90:
            ac = ac + 32
        if bc >= 65 and bc <= 90:
            bc = bc + 32
        if ac != bc:
            return False
    return True


@always_inline
def _lower(s: String) -> String:
    var n = s.byte_length()
    if n == 0:
        return String("")
    var buf = List[UInt8]()
    buf.resize(n, UInt8(0))
    var src = s.unsafe_ptr()
    var dst = buf.unsafe_ptr()
    for i in range(n):
        var c = src[unsafe_offset=i]
        if c >= 65 and c <= 90:
            dst[unsafe_offset=i] = c + 32
        else:
            dst[unsafe_offset=i] = c
    return ascii_unchecked_string(Span[UInt8, _](buf))


struct HeaderInjectionError(Copyable, Writable):
    """Raised when a header key or value contains CR or LF bytes."""

    var field: String
    var value: String

    def __init__(out self, field: String, value: String):
        self.field = field
        self.value = value

    def write_to[W: Writer](self, mut writer: W):
        writer.write(
            "HeaderInjectionError: field='",
            self.field,
            "' value='",
            self.value,
            "'",
        )


@always_inline
def _check_injection(key: String, value: String) raises:
    for i in range(key.byte_length()):
        var c = key.unsafe_ptr()[unsafe_offset=i]
        if c == 13 or c == 10:
            raise HeaderInjectionError(key, value)
    for i in range(value.byte_length()):
        var c = value.unsafe_ptr()[unsafe_offset=i]
        if c == 13 or c == 10:
            raise HeaderInjectionError(key, value)


def trailer_field_allowed(name: String) -> Bool:
    """Whether a trailer field may be kept: not one that frames, routes, authenticates or describes the content (RFC 9110 sec 6.5.1).
    """
    var n = name.lower()
    return not (
        n == "content-length"
        or n == "transfer-encoding"
        or n == "trailer"
        or n == "te"
        or n == "host"
        or n == "authorization"
        or n == "proxy-authorization"
        or n == "cookie"
        or n == "set-cookie"
        or n == "content-encoding"
        or n == "content-type"
        or n == "content-range"
        or n == "expect"
        or n == "range"
    )


struct HeaderMap(Movable, Writable):
    """An ordered, case-insensitive HTTP header collection."""

    var _inline_n: Int
    var _k0: String
    var _v0: String
    var _k1: String
    var _v1: String
    var _k2: String
    var _v2: String
    var _k3: String
    var _v3: String
    var _k4: String
    var _v4: String
    var _k5: String
    var _v5: String
    var _keys: List[String]
    var _values: List[String]

    @always_inline
    def __init__(out self):
        self._inline_n = 0
        self._k0 = ""
        self._v0 = ""
        self._k1 = ""
        self._v1 = ""
        self._k2 = ""
        self._v2 = ""
        self._k3 = ""
        self._v3 = ""
        self._k4 = ""
        self._v4 = ""
        self._k5 = ""
        self._v5 = ""
        self._keys = List[String]()
        self._values = List[String]()

    @always_inline
    def clear(mut self):
        """Remove all entries while preserving any overflow capacity."""
        if self._inline_n > 0:
            self._k0 = ""
            self._v0 = ""
            if self._inline_n > 1:
                self._k1 = ""
                self._v1 = ""
                if self._inline_n > 2:
                    self._k2 = ""
                    self._v2 = ""
                    if self._inline_n > 3:
                        self._k3 = ""
                        self._v3 = ""
                        if self._inline_n > 4:
                            self._k4 = ""
                            self._v4 = ""
                            if self._inline_n > 5:
                                self._k5 = ""
                                self._v5 = ""
            self._inline_n = 0
        if len(self._keys) > 0:
            self._keys.clear()
            self._values.clear()

    @always_inline
    def reserve(mut self, n: Int):
        """Make room for ``n`` fields without regrowing."""
        if n > 6:
            self._keys.reserve(n - 6)
            self._values.reserve(n - 6)

    @always_inline
    def _key_ref(
        self, i: Int
    ) -> ref[
        origin_of(
            self._k0,
            self._k1,
            self._k2,
            self._k3,
            self._k4,
            self._k5,
            self._keys[0],
        )
    ] String:
        if i == 0:
            return self._k0
        if i == 1:
            return self._k1
        if i == 2:
            return self._k2
        if i == 3:
            return self._k3
        if i == 4:
            return self._k4
        if i == 5:
            return self._k5
        return self._keys[i - 6]

    @always_inline
    def _val_ref(
        self, i: Int
    ) -> ref[
        origin_of(
            self._v0,
            self._v1,
            self._v2,
            self._v3,
            self._v4,
            self._v5,
            self._values[0],
        )
    ] String:
        if i == 0:
            return self._v0
        if i == 1:
            return self._v1
        if i == 2:
            return self._v2
        if i == 3:
            return self._v3
        if i == 4:
            return self._v4
        if i == 5:
            return self._v5
        return self._values[i - 6]

    @always_inline
    def _set_at(mut self, i: Int, var key: String, var value: String):
        if i == 0:
            self._k0 = key^
            self._v0 = value^
        elif i == 1:
            self._k1 = key^
            self._v1 = value^
        elif i == 2:
            self._k2 = key^
            self._v2 = value^
        elif i == 3:
            self._k3 = key^
            self._v3 = value^
        elif i == 4:
            self._k4 = key^
            self._v4 = value^
        elif i == 5:
            self._k5 = key^
            self._v5 = value^
        else:
            self._keys[i - 6] = key^
            self._values[i - 6] = value^

    @always_inline
    def _push(mut self, var key: String, var value: String):
        var n = self._inline_n
        if n < 6:
            if n == 0:
                self._k0 = key^
                self._v0 = value^
            elif n == 1:
                self._k1 = key^
                self._v1 = value^
            elif n == 2:
                self._k2 = key^
                self._v2 = value^
            elif n == 3:
                self._k3 = key^
                self._v3 = value^
            elif n == 4:
                self._k4 = key^
                self._v4 = value^
            else:
                self._k5 = key^
                self._v5 = value^
            self._inline_n = n + 1
            return
        self._keys.append(key^)
        self._values.append(value^)

    def set_unchecked(mut self, key: String, lk: String, value: String):
        """Set a header without injection checks."""
        var total = self.len()
        for i in range(total):
            if _eq_icase(self._key_ref(i), key):
                self._set_at(i, key, value)
                return
        self._push(key, value)

    def copy(self) -> HeaderMap:
        """Return a deep copy of this ``HeaderMap``."""
        var out = HeaderMap()
        var total = self.len()
        if total > 6:
            out.reserve(total)
        for i in range(total):
            out._push(self._key_ref(i), self._val_ref(i))
        return out^

    def set(mut self, var key: String, var value: String) raises:
        """Set a header, replacing any existing value with the same key."""
        _check_injection(key, value)
        var total = self.len()
        for i in range(total):
            if _eq_icase(self._key_ref(i), key):
                self._set_at(i, key^, value^)
                return
        self._push(key^, value^)

    def append(mut self, var key: String, var value: String) raises:
        """Append a header without replacing existing values."""
        _check_injection(key, value)
        self._push(key^, value^)

    @always_inline
    def _append_validated(mut self, var key: String, var value: String):
        self._push(key^, value^)

    def get(self, key: String) -> String:
        """Return the first value for ``key``, or ``""`` if absent."""
        var total = self.len()
        for i in range(total):
            if _eq_icase(self._key_ref(i), key):
                return self._val_ref(i)
        return ""

    def get_all(self, key: String) -> List[String]:
        """Return all values for ``key`` in insertion order."""
        var out = List[String]()
        var total = self.len()
        for i in range(total):
            if _eq_icase(self._key_ref(i), key):
                out.append(self._val_ref(i))
        return out^

    def contains(self, key: String) -> Bool:
        """Return True if the header is present."""
        var total = self.len()
        for i in range(total):
            if _eq_icase(self._key_ref(i), key):
                return True
        return False

    def remove(mut self, key: String) -> Bool:
        """Remove all entries with the given key."""
        var kept = HeaderMap()
        var removed = False
        var total = self.len()
        for i in range(total):
            if _eq_icase(self._key_ref(i), key):
                removed = True
            else:
                kept._push(self._key_ref(i), self._val_ref(i))
        self = kept^
        return removed

    @always_inline
    def len(self) -> Int:
        """Return the total number of header entries (including duplicates)."""
        return self._inline_n + len(self._keys)

    def name_at(
        self, i: Int
    ) raises -> ref[
        origin_of(
            self._k0,
            self._k1,
            self._k2,
            self._k3,
            self._k4,
            self._k5,
            self._keys[0],
        )
    ] String:
        """The name of field ``i``, in the order the fields were added."""
        if i < 0 or i >= self.len():
            raise Error("HeaderMap.name_at: index out of range")
        return self._key_ref(i)

    def value_at(
        self, i: Int
    ) raises -> ref[
        origin_of(
            self._v0,
            self._v1,
            self._v2,
            self._v3,
            self._v4,
            self._v5,
            self._values[0],
        )
    ] String:
        """The value of field ``i``; see :meth:`name_at`."""
        if i < 0 or i >= self.len():
            raise Error("HeaderMap.value_at: index out of range")
        return self._val_ref(i)

    def write_to[W: Writer](self, mut writer: W):
        var total = self.len()
        for i in range(total):
            writer.write(self._key_ref(i), ": ", self._val_ref(i), "\r\n")

    def encode_to(self, mut buf: List[UInt8]):
        """Serialise all headers as wire bytes into ``buf``."""
        var total = self.len()
        for i in range(total):
            ref k = self._key_ref(i)
            ref v = self._val_ref(i)
            var kn = k.byte_length()
            var vn = v.byte_length()
            var base = len(buf)
            buf.resize(unsafe_uninit_length=base + kn + vn + 4)
            var dst = buf.unsafe_ptr().unsafe_offset(base)
            if kn > 0:
                unsafe_memcpy(dest=dst, src=k.unsafe_ptr(), count=kn)
            dst[unsafe_offset=kn] = 58
            dst[unsafe_offset=kn + 1] = 32
            if vn > 0:
                unsafe_memcpy(
                    dest=dst.unsafe_offset(kn + 2),
                    src=v.unsafe_ptr(),
                    count=vn,
                )
            dst[unsafe_offset=kn + vn + 2] = 13
            dst[unsafe_offset=kn + vn + 3] = 10
