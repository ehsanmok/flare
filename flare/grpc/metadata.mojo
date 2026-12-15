"""``gRPC`` metadata carrier (initial + trailing)."""

from std.collections import List
from std.collections import Optional
from std.memory import unsafe_memcpy

from ..http.proto.ascii import ascii_unchecked_string


@fieldwise_init
struct GrpcMetadataEntry(Copyable):
    """Single metadata key-value pair."""

    var key: String
    var value: List[UInt8]
    var is_binary: Bool


def _ends_with_bin(key: String) -> Bool:
    var n = key.byte_length()
    if n < 4:
        return False
    var p = key.unsafe_ptr()
    if p[unsafe_offset=n - 4] != UInt8(ord("-")):
        return False
    if p[unsafe_offset=n - 3] != UInt8(ord("b")) and p[
        unsafe_offset=n - 3
    ] != UInt8(ord("B")):
        return False
    if p[unsafe_offset=n - 2] != UInt8(ord("i")) and p[
        unsafe_offset=n - 2
    ] != UInt8(ord("I")):
        return False
    if p[unsafe_offset=n - 1] != UInt8(ord("n")) and p[
        unsafe_offset=n - 1
    ] != UInt8(ord("N")):
        return False
    return True


def _is_reserved(key: String) -> Bool:
    if key.byte_length() < 5:
        return False
    var p = key.unsafe_ptr()
    return (
        p[unsafe_offset=0] == UInt8(ord("g"))
        and p[unsafe_offset=1] == UInt8(ord("r"))
        and p[unsafe_offset=2] == UInt8(ord("p"))
        and p[unsafe_offset=3] == UInt8(ord("c"))
        and p[unsafe_offset=4] == UInt8(ord("-"))
    )


def _string_to_bytes(value: String) -> List[UInt8]:
    var vn = value.byte_length()
    var bytes = List[UInt8]()
    if vn > 0:
        bytes.resize(unsafe_uninit_length=vn)
        unsafe_memcpy(dest=bytes.unsafe_ptr(), src=value.unsafe_ptr(), count=vn)
    return bytes^


struct GrpcMetadata(Copyable, Defaultable):
    """Ordered list of metadata entries with 2 inline SSO text slots."""

    var _inline_n: Int
    var _k0: String
    var _v0: String
    var _k1: String
    var _v1: String
    var _entries: List[GrpcMetadataEntry]

    @always_inline
    def __init__(out self):
        self._inline_n = 0
        self._k0 = ""
        self._v0 = ""
        self._k1 = ""
        self._v1 = ""
        self._entries = List[GrpcMetadataEntry]()

    @always_inline
    def __init__(out self, *, copy: Self):
        self._inline_n = copy._inline_n
        self._k0 = copy._k0
        self._v0 = copy._v0
        self._k1 = copy._k1
        self._v1 = copy._v1
        self._entries = copy._entries.copy()

    def copy(self) -> Self:
        var out = Self()
        out._inline_n = self._inline_n
        out._k0 = self._k0
        out._v0 = self._v0
        out._k1 = self._k1
        out._v1 = self._v1
        out._entries = self._entries.copy()
        return out^

    @always_inline
    def len(self) -> Int:
        return self._inline_n + len(self._entries)

    @always_inline
    def _append_text_trusted(mut self, key: String, value: String):
        """Append a pre-validated non-reserved, non-binary text entry."""
        if len(self._entries) == 0:
            if self._inline_n == 0:
                self._k0 = key
                self._v0 = value
                self._inline_n = 1
                return
            if self._inline_n == 1:
                self._k1 = key
                self._v1 = value
                self._inline_n = 2
                return
        self._entries.append(
            GrpcMetadataEntry(
                key=key, value=_string_to_bytes(value), is_binary=False
            )
        )

    def append(mut self, key: String, var value: List[UInt8]) raises:
        """Append a metadata entry."""
        if _is_reserved(key):
            raise Error(
                "grpc metadata: reserved key '" + key + "' is framework-managed"
            )
        var bin = _ends_with_bin(key)
        self._entries.append(
            GrpcMetadataEntry(key=key, value=value^, is_binary=bin)
        )

    def append_text(mut self, key: String, value: String) raises:
        """Convenience: append a text-valued metadata entry."""
        if _ends_with_bin(key):
            raise Error(
                "grpc metadata: text value passed to binary key '"
                + key
                + "' (the -bin suffix selects binary semantics)"
            )
        if _is_reserved(key):
            raise Error(
                "grpc metadata: reserved key '" + key + "' is framework-managed"
            )
        self._append_text_trusted(key, value)

    def get_text(self, key: String) raises -> Optional[String]:
        """Return the first text-valued entry under ``key``, or ``None`` if absent.
        """
        if self._inline_n > 0:
            if self._k0 == key:
                return Optional[String](self._v0)
            if self._inline_n > 1 and self._k1 == key:
                return Optional[String](self._v1)
        for i in range(len(self._entries)):
            if self._entries[i].key == key:
                if self._entries[i].is_binary:
                    raise Error("grpc metadata: key '" + key + "' is binary")
                var s = ascii_unchecked_string(
                    Span[UInt8, _](self._entries[i].value)
                )
                return Optional[String](s)
        return Optional[String]()

    def get_binary(self, key: String) raises -> Optional[List[UInt8]]:
        """Return the first binary-valued entry under ``key``."""
        if self._inline_n > 0:
            if self._k0 == key or (self._inline_n > 1 and self._k1 == key):
                raise Error("grpc metadata: key '" + key + "' is not binary")
        for i in range(len(self._entries)):
            if self._entries[i].key == key:
                if not self._entries[i].is_binary:
                    raise Error(
                        "grpc metadata: key '" + key + "' is not binary"
                    )
                return Optional[List[UInt8]](self._entries[i].value.copy())
        return Optional[List[UInt8]]()

    def entries(self) -> List[GrpcMetadataEntry]:
        """Return a copy of the entry list (insertion order preserved)."""
        var out = List[GrpcMetadataEntry](
            capacity=self._inline_n + len(self._entries)
        )
        if self._inline_n > 0:
            out.append(
                GrpcMetadataEntry(
                    key=self._k0,
                    value=_string_to_bytes(self._v0),
                    is_binary=False,
                )
            )
            if self._inline_n > 1:
                out.append(
                    GrpcMetadataEntry(
                        key=self._k1,
                        value=_string_to_bytes(self._v1),
                        is_binary=False,
                    )
                )
        for i in range(len(self._entries)):
            out.append(self._entries[i].copy())
        return out^
