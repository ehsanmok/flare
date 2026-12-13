"""Buffered reader for stream I/O."""

from ..net import NetworkError


# ── Readable trait ────────────────────────────────────────────────────────────


trait Readable(Deinitable, Movable):
    """A byte stream that can be read into a mutable buffer."""

    def read(mut self, buf: Pointer[UInt8, _], size: Int) raises -> Int:
        """Read up to ``size`` bytes into the buffer at ``buf``."""
        ...


# ── BufReader ─────────────────────────────────────────────────────────────────

comptime _BUF_READER_DEFAULT_SIZE: Int = 8192


struct BufReader[S: Readable](Movable):
    """A buffered byte reader wrapping any ``Readable`` stream."""

    var _stream: Self.S
    var _buf: List[UInt8]
    var _pos: Int
    var _len: Int

    def __init__(
        out self, var stream: Self.S, capacity: Int = _BUF_READER_DEFAULT_SIZE
    ):
        """Wrap ``stream`` with a read buffer of ``capacity`` bytes."""
        self._stream = stream^
        var cap = capacity if capacity > 0 else _BUF_READER_DEFAULT_SIZE
        self._buf = List[UInt8](capacity=cap)
        self._buf.resize(cap, 0)
        self._pos = 0
        self._len = 0

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _fill(mut self) raises -> Bool:
        """Refill the internal buffer from the stream."""
        self._pos = 0
        self._len = 0
        var cap = len(self._buf)
        var n = self._stream.read(self._buf.unsafe_ptr(), cap)
        self._len = n
        return n > 0

    def _peek_byte(mut self) raises -> Optional[UInt8]:
        """Return the next byte without consuming it, filling buffer as needed.
        """
        if self._len == 0:
            if not self._fill():
                return None
        return Optional[UInt8](self._buf[self._pos])

    def _consume_byte(mut self) raises -> Optional[UInt8]:
        """Read and return the next byte, filling buffer as needed."""
        if self._len == 0:
            if not self._fill():
                return None
        var b = self._buf[self._pos]
        self._pos += 1
        self._len -= 1
        return Optional[UInt8](b)

    # ── Public API ────────────────────────────────────────────────────────────

    def readline(mut self) raises -> String:
        """Read one line terminated by ``\\n`` (LF) from the stream."""
        var out = String(capacity_bytes=256)
        while True:
            var mb = self._consume_byte()
            if not mb:
                break
            var b = mb.value()
            if b == 10:  # LF
                break
            if b == 13:  # CR — peek ahead for LF
                var next = self._peek_byte()
                if next and next.value() == 10:
                    _ = self._consume_byte()  # consume LF
                break
            out += chr(Int(b))
        return out^

    def read_until(mut self, delimiter: UInt8) raises -> String:
        """Read bytes until ``delimiter`` is encountered."""
        var out = String(capacity_bytes=256)
        while True:
            var mb = self._consume_byte()
            if not mb:
                break
            var b = mb.value()
            if b == delimiter:
                break
            out += chr(Int(b))
        return out^

    def read_exact(mut self, n: Int) raises -> List[UInt8]:
        """Read exactly ``n`` bytes from the stream."""
        var out = List[UInt8](capacity=n)
        var remaining = n
        while remaining > 0:
            var mb = self._consume_byte()
            if not mb:
                raise NetworkError(
                    "read_exact: EOF after "
                    + String(n - remaining)
                    + "/"
                    + String(n)
                    + " bytes"
                )
            out.append(mb.value())
            remaining -= 1
        return out^
