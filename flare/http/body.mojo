"""Streaming response body primitives."""

from std.collections import Optional

from .cancel import Cancel


# ── Traits ─────────────────────────────────────────────────────────────────


trait ChunkSource(Deinitable, Movable):
    """A source of byte chunks."""

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        """Produce the next chunk, or ``None`` to signal end-of-stream."""
        ...


trait Body(Deinitable, Movable):
    """An HTTP response body."""

    def content_length(self) -> Optional[Int]:
        """Return the body's known total byte count, or ``None`` for an unknown / open-ended length.
        """
        ...

    def next_chunk(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        """Produce the next chunk, or ``None`` to signal end-of-stream."""
        ...


# ── InlineBody ─────────────────────────────────────────────────────────────


struct InlineBody(Body, Movable):
    """Single-shot body — the prior ``List[UInt8]`` shape packaged as a ``Body`` impl.
    """

    var _bytes: List[UInt8]
    var _consumed: Bool

    def __init__(out self, var bytes: List[UInt8]):
        self._bytes = bytes^
        self._consumed = False

    def content_length(self) -> Optional[Int]:
        return Optional[Int](len(self._bytes))

    def next_chunk(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        if self._consumed:
            return Optional[List[UInt8]]()
        var out = self._bytes.copy()
        self._consumed = True
        return Optional[List[UInt8]](out^)


# ── ChunkedBody ────────────────────────────────────────────────────────────


struct ChunkedBody[Source: ChunkSource](Body, Movable):
    """Adapts a ``ChunkSource`` to the ``Body`` trait."""

    var source: Self.Source

    def __init__(out self, var source: Self.Source):
        self.source = source^

    def content_length(self) -> Optional[Int]:
        return Optional[Int]()

    def next_chunk(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        return self.source.next(cancel)


# ── Iteration helper ───────────────────────────────────────────────────────


def drain_body[B: Body](mut body: B, cancel: Cancel) raises -> List[UInt8]:
    """Pull every chunk from ``body`` and concatenate into a single ``List[UInt8]``.
    """
    var out = List[UInt8]()
    while True:
        if cancel.cancelled():
            break
        var chunk_opt = body.next_chunk(cancel)
        if not chunk_opt:
            break
        var chunk = chunk_opt.value().copy()
        for b in chunk:
            out.append(b)
    return out^
