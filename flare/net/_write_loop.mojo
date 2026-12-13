"""The ``write_all`` loop shared by ``TcpStream`` and ``UnixStream``."""

from .error import NetworkError


trait _ChunkWriter:
    """A one-shot writer: ``_write_chunk`` sends *some* prefix of ``data`` and returns how many bytes it took (``write(2)`` / ``send(2)`` semantics).
    """

    def _write_chunk(self, data: Span[UInt8, _]) raises -> Int:
        ...


def write_all_chunks[W: _ChunkWriter](writer: W, data: Span[UInt8, _]) raises:
    """Write all of ``data`` through ``writer``, one chunk at a time."""
    var total = len(data)
    var ptr = data.unsafe_ptr()
    var sent = 0
    while sent < total:
        var chunk = Span[UInt8, _](
            unsafe_ptr=ptr.unsafe_offset(sent), length=total - sent
        )
        var n = writer._write_chunk(chunk)
        if n <= 0:
            raise NetworkError(
                "write_all: send returned "
                + String(n)
                + " after "
                + String(sent)
                + "/"
                + String(total)
                + " bytes"
            )
        sent += n
