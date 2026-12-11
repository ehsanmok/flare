"""A fill that reaches the per-event bound must not strand plaintext.

``SSL_read`` copies a whole TLS record into ``SSL`` even when it
returns fewer bytes than it was asked for. A read loop that stops with
plaintext still buffered inside ``SSL`` while the socket is empty
leaves no readiness edge to fetch it, and the connection stalls until
the idle deadline drops it. The TLS fill loop therefore returns only
once OpenSSL holds nothing further -- after a short read, or at the
first record boundary at or after the per-event bound.

The peer writes in 16,384-byte ``SSL_write`` calls, so every record
drains in two full 8 KiB reads and one fill chains records until the
1 MiB bound, which lands on a record boundary. The test checks that
every fill which reaches the bound leaves nothing buffered inside
``SSL``, that at least one fill did reach it, and that the
concatenated fills reproduce the peer's stream byte for byte.
"""

from std.collections import Optional
from std.memory import Pointer
from std.testing import assert_equal, assert_true, TestSuite

from flare.http._h2_conn_handle import (
    Http2ConnHandle,
    TLS_FILL_CLOSED,
    TLS_FILL_CROSS,
)
from flare.http._reactor.tls_transport import TlsTransport, HS_DONE
from flare.http2 import Http2Config
from flare.net import SocketAddr
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpListener, TcpStream
from flare.tls import TlsConfig, TlsStream
from flare.tls._server_ffi import ServerCtx
from flare.utils import usleep

comptime _CERT = "tests/certs/server.crt"
comptime _KEY = "tests/certs/server.key"
comptime _CA = "tests/certs/ca.crt"

comptime _INBOUND_BOUND: Int = 1024 * 1024
"""The per-event plaintext bound the fill loop applies."""

comptime _RECORD: Int = 16384
"""Plaintext bytes per ``SSL_write``: one maximum-size record, drained
by two full 8 KiB reads, so one fill chains records up to the bound."""

comptime _RECORDS: Int = 512
"""Records in the burst; 8 MiB, several times the per-event bound."""

comptime _BURST: Int = _RECORD * _RECORDS


def _null() -> Pointer[UInt8, MutUntrackedOrigin]:
    var z = 0
    return Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=z)


struct _RecordPeer(Movable):
    """Client half: writes ``payload`` in record-sized ``SSL_write``s."""

    var tcp: Optional[TcpStream]
    var payload: List[UInt8]
    var failed: Bool
    var release: Bool

    def __init__(out self, var tcp: TcpStream, var payload: List[UInt8]):
        self.tcp = Optional[TcpStream](tcp^)
        self.payload = payload^
        self.failed = False
        self.release = False


def _record_peer_thread(
    arg: Pointer[UInt8, MutUntrackedOrigin]
) -> Pointer[UInt8, MutUntrackedOrigin]:
    var peer = arg.unsafe_bitcast[_RecordPeer]()
    try:
        var cfg = TlsConfig(ca_bundle=_CA)
        var tls = TlsStream.connect_over_tcp(
            peer[].tcp.take(), "localhost", cfg
        )
        var total = len(peer[].payload)
        var ptr = peer[].payload.unsafe_ptr()
        var sent = 0
        while sent < total:
            var want = total - sent
            if want > _RECORD:
                want = _RECORD
            var n = tls.write(
                Span[UInt8, _](unsafe_ptr=ptr.unsafe_offset(sent), length=want)
            )
            if n <= 0:
                break
            sent += n
        if sent != total:
            peer[].failed = True
        while not peer[].release:
            usleep(1000)
        tls.close()
    except:
        peer[].failed = True
    return _null()


def _payload() -> List[UInt8]:
    """A deterministic multi-megabyte stream with byte-level identity."""
    var out = List[UInt8](capacity=_BURST)
    for i in range(_BURST):
        out.append(UInt8(i % 251))
    return out^


def test_tls_fill_stops_at_a_record_boundary() raises:
    """Every bounded fill leaves the record layer drained.

    The burst is written before the server reads, so the fill sees far
    more plaintext than one event may take. After each fill that
    reaches the bound, ``SSL_pending`` must be zero: whatever the fill
    stopped on, no decrypted byte is left behind for an event that may
    never come.
    """
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var client = TcpStream.connect(listener.local_addr())
    var server = listener.accept()
    # Grow both kernel buffers so the unread burst is several
    # megabytes, not one socket's worth; the kernel may clamp this.
    client._socket.set_send_buffer(4 << 20)
    server._socket.set_recv_buffer(4 << 20)
    server._socket.set_nonblocking(True)

    var ctx = ServerCtx.new(_CERT, _KEY)
    var transport = TlsTransport(ctx, Int(server._socket.fd))

    var payload = _payload()
    var payload_len = len(payload)
    var peer = _RecordPeer(client^, payload^)
    # ``payload`` moved into the peer; per-byte identity is read back
    # through it below.
    var peer_addr = Int(Pointer[_RecordPeer, _](to=peer))
    var th = ThreadHandle.spawn_os[_record_peer_thread](
        Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=peer_addr)
    )

    var handshaken = False
    for _ in range(50000):
        var rc = transport.do_handshake()
        if rc == HS_DONE:
            handshaken = True
            break
        if rc < 0:
            break
        usleep(200)
    assert_true(handshaken, "server-side TLS handshake did not complete")

    # Let the writer fill the socket buffers before the first fill.
    usleep(300000)

    var handle = Http2ConnHandle(server^, Http2Config())
    handle.attach_tls(transport^)

    var got = List[UInt8](capacity=payload_len)
    var bounded_fills = 0
    var stranded = 0
    var close_seen = False
    for _ in range(20000):
        var chunk = List[UInt8]()
        var fill = handle._tls_fill_inbound(chunk)
        if len(chunk) >= _INBOUND_BOUND:
            bounded_fills += 1
            if handle.tls.value().pending() != 0:
                stranded += 1
        got.extend(Span[UInt8, _](chunk))
        if len(got) >= payload_len:
            break
        if fill == TLS_FILL_CLOSED:
            close_seen = True
            break
        if len(chunk) == 0 or fill == TLS_FILL_CROSS:
            usleep(100)

    peer.release = True
    th.join()

    assert_true(not peer.failed, "the TLS peer failed to write the burst")
    assert_true(
        bounded_fills > 0,
        "no fill reached the per-event bound; the burst was not read ahead",
    )
    assert_equal(stranded, 0)
    if close_seen:
        assert_true(
            len(got) >= payload_len,
            "close_notify arrived before the whole burst: "
            + String(len(got))
            + " of "
            + String(payload_len)
            + " bytes after "
            + String(bounded_fills)
            + " bounded fills",
        )
    assert_equal(len(got), payload_len)

    var mismatch = -1
    for i in range(payload_len):
        if got[i] != peer.payload[i]:
            mismatch = i
            break
    assert_true(
        mismatch == -1,
        "fill output diverged from the peer stream at byte " + String(mismatch),
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
