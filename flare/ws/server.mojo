"""WebSocket server: upgrades HTTP connections to WebSocket (RFC 6455)."""

from std.builtin.debug_assert import debug_assert
from std.atomic import Atomic
from std.ffi import OwnedDLHandle, _get_global, c_int
from std.memory import Layout, OptionalPointer, Pointer, alloc

from .frame import (
    DEFAULT_MAX_FRAME_BYTES,
    WS_TOO_BIG_MARKER,
    WsFrame,
    WsOpcode,
    WsCloseCode,
    WsProtocolError,
    _DecodeResult,
    _is_valid_utf8,
    ws_frame_length,
)
from .client import WsMessage
from .protocol import _close_reply_payload
from ..crypto.base64 import base64_decode as _b64_decode_srv
from ..crypto.base64 import base64_encode as _b64_encode_srv
from ..http.headers import HeaderMap
from ..http.proto.ascii import ascii_eq_ignore_case
from ..http.response import Status
from ..tcp import TcpListener, TcpStream
from ..net import SocketAddr, NetworkError, _find_flare_lib
from ..runtime._thread import ThreadHandle, _OpaquePtr, _null_ptr
from ..runtime.reuseport import bind_reuseport
from ..utils.dylib import dl_sym

# RFC 6455 §1.3 magic GUID
comptime _WS_GUID: String = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
comptime _SHA1_LEN: Int = 20


# ── SHA-1 helper (same approach as ws/client.mojo) ───────────────────────────


def _do_sha1_srv(
    imm lib: OwnedDLHandle, data_bytes: Span[UInt8, _]
) raises -> List[UInt8]:
    """Invoke the SHA-1 C function with ``lib`` borrowed."""
    var fn_sha1 = dl_sym[def(Int, Int, Int) thin abi("C") -> Int](lib, "SHA1")
    var digest = List[UInt8](capacity=_SHA1_LEN)
    digest.resize(_SHA1_LEN, 0)
    _ = fn_sha1(
        Int(data_bytes.unsafe_ptr()),
        Int(len(data_bytes)),
        Int(digest.unsafe_ptr()),
    )
    return digest^


def _sha1_srv(data: String) raises -> List[UInt8]:
    """Compute SHA-1 via the bundled libflare_tls shared library."""
    var lib = OwnedDLHandle(_find_flare_lib())
    return _do_sha1_srv(lib, data.as_bytes())


# ── Sec-WebSocket-Accept derivation uses RFC 4648 §4 base64 from
#    flare.crypto.base64 ───────────────────────────────────────────────────────
#
# The standard-alphabet base64 encoder lives in
# :mod:`flare.crypto.base64`; the local ``_b64_encode_srv`` alias
# above keeps the call sites readable while routing through the
# canonical implementation shared with the client (and the
# ``Basic`` auth helper).


def _compute_accept_srv(key: String) raises -> String:
    """Compute ``Sec-WebSocket-Accept`` for ``key``."""
    var combined = key + _WS_GUID
    var digest = _sha1_srv(combined)
    return _b64_encode_srv(Span[UInt8, _](digest))


# ── Handshake request reader ──────────────────────────────────────────────────


def _read_line_srv(mut stream: TcpStream, mut remaining: Int) raises -> String:
    """Read one CRLF-terminated line from ``stream``."""
    var line = String(capacity_bytes=256)
    var buf = List[UInt8](capacity=1)
    buf.append(UInt8(0))
    # shortcut: one syscall per head byte (a normal head is ~146 reads);
    # the cap costs one decrement and one compare per byte. Buffer reads
    # only if a profile shows the handshake as a bottleneck, and hand the
    # leftover bytes to WsConnection._prebuf when that happens.
    while True:
        if remaining == 0:
            raise NetworkError(_WS_HEAD_TOO_LARGE)
        var n = stream.read(buf.unsafe_ptr(), 1)
        if n == 0:
            raise NetworkError(_WS_HEAD_CLOSED)
        remaining -= 1
        var c = buf[0]
        if c == 13:
            continue
        if c == 10:
            return line^
        line += chr(Int(c))


def _lower_srv(s: String) -> String:
    """Return ASCII-lowercase of ``s``."""
    var out = String(capacity_bytes=s.byte_length())
    for i in range(s.byte_length()):
        var c = s.unsafe_ptr()[unsafe_offset=i]
        if c >= 65 and c <= 90:
            out += chr(Int(c) + 32)
        else:
            out += chr(Int(c))
    return out^


def _str_find_srv(s: String, sub: String) -> Int:
    """Return the index of the first ``sub`` in ``s``, or -1."""
    var n = s.byte_length()
    var m = sub.byte_length()
    if m == 0:
        return 0
    for i in range(n - m + 1):
        var ok = True
        for j in range(m):
            if (
                s.unsafe_ptr()[unsafe_offset=i + j]
                != sub.unsafe_ptr()[unsafe_offset=j]
            ):
                ok = False
                break
        if ok:
            return i
    return -1


@fieldwise_init
struct _WsUpgradeRequest(Movable):
    """The handshake fields the server keeps from an Upgrade request."""

    var key: String
    var origin: String


comptime _WS_VERSION_REJECTED = "unsupported Sec-WebSocket-Version"
"""Start of the error for a handshake that fails only on its version; the standalone server answers it with 426 (RFC 6455 sec 4.2.2 point 4)."""


comptime _WS_MAX_HEAD_BYTES: Int = 8_192
"""The upgrade head -- request line, every header line and the blank line -- is bounded like the HTTP/1.1 ``max_header_size``"""


comptime _WS_HEAD_TOO_LARGE = "WebSocket upgrade head is over 8192 bytes"
"""A head that passed ``_WS_MAX_HEAD_BYTES``; the standalone server answers it with 431 (RFC 6585 sec 5) and closes the connection."""


comptime _WS_HEAD_CLOSED = (
    "WebSocket connection closed before the upgrade head ended"
)
"""The peer hung up mid-head: a closed connection, never the empty line that terminates the headers."""


def _value_has_token(value: String, token: String) -> Bool:
    """Whether one comma-separated, case-insensitive token of ``value`` is ``token`` (``token`` is lower case).
    """
    var bytes = value.as_bytes()
    var tok = token.as_bytes()
    var n = len(bytes)
    var tn = len(tok)
    var i = 0
    while i < n:
        while i < n and (bytes[i] == 44 or bytes[i] == 32 or bytes[i] == 9):
            i += 1
        var start = i
        while i < n and bytes[i] != 44:
            i += 1
        var stop = i
        while stop > start and (bytes[stop - 1] == 32 or bytes[stop - 1] == 9):
            stop -= 1
        if stop - start == tn:
            var eq = True
            for j in range(tn):
                var c = bytes[start + j]
                if c >= 65 and c <= 90:
                    c += 32
                if c != tok[j]:
                    eq = False
                    break
            if eq:
                return True
        i += 1
    return False


def _field_has_token(values: List[String], token: String) -> Bool:
    """Whether any comma-separated, case-insensitive token of ``values`` is ``token`` (``token`` is lower case).
    """
    for v in values:
        if _value_has_token(v, token):
            return True
    return False


def _value_trimmed_eq(value: String, literal: String) -> Bool:
    """Whether ``value`` with SP/HTAB trimmed is exactly ``literal``."""
    var bytes = value.as_bytes()
    var n = len(bytes)
    var start = 0
    while start < n and (bytes[start] == 32 or bytes[start] == 9):
        start += 1
    var stop = n
    while stop > start and (bytes[stop - 1] == 32 or bytes[stop - 1] == 9):
        stop -= 1
    var lit = literal.as_bytes()
    if stop - start != len(lit):
        return False
    for j in range(len(lit)):
        if bytes[start + j] != lit[j]:
            return False
    return True


def _ws_key_is_valid(key: String) -> Bool:
    """RFC 6455 sec 4.2.1 point 5 / sec 11.3.1: base64 of a 16-byte nonce."""
    try:
        return len(_b64_decode_srv(key)) == 16
    except:
        return False


@fieldwise_init
struct _WsHandshakeFacts(Movable):
    """What the handshake fields say, before any RFC rule is applied."""

    var has_upgrade_token: Bool
    var has_connection_token: Bool
    var key_count: Int
    var key_empty: Bool
    var key_valid: Bool
    var version_count: Int
    var version_13: Bool


def _ws_handshake_verdict(
    method: String, version: String, facts: _WsHandshakeFacts
) -> String:
    """Why a handshake fails, from its method, HTTP version and fields."""
    if method != "GET":
        return "WebSocket upgrade request is not a GET"
    if version != "HTTP/1.1":
        return "WebSocket upgrade request is not HTTP/1.1"
    if not facts.has_upgrade_token:
        return (
            "WebSocket upgrade request missing Upgrade: websocket or"
            " Connection: Upgrade headers"
        )
    if not facts.has_connection_token:
        return (
            "WebSocket upgrade request missing Upgrade: websocket or"
            " Connection: Upgrade headers"
        )
    if facts.key_count == 0 or (facts.key_count == 1 and facts.key_empty):
        return "WebSocket upgrade request missing Sec-WebSocket-Key"
    if facts.key_count > 1:
        return "WebSocket upgrade request repeats Sec-WebSocket-Key"
    if not facts.key_valid:
        return (
            "WebSocket upgrade request has a Sec-WebSocket-Key that is not"
            " base64 of 16 bytes"
        )
    if facts.version_count != 1 or not facts.version_13:
        return (
            String(_WS_VERSION_REJECTED)
            + " (RFC 6455 sec 4.2.1): only 13 is supported"
        )
    return String("")


def _ws_handshake_problem(
    method: String,
    version: String,
    upgrades: List[String],
    connections: List[String],
    keys: List[String],
    versions: List[String],
) -> String:
    """Why a request is not a valid WebSocket opening handshake, or ""."""
    var key_empty = False
    var key_valid = False
    if len(keys) == 1:
        key_empty = keys[0].byte_length() == 0
        if not key_empty:
            key_valid = _ws_key_is_valid(keys[0])
    var version_13 = False
    if len(versions) == 1:
        version_13 = versions[0] == "13"
    var facts = _WsHandshakeFacts(
        _field_has_token(upgrades, "websocket"),
        _field_has_token(connections, "upgrade"),
        len(keys),
        key_empty,
        key_valid,
        len(versions),
        version_13,
    )
    return _ws_handshake_verdict(method, version, facts)


@fieldwise_init
struct _WsHandshake(Movable):
    """One pass over an upgrade request's header fields."""

    var version_mismatch: Bool
    """``Sec-WebSocket-Version`` is not 13, so the request gets 426 (RFC 6455 sec 4.4) before anything else is decided."""
    var problem: String
    """Why the handshake fails, or "" when it is valid."""
    var key: String
    """The single valid ``Sec-WebSocket-Key``, else ""."""
    var origin: String
    """The last ``Origin`` field, else ""."""


def _scan_ws_handshake(
    method: String, version: String, headers: HeaderMap
) raises -> _WsHandshake:
    """Apply the handshake rule in one pass over ``headers``."""
    var has_upgrade = False
    var has_connection = False
    var key_count = 0
    var version_count = 0
    var first_upgrade = -1
    var first_key = -1
    var first_version = -1
    var last_origin = -1
    for i in range(headers.len()):
        ref name = headers.name_at(i)
        if ascii_eq_ignore_case(name, "upgrade"):
            if first_upgrade < 0:
                first_upgrade = i
            if not has_upgrade and _value_has_token(
                headers.value_at(i), "websocket"
            ):
                has_upgrade = True
        elif ascii_eq_ignore_case(name, "connection"):
            if not has_connection and _value_has_token(
                headers.value_at(i), "upgrade"
            ):
                has_connection = True
        elif ascii_eq_ignore_case(name, "sec-websocket-key"):
            if first_key < 0:
                first_key = i
            key_count += 1
        elif ascii_eq_ignore_case(name, "sec-websocket-version"):
            if first_version < 0:
                first_version = i
            version_count += 1
        elif ascii_eq_ignore_case(name, "origin"):
            last_origin = i
    var key_empty = False
    var key_valid = False
    var key = String("")
    if key_count == 1:
        ref k = headers.value_at(first_key)
        key_empty = k.byte_length() == 0
        if not key_empty:
            key_valid = _ws_key_is_valid(k)
            if key_valid:
                key = k.copy()
    var version_13 = False
    if version_count == 1:
        version_13 = headers.value_at(first_version) == "13"
    var facts = _WsHandshakeFacts(
        has_upgrade,
        has_connection,
        key_count,
        key_empty,
        key_valid,
        version_count,
        version_13,
    )
    # The 426 pre-check (RFC 6455 sec 4.4) looks only at the first
    # matching field of each name, and strips the version value.
    var mismatch = method == "GET"
    if mismatch:
        mismatch = first_upgrade >= 0 and ascii_eq_ignore_case(
            headers.value_at(first_upgrade), "websocket"
        )
    if mismatch:
        mismatch = (
            first_key >= 0 and headers.value_at(first_key).byte_length() != 0
        )
    if mismatch:
        mismatch = not (
            first_version >= 0
            and _value_trimmed_eq(headers.value_at(first_version), "13")
        )
    var problem = _ws_handshake_verdict(method, version, facts)
    var origin = String("")
    if problem.byte_length() == 0 and last_origin >= 0:
        origin = headers.value_at(last_origin).copy()
    return _WsHandshake(mismatch, problem, key, origin)


struct _UpgradeFields(Movable):
    """The request line and the handshake fields of an Upgrade request, collected line by line by both handshake readers.
    """

    var request_line: String
    var upgrades: List[String]
    var connections: List[String]
    var keys: List[String]
    var versions: List[String]
    var origin: String

    def __init__(out self, var request_line: String):
        self.request_line = request_line^
        self.upgrades = List[String]()
        self.connections = List[String]()
        self.keys = List[String]()
        self.versions = List[String]()
        self.origin = String("")

    def observe(mut self, line: String):
        """Record one header line (lines without a colon are ignored)."""
        var colon = _str_find_srv(line, ":")
        if colon < 0:
            return
        var k = _lower_srv(
            String(
                String(String(unsafe_from_utf8=line.as_bytes()[:colon])).strip()
            )
        )
        var v = String(
            String(
                String(unsafe_from_utf8=line.as_bytes()[colon + 1 :])
            ).strip()
        )
        if k == "sec-websocket-key":
            self.keys.append(v^)
        elif k == "sec-websocket-version":
            self.versions.append(v^)
        elif k == "origin":
            self.origin = v^
        elif k == "upgrade":
            self.upgrades.append(v^)
        elif k == "connection":
            self.connections.append(v^)

    def finish(self) raises -> _WsUpgradeRequest:
        """Validate the request and return the retained fields."""
        var method = String("")
        var version = String("")
        var parts = List[String]()
        for p in self.request_line.split(" "):
            parts.append(String(p))
        if len(parts) == 3:
            method = parts[0].copy()
            version = parts[2].copy()
        var problem = _ws_handshake_problem(
            method,
            version,
            self.upgrades,
            self.connections,
            self.keys,
            self.versions,
        )
        if problem.byte_length() != 0:
            raise NetworkError(problem)
        return _WsUpgradeRequest(self.keys[0].copy(), self.origin.copy())


def _send_handshake_rejection(mut stream: TcpStream, reason: String):
    """Best-effort HTTP answer to a refused handshake before the close."""
    var resp: String
    if _WS_VERSION_REJECTED in reason:
        resp = String(
            "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version:"
            " 13\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    elif _WS_HEAD_TOO_LARGE in reason:
        resp = String(
            "HTTP/1.1 431 Request Header Fields Too Large\r\n"
            "Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
    else:
        resp = String(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection:"
            " close\r\n\r\n"
        )
    try:
        stream.write_all(Span[UInt8, _](resp.as_bytes()))
    except:
        pass


def _parse_ws_upgrade_bytes(data: Span[UInt8, _]) raises -> _WsUpgradeRequest:
    """Parse an HTTP WebSocket Upgrade request from a byte buffer."""
    var pos = 0

    def read_line(data: Span[UInt8, _], mut pos: Int) raises -> String:
        var line = String(capacity_bytes=256)
        while pos < len(data):
            if pos >= _WS_MAX_HEAD_BYTES:
                raise NetworkError(_WS_HEAD_TOO_LARGE)
            var c = data[pos]
            pos += 1
            if c == 13:
                continue
            if c == 10:
                return line^
            line += chr(Int(c))
        return line^

    var fields = _UpgradeFields(read_line(data, pos))
    while True:
        var line = read_line(data, pos)
        if line.byte_length() == 0:
            break
        fields.observe(line)
    return fields.finish()


def _read_upgrade_request(mut stream: TcpStream) raises -> _WsUpgradeRequest:
    """Read an HTTP upgrade request and return the retained fields."""
    var remaining = _WS_MAX_HEAD_BYTES
    var fields = _UpgradeFields(_read_line_srv(stream, remaining))
    while True:
        var line = _read_line_srv(stream, remaining)
        if line.byte_length() == 0:
            break
        fields.observe(line)
    return fields.finish()


def _upgrade_response(accept: String) -> String:
    """The 101 Switching Protocols response for ``accept``."""
    return (
        "HTTP/1.1 101 Switching Protocols\r\n"
        + "Upgrade: websocket\r\n"
        + "Connection: Upgrade\r\n"
        + "Sec-WebSocket-Accept: "
        + accept
        + "\r\n"
        + "\r\n"
    )


def _send_upgrade_response(mut stream: TcpStream, accept: String) raises:
    """Send the 101 Switching Protocols response."""
    var resp = _upgrade_response(accept)
    stream.write_all(Span[UInt8, _](resp.as_bytes()))


# ── WsConnection ──────────────────────────────────────────────────────────────


struct WsConnection(Movable):
    """An accepted WebSocket connection (server side)."""

    var _stream: TcpStream
    var _peer: SocketAddr
    var _close_sent: Bool
    """Whether this side has written its CLOSE frame."""
    var origin: String
    """The ``Origin`` header sent with the upgrade handshake, or empty when the client sent none."""

    var max_frame_size: Int
    """Largest frame payload :meth:`recv` accepts."""

    var _prebuf: List[UInt8]
    """Bytes already read off the socket before this ``WsConnection`` took ownership of the fd, plus whatever a decode leaves behind."""

    def __init__(
        out self,
        var stream: TcpStream,
        peer: SocketAddr,
        var origin: String = String(""),
    ):
        self._stream = stream^
        self._peer = peer
        self._close_sent = False
        self.origin = origin^
        self.max_frame_size = DEFAULT_MAX_FRAME_BYTES
        self._prebuf = List[UInt8]()

    def __init__(
        out self,
        var stream: TcpStream,
        peer: SocketAddr,
        var prebuf: List[UInt8],
        var origin: String = String(""),
    ):
        """Construct a ``WsConnection`` seeded with already-buffered post-handshake bytes.
        """
        self._stream = stream^
        self._peer = peer
        self._close_sent = False
        self.origin = origin^
        self.max_frame_size = DEFAULT_MAX_FRAME_BYTES
        self._prebuf = prebuf^

    def __deinit__(deinit self):
        self._stream.close()

    def send_text(self, msg: String) raises:
        """Send a UTF-8 text message to the client."""
        self._require_open()
        var frame = WsFrame.text(msg)
        var wire = frame.encode(mask=False)
        self._stream.write_all(Span[UInt8, _](wire))

    def send_binary(self, data: List[UInt8]) raises:
        """Send a binary message to the client."""
        self._require_open()
        var frame = WsFrame.binary(data)
        var wire = frame.encode(mask=False)
        self._stream.write_all(Span[UInt8, _](wire))

    def send_frame(mut self, frame: WsFrame) raises:
        """Send an already-constructed frame (server, no masking)."""
        if frame.opcode == WsOpcode.CLOSE:
            if self._close_sent:
                return
            self._close_sent = True
        else:
            self._require_open()
        var wire = frame.encode(mask=False)
        self._stream.write_all(Span[UInt8, _](wire))

    def _require_open(self) raises:
        """Raise if this side has already sent its CLOSE frame."""
        if self._close_sent:
            raise NetworkError(
                "WebSocket: CLOSE already sent; no more frames may be sent"
                " (RFC 6455 sec 5.5.1)"
            )

    def recv(mut self) raises -> WsFrame:
        """Receive the next data frame from the client."""
        while True:
            var frame = self._recv_one()
            if frame.opcode == WsOpcode.PING:
                # RFC 6455 §5.5.3: respond with unmasked PONG
                var pong = WsFrame.pong(frame.payload)
                var wire = pong.encode(mask=False)
                self._stream.write_all(Span[UInt8, _](wire))
                continue
            if (
                frame.opcode == WsOpcode.TEXT
                and frame.fin
                and not _is_valid_utf8(frame.payload)
            ):
                # RFC 6455 sec 8.1 / 7.4.1: a TEXT message that is not
                # UTF-8 fails the connection with 1007. Only an
                # unfragmented message is checked: this type does not
                # reassemble fragments (a lone fragment may end inside
                # a multi-byte sequence).
                self._fail_connection(WsCloseCode.INVALID_PAYLOAD)
                raise WsProtocolError(
                    "TEXT frame payload is not valid UTF-8 (RFC 6455 sec"
                    " 8.1); closed with 1007"
                )
            if frame.opcode == WsOpcode.CLOSE and not self._close_sent:
                # RFC 6455 sec 5.5.1: answer a CLOSE with a CLOSE.
                self._close_sent = True
                var reply = WsFrame(
                    opcode=WsOpcode.CLOSE,
                    payload=_close_reply_payload(frame.payload),
                )
                var wire = reply.encode(mask=False)
                try:
                    self._stream.write_all(Span[UInt8, _](wire))
                except:
                    pass  # best-effort: the peer may be gone already
            return frame^

    def recv_message(mut self) raises -> WsMessage:
        """Receive the next complete message, reassembled."""
        var first = self._recv_data_frame()
        if first.opcode == WsOpcode.CONTINUATION:
            self._fail_connection(WsCloseCode.PROTOCOL_ERROR)
            raise WsProtocolError(
                "CONTINUATION frame with no message to continue (RFC 6455"
                " sec 5.4)"
            )
        var is_text = first.opcode == WsOpcode.TEXT
        var fin = first.fin
        var payload = List[UInt8]()
        swap(payload, first.payload)
        while not fin:
            var next = self._recv_data_frame()
            if next.opcode != WsOpcode.CONTINUATION:
                self._fail_connection(WsCloseCode.PROTOCOL_ERROR)
                raise WsProtocolError(
                    "new data frame inside a fragmented message (RFC 6455"
                    " sec 5.4)"
                )
            if len(payload) + len(next.payload) > self.max_frame_size:
                self._fail_connection(WsCloseCode.MESSAGE_TOO_BIG)
                raise WsProtocolError(
                    WS_TOO_BIG_MARKER
                    + ": reassembled message exceeds "
                    + String(self.max_frame_size)
                    + " bytes"
                )
            payload.extend(Span[UInt8, _](next.payload))
            fin = next.fin
        if not is_text:
            return WsMessage._take_payload(False, payload^)
        if not _is_valid_utf8(payload):
            self._fail_connection(WsCloseCode.INVALID_PAYLOAD)
            raise WsProtocolError(
                "TEXT message is not valid UTF-8 (RFC 6455 sec 8.1); closed"
                " with 1007"
            )
        # Validated above; the bytes become the message payload.
        return WsMessage._take_payload(True, payload^)

    def _recv_data_frame(mut self) raises -> WsFrame:
        """The next TEXT, BINARY or CONTINUATION frame; PONG is skipped and a CLOSE raises (``recv`` has answered it).
        """
        while True:
            var frame = self.recv()
            if frame.opcode == WsOpcode.PONG:
                continue
            if frame.opcode == WsOpcode.CLOSE:
                raise NetworkError(
                    "WebSocket: the client closed the connection"
                )
            return frame^

    def _fail_connection(mut self, code: UInt16):
        """Best-effort CLOSE ``code`` before the caller raises (once)."""
        if self._close_sent:
            return
        self._close_sent = True
        try:
            var wire = WsFrame.close(code).encode(mask=False)
            self._stream.write_all(Span[UInt8, _](wire))
        except:
            pass  # the peer may be gone already

    def _recv_one(mut self) raises -> WsFrame:
        """Read bytes from stream and decode one complete frame."""
        while True:
            var need = ws_frame_length(Span[UInt8, _](self._prebuf))
            if need >= 0 and (
                len(self._prebuf) >= need or need > self.max_frame_size + 14
            ):
                break
            var have = len(self._prebuf)
            self._prebuf.resize(unsafe_uninit_length=have + 4096)
            var n = self._stream.read(
                self._prebuf.unsafe_ptr().unsafe_offset(have), 4096
            )
            self._prebuf.resize(unsafe_uninit_length=have + max(n, 0))
            if n <= 0:
                raise NetworkError("WebSocket connection closed unexpectedly")
        var result: _DecodeResult
        try:
            result = WsFrame.decode_one(
                Span[UInt8, _](self._prebuf), max_payload=self.max_frame_size
            )
        except e:
            if WS_TOO_BIG_MARKER in String(e):
                # RFC 6455 sec 7.4.1: 1009 tells the client why.
                # Best effort: the raise below is what matters.
                self._fail_connection(WsCloseCode.MESSAGE_TOO_BIG)
            raise e^
        # RFC 6455 §5.1: server MUST close conn if client sends unmasked frame
        if not result.frame.masked:
            # RFC 6455 sec 7.4.1: say why (1002), best effort.
            self._fail_connection(WsCloseCode.PROTOCOL_ERROR)
            raise WsProtocolError("client sent unmasked frame (RFC 6455 §5.1)")
        # Whatever followed the frame stays for the next call: two frames
        # in one segment used to lose the second and hang the next recv().
        var used = result.consumed
        if used >= len(self._prebuf):
            self._prebuf.clear()
        else:
            var rest = List[UInt8](capacity=len(self._prebuf) - used)
            rest.extend(Span[UInt8, _](self._prebuf)[used : len(self._prebuf)])
            self._prebuf = rest^
        return result^.take_frame()

    def close(
        mut self,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: String = "",
    ) raises:
        """Send a CLOSE frame, once."""
        if self._close_sent:
            return
        self._close_sent = True
        var close_frame = WsFrame.close(code, reason)
        var wire = close_frame.encode(mask=False)
        try:
            self._stream.write_all(Span[UInt8, _](wire))
        except:
            pass  # best-effort

    def peer_addr(self) -> SocketAddr:
        """Return the remote socket address."""
        return self._peer


# ── WsServer ──────────────────────────────────────────────────────────────────


trait WsHandler(Copyable, Deinitable):
    """Stateful per-connection WebSocket handler."""

    def on_connection(mut self, mut conn: WsConnection) raises -> None:
        """Run one established WebSocket connection to completion."""
        ...


struct WsServer(Movable):
    """A WebSocket server that upgrades incoming HTTP connections."""

    var _listener: TcpListener

    def __init__(out self, var listener: TcpListener):
        self._listener = listener^

    def __deinit__(deinit self):
        self._listener.close()

    @staticmethod
    def bind(addr: SocketAddr) raises -> WsServer:
        """Bind a WebSocket server on ``addr``."""
        var listener = TcpListener.bind(addr)
        return WsServer(listener^)

    def serve(self, handler: def(mut WsConnection) raises thin -> None) raises:
        """Accept WebSocket connections in a single-threaded loop."""
        while True:
            var stream = self._listener.accept()
            var peer = stream.peer_addr()
            _handle_ws_connection(stream^, peer, handler)

    def serve(
        mut self,
        handler: def(mut WsConnection) raises thin -> None,
        num_workers: Int,
    ) raises:
        """Accept WebSocket connections across ``num_workers`` threads."""
        if num_workers <= 1:
            self.serve(handler)
            return
        if num_workers > 256:
            raise Error("WsServer.serve: num_workers must be <= 256")
        var addr = self._listener.local_addr()
        # Close the original listener so its backlog doesn't
        # silently swallow connections we never serve. The
        # SO_REUSEPORT listeners below take over the port.
        self._listener.close()
        _ws_serve_multicore(addr, handler, num_workers)

    def serve[H: WsHandler](mut self, var handler: H) raises:
        """Accept WebSocket connections, dispatching each to a stateful :trait:`WsHandler` struct.
        """
        while True:
            var stream = self._listener.accept()
            var peer = stream.peer_addr()
            try:
                var upgrade: _WsUpgradeRequest
                try:
                    upgrade = _read_upgrade_request(stream)
                except e:
                    _send_handshake_rejection(stream, String(e))
                    raise e^
                var accept = _compute_accept_srv(upgrade.key)
                _send_upgrade_response(stream, accept)
                var conn = WsConnection(stream^, peer, upgrade.origin.copy())
                handler.on_connection(conn)
            except e:
                print("[ws] connection error: " + String(e))

    def local_addr(self) -> SocketAddr:
        """Return the local address the server is bound to."""
        return self._listener.local_addr()

    def close(mut self):
        """Stop accepting connections. Idempotent."""
        self._listener.close()


def _handle_ws_connection(
    var stream: TcpStream,
    peer: SocketAddr,
    handler: def(mut WsConnection) raises thin -> None,
):
    """Perform the WebSocket handshake and call handler."""
    try:
        var upgrade: _WsUpgradeRequest
        try:
            upgrade = _read_upgrade_request(stream)
        except e:
            _send_handshake_rejection(stream, String(e))
            raise e^
        var accept = _compute_accept_srv(upgrade.key)
        _send_upgrade_response(stream, accept)
        var conn = WsConnection(stream^, peer, upgrade.origin.copy())
        handler(conn)
    except e:
        print("[ws] connection error: " + String(e))


# ── Off-reactor connection offload ─────────────────────────────────────────
# With ``ServerConfig.ws.offload`` set, the HTTP/1.1 reactor hands each
# upgraded WebSocket to a fresh detached pthread instead of running
# ``ws_handler(conn)`` inline and parking the worker for the connection's
# lifetime. By this point the fd is already detached from the reactor and
# back in blocking mode, so the connection's whole lifecycle -- every
# ``recv`` / ``send_text`` / ``close``, and the final socket close in
# ``WsConnection.__del__`` -- happens on that one thread. No fd is ever
# touched from two threads, so nothing has to marshal writes across them.


@fieldwise_init
struct _WsOffloadCtx(Movable):
    """Heap hand-off carrying one upgraded connection and its handler onto the offload thread.
    """

    var conn: WsConnection
    var handler: def(mut WsConnection) raises thin -> None


comptime DEFAULT_MAX_OFFLOADED_WS: Int = 4096
"""Detached WebSocket threads a process runs at once by default."""


def _offload_cell_init() -> (
    OptionalPointer[NoneType, UntrackedOrigin[mut=True]]
):
    var raw = alloc(Layout[Int64](count=1)).unsafe_leak()
    raw.unsafe_write(Int64(0))
    return Pointer[NoneType, UntrackedOrigin[mut=True]](
        unsafe_from_address=Int(raw)
    )


def _offload_cell_keep(p: OptionalPointer[NoneType, UntrackedOrigin[mut=True]]):
    pass


def _offload_slot() -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
    var p = _get_global[
        "flare_ws_offloaded", _offload_cell_init, _offload_cell_keep
    ]()
    return Pointer[Scalar[DType.int64], MutUntrackedOrigin](
        unsafe_from_address=Int(p.value())
    )


def ws_offload_try_acquire(limit: Int) -> Bool:
    """Claim one of ``limit`` detached WebSocket threads, process-wide."""
    var slot = _offload_slot()
    var held = Atomic[Int64].load(slot)
    while held < Int64(limit):
        if Atomic[Int64].compare_exchange(slot, held, held + 1):
            return True
    return False


def ws_offload_release():
    """Give back a thread claimed by ``ws_offload_try_acquire``."""
    _ = Atomic[Int64].fetch_add(_offload_slot(), -1)


def ws_offloaded() -> Int:
    """Detached WebSocket threads currently running."""
    return Int(Atomic[Int64].load(_offload_slot()))


def _ws_offload_entry(arg: _OpaquePtr) -> _OpaquePtr:
    """``pthread`` start routine for one offloaded WebSocket connection."""
    var ctx_addr = Int(arg)
    debug_assert[assert_mode="safe"](
        ctx_addr != 0,
        "_ws_offload_entry: ctx pointer must be non-NULL",
    )
    var raw = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=ctx_addr)
    var ctx_ptr = raw.unsafe_bitcast[_WsOffloadCtx]()
    var ctx = ctx_ptr.unsafe_take_pointee()
    ctx_ptr.unsafe_free()
    try:
        ctx.handler(ctx.conn)
    except e:
        print("[ws] offloaded connection error: " + String(e))
    ws_offload_release()
    return _null_ptr()


def _spawn_ws_offload(
    var conn: WsConnection,
    handler: def(mut WsConnection) raises thin -> None,
) raises:
    """Run ``handler(conn)`` on a fresh detached pthread, fire-and-forget."""
    from std.memory.alloc import unsafe_alloc

    var ctx_ptr = unsafe_alloc[_WsOffloadCtx](1)
    debug_assert[assert_mode="safe"](
        Int(ctx_ptr) != 0,
        "_spawn_ws_offload: unsafe_alloc[_WsOffloadCtx] returned NULL",
    )
    ctx_ptr.unsafe_write(_WsOffloadCtx(conn^, handler))
    var arg = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(ctx_ptr)
    )
    var th: ThreadHandle
    try:
        # One thread per offloaded connection, alive as long as the
        # connection: a dedicated OS thread, since a pool task would
        # hold one of the pool's fixed workers each.
        th = ThreadHandle.spawn_os[_ws_offload_entry](arg)
    except e:
        ctx_ptr.unsafe_deinit_pointee()
        ctx_ptr.unsafe_free()
        ws_offload_release()
        raise e
    # No free on this path even if it raises: the thread is already
    # running and owns the context, so a free here would be a double
    # free once `_ws_offload_entry` takes the pointee.
    th.detach()


# ── Multi-worker WsServer ──────────────────────────────────────────────────


@fieldwise_init
struct _WsWorkerCtx(Movable):
    """Heap-allocated per-worker context for :func:`_ws_serve_multicore`."""

    var listener: TcpListener
    var handler: def(mut WsConnection) raises thin -> None


def _ws_worker_entry(arg: _OpaquePtr) -> _OpaquePtr:
    """``pthread`` start routine for one WebSocket worker."""
    var ctx_addr = Int(arg)
    debug_assert[assert_mode="safe"](
        ctx_addr != 0,
        "_ws_worker_entry: ctx pointer must be non-NULL",
    )
    var raw = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=ctx_addr)
    var ctx_ptr = raw.unsafe_bitcast[_WsWorkerCtx]()
    try:
        while True:
            var stream = ctx_ptr[].listener.accept()
            var peer = stream.peer_addr()
            _handle_ws_connection(stream^, peer, ctx_ptr[].handler)
    except:
        pass
    # Pointer is non-nullable; build C NULL from a runtime 0.
    var null_addr = 0
    return Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=null_addr)


def _ws_serve_multicore(
    addr: SocketAddr,
    handler: def(mut WsConnection) raises thin -> None,
    num_workers: Int,
) raises:
    """Spawn ``num_workers`` WebSocket worker threads sharing a port."""
    debug_assert[assert_mode="safe"](
        num_workers >= 2 and num_workers <= 256,
        "_ws_serve_multicore: num_workers must be in [2,256]; got ",
        num_workers,
    )
    if num_workers <= 1:
        raise Error("_ws_serve_multicore: num_workers must be >= 2")

    from std.memory.alloc import unsafe_alloc

    # Heap-allocate one _WsWorkerCtx per worker via the native
    # Mojo allocator. We keep the ctx addresses in a List[Int]
    # since List[ThreadHandle] is not legal (ThreadHandle is
    # Movable-only by design -- POSIX forbids double-join, so
    # the type is non-Copyable; see flare/runtime/_thread.mojo).
    # ThreadHandles themselves live in an Pointer-backed
    # array we walk by index.
    var ctx_addrs = List[Int]()
    var threads_ptr = unsafe_alloc[ThreadHandle](num_workers)
    debug_assert[assert_mode="safe"](
        Int(threads_ptr) != 0,
        "_ws_serve_multicore: unsafe_alloc[ThreadHandle] returned NULL",
    )

    for i in range(num_workers):
        var listener = bind_reuseport(addr)
        var ctx = _WsWorkerCtx(listener^, handler)
        var ctx_ptr = unsafe_alloc[_WsWorkerCtx](1)
        debug_assert[assert_mode="safe"](
            Int(ctx_ptr) != 0,
            (
                "_ws_serve_multicore: unsafe_alloc[_WsWorkerCtx] returned NULL"
                " on worker "
            ),
            i,
        )
        ctx_ptr.unsafe_write(ctx^)
        var arg = ctx_ptr.unsafe_bitcast[UInt8]()
        var addr_int = Int(arg)
        ctx_addrs.append(addr_int)
        var th = ThreadHandle.spawn_os[_ws_worker_entry](
            Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr_int)
        )
        (threads_ptr.unsafe_offset(i)).unsafe_write(th^)
    # Workers run forever; this join blocks until each worker
    # exits (normally never, since the per-worker listener
    # stays open). Closing the listener from another thread
    # would unblock the worker's accept call -- the intended
    # graceful-shutdown handle once WsServer grows a drain API.
    for i in range(num_workers):
        (threads_ptr.unsafe_offset(i))[].join()
    # Free per-worker contexts now the threads are joined.
    for i in range(len(ctx_addrs)):
        debug_assert[assert_mode="safe"](
            ctx_addrs[i] != 0,
            "_ws_serve_multicore: ctx_addrs[i] is null on free; i=",
            i,
        )
        var raw = Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=ctx_addrs[i]
        )
        raw.unsafe_bitcast[_WsWorkerCtx]().unsafe_deinit_pointee()
        raw.unsafe_free()
    threads_ptr.unsafe_free()
