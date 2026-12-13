"""``flare.http2._client_types`` -- HTTP/2 client value types."""

from std.collections import List

from .frame import H2_DEFAULT_FRAME_SIZE
from .hpack import HpackHeader
from ..http.wire import Response


# ── Http2Response ─────────────────────────────────────────────────────────


struct Http2Response(Movable):
    """A reassembled HTTP/2 response: status + headers + body bytes."""

    var status: Int
    var headers: List[HpackHeader]
    var body: List[UInt8]

    def __init__(
        out self,
        status: Int,
        var headers: List[HpackHeader],
        var body: List[UInt8],
    ):
        self.status = status
        self.headers = headers^
        self.body = body^


# ── Http2ClientConfig ─────────────────────────────────────────────────────


comptime _DEFAULT_CLIENT_INITIAL_WINDOW_SIZE: Int = 4 << 20
"""The stream and connection receive window a client connection starts with; both grow with the measured bandwidth-delay product up to"""

comptime BDP_WINDOW_MAX: Int = 16 << 20
"""Largest stream and connection receive window the BDP estimator grows to."""

comptime _DEFAULT_CLIENT_MAX_FRAME_SIZE: Int = 16384
"""RFC 9113 §6.5.2 default + minimum."""

comptime _DEFAULT_CLIENT_HEADER_TABLE_SIZE: Int = 4096
"""RFC 7541 §4.2 default for the HPACK dynamic table size."""

comptime _DEFAULT_CLIENT_MAX_HEADER_LIST_SIZE: Int = 8192
"""Same 8 KiB cap the server uses (see ``flare.http2.server._H2_DEFAULT_MAX_HEADER_LIST_SIZE``)."""


@fieldwise_init
struct Http2ClientConfig(Copyable, Defaultable):
    """Client-advertised SETTINGS for an :class:`Http2ClientConnection`."""

    var initial_window_size: Int
    var max_frame_size: Int
    var header_table_size: Int
    var max_header_list_size: Int
    var allow_huffman_decode: Bool
    var allow_huffman_encode: Bool
    var enable_connect_protocol: Bool
    """RFC 8441 ``SETTINGS_ENABLE_CONNECT_PROTOCOL`` (id=0x8)."""

    def __init__(out self):
        self.initial_window_size = _DEFAULT_CLIENT_INITIAL_WINDOW_SIZE
        self.max_frame_size = _DEFAULT_CLIENT_MAX_FRAME_SIZE
        self.header_table_size = _DEFAULT_CLIENT_HEADER_TABLE_SIZE
        self.max_header_list_size = _DEFAULT_CLIENT_MAX_HEADER_LIST_SIZE
        self.allow_huffman_decode = True
        self.allow_huffman_encode = False
        self.enable_connect_protocol = False

    def validate(self) raises -> None:
        """Raise if any field violates the RFC 9113 / RFC 7541 bounds."""
        if self.initial_window_size < 0:
            raise Error("Http2ClientConfig: initial_window_size must be >= 0")
        if self.initial_window_size > 0x7FFFFFFF:
            raise Error(
                "Http2ClientConfig: initial_window_size must be <= 2^31-1"
                " (RFC 9113 §6.9.2)"
            )
        if self.max_frame_size < H2_DEFAULT_FRAME_SIZE:
            raise Error(
                "Http2ClientConfig: max_frame_size must be >= 16384"
                " (RFC 9113 §6.5.2)"
            )
        if self.max_frame_size > 16777215:
            raise Error(
                "Http2ClientConfig: max_frame_size must be <= 2^24-1"
                " (RFC 9113 §6.5.2)"
            )
        if self.header_table_size < 0:
            raise Error("Http2ClientConfig: header_table_size must be >= 0")
        if self.max_header_list_size < 0:
            raise Error("Http2ClientConfig: max_header_list_size must be >= 0")


# ── h2c upgrade SETTINGS payload helper ──────────────────────────────────


def build_h2c_settings_payload(config: Http2ClientConfig) -> List[UInt8]:
    """Serialise ``config``'s non-default SETTINGS pairs as a raw SETTINGS frame *body* (no 9-byte frame header) suitable for the
    """
    var p = List[UInt8]()
    if config.header_table_size != 4096:
        _append_setting_pair(p, 0x1, config.header_table_size)
    _append_setting_pair(p, 0x2, 0)
    if config.initial_window_size != 65535:
        _append_setting_pair(p, 0x4, config.initial_window_size)
    if config.max_frame_size != H2_DEFAULT_FRAME_SIZE:
        _append_setting_pair(p, 0x5, config.max_frame_size)
    if config.max_header_list_size > 0:
        _append_setting_pair(p, 0x6, config.max_header_list_size)
    if config.enable_connect_protocol:
        _append_setting_pair(p, 0x8, 1)
    return p^


def _append_setting_pair(mut buf: List[UInt8], id: Int, value: Int):
    """Append one 6-byte SETTINGS pair (RFC 9113 §6.5.1): big-endian 2-byte id then big-endian 4-byte value.
    """
    buf.append(UInt8((id >> 8) & 0xFF))
    buf.append(UInt8(id & 0xFF))
    buf.append(UInt8((value >> 24) & 0xFF))
    buf.append(UInt8((value >> 16) & 0xFF))
    buf.append(UInt8((value >> 8) & 0xFF))
    buf.append(UInt8(value & 0xFF))


# ── Http2Response -> flare.http.Response lowering ────────────────────────


def _h2_response_to_http(var h2: Http2Response) raises -> Response:
    """Lower an :class:`Http2Response` (the low-level ``status + HpackHeader[] + body`` triple) into a
    """
    # Mojo's borrow checker rejects "move ``h2.body`` out + read
    # ``h2.status`` and ``h2.headers``" in the same scope (once a
    # field is moved, the rest of the value is partially-uninit
    # and Mojo refuses to destroy it). The work-around: copy the
    # body bytes once -- one-time per response, in the noise.
    var body_copy = h2.body.copy()
    var resp = Response(status=h2.status, body=body_copy^)
    # Appended: a response carries one set-cookie field per cookie, and
    # ``set`` kept only the last.
    for i in range(len(h2.headers)):
        try:
            resp.headers.append(h2.headers[i].name, h2.headers[i].value)
        except:
            pass
    return resp^
