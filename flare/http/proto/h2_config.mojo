"""HTTP/2 SETTINGS and per-connection limits."""

# ── Http2Config ─────────────────────────────────────────────────────────────


comptime _H2_DEFAULT_MAX_CONCURRENT_STREAMS: Int = 100
"""RFC 9113 §5.1.2 has no protocol default; flare ships 100 to bound per-connection memory under adversarial peers without breaking"""

comptime _H2_DEFAULT_INITIAL_WINDOW_SIZE: Int = 65535
"""RFC 9113 §6.5.2 mandates 65535 as the default for new streams until SETTINGS negotiates a different value."""

comptime _H2_DEFAULT_MAX_FRAME_SIZE: Int = 16384
"""RFC 9113 §6.5.2 mandates 16384 (2^14) as both the protocol default and the minimum any peer must accept."""

comptime _H2_DEFAULT_MAX_HEADER_LIST_SIZE: Int = 16384
"""RFC 9113 §6.5.2 default is unbounded; flare caps it because every production proxy / origin we'd reasonably ship behind caps the header"""

comptime _H2_DEFAULT_HEADER_TABLE_SIZE: Int = 4096
"""RFC 7541 §4.2 default for the HPACK dynamic table size."""


@fieldwise_init
struct Http2Config(Copyable, Defaultable):
    """Tunable HTTP/2 SETTINGS and limits for an :class:`Http2Connection`."""

    var max_concurrent_streams: Int
    var max_body_size: Int
    """Maximum buffered request bytes per stream (default 10 MiB)."""
    var initial_window_size: Int
    var max_frame_size: Int
    var max_header_list_size: Int
    var header_table_size: Int
    var allow_huffman_decode: Bool
    var allow_huffman_encode: Bool
    var enable_connect_protocol: Bool
    # ``enable_connect_protocol``: when True, the server advertises
    # SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 8441) in its initial
    # SETTINGS frame, allowing peers to issue Extended CONNECT
    # requests (the WebSocket-over-HTTP/2 bootstrap). Default
    # False -- the unified flare.http.HttpServer flips this on
    # automatically when the WebSocket-over-HTTP/2 bridge is
    # wired in (Phase 6).

    def __init__(out self):
        """Default to the production-shape SETTINGS pinned in the design doc: 100 concurrent streams, 64 KiB-1 initial
        """
        self.max_concurrent_streams = _H2_DEFAULT_MAX_CONCURRENT_STREAMS
        self.max_body_size = 10 * 1024 * 1024
        self.initial_window_size = _H2_DEFAULT_INITIAL_WINDOW_SIZE
        self.max_frame_size = _H2_DEFAULT_MAX_FRAME_SIZE
        self.max_header_list_size = _H2_DEFAULT_MAX_HEADER_LIST_SIZE
        self.header_table_size = _H2_DEFAULT_HEADER_TABLE_SIZE
        self.allow_huffman_decode = True
        self.allow_huffman_encode = False
        self.enable_connect_protocol = False

    def __init__(
        out self,
        max_concurrent_streams: Int,
        initial_window_size: Int,
        max_frame_size: Int,
        max_header_list_size: Int,
        header_table_size: Int,
        allow_huffman_decode: Bool,
        allow_huffman_encode: Bool,
        enable_connect_protocol: Bool,
        max_body_size: Int = 10 * 1024 * 1024,
    ):
        """Configure all SETTINGS, preserving the existing constructor shape."""
        self.max_concurrent_streams = max_concurrent_streams
        self.max_body_size = max_body_size
        self.initial_window_size = initial_window_size
        self.max_frame_size = max_frame_size
        self.max_header_list_size = max_header_list_size
        self.header_table_size = header_table_size
        self.allow_huffman_decode = allow_huffman_decode
        self.allow_huffman_encode = allow_huffman_encode
        self.enable_connect_protocol = enable_connect_protocol

    def validate(self) raises -> None:
        """Raise if any field violates the RFC 9113 / RFC 7541 bounds."""
        if self.max_concurrent_streams < 0:
            raise Error("Http2Config: max_concurrent_streams must be >= 0")
        if self.max_body_size < 0:
            raise Error("Http2Config: max_body_size must be >= 0")
        if self.initial_window_size < 0:
            raise Error("Http2Config: initial_window_size must be >= 0")
        if self.initial_window_size > 0x7FFFFFFF:
            raise Error(
                "Http2Config: initial_window_size must be <= 2^31-1"
                " (RFC 9113 §6.9.2)"
            )
        if self.max_frame_size < _H2_DEFAULT_MAX_FRAME_SIZE:
            raise Error(
                "Http2Config: max_frame_size must be >= 16384 (RFC 9113 §6.5.2)"
            )
        if self.max_frame_size > 16777215:
            raise Error(
                "Http2Config: max_frame_size must be <= 2^24-1"
                " (RFC 9113 §6.5.2)"
            )
        if self.max_header_list_size < 0:
            raise Error("Http2Config: max_header_list_size must be >= 0")
        if self.header_table_size < 0:
            raise Error("Http2Config: header_table_size must be >= 0")
