"""``flare.http.proto`` -- pure-function HTTP wire codecs and parsers."""

# Cookies (RFC 6265) -- pure parsers / constructors / serialisers.
from flare.http.cookie import (
    Cookie,
    CookieJar,
    SameSite,
    parse_cookie_header,
    parse_set_cookie_header,
)

# Forms / URL percent-decoding (RFC 3986 §2.1 + RFC 7578) --
# pure parsers / encoders over ``String`` / ``List[UInt8]``.
from flare.http.form import (
    FormData,
    parse_form_urlencoded,
    urldecode,
    urlencode,
)

# Multipart bodies (RFC 7578) -- pure parser + value types.
from flare.http.multipart import (
    MultipartForm,
    MultipartPart,
    parse_multipart_form_data,
)

# URL parsing (RFC 3986) -- pure value types + parser.
from flare.http.url import Url, UrlParseError

# Header maps + zero-copy views (RFC 9110 §5).
from flare.http.headers import HeaderInjectionError, HeaderMap
from flare.http.header_view import HeaderMapView, parse_header_view

# Standard header perfect-hash lookup (RFC 7230 + RFC 9110 list).
from flare.http.header_phf import (
    StandardHeader,
    is_standard_header,
    lookup_standard_header_bytes,
    lookup_standard_header_string,
    standard_header_count,
    standard_header_name,
)

# Method + common-value interning -- ``StaticString`` returns.
from flare.http.intern import (
    MethodIntern,
    ValueIntern,
    intern_common_value,
    intern_common_value_string,
    intern_method_bytes,
    intern_method_string,
)

# SIMD-accelerated byte scanners + percent-decode.
from flare.http.simd_parsers import (
    HttpParseError,
    simd_cookie_scan,
    simd_memmem,
    simd_percent_decode,
)

# HPACK / QPACK Huffman codec (RFC 7541 §5.2 + Appendix B). Single
# canonical surface re-exported from ``flare.http.proto.huffman``;
# scalar reference + 256-entry 8-bit fast-table dispatcher today,
# real PSHUFB/TBL kernel slot reserved on the same symbols once
# Mojo exposes the byte-shuffle intrinsics. Pure functions over
# byte spans (no I/O imports anywhere on the path).
from flare.http.proto.huffman import (
    HuffmanError,
    SIMD_HUFFMAN_THRESHOLD_BYTES,
    huffman_decode,
    huffman_decode_dispatch,
    huffman_decode_simd,
    huffman_decoded_length,
    huffman_encode,
    huffman_encoded_length,
)

# HTTP/2 frame codec (RFC 9113 §4). Pure encode / decode over
# byte spans -- the reactor copies bytes in and out, the codec
# never touches a fd.
from flare.http2.frame import (
    Frame as H2Frame,
    FrameFlags as H2FrameFlags,
    FrameHeader as H2FrameHeader,
    FrameType as H2FrameType,
    encode_frame as encode_h2_frame,
    parse_frame as parse_h2_frame,
)

# HPACK encoder + decoder (RFC 7541). Both keep dynamic-table
# state internally but expose pure ``encode`` / ``decode`` methods
# over byte spans.
from flare.http2.hpack import (
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
    StringPair as HpackStringPair,
    decode_integer as hpack_decode_integer,
    encode_integer as hpack_encode_integer,
)

# HTTP/2 connection + stream state machines (RFC 9113 §5).
# ``Http2Connection`` exposes ``handle_frame`` as the single
# per-frame entry point; no timers, no fd, no reactor.
from flare.http2.state import (
    Connection as Http2Connection,
    Stream as H2Stream,
    StreamState as H2StreamState,
)

# HTTP/1.1 parser leniency configuration carrier. Strict by
# default; every relaxation is opt-in and named after the RFC
# 9112 section it relaxes. Wired into the H1 request parser
# via :attr:`flare.http.server.ServerConfig.h1_leniency`. The
# ``_ExperimentalH1LeniencyConfig`` alias is preserved as a thin
# rebind for existing configuration code.
from flare.http.proto.h1_leniency import (
    H1LeniencyConfig,
    _ExperimentalH1LeniencyConfig,
)

# Zero-validation ASCII -> String helper. Promoted from the
# reactor-coupled ``flare.http.server`` to the sans-I/O parser
# layer because every consumer (H1 message parser, H2 wire codec,
# HPACK, gRPC metadata) is parser-shaped.
from flare.http.proto.ascii import (
    ascii_lower,
    ascii_unchecked_string,
    ascii_eq_ignore_case,
)

# RFC 7540 §3.2 ``Upgrade: h2c`` detector. Pure predicate over a
# parsed ``HeaderMap`` -- no reactor / socket / TLS coupling.
# Both ``flare.http2.server.detect_h2c_upgrade`` and the unified
# reactor's per-conn helper delegate to this canonical surface.
from flare.http.proto.h2c_upgrade import detect_h2c_upgrade
from flare.http.proto.h2_config import Http2Config
