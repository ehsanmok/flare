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
from flare.http2.frame import (
    Frame as H2Frame,
    FrameFlags as H2FrameFlags,
    FrameHeader as H2FrameHeader,
    FrameType as H2FrameType,
    encode_frame as encode_h2_frame,
    parse_frame as parse_h2_frame,
)

# HPACK encoder + decoder (RFC 7541). Both keep dynamic-table
from flare.http2.hpack import (
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
    StringPair as HpackStringPair,
    decode_integer as hpack_decode_integer,
    encode_integer as hpack_encode_integer,
)

# HTTP/2 connection + stream state machines (RFC 9113 §5).
from flare.http2.state import (
    Connection as Http2Connection,
    Stream as H2Stream,
    StreamState as H2StreamState,
)

from flare.http.proto.h1_leniency import (
    H1LeniencyConfig,
    _ExperimentalH1LeniencyConfig,
)

from flare.http.proto.ascii import (
    ascii_lower,
    ascii_unchecked_string,
    ascii_eq_ignore_case,
)

# RFC 7540 §3.2 ``Upgrade: h2c`` detector. Pure predicate over a
from flare.http.proto.h2c_upgrade import detect_h2c_upgrade
from flare.http.proto.h2_config import Http2Config
