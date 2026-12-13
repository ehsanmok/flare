"""``flare.http2`` -- low-level HTTP/2 driver primitives (RFC 9113 + RFC 7541)."""

from .frame import (
    Frame,
    FrameHeader,
    FrameType,
    FrameFlags,
    parse_frame,
    encode_frame,
    H2_PREFACE,
    H2_DEFAULT_FRAME_SIZE,
    H2_MAX_FRAME_SIZE,
)
from .hpack import (
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
    decode_integer,
    encode_integer,
)
from .state import (
    StreamState,
    StreamId,
    Stream,
    Connection,
    Http2Error,
    Http2ErrorCode,
)
from .server import (
    Http2Connection,
    Http2Config,
    detect_h2c_upgrade,
    is_h2_alpn,
)
from .client import (
    Http2ClientConfig,
    Http2ClientConnection,
    Http2Response,
)
