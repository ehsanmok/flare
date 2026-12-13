"""WebSocket client and server (RFC 6455)."""

from .frame import (
    DEFAULT_MAX_FRAME_BYTES,
    WsFrame,
    WsOpcode,
    WsCloseCode,
    WsProtocolError,
)
from .client import WsClient, WsHandshakeError, WsMessage
from .server import WsHandler, WsServer, WsConnection
from .client_h2 import WsOverH2Stream, bootstrap_ws_over_h2
from .client_h3 import WsOverH3Stream
from .server_h2 import WsOverH2ServerStream, WsH2Handler
from .server_h3 import WsOverH3ServerStream, WsH3Handler
from .auto_client import (
    WsAutoClient,
    WsAutoClientConfig,
    WsWireChoice,
    decide_wire,
)
from .extensions import (
    ExtensionOffer,
    ExtensionParameter,
    parse_extensions,
    build_permessage_deflate_offer,
    negotiate_permessage_deflate,
)
from .permessage_deflate import (
    PermessageDeflateConfig,
    PermessageDeflateContext,
    compress_message,
    decompress_message,
)
