"""``flare`` -- a Mojo full networking stack in one library."""

# Curated root surface.
#
# Root re-exports are restricted to the most-used types the typical
# flare application reaches for. Lower-level codecs (HTTP/2 frames,
# QUIC varints, HPACK Huffman, gRPC LPM internals, runtime advanced
# primitives, internal SIMD / intern helpers) live behind their
# respective submodules. ``flare.prelude`` exports this same list --
# it is a single-import alias for it, not a wider surface.

# Errors
from .errors import HttpStatusError, IoError, ValidationError

# HTTP core types + builders
# `WsUpgrade` and `Http2Config` are the types of `ServerConfig.ws` and
# `ServerConfig.h2`, so the closure rule above puts them here: you
# cannot configure an exported struct's field without naming its type.
from .http._server.config import WsUpgrade
from .http.proto.h2_config import Http2Config
from .http.server import (
    HttpServer,
    ServerConfig,
    ShutdownReport,
    ok,
    ok_json,
    bad_request,
    unauthorized,
    forbidden,
    not_found,
    internal_error,
    redirect,
)
from .http.client import HttpClient
from .http._client.shortcuts import get, post, put, patch, delete, head
from .http.request import Request, Method
from .http.response import Response, Status, stream_response
from .http.body import Body, ChunkSource
from .http.request_view import RequestView
from .http.url import Url, UrlParseError
from .http.headers import HeaderMap, HeaderInjectionError
from .http.cancel import Cancel
from .http.handler import (
    Handler,
    CancelHandler,
    ViewHandler,
    WithCancel,
    WithViewCancel,
    HandlerInfallible,
    WithRaises,
)
from .http.router import Router
from .http.routes import ComptimeRoute, ComptimeRouter
from .http.auth import Auth, BasicAuth, BearerAuth
from .http.error import HttpError, TooManyRedirects
from .http.static_response import precompute_response, StaticResponse
from .http.cookie import Cookie, CookieJar, parse_set_cookie_header

# Streaming-proxy surface (typed streaming server + reactor-integrated
# external sources + multiplexed framed transport). The composable shape a
# streaming front reaches for.
from .io import ByteReader, ByteWriter
from .http.streaming_server import StreamHandler, StreamConn
from .http.async_body import AsyncChunkSource, ChunkPoll, UpstreamChunkSource

# Extractors (concrete; custom types belong as their own Extractor struct)
from .http.extract import (
    Extractor,
    PathInt,
    PathStr,
    PathFloat,
    PathBool,
    OptionalPathInt,
    OptionalPathStr,
    OptionalPathFloat,
    OptionalPathBool,
    QueryInt,
    QueryStr,
    QueryFloat,
    QueryBool,
    OptionalQueryInt,
    OptionalQueryStr,
    OptionalQueryFloat,
    OptionalQueryBool,
    HeaderInt,
    HeaderStr,
    HeaderFloat,
    HeaderBool,
    OptionalHeaderInt,
    OptionalHeaderStr,
    OptionalHeaderFloat,
    OptionalHeaderBool,
    BodyBytes,
    BodyText,
    Json,
    FromJson,
    JsonAs,
    Cookies,
    Form,
    Multipart,
    Peer,
    Extracted,
)

# Middleware stack
from .http.middleware import (
    CatchPanic,
    Compress,
    Logger,
    RequestId,
)
from .http.cors import Cors, CorsConfig
from .http.cache import Cache, InMemoryCacheStore
from .http.fs import FileServer
from .http.reliability import Retry, RetryPolicy, PostHocDeadline

# Sessions
from .http.session import (
    Session,
    CookieSessionStore,
    InMemorySessionStore,
)

# TLS
from .tls.config import TlsConfig
from .tls.acceptor import TlsAcceptor, TlsServerConfig, TlsSniCert

# Networking
from .net.address import IpAddr, SocketAddr
from .tcp.stream import TcpStream
from .tcp.listener import TcpListener
from .uds.listener import UnixListener
from .uds.stream import UnixStream

# WebSocket (high-level only; frame codec lives in flare.ws)
from .ws.client import WsClient, WsMessage
from .ws.server import WsServer, WsConnection

# Testing
from .testing import TestClient

# Runtime conveniences
from .runtime._thread import num_cpus
from .runtime.scheduler import default_worker_count
