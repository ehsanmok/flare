"""``flare.prelude`` -- the everyday surface, in one import."""

from ..errors import HttpStatusError, IoError, ValidationError
from ..http.proto.h2_config import Http2Config
from ..http.server import (
    HttpServer,
    ServerConfig,
    WsUpgrade,
    ShutdownReport,
    TlsReloader,
    ok,
    ok_html,
    ok_json,
    bad_request,
    unauthorized,
    forbidden,
    not_found,
    internal_error,
    redirect,
)
from ..http.client import HttpClient
from ..http._client.shortcuts import get, post, put, patch, delete, head
from ..http.request import Request, Method
from ..http.response import Response, Status, stream_response
from ..http.body import Body, ChunkSource
from ..http.request_view import RequestView
from ..http.url import Url, UrlParseError
from ..http.headers import HeaderMap, HeaderInjectionError
from ..http.cancel import Cancel
from ..http.deferred import (
    Delay,
    Park,
    ParkStats,
    Pending,
    Poll,
    Waker,
    defer,
    defer_after,
)
from ..http.handler import (
    Handler,
    CancelHandler,
    ViewHandler,
    WithCancel,
    WithViewCancel,
    HandlerInfallible,
    WithRaises,
)
from ..http.router import Router
from ..http.routes import ComptimeRoute, ComptimeRouter
from ..http.auth import Auth, BasicAuth, BearerAuth
from ..http.error import HttpError, TooManyRedirects
from ..http.static_response import precompute_response, StaticResponse
from ..http.cookie import Cookie, CookieJar, parse_set_cookie_header
from ..io import ByteReader, ByteWriter
from ..http.streaming_server import StreamHandler, StreamConn
from ..http.async_body import AsyncChunkSource, ChunkPoll, UpstreamChunkSource
from ..http.extract import (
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
    SharedState,
)
from ..http.middleware import (
    AltSvc,
    CatchPanic,
    Compress,
    Logger,
    RequestId,
)
from ..http.cors import Cors, CorsConfig
from ..http.cache import Cache, InMemoryCacheStore
from ..http.fs import FileServer
from ..http.reliability import Retry, RetryPolicy, PostHocDeadline
from ..http.session import (
    Session,
    CookieSessionStore,
    InMemorySessionStore,
)
from ..tls.config import TlsConfig
from ..tls.acceptor import TlsAcceptor, TlsServerConfig
from ..net.address import IpAddr, SocketAddr
from ..tcp.stream import TcpStream
from ..tcp.listener import TcpListener
from ..uds.listener import UnixListener
from ..uds.stream import UnixStream
from ..ws.client import WsClient, WsMessage
from ..ws.server import WsServer, WsConnection
from ..testing import TestClient
from ..runtime._thread import num_cpus
from ..runtime.scheduler import default_worker_count
