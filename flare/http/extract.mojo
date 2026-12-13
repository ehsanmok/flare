"""Typed request extractors with reflective auto-injection.

Concrete scalar extractors (``Path*``, ``OptionalPath*``, ``Query*``,
``OptionalQuery*``, ``Header*``, ``OptionalHeader*``) are comptime
aliases over parametric field extractors, keeping the public surface
identical while eliminating 24 copy-pasted struct definitions.
"""

from std.collections import Optional
from json import loads, Value, Null

from .handler import Handler
from .headers import HeaderMap
from .cookie import CookieJar
from .form import FormData, parse_form_urlencoded
from .multipart import MultipartForm, parse_multipart_form_data
from .request import Request
from .response import Response, Status
from ._extract_core import (
    Extractor,
    _parse_bool_param,
    _parse_float64_param,
    _parse_int_param,
)
from ._extract_state import State
from ..net import IpAddr, SocketAddr
from ..errors import log_error_response

comptime _LOC_PATH: Int = 0
comptime _LOC_QUERY: Int = 1
comptime _LOC_HEADER: Int = 2


@always_inline
def _read_req_field[loc: Int](req: Request, name: String) raises -> String:
    comptime if loc == _LOC_PATH:
        if not req.has_param(name):
            raise Error("missing path parameter: " + name)
        return req.param(name)
    elif loc == _LOC_QUERY:
        if not req.has_query_param(name):
            raise Error("missing query parameter: " + name)
        return req.query_param(name)
    else:
        if not req.headers.contains(name):
            raise Error("missing header: " + name)
        return req.headers.get(name)


@always_inline
def _opt_req_field[
    loc: Int
](req: Request, name: String) raises -> Optional[String]:
    comptime if loc == _LOC_PATH:
        if not req.has_param(name):
            return Optional[String]()
        return Optional[String](req.param(name))
    elif loc == _LOC_QUERY:
        if not req.has_query_param(name):
            return Optional[String]()
        return Optional[String](req.query_param(name))
    else:
        if not req.headers.contains(name):
            return Optional[String]()
        return Optional[String](req.headers.get(name))


@fieldwise_init
struct _IntExtract[loc: Int, name: StaticString](
    Copyable, Defaultable, Extractor
):
    var value: Int

    def __init__(out self):
        self.value = 0

    def apply(mut self, req: Request) raises:
        self.value = _parse_int_param(
            _read_req_field[Self.loc](req, String(Self.name))
        )

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


@fieldwise_init
struct _StrExtract[loc: Int, name: StaticString](
    Copyable, Defaultable, Extractor
):
    var value: String

    def __init__(out self):
        self.value = ""

    def apply(mut self, req: Request) raises:
        self.value = _read_req_field[Self.loc](req, String(Self.name))

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


@fieldwise_init
struct _FloatExtract[loc: Int, name: StaticString](
    Copyable, Defaultable, Extractor
):
    var value: Float64

    def __init__(out self):
        self.value = Float64(0.0)

    def apply(mut self, req: Request) raises:
        self.value = _parse_float64_param(
            _read_req_field[Self.loc](req, String(Self.name))
        )

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


@fieldwise_init
struct _BoolExtract[loc: Int, name: StaticString](
    Copyable, Defaultable, Extractor
):
    var value: Bool

    def __init__(out self):
        self.value = False

    def apply(mut self, req: Request) raises:
        self.value = _parse_bool_param(
            _read_req_field[Self.loc](req, String(Self.name))
        )

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


@fieldwise_init
struct _OptIntExtract[loc: Int, name: StaticString](
    Copyable, Defaultable, Extractor
):
    var value: Optional[Int]

    def __init__(out self):
        self.value = Optional[Int]()

    def apply(mut self, req: Request) raises:
        var raw = _opt_req_field[Self.loc](req, String(Self.name))
        if not raw:
            self.value = Optional[Int]()
            return
        self.value = Optional[Int](_parse_int_param(raw.value()))

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


@fieldwise_init
struct _OptStrExtract[loc: Int, name: StaticString](
    Copyable, Defaultable, Extractor
):
    var value: Optional[String]

    def __init__(out self):
        self.value = Optional[String]()

    def apply(mut self, req: Request) raises:
        self.value = _opt_req_field[Self.loc](req, String(Self.name))

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


@fieldwise_init
struct _OptFloatExtract[loc: Int, name: StaticString](
    Copyable, Defaultable, Extractor
):
    var value: Optional[Float64]

    def __init__(out self):
        self.value = Optional[Float64]()

    def apply(mut self, req: Request) raises:
        var raw = _opt_req_field[Self.loc](req, String(Self.name))
        if not raw:
            self.value = Optional[Float64]()
            return
        self.value = Optional[Float64](_parse_float64_param(raw.value()))

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


@fieldwise_init
struct _OptBoolExtract[loc: Int, name: StaticString](
    Copyable, Defaultable, Extractor
):
    var value: Optional[Bool]

    def __init__(out self):
        self.value = Optional[Bool]()

    def apply(mut self, req: Request) raises:
        var raw = _opt_req_field[Self.loc](req, String(Self.name))
        if not raw:
            self.value = Optional[Bool]()
            return
        self.value = Optional[Bool](_parse_bool_param(raw.value()))

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


# ── Public scalar extractor aliases ────────────────────────────────────────

comptime PathInt[name: StaticString] = _IntExtract[_LOC_PATH, name]
comptime PathStr[name: StaticString] = _StrExtract[_LOC_PATH, name]
comptime PathFloat[name: StaticString] = _FloatExtract[_LOC_PATH, name]
comptime PathBool[name: StaticString] = _BoolExtract[_LOC_PATH, name]

comptime OptionalPathInt[name: StaticString] = _OptIntExtract[_LOC_PATH, name]
comptime OptionalPathStr[name: StaticString] = _OptStrExtract[_LOC_PATH, name]
comptime OptionalPathFloat[name: StaticString] = _OptFloatExtract[
    _LOC_PATH, name
]
comptime OptionalPathBool[name: StaticString] = _OptBoolExtract[_LOC_PATH, name]

comptime QueryInt[name: StaticString] = _IntExtract[_LOC_QUERY, name]
comptime QueryStr[name: StaticString] = _StrExtract[_LOC_QUERY, name]
comptime QueryFloat[name: StaticString] = _FloatExtract[_LOC_QUERY, name]
comptime QueryBool[name: StaticString] = _BoolExtract[_LOC_QUERY, name]

comptime OptionalQueryInt[name: StaticString] = _OptIntExtract[_LOC_QUERY, name]
comptime OptionalQueryStr[name: StaticString] = _OptStrExtract[_LOC_QUERY, name]
comptime OptionalQueryFloat[name: StaticString] = _OptFloatExtract[
    _LOC_QUERY, name
]
comptime OptionalQueryBool[name: StaticString] = _OptBoolExtract[
    _LOC_QUERY, name
]

comptime HeaderInt[name: StaticString] = _IntExtract[_LOC_HEADER, name]
comptime HeaderStr[name: StaticString] = _StrExtract[_LOC_HEADER, name]
comptime HeaderFloat[name: StaticString] = _FloatExtract[_LOC_HEADER, name]
comptime HeaderBool[name: StaticString] = _BoolExtract[_LOC_HEADER, name]

comptime OptionalHeaderInt[name: StaticString] = _OptIntExtract[
    _LOC_HEADER, name
]
comptime OptionalHeaderStr[name: StaticString] = _OptStrExtract[
    _LOC_HEADER, name
]
comptime OptionalHeaderFloat[name: StaticString] = _OptFloatExtract[
    _LOC_HEADER, name
]
comptime OptionalHeaderBool[name: StaticString] = _OptBoolExtract[
    _LOC_HEADER, name
]


# ── Peer, body, cookie, form, multipart & JSON extractors ──────────────────


struct Peer(Copyable, Defaultable, Extractor):
    """Kernel-reported peer ``SocketAddr`` of the connection."""

    var value: SocketAddr

    def __init__(out self):
        self.value = SocketAddr(IpAddr("127.0.0.1", False), UInt16(0))

    def apply(mut self, req: Request) raises:
        self.value = req.peer

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


struct BodyBytes(Copyable, Defaultable, Extractor):
    """Extracts the raw request body as ``List[UInt8]``."""

    var value: List[UInt8]

    def __init__(out self):
        self.value = List[UInt8]()

    def apply(mut self, req: Request) raises:
        self.value = req.body.copy()

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


struct BodyText(Copyable, Defaultable, Extractor):
    """Extracts the request body decoded as a UTF-8 ``String``."""

    var value: String

    def __init__(out self):
        self.value = ""

    def apply(mut self, req: Request) raises:
        self.value = req.text()

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


struct Cookies(Copyable, Defaultable, Extractor):
    """Extracts the request cookies as a ``CookieJar``."""

    var value: CookieJar

    def __init__(out self):
        self.value = CookieJar()

    def apply(mut self, req: Request) raises:
        self.value = req.cookies()

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


struct Form(Copyable, Defaultable, Extractor):
    """Extracts ``application/x-www-form-urlencoded`` request bodies."""

    var value: FormData

    def __init__(out self):
        self.value = FormData()

    def apply(mut self, req: Request) raises:
        if len(req.body) == 0:
            raise Error("missing form body")
        self.value = parse_form_urlencoded(req.text())

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


struct Multipart(Copyable, Defaultable, Extractor):
    """Extracts ``multipart/form-data`` request bodies (RFC 7578)."""

    var value: MultipartForm

    def __init__(out self):
        self.value = MultipartForm()

    def apply(mut self, req: Request) raises:
        if len(req.body) == 0:
            raise Error("missing multipart body")
        var ct = req.headers.get("content-type")
        self.value = parse_multipart_form_data(req.body, ct)

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


struct Json(Copyable, Defaultable, Extractor):
    """Extracts the request body as a parsed ``json.Value``."""

    var value: Value

    def __init__(out self):
        self.value = Value(Null())

    def apply(mut self, req: Request) raises:
        if len(req.body) == 0:
            raise Error("missing JSON body")
        self.value = loads[target="cpu-simdjson"](req.text())

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


trait FromJson(Copyable, Defaultable, Deinitable):
    """Type that can populate itself from a parsed JSON ``Value``."""

    def parse_json(mut self, value: Value) raises:
        ...


struct JsonAs[T: FromJson](Copyable, Defaultable, Extractor):
    """Extracts and deserializes a JSON request body into ``T: FromJson``."""

    var value: Self.T

    def __init__(out self):
        self.value = Self.T()

    def apply(mut self, req: Request) raises:
        if len(req.body) == 0:
            raise Error("missing JSON body")
        self.value.parse_json(loads[target="cpu-simdjson"](req.text()))

    @staticmethod
    def extract(req: Request) raises -> Self:
        var out = Self()
        out.apply(req)
        return out^


# ── Extracted adapter ───────────────────────────────────────────────────────


struct Extracted[H: Copyable & Defaultable & Handler](Copyable, Handler):
    """Reflective auto-injection adapter: ``H``'s fields are its extractors."""

    var prototype: Self.H

    def __init__(out self):
        self.prototype = Self.H()

    def __init__(out self, var prototype: Self.H):
        self.prototype = prototype^

    def __init__(out self, *, copy: Self):
        self.prototype = copy.prototype.copy()

    def serve(self, req: Request) raises -> Response:
        var h = self.prototype.copy()
        comptime n = reflect[Self.H].field_count()
        var expose = req.expose_errors
        comptime for idx in range(n):
            try:
                ref field = reflect[Self.H].field_ref[idx](h)
                comptime assert conforms_to(
                    type_of(field), Extractor
                ), "flare: every Handler field must implement Extractor"
                field.apply(req)
            except e:
                return _extractor_error_response(
                    e, expose, req.headers.get("x-request-id")
                )
        return h.serve(req).lower()


@always_inline
def _bad_request_from_error(
    e: Error, expose: Bool = False, request_id: String = ""
) -> Response:
    """Build a 400 Bad Request response from a raised extractor ``Error``."""
    var msg = String(e)
    log_error_response("bad-request", request_id, msg)

    var body_str = "Bad Request" if not expose else msg
    var body = List[UInt8](capacity=body_str.byte_length())
    for b in body_str.as_bytes():
        body.append(b)
    var resp = Response(
        status=Status.BAD_REQUEST, reason="Bad Request", body=body^
    )
    try:
        resp.headers.set("Content-Type", "text/plain; charset=utf-8")
    except:
        pass
    return resp^


def _extractor_error_response(
    e: Error, expose: Bool = False, request_id: String = ""
) -> Response:
    """Map an extractor error to 401 (for ``AuthError``) or 400."""
    var msg = String(e)
    if msg.startswith("AuthError("):
        log_error_response("unauthorized", request_id, msg)
        var body_str = "Unauthorized" if not expose else msg
        var body = List[UInt8](capacity=body_str.byte_length())
        for b in body_str.as_bytes():
            body.append(b)
        var resp = Response(
            status=Status.UNAUTHORIZED, reason="Unauthorized", body=body^
        )
        try:
            resp.headers.set("Content-Type", "text/plain; charset=utf-8")
            resp.headers.set("WWW-Authenticate", "Bearer")
        except:
            pass
        return resp^
    return _bad_request_from_error(e, expose, request_id)
