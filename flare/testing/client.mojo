"""In-process test client for ``Handler`` implementations."""

from std.collections import List
from std.collections.span import Span

from flare.http.handler import Handler
from flare.http.headers import HeaderMap
from flare.http.proto.ascii import ascii_lower
from flare.http.request import Request
from flare.http.response import Response
from flare.http2 import Http2Connection, Http2ClientConnection, HpackHeader
from flare.net import IpAddr, SocketAddr


struct TestClient[H: Handler](Deinitable, Movable):
    """Wraps a ``Handler`` and exposes per-method synth helpers."""

    var handler: Self.H

    def __init__(out self, var handler: Self.H):
        self.handler = handler^

    def request(
        self,
        method: String,
        path: String,
        var body: List[UInt8] = List[UInt8](),
        var headers: HeaderMap = HeaderMap(),
    ) raises -> Response:
        """Synth a ``Request`` from the arguments and run it through ``self.handler``.
        """
        var req = Request(
            method=method,
            url=path,
            body=body^,
            version=String("HTTP/1.1"),
            peer=SocketAddr(IpAddr("127.0.0.1", False), UInt16(0)),
            expose_errors=True,
        )
        req.headers = headers^
        return self.handler.serve(req).lower()

    def get(
        self, path: String, var headers: HeaderMap = HeaderMap()
    ) raises -> Response:
        return self.request(String("GET"), path, headers=headers^)

    def head(
        self, path: String, var headers: HeaderMap = HeaderMap()
    ) raises -> Response:
        return self.request(String("HEAD"), path, headers=headers^)

    def options(
        self, path: String, var headers: HeaderMap = HeaderMap()
    ) raises -> Response:
        return self.request(String("OPTIONS"), path, headers=headers^)

    def post(
        self,
        path: String,
        var body: List[UInt8] = List[UInt8](),
        var headers: HeaderMap = HeaderMap(),
    ) raises -> Response:
        return self.request(String("POST"), path, body=body^, headers=headers^)

    def put(
        self,
        path: String,
        var body: List[UInt8] = List[UInt8](),
        var headers: HeaderMap = HeaderMap(),
    ) raises -> Response:
        return self.request(String("PUT"), path, body=body^, headers=headers^)

    def patch(
        self,
        path: String,
        var body: List[UInt8] = List[UInt8](),
        var headers: HeaderMap = HeaderMap(),
    ) raises -> Response:
        return self.request(String("PATCH"), path, body=body^, headers=headers^)

    def delete(
        self, path: String, var headers: HeaderMap = HeaderMap()
    ) raises -> Response:
        return self.request(String("DELETE"), path, headers=headers^)


struct H2cTestClient[H: Handler](Deinitable, Movable):
    """In-process HTTP/2-cleartext (h2c) test client for a ``Handler``."""

    var handler: Self.H

    def __init__(out self, var handler: Self.H):
        self.handler = handler^

    def request(
        self,
        method: String,
        path: String,
        var body: List[UInt8] = List[UInt8](),
        var headers: HeaderMap = HeaderMap(),
        authority: String = String("testserver"),
    ) raises -> Response:
        """Drive one request through the in-process h2c client + server and return the :class:`Response` the handler produced.
        """
        var client = Http2ClientConnection()
        var server = Http2Connection()
        var sid = client.next_stream_id()
        var extra = List[HpackHeader]()
        for i in range(len(headers._keys)):
            extra.append(
                HpackHeader(
                    ascii_lower(headers._keys[i]), headers._values[i].copy()
                )
            )
        client.send_request(
            sid,
            method,
            String("http"),
            authority,
            path,
            extra,
            Span[UInt8, _](body),
        )
        # Exchange frames until the response is ready. Two rounds suffice
        # for a single unmultiplexed request (round 1: request -> handler
        # -> response; round 2 drains any trailing SETTINGS ACK), but the
        # bounded loop tolerates an extra control-frame round.
        var ready = False
        for _ in range(8):
            server.feed(Span[UInt8, _](client.drain()))
            var done = server.take_completed_streams()
            for di in range(len(done)):
                var rid = done[di]
                var req = server.take_request(rid)
                var resp = self.handler.serve(req).lower()
                if resp.is_deferred():
                    # No loop here to park on: the wire answer is the
                    # same 500 a non-parking server loop gives.
                    resp = Response(status=500, reason="Internal Server Error")
                server.emit_response(rid, resp^)
            client.feed(Span[UInt8, _](server.drain()))
            if client.response_ready(sid):
                ready = True
                break
        if not ready:
            raise Error(
                "h2c test client: handler produced no response for "
                + method
                + " "
                + path
            )
        var r = client.take_response(sid)
        var out = Response(r.status, String(""), r.body.copy())
        for i in range(len(r.headers)):
            out.headers.set(r.headers[i].name, r.headers[i].value)
        return out^

    def get(
        self, path: String, var headers: HeaderMap = HeaderMap()
    ) raises -> Response:
        return self.request(String("GET"), path, headers=headers^)

    def head(
        self, path: String, var headers: HeaderMap = HeaderMap()
    ) raises -> Response:
        return self.request(String("HEAD"), path, headers=headers^)

    def options(
        self, path: String, var headers: HeaderMap = HeaderMap()
    ) raises -> Response:
        return self.request(String("OPTIONS"), path, headers=headers^)

    def post(
        self,
        path: String,
        var body: List[UInt8] = List[UInt8](),
        var headers: HeaderMap = HeaderMap(),
    ) raises -> Response:
        return self.request(String("POST"), path, body=body^, headers=headers^)

    def put(
        self,
        path: String,
        var body: List[UInt8] = List[UInt8](),
        var headers: HeaderMap = HeaderMap(),
    ) raises -> Response:
        return self.request(String("PUT"), path, body=body^, headers=headers^)

    def patch(
        self,
        path: String,
        var body: List[UInt8] = List[UInt8](),
        var headers: HeaderMap = HeaderMap(),
    ) raises -> Response:
        return self.request(String("PATCH"), path, body=body^, headers=headers^)

    def delete(
        self, path: String, var headers: HeaderMap = HeaderMap()
    ) raises -> Response:
        return self.request(String("DELETE"), path, headers=headers^)
