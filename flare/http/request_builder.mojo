"""Fluent-ish per-request builder for the HTTP client."""

from .form import urlencode
from .headers import HeaderMap
from .request import Request, Method


struct RequestBuilder(Movable):
    """Accumulates a request; ``build()`` produces the ``Request``."""

    var _method: String
    var _url: String
    var _headers: HeaderMap
    var _query: String
    var _body: List[UInt8]
    var _content_type: String

    def __init__(out self, method: String, url: String):
        """Start a builder for ``method`` ``url``."""
        self._method = method
        self._url = url
        self._headers = HeaderMap()
        self._query = String("")
        self._body = List[UInt8]()
        self._content_type = String("")

    def header(mut self, name: String, value: String) raises:
        """Add a request header (repeatable; appends, does not replace)."""
        self._headers.append(name, value)

    def query(mut self, name: String, value: String):
        """Add a query parameter; ``name`` and ``value`` are percent-encoded and joined with ``&``.
        """
        if self._query.byte_length() > 0:
            self._query += "&"
        self._query += urlencode(name) + "=" + urlencode(value)

    def body(mut self, var data: List[UInt8], content_type: String = ""):
        """Set a raw byte body (optionally with a content type)."""
        self._body = data^
        if content_type != "":
            self._content_type = content_type

    def text(mut self, data: String, content_type: String = "text/plain"):
        """Set a UTF-8 text body (default ``text/plain``)."""
        self._body = List[UInt8](data.as_bytes())
        self._content_type = content_type

    def json(mut self, data: String):
        """Set a JSON string body + ``Content-Type: application/json``."""
        self._body = List[UInt8](data.as_bytes())
        self._content_type = "application/json"

    def build(var self) raises -> Request:
        """Materialise the ``Request`` (consumes the builder)."""
        var url = self._url
        if self._query.byte_length() > 0:
            if url.find("?") != -1:
                url += "&" + self._query
            else:
                url += "?" + self._query
        var req = Request(method=self._method, url=url^, body=self._body.copy())
        for i in range(self._headers.len()):
            req.headers.append(
                self._headers._key_ref(i), self._headers._val_ref(i)
            )
        if self._content_type.byte_length() > 0:
            req.headers.set("Content-Type", self._content_type)
        return req^
