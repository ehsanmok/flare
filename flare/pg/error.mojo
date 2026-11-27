"""``PgError`` and ``PgErrorKind``: the one error type of ``flare.pg``.

``message`` is for logs only: at most 256 bytes of printable ASCII
(every other byte is written as ``\\xNN``), holding the server's ``M``
field or a fixed flare string. It never carries the ``D`` detail field,
a password, salt, nonce or proof.
"""


struct PgErrorKind:
    comptime SERVER: Int = 1
    """ErrorResponse for this statement; the connection is reused."""
    comptime UNAVAILABLE: Int = 2
    """Connect refused, TLS refused or failed, EOF/RST, FATAL from server.
    Retryable: the request may succeed on a new connection."""
    comptime AUTH: Int = 3
    """Auth failed, or the server asked for a refused method."""
    comptime PROTOCOL: Int = 4
    """Malformed, truncated or unexpected server message."""
    comptime LIMIT: Int = 5
    """Over ``max_result_bytes``, or another protocol cap."""
    comptime INTERNAL: Int = 6
    """Misuse or a local failure, not caused by the server: a call
    polled off its thread or after it failed, too many threads on one
    pool."""


comptime _MAX_MESSAGE = 256


def _sanitize(b: Span[UInt8, _]) -> String:
    var hexd = "0123456789abcdef".as_bytes()
    var out = List[UInt8](capacity=min(len(b), _MAX_MESSAGE))
    for c in b:
        if c >= 0x20 and c < 0x7F:
            if len(out) + 1 > _MAX_MESSAGE:
                break
            out.append(c)
        else:
            if len(out) + 4 > _MAX_MESSAGE:
                break
            out.append(UInt8(ord("\\")))
            out.append(UInt8(ord("x")))
            out.append(hexd[Int(c >> 4)])
            out.append(hexd[Int(c & 0x0F)])
    return String(unsafe_from_utf8=Span[UInt8, _](out))


struct PgError(Copyable, Writable):
    var kind: Int
    var sqlstate: String
    """5 chars ``[0-9A-Z]`` for SERVER (validated), else empty."""
    var message: String

    def __init__(out self, kind: Int, message: String, sqlstate: String = ""):
        self.kind = kind
        self.sqlstate = sqlstate
        self.message = _sanitize(message.as_bytes())

    def __init__(
        out self, kind: Int, message: Span[UInt8, _], sqlstate: String
    ):
        self.kind = kind
        self.sqlstate = sqlstate
        self.message = _sanitize(message)

    def write_to[W: Writer](self, mut writer: W):
        writer.write("PgError(", self.kind)
        if self.sqlstate.byte_length() > 0:
            writer.write(", ", self.sqlstate)
        writer.write("): ", self.message)


def _protocol(what: String) -> PgError:
    return PgError(PgErrorKind.PROTOCOL, what)


def _limit(what: String) -> PgError:
    return PgError(PgErrorKind.LIMIT, what)


def _auth(what: String) -> PgError:
    return PgError(PgErrorKind.AUTH, what)
