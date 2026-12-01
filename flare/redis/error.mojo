"""``RedisError`` and ``RedisErrorKind``: the one error type of ``flare.redis``.

``message`` is for logs only and is always a fixed flare string: it never
holds server text, a key, a value or a password (a server can echo what it
was sent). ``code`` is the only server-derived field: the first word of an
error reply when it is 1 to 32 upper-case ASCII letters, else empty.
"""


struct RedisErrorKind:
    comptime SERVER: Int = 1
    """An error reply to the command; the connection is reused."""
    comptime UNAVAILABLE: Int = 2
    """Connect refused, TLS failed, EOF/RST before a reply, pool wait
    refused or expired. Retryable on a new connection."""
    comptime AUTH: Int = 3
    """AUTH was refused, or a command got NOAUTH / WRONGPASS."""
    comptime PROTOCOL: Int = 4
    """Malformed, truncated or unexpected reply."""
    comptime LIMIT: Int = 5
    """A reply over ``max_reply_bytes``, or a line over 1024 bytes."""
    comptime INTERNAL: Int = 6
    """Misuse or a local failure, not caused by the server: a call
    polled off its thread or after it failed, too many threads on one
    pool."""


comptime _MAX_MESSAGE = 256


def _sanitize(b: Span[UInt8, _]) -> String:
    """At most 256 bytes of printable ASCII; other bytes become ``?``."""
    var out = List[UInt8](capacity=min(len(b), _MAX_MESSAGE))
    for c in b:
        if len(out) >= _MAX_MESSAGE:
            break
        out.append(c if c >= 0x20 and c < 0x7F else UInt8(ord("?")))
    return String(unsafe_from_utf8=Span[UInt8, _](out))


struct RedisError(Copyable, Writable):
    var kind: Int
    var code: String
    """``[A-Z]{1,32}`` for SERVER (validated), else empty."""
    var message: String

    def __init__(out self, kind: Int, message: String, code: String = ""):
        self.kind = kind
        self.code = code
        self.message = _sanitize(message.as_bytes())

    def write_to[W: Writer](self, mut writer: W):
        writer.write("RedisError(", self.kind)
        if self.code.byte_length() > 0:
            writer.write(", ", self.code)
        writer.write("): ", self.message)


def _protocol(what: String) -> RedisError:
    return RedisError(RedisErrorKind.PROTOCOL, what)


def _limit(what: String) -> RedisError:
    return RedisError(RedisErrorKind.LIMIT, what)
