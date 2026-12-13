"""``RedisError`` and ``RedisErrorKind``: the one error type of ``flare.redis``."""


struct RedisErrorKind:
    comptime SERVER: Int = 1
    comptime UNAVAILABLE: Int = 2
    comptime AUTH: Int = 3
    comptime PROTOCOL: Int = 4
    comptime LIMIT: Int = 5
    comptime INTERNAL: Int = 6


comptime _MAX_MESSAGE = 256


def _sanitize(b: Span[UInt8, _]) -> String:
    var out = List[UInt8](capacity=min(len(b), _MAX_MESSAGE))
    for c in b:
        if len(out) >= _MAX_MESSAGE:
            break
        out.append(c if c >= 0x20 and c < 0x7F else UInt8(ord("?")))
    return String(unsafe_from_utf8=Span[UInt8, _](out))


struct RedisError(Copyable, Writable):
    var kind: Int
    var code: String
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
