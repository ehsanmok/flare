"""``PgError`` and ``PgErrorKind``: the one error type of ``flare.pg``."""


struct PgErrorKind:
    comptime SERVER: Int = 1
    comptime UNAVAILABLE: Int = 2
    comptime AUTH: Int = 3
    comptime PROTOCOL: Int = 4
    comptime LIMIT: Int = 5
    comptime INTERNAL: Int = 6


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

    def http_status(self) -> Int:
        """Map this Postgres error kind to an appropriate HTTP status code."""
        if (
            self.kind == PgErrorKind.UNAVAILABLE
            or self.kind == PgErrorKind.LIMIT
        ):
            return 503
        if self.kind == PgErrorKind.SERVER:
            return 500
        return 502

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
