"""Which reply each command accepts, and when a connection may be reused.

Sans-I/O decision rules of the Redis driver. One command is in flight per
connection, so the whole session is one table:

| command | accepted reply            |
|---------|---------------------------|
| AUTH    | ``+OK``                   |
| GET     | a bulk string, or nil     |
| SET     | ``+OK``                   |
| DEL     | ``:0`` or ``:1``          |

An error reply is ``ACC_AUTH`` for AUTH, and for any command when its code
is ``NOAUTH`` or ``WRONGPASS``; otherwise ``ACC_SERVER``. Everything else
is ``ACC_PROTOCOL``: the server is not speaking the protocol this client
asked for, and the connection is closed.
"""

from .resp import R_BULK, R_ERROR, R_INT, R_NIL, R_SIMPLE

comptime CMD_AUTH = 1
comptime CMD_GET = 2
comptime CMD_SET = 3
comptime CMD_DEL = 4

comptime ACC_OK = 0
comptime ACC_SERVER = 1
"""An error reply to the command; the connection stays in sync."""
comptime ACC_AUTH = 2
comptime ACC_PROTOCOL = 3

comptime MAX_CODE = 32


def reply_accept(
    cmd: Int, kind: Int, is_ok: Bool, int_value: Int, auth_code: Bool
) -> Int:
    """The verdict on one complete reply to ``cmd``.

    Args:
        cmd: ``CMD_*``.
        kind: The reply's ``R_*`` kind.
        is_ok: A simple string that is exactly ``OK``.
        int_value: The value of an integer reply.
        auth_code: An error whose code is ``NOAUTH`` or ``WRONGPASS``.

    Returns:
        ``ACC_*``.
    """
    if cmd != CMD_AUTH and cmd != CMD_GET and cmd != CMD_SET and cmd != CMD_DEL:
        return ACC_PROTOCOL
    if kind == R_ERROR:
        return ACC_AUTH if (cmd == CMD_AUTH or auth_code) else ACC_SERVER
    if cmd == CMD_GET:
        return ACC_OK if (kind == R_BULK or kind == R_NIL) else ACC_PROTOCOL
    if cmd == CMD_DEL:
        if kind == R_INT and (int_value == 0 or int_value == 1):
            return ACC_OK
        return ACC_PROTOCOL
    return ACC_OK if (kind == R_SIMPLE and is_ok) else ACC_PROTOCOL


def conn_end_clean(acc: Int, remainder: Int, written: Bool) -> Bool:
    """Whether a connection may go back to the pool: the command was
    written whole, exactly one accepted reply (a value or a server error)
    came back, and no byte followed it."""
    return written and (acc == ACC_OK or acc == ACC_SERVER) and remainder == 0


def is_ok_line(line: Span[UInt8, _]) -> Bool:
    """A simple string that is exactly ``OK``."""
    return (
        len(line) == 2
        and line[0] == UInt8(ord("O"))
        and line[1] == UInt8(ord("K"))
    )


def error_code_len(line: Span[UInt8, _]) -> Int:
    """Length of an error line's code: its first word, when that is 1 to
    ``MAX_CODE`` upper-case ASCII letters ended by a space or the end of
    the line. 0 otherwise."""
    var n = 0
    while n < len(line) and line[n] != UInt8(ord(" ")):
        if (
            n >= MAX_CODE
            or line[n] < UInt8(ord("A"))
            or line[n] > UInt8(ord("Z"))
        ):
            return 0
        n += 1
    return n


def _word_is(line: Span[UInt8, _], n: Int, word: StaticString) -> Bool:
    var w = word.as_bytes()
    if n != len(w):
        return False
    for i in range(n):
        if line[i] != w[i]:
            return False
    return True


def is_auth_code(line: Span[UInt8, _]) -> Bool:
    """An error line whose code is ``NOAUTH`` or ``WRONGPASS``."""
    var n = error_code_len(line)
    return _word_is(line, n, "NOAUTH") or _word_is(line, n, "WRONGPASS")
