"""Pure-Mojo RFC 3174 SHA-1 and RFC 6455 Sec-WebSocket-Accept helpers.

Stack-only and zero-allocation so WebSocket handshakes avoid per-connection
``dlopen``/``dlsym`` calls and temporary ``String``/``List`` allocations.
"""

from std.collections import Array
from std.memory import Pointer, unsafe_memcpy

# RFC 6455 §1.3 magic GUID appended to Sec-WebSocket-Key before SHA-1.
comptime _WS_GUID: String = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
comptime _B64_TABLE: String = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
comptime _WS_101_PREFIX: String = (
    "HTTP/1.1 101 Switching Protocols\r\n"
    "Upgrade: websocket\r\n"
    "Connection: Upgrade\r\n"
    "Sec-WebSocket-Accept: "
)
comptime _WS_ACCEPT_B64_LEN: Int = 28
comptime _WS_101_LEN: Int = 97 + _WS_ACCEPT_B64_LEN + 4


@always_inline
def _rotl32(x: UInt32, n: UInt32) -> UInt32:
    return (x << n) | (x >> (UInt32(32) - n))


@always_inline
def _sha1_compress(
    mut h0: UInt32,
    mut h1: UInt32,
    mut h2: UInt32,
    mut h3: UInt32,
    mut h4: UInt32,
    block: Pointer[UInt8, _],
):
    """Compress one 64-byte SHA-1 block into ``(h0..h4)`` (RFC 3174 §6.1)."""
    var w = Array[UInt32, 80](fill=UInt32(0))
    for t in range(16):
        var i = t * 4
        w[t] = (
            (UInt32(block[unsafe_offset=i]) << UInt32(24))
            | (UInt32(block[unsafe_offset=i + 1]) << UInt32(16))
            | (UInt32(block[unsafe_offset=i + 2]) << UInt32(8))
            | UInt32(block[unsafe_offset=i + 3])
        )
    for t in range(16, 80):
        w[t] = _rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], UInt32(1))

    var a = h0
    var b = h1
    var c = h2
    var d = h3
    var e = h4

    for t in range(20):
        var f = (b & c) | ((~b) & d)
        var tmp = _rotl32(a, UInt32(5)) + f + e + UInt32(0x5A827999) + w[t]
        e = d
        d = c
        c = _rotl32(b, UInt32(30))
        b = a
        a = tmp

    for t in range(20, 40):
        var f = b ^ c ^ d
        var tmp = _rotl32(a, UInt32(5)) + f + e + UInt32(0x6ED9EBA1) + w[t]
        e = d
        d = c
        c = _rotl32(b, UInt32(30))
        b = a
        a = tmp

    for t in range(40, 60):
        var f = (b & c) | (b & d) | (c & d)
        var tmp = _rotl32(a, UInt32(5)) + f + e + UInt32(0x8F1BBCDC) + w[t]
        e = d
        d = c
        c = _rotl32(b, UInt32(30))
        b = a
        a = tmp

    for t in range(60, 80):
        var f = b ^ c ^ d
        var tmp = _rotl32(a, UInt32(5)) + f + e + UInt32(0xCA62C1D6) + w[t]
        e = d
        d = c
        c = _rotl32(b, UInt32(30))
        b = a
        a = tmp

    h0 += a
    h1 += b
    h2 += c
    h3 += d
    h4 += e


@always_inline
def _store_be32(mut out: Array[UInt8, 20], base: Int, v: UInt32):
    out[base] = UInt8((v >> UInt32(24)) & UInt32(0xFF))
    out[base + 1] = UInt8((v >> UInt32(16)) & UInt32(0xFF))
    out[base + 2] = UInt8((v >> UInt32(8)) & UInt32(0xFF))
    out[base + 3] = UInt8(v & UInt32(0xFF))


@always_inline
def _store_digest(
    h0: UInt32, h1: UInt32, h2: UInt32, h3: UInt32, h4: UInt32
) -> Array[UInt8, 20]:
    var out = Array[UInt8, 20](fill=UInt8(0))
    _store_be32(out, 0, h0)
    _store_be32(out, 4, h1)
    _store_be32(out, 8, h2)
    _store_be32(out, 12, h3)
    _store_be32(out, 16, h4)
    return out^


def sha1_digest[o: Origin[mut=False]](data: Span[UInt8, o]) -> Array[UInt8, 20]:
    """Compute the 20-byte RFC 3174 SHA-1 digest of ``data`` with zero allocations.
    """
    return sha1_digest_two(
        data,
        Span[UInt8, ImmutAnyOrigin](
            unsafe_ptr=data.unsafe_ptr().unsafe_origin_cast[ImmutAnyOrigin](),
            length=0,
        ),
    )


def sha1_digest_two[
    oa: Origin[mut=False], ob: Origin[mut=False]
](a: Span[UInt8, oa], b: Span[UInt8, ob]) -> Array[UInt8, 20]:
    """Compute SHA-1(``a || b``) directly without concatenating into a heap buffer.
    """
    var h0 = UInt32(0x67452301)
    var h1 = UInt32(0xEFCDAB89)
    var h2 = UInt32(0x98BADCFE)
    var h3 = UInt32(0x10325476)
    var h4 = UInt32(0xC3D2E1F0)

    var block = Array[UInt8, 64](fill=UInt8(0))
    var blen = 0
    var na = len(a)
    var nb = len(b)
    var total = na + nb

    var off = 0
    while off + 64 <= na:
        _sha1_compress(h0, h1, h2, h3, h4, a.unsafe_ptr().unsafe_offset(off))
        off += 64
    var rem_a = na - off
    if rem_a > 0:
        unsafe_memcpy(
            dest=block.unsafe_ptr(),
            src=a.unsafe_ptr().unsafe_offset(off),
            count=rem_a,
        )
        blen = rem_a

    var boff = 0
    if blen > 0 and boff < nb:
        var need = 64 - blen
        var take = need if nb >= need else nb
        unsafe_memcpy(
            dest=block.unsafe_ptr().unsafe_offset(blen),
            src=b.unsafe_ptr(),
            count=take,
        )
        blen += take
        boff += take
        if blen == 64:
            _sha1_compress(h0, h1, h2, h3, h4, block.unsafe_ptr())
            blen = 0

    while boff + 64 <= nb:
        _sha1_compress(h0, h1, h2, h3, h4, b.unsafe_ptr().unsafe_offset(boff))
        boff += 64

    var rem_b = nb - boff
    if rem_b > 0:
        unsafe_memcpy(
            dest=block.unsafe_ptr().unsafe_offset(blen),
            src=b.unsafe_ptr().unsafe_offset(boff),
            count=rem_b,
        )
        blen += rem_b

    block[blen] = UInt8(0x80)
    blen += 1
    if blen > 56:
        for i in range(blen, 64):
            block[i] = UInt8(0)
        _sha1_compress(h0, h1, h2, h3, h4, block.unsafe_ptr())
        for i in range(56):
            block[i] = UInt8(0)
    else:
        for i in range(blen, 56):
            block[i] = UInt8(0)

    var bit_len = UInt64(total) * UInt64(8)
    for i in range(8):
        block[56 + i] = UInt8((bit_len >> UInt64(56 - 8 * i)) & UInt64(0xFF))
    _sha1_compress(h0, h1, h2, h3, h4, block.unsafe_ptr())
    return _store_digest(h0, h1, h2, h3, h4)


@always_inline
def _b64_encode_20_into(
    digest: Array[UInt8, 20], out_ptr: Pointer[UInt8, MutAnyOrigin]
):
    """Encode a 20-byte SHA-1 digest into exactly 28 RFC 4648 §4 base64 bytes.
    """
    var tbl = _B64_TABLE.unsafe_ptr()
    var j = 0
    for g in range(6):
        var i = g * 3
        var a = Int(digest[i])
        var b = Int(digest[i + 1])
        var c = Int(digest[i + 2])
        out_ptr[unsafe_offset=j] = tbl[unsafe_offset=a >> 2]
        out_ptr[unsafe_offset=j + 1] = tbl[
            unsafe_offset=((a & 3) << 4) | (b >> 4)
        ]
        out_ptr[unsafe_offset=j + 2] = tbl[
            unsafe_offset=((b & 0xF) << 2) | (c >> 6)
        ]
        out_ptr[unsafe_offset=j + 3] = tbl[unsafe_offset=c & 0x3F]
        j += 4
    var a = Int(digest[18])
    var b = Int(digest[19])
    out_ptr[unsafe_offset=24] = tbl[unsafe_offset=a >> 2]
    out_ptr[unsafe_offset=25] = tbl[unsafe_offset=((a & 3) << 4) | (b >> 4)]
    out_ptr[unsafe_offset=26] = tbl[unsafe_offset=(b & 0xF) << 2]
    out_ptr[unsafe_offset=27] = UInt8(61)  # '='


def write_ws_accept_b64_into[
    o: Origin[mut=False]
](key: Span[UInt8, o], out_ptr: Pointer[UInt8, MutAnyOrigin]):
    """Write the 28-byte RFC 6455 ``Sec-WebSocket-Accept`` value into ``out_ptr``.
    """
    var digest = sha1_digest_two(key, _WS_GUID.as_bytes())
    _b64_encode_20_into(digest, out_ptr)


def ws_accept_key(key: String) -> String:
    """Compute the 28-byte RFC 6455 ``Sec-WebSocket-Accept`` header value."""
    var buf = List[UInt8]()
    buf.resize(unsafe_uninit_length=_WS_ACCEPT_B64_LEN)
    write_ws_accept_b64_into(
        key.as_bytes(),
        buf.unsafe_ptr().unsafe_origin_cast[MutAnyOrigin](),
    )
    return String(unsafe_from_utf8=Span[UInt8, _](buf))


def write_ws_101_response_into(mut out: List[UInt8], key: String):
    """Append a complete 129-byte RFC 6455 ``101 Switching Protocols`` response to ``out``.
    """
    var base = len(out)
    out.resize(unsafe_uninit_length=base + _WS_101_LEN)
    var p = (
        out.unsafe_ptr().unsafe_offset(base).unsafe_origin_cast[MutAnyOrigin]()
    )
    unsafe_memcpy(dest=p, src=_WS_101_PREFIX.unsafe_ptr(), count=97)
    write_ws_accept_b64_into(key.as_bytes(), p.unsafe_offset(97))
    p[unsafe_offset=97 + _WS_ACCEPT_B64_LEN] = UInt8(13)
    p[unsafe_offset=97 + _WS_ACCEPT_B64_LEN + 1] = UInt8(10)
    p[unsafe_offset=97 + _WS_ACCEPT_B64_LEN + 2] = UInt8(13)
    p[unsafe_offset=97 + _WS_ACCEPT_B64_LEN + 3] = UInt8(10)
