"""Lossy UTF-8 decoding for caller-supplied byte bodies."""


@always_inline
def _is_cont(b: UInt8) -> Bool:
    """Return True if ``b`` is a UTF-8 continuation byte (10xxxxxx)."""
    return b >= 0x80 and b <= 0xBF


@always_inline
def _step(data: Span[UInt8, _], i: Int, n: Int) -> Int:
    """Classify the UTF-8 sequence starting at ``data[i]``."""
    var b = data[i]
    if b <= 0x7F:
        return 1

    if b >= 0xC2 and b <= 0xDF:
        if i + 1 < n and _is_cont(data[i + 1]):
            return 2
        return -1

    if b >= 0xE0 and b <= 0xEF:
        # E0 forbids A0-BF's overlong range; ED forbids the surrogates.
        var lo = UInt8(0x80)
        var hi = UInt8(0xBF)
        if b == 0xE0:
            lo = UInt8(0xA0)
        if b == 0xED:
            hi = UInt8(0x9F)
        if i + 1 >= n or data[i + 1] < lo or data[i + 1] > hi:
            return -1
        if i + 2 >= n or not _is_cont(data[i + 2]):
            return -2
        return 3

    if b >= 0xF0 and b <= 0xF4:
        # F0 forbids the overlong range; F4 caps at U+10FFFF.
        var lo = UInt8(0x80)
        var hi = UInt8(0xBF)
        if b == 0xF0:
            lo = UInt8(0x90)
        if b == 0xF4:
            hi = UInt8(0x8F)
        if i + 1 >= n or data[i + 1] < lo or data[i + 1] > hi:
            return -1
        if i + 2 >= n or not _is_cont(data[i + 2]):
            return -2
        if i + 3 >= n or not _is_cont(data[i + 3]):
            return -3
        return 4

    # 80-C1 (bare continuation or overlong lead) and F5-FF.
    return -1


def utf8_lossy_string(data: Span[UInt8, _]) -> String:
    """Decode ``data`` as UTF-8, substituting U+FFFD for bad sequences."""
    var n = len(data)
    if n == 0:
        return String("")

    var i = 0
    var first_bad = -1
    while i < n:
        var w = _step(data, i, n)
        if w < 0:
            first_bad = i
            break
        i += w

    if first_bad < 0:
        # ponytail: the happy path validates twice, here and again inside
        # the constructor. Swap in String(unsafe_uninit_length=n) + memcpy
        # (as proto/ascii.mojo does) if text() ever lands on a hot path.
        return String(unsafe_from_utf8=data)

    var out = List[UInt8](capacity=n + 3)
    for k in range(first_bad):
        out.append(data[k])

    i = first_bad
    while i < n:
        var w = _step(data, i, n)
        if w < 0:
            out.append(UInt8(0xEF))
            out.append(UInt8(0xBF))
            out.append(UInt8(0xBD))
            i += -w
        else:
            for k in range(i, i + w):
                out.append(data[k])
            i += w

    return String(unsafe_from_utf8=Span[UInt8, _](out))
