"""QPACK dynamic table + encoder/decoder stream instructions (RFC 9204)."""

from std.collections import List
from std.collections.span import Span

from flare.http2.hpack import (
    HpackHeader as QpackHeader,
    decode_integer,
    encode_integer,
)

from .codec import (
    QPACK_DEFAULT_MAX_FIELD_SECTION_SIZE,
    _charge_field,
    _decode_string_literal,
    _encode_string_literal,
)
from .static_table import (
    QPACK_STATIC_TABLE_SIZE,
    static_name,
    static_table_find,
    static_table_find_name,
    static_value,
)


comptime _ENTRY_OVERHEAD: UInt64 = 32


def entry_size(h: QpackHeader) -> UInt64:
    """RFC 9204 section 3.2.1 entry size in bytes."""
    return (
        UInt64(h.name.byte_length())
        + UInt64(h.value.byte_length())
        + _ENTRY_OVERHEAD
    )


struct QpackDynamicTable(Copyable):
    """Insert-ordered, capacity-bounded dynamic table (RFC 9204 3.2)."""

    var entries: List[QpackHeader]
    var capacity: UInt64
    var max_capacity: UInt64
    var size: UInt64
    var dropped: UInt64

    def __init__(out self, capacity: UInt64 = 0):
        self.entries = List[QpackHeader]()
        self.capacity = capacity
        self.max_capacity = capacity
        self.size = 0
        self.dropped = 0

    def insert_count(self) -> UInt64:
        """Total inserts ever (the absolute index of the next insert)."""
        return self.dropped + UInt64(len(self.entries))

    def max_entries(self) -> UInt64:
        """RFC 9204 section 3.2.2 MaxEntries = floor(capacity / 32)."""
        return self.capacity // _ENTRY_OVERHEAD

    def set_capacity(mut self, cap: UInt64) raises:
        """Set the table capacity, evicting the oldest entries until the size fits (RFC 9204 section 4.3.1).
        """
        if cap > self.max_capacity:
            raise Error(
                "QPACK_ENCODER_STREAM_ERROR: capacity "
                + String(cap)
                + " above the advertised "
                + String(self.max_capacity)
            )
        self.capacity = cap
        self._evict_to(cap)

    def _evict_to(mut self, target: UInt64):
        while self.size > target and len(self.entries) > 0:
            self.size -= entry_size(self.entries[0])
            var rest = List[QpackHeader](capacity=len(self.entries) - 1)
            for i in range(1, len(self.entries)):
                rest.append(self.entries[i].copy())
            self.entries = rest^
            self.dropped += 1

    def insert(mut self, var h: QpackHeader) -> Bool:
        """Insert ``h`` after evicting to make room."""
        var sz = entry_size(h)
        if sz > self.capacity:
            return False
        self._evict_to(self.capacity - sz)
        self.size += sz
        self.entries.append(h^)
        return True

    def get_abs(self, abs_index: UInt64) raises -> QpackHeader:
        """Resolve an absolute index to its entry."""
        if abs_index < self.dropped or abs_index >= self.insert_count():
            raise Error(
                "qpack: dynamic abs index "
                + String(abs_index)
                + " evicted or not yet inserted"
            )
        return self.entries[Int(abs_index - self.dropped)].copy()

    def find(self, h: QpackHeader) -> Int:
        """Absolute index of a full (name, value) match, or -1."""
        for i in range(len(self.entries)):
            if (
                self.entries[i].name == h.name
                and self.entries[i].value == h.value
            ):
                return Int(self.dropped + UInt64(i))
        return -1

    def find_name(self, name: String) -> Int:
        """Absolute index of a name match, or -1."""
        for i in range(len(self.entries)):
            if self.entries[i].name == name:
                return Int(self.dropped + UInt64(i))
        return -1


def encode_required_insert_count(ric: UInt64, max_entries: UInt64) -> UInt64:
    """Encode the Required Insert Count for the field-section prefix."""
    if ric == 0:
        return 0
    return (ric % (2 * max_entries)) + 1


def decode_required_insert_count(
    enc: UInt64, total_inserts: UInt64, max_entries: UInt64
) raises -> UInt64:
    """Decode the Required Insert Count given the wire value, the decoder's current insert count, and MaxEntries (RFC 9204 4.5.1.1).
    """
    if enc == 0:
        return 0
    if max_entries == 0:
        raise Error("qpack: dynamic reference with zero table capacity")
    var full_range = 2 * max_entries
    if enc > full_range:
        raise Error("qpack: required_insert_count out of range")
    var max_value = total_inserts + max_entries
    var max_wrapped = (max_value // full_range) * full_range
    var ric = max_wrapped + enc - 1
    if ric > max_value:
        if ric <= full_range:
            raise Error("qpack: required_insert_count underflow")
        ric -= full_range
    if ric == 0:
        raise Error("qpack: required_insert_count resolved to zero")
    return ric


def encode_set_capacity(mut out: List[UInt8], cap: UInt64):
    """Set Dynamic Table Capacity: ``001xxxxx`` (5-bit prefix)."""
    encode_integer(out, Int(cap), 5, UInt8(0x20))


def encode_insert_with_name_ref(
    mut out: List[UInt8], is_static: Bool, name_index: Int, value: String
):
    """Insert With Name Reference: ``1Txxxxxx`` (T static flag, 6-bit name index) followed by the value string literal.
    """
    var prefix = UInt8(0x80)
    if is_static:
        prefix |= UInt8(0x40)
    encode_integer(out, name_index, 6, prefix)
    _encode_string_literal(out, value, UInt8(0x00), 7, UInt8(0x80))


def encode_insert_with_literal_name(
    mut out: List[UInt8], name: String, value: String
):
    """Insert With Literal Name: ``01Hxxxxx`` (5-bit name length) then the name + value string literals.
    """
    _encode_string_literal(out, name, UInt8(0x40), 5, UInt8(0x20))
    _encode_string_literal(out, value, UInt8(0x00), 7, UInt8(0x80))


def encode_duplicate(mut out: List[UInt8], rel_index: Int):
    """Duplicate: ``000xxxxx`` (5-bit relative index)."""
    encode_integer(out, rel_index, 5, UInt8(0x00))


def apply_encoder_instructions(
    mut table: QpackDynamicTable, buf: Span[UInt8, _]
) raises -> Int:
    """Replay a complete encoder-stream byte buffer into ``table``."""
    var pos = 0
    var inserts = 0
    while pos < len(buf):
        var step = _apply_one_encoder_instruction(table, buf, pos)
        inserts += step[0]
        pos = step[1]
    return inserts


comptime _QPACK_INT_MAX: UInt64 = (UInt64(1) << 62) - UInt64(1)


def _decode_qpack_int(
    buf: Span[UInt8, _], offset: Int, prefix_bits: Int, err_tag: String
) raises -> Tuple[UInt64, Int]:
    """Decode a 62-bit RFC 7541 / RFC 9204 prefix integer without mutating the
    pinned HPACK 32-bit decoder. Truncated inputs raise ``qpack: truncated``;
    integers >= 2^62 raise ``<err_tag>: integer overflow``."""
    if offset >= len(buf):
        raise Error("qpack: truncated integer")
    var mask = UInt64((1 << prefix_bits) - 1)
    var val = UInt64(buf[offset]) & mask
    var pos = offset + 1
    if val < mask:
        return Tuple[UInt64, Int](val, pos)
    var shift: UInt64 = 0
    while True:
        if pos >= len(buf):
            raise Error("qpack: truncated integer")
        var b = buf[pos]
        pos += 1
        var low = UInt64(b & UInt8(0x7F))
        if shift >= UInt64(63) or (low > UInt64(0) and shift >= UInt64(62)):
            raise Error(err_tag + ": integer overflow")
        var add = low << shift
        if (add >> shift) != low or add > _QPACK_INT_MAX - val:
            raise Error(err_tag + ": integer overflow")
        val += add
        if (b & UInt8(0x80)) == UInt8(0):
            return Tuple[UInt64, Int](val, pos)
        shift += UInt64(7)


def apply_encoder_instructions_partial(
    mut table: QpackDynamicTable, buf: Span[UInt8, _]
) raises -> Tuple[Int, Int]:
    """Like :func:`apply_encoder_instructions` but tolerant of a chunk boundary mid-instruction: applies every whole instruction and
    """
    var consumed = 0
    var inserts = 0
    while consumed < len(buf):
        var instr_start = consumed
        var before_inserts = inserts
        try:
            var step = _apply_one_encoder_instruction(table, buf, instr_start)
            inserts += step[0]
            consumed = step[1]
        except e:
            var msg = String(e)
            if "QPACK_ENCODER_STREAM_ERROR" in msg:
                raise e^
            if "literal is not valid UTF-8" in msg:
                raise Error(
                    "QPACK_ENCODER_STREAM_ERROR: literal is not valid UTF-8"
                )
            if "overflow" in msg or "huffman" in msg or "Huffman" in msg:
                raise Error("QPACK_ENCODER_STREAM_ERROR: " + msg)
            inserts = before_inserts
            consumed = instr_start
            break
    return Tuple[Int, Int](inserts, consumed)


def _relative_to_abs(table: QpackDynamicTable, rel: Int) raises -> UInt64:
    """Resolve an encoder-stream relative index (RFC 9204 section 3.2.5: 0 is the most recent insert) to an absolute index.
    """
    var live = UInt64(len(table.entries))
    if rel < 0 or UInt64(rel) >= live:
        raise Error(
            "QPACK_ENCODER_STREAM_ERROR: relative index "
            + String(rel)
            + " names no live dynamic-table entry"
        )
    return table.insert_count() - 1 - UInt64(rel)


def _apply_one_encoder_instruction(
    mut table: QpackDynamicTable, buf: Span[UInt8, _], pos: Int
) raises -> Tuple[Int, Int]:
    """Apply the single encoder instruction at ``pos``; return ``(inserts, new_pos)``.
    """
    var b0 = buf[pos]
    if (b0 & UInt8(0x80)) != UInt8(0):
        var is_static = (b0 & UInt8(0x40)) != UInt8(0)
        var ip = _decode_qpack_int(
            buf, pos, 6, String("QPACK_ENCODER_STREAM_ERROR")
        )
        var name: String
        if is_static:
            if ip[0] >= UInt64(QPACK_STATIC_TABLE_SIZE):
                raise Error(
                    "QPACK_ENCODER_STREAM_ERROR: static name index out of range"
                )
            name = String(static_name(Int(ip[0])))
        else:
            if ip[0] >= UInt64(len(table.entries)):
                raise Error(
                    "QPACK_ENCODER_STREAM_ERROR: relative index out of range"
                )
            name = table.get_abs(_relative_to_abs(table, Int(ip[0]))).name
        var lit = _decode_string_literal(buf, ip[1], 7, UInt8(0x80))
        if not table.insert(QpackHeader(name, lit[0])):
            raise Error("QPACK_ENCODER_STREAM_ERROR: insert exceeds capacity")
        return Tuple[Int, Int](1, lit[1])
    elif (b0 & UInt8(0x40)) != UInt8(0):
        var name_lit = _decode_string_literal(buf, pos, 5, UInt8(0x20))
        var value_lit = _decode_string_literal(buf, name_lit[1], 7, UInt8(0x80))
        if not table.insert(QpackHeader(name_lit[0], value_lit[0])):
            raise Error("QPACK_ENCODER_STREAM_ERROR: insert exceeds capacity")
        return Tuple[Int, Int](1, value_lit[1])
    elif (b0 & UInt8(0x20)) != UInt8(0):
        var ip = _decode_qpack_int(
            buf, pos, 5, String("QPACK_ENCODER_STREAM_ERROR")
        )
        table.set_capacity(ip[0])
        return Tuple[Int, Int](0, ip[1])
    else:
        var ip = _decode_qpack_int(
            buf, pos, 5, String("QPACK_ENCODER_STREAM_ERROR")
        )
        if ip[0] >= UInt64(len(table.entries)):
            raise Error(
                "QPACK_ENCODER_STREAM_ERROR: duplicate index out of range"
            )
        var dup = table.get_abs(_relative_to_abs(table, Int(ip[0])))
        if not table.insert(dup^):
            raise Error(
                "QPACK_ENCODER_STREAM_ERROR: duplicate exceeds capacity"
            )
        return Tuple[Int, Int](1, ip[1])


def apply_decoder_instructions_partial(
    buf: Span[UInt8, _], server_insert_count: UInt64 = UInt64(0)
) raises -> Int:
    """Validate peer QPACK decoder-stream instructions (RFC 9204 §4.4).
    Returns the number of bytes consumed; stops cleanly on a truncated
    instruction and raises ``QPACK_DECODER_STREAM_ERROR`` on protocol violations.
    """
    var consumed = 0
    while consumed < len(buf):
        var start = consumed
        var b0 = buf[start]
        try:
            if (b0 & UInt8(0x80)) != UInt8(0):
                var ip = _decode_qpack_int(
                    buf, start, 7, String("QPACK_DECODER_STREAM_ERROR")
                )
                # RFC 9204 §4.4.1: Section Acknowledgment for a stream with no
                # outstanding dynamic-table references is QPACK_DECODER_STREAM_ERROR.
                if server_insert_count == UInt64(0):
                    raise Error(
                        "QPACK_DECODER_STREAM_ERROR: section acknowledgment"
                        " with no dynamic table inserts"
                    )
                consumed = ip[1]
            elif (b0 & UInt8(0x40)) != UInt8(0):
                var ip = _decode_qpack_int(
                    buf, start, 6, String("QPACK_DECODER_STREAM_ERROR")
                )
                consumed = ip[1]
            else:
                var ip = _decode_qpack_int(
                    buf, start, 6, String("QPACK_DECODER_STREAM_ERROR")
                )
                # RFC 9204 §4.4.3: increment of 0 or exceeding known inserts
                # is QPACK_DECODER_STREAM_ERROR.
                if ip[0] == UInt64(0) or ip[0] > server_insert_count:
                    raise Error(
                        "QPACK_DECODER_STREAM_ERROR: invalid insert count"
                        " increment "
                        + String(ip[0])
                    )
                consumed = ip[1]
        except e:
            var msg = String(e)
            if "QPACK_DECODER_STREAM_ERROR" in msg:
                raise e^
            consumed = start
            break
    return consumed


comptime DEC_INSTR_SECTION_ACK: Int = 0
comptime DEC_INSTR_STREAM_CANCEL: Int = 1
comptime DEC_INSTR_INSERT_COUNT_INCREMENT: Int = 2


def encode_section_ack(mut out: List[UInt8], stream_id: Int):
    """Section Acknowledgment: ``1xxxxxxx`` (7-bit stream id)."""
    encode_integer(out, stream_id, 7, UInt8(0x80))


def encode_stream_cancel(mut out: List[UInt8], stream_id: Int):
    """Stream Cancellation: ``01xxxxxx`` (6-bit stream id)."""
    encode_integer(out, stream_id, 6, UInt8(0x40))


def encode_insert_count_increment(mut out: List[UInt8], increment: Int):
    """Insert Count Increment: ``00xxxxxx`` (6-bit increment)."""
    encode_integer(out, increment, 6, UInt8(0x00))


@fieldwise_init
struct DecoderInstruction(Copyable):
    """A parsed decoder-stream instruction: ``kind`` is one of the ``DEC_INSTR_*`` constants, ``value`` is the stream id or increment,
    """

    var kind: Int
    var value: UInt64
    var offset: Int


def parse_decoder_instruction(
    buf: Span[UInt8, _], offset: Int
) raises -> DecoderInstruction:
    """Parse one decoder-stream instruction at ``offset``."""
    if offset >= len(buf):
        raise Error("qpack: decoder instruction truncated")
    var b0 = buf[offset]
    if (b0 & UInt8(0x80)) != UInt8(0):
        var ip = decode_integer(buf, offset, 7)
        return DecoderInstruction(
            DEC_INSTR_SECTION_ACK, UInt64(ip.value), ip.offset
        )
    if (b0 & UInt8(0x40)) != UInt8(0):
        var ip = decode_integer(buf, offset, 6)
        return DecoderInstruction(
            DEC_INSTR_STREAM_CANCEL, UInt64(ip.value), ip.offset
        )
    var ip = decode_integer(buf, offset, 6)
    return DecoderInstruction(
        DEC_INSTR_INSERT_COUNT_INCREMENT, UInt64(ip.value), ip.offset
    )


def encode_field_section_dynamic(
    headers: List[QpackHeader],
    table: QpackDynamicTable,
    mut out: List[UInt8],
) raises:
    """Encode a field section that may reference ``table`` entries."""
    var max_abs: Int = -1
    # First pass: decide ric (max referenced abs + 1).
    for i in range(len(headers)):
        var idx = table.find(headers[i])
        if idx < 0:
            idx = table.find_name(headers[i].name)
        if idx > max_abs:
            max_abs = idx
    var ric: UInt64 = 0
    if max_abs >= 0:
        ric = UInt64(max_abs) + 1
    var base = ric
    var enc_ric = encode_required_insert_count(ric, table.max_entries())
    encode_integer(out, Int(enc_ric), 8, UInt8(0x00))
    # Sign=0, Delta Base=0 -> Base == Required Insert Count.
    out.append(UInt8(0x00))
    for i in range(len(headers)):
        var h = headers[i].copy()
        var dyn_full = table.find(h)
        if dyn_full >= 0:
            # Indexed Field Line (dynamic, pre-base): 1Txxxxxx, T=0.
            var rel = Int(base) - 1 - dyn_full
            encode_integer(out, rel, 6, UInt8(0x80))
            continue
        var dyn_name = table.find_name(h.name)
        if dyn_name >= 0:
            # Literal With Name Reference (dynamic): 01NTxxxx, T=0.
            var rel = Int(base) - 1 - dyn_name
            encode_integer(out, rel, 4, UInt8(0x40))
            _encode_string_literal(out, h.value, UInt8(0x00), 7, UInt8(0x80))
            continue
        # Static-table fallbacks.
        var s_full = static_table_find(h.name, h.value)
        if s_full >= 0:
            encode_integer(out, s_full, 6, UInt8(0xC0))
            continue
        var s_name = static_table_find_name(h.name)
        if s_name >= 0:
            encode_integer(out, s_name, 4, UInt8(0x50))
            _encode_string_literal(out, h.value, UInt8(0x00), 7, UInt8(0x80))
            continue
        _encode_string_literal(out, h.name, UInt8(0x20), 3, UInt8(0x08))
        _encode_string_literal(out, h.value, UInt8(0x00), 7, UInt8(0x80))


def _pre_base_abs(base: UInt64, ric: UInt64, rel: Int) raises -> UInt64:
    """Absolute index of a pre-base relative index (RFC 9204 4.5.2): it must name an entry below Base and below the Required Insert Count.
    """
    if rel < 0 or UInt64(rel) >= base:
        raise Error(
            "qpack: QPACK_DECOMPRESSION_FAILED: relative index "
            + String(rel)
            + " not below Base "
            + String(base)
        )
    var abs_idx = base - 1 - UInt64(rel)
    if abs_idx >= ric:
        raise Error(
            "qpack: QPACK_DECOMPRESSION_FAILED: absolute index "
            + String(abs_idx)
            + " not below Required Insert Count "
            + String(ric)
        )
    return abs_idx


def _post_base_abs(base: UInt64, ric: UInt64, ip: Int) raises -> UInt64:
    """Absolute index of a post-base index (RFC 9204 4.5.3): ``base + ip`` must stay below the Required Insert Count (QPACK-01).
    """
    if ip < 0 or UInt64(ip) >= ric or base >= ric - UInt64(ip):
        raise Error(
            "qpack: QPACK_DECOMPRESSION_FAILED: post-base index "
            + String(ip)
            + " with Base "
            + String(base)
            + " reaches the Required Insert Count "
            + String(ric)
        )
    return base + UInt64(ip)


def decode_field_section_dynamic(
    buf: Span[UInt8, _],
    table: QpackDynamicTable,
    max_field_section_size: UInt64 = QPACK_DEFAULT_MAX_FIELD_SECTION_SIZE,
) raises -> List[QpackHeader]:
    """Decode a field section against ``table``, resolving dynamic indexed / name-reference / post-base lines (RFC 9204 section 4.5).
    """
    var headers = List[QpackHeader](capacity=16)
    var used = UInt64(0)
    if len(buf) < 2:
        raise Error("qpack: field section prefix truncated")
    var ric_enc = decode_integer(buf, 0, 8)
    var ric = decode_required_insert_count(
        UInt64(ric_enc.value), table.insert_count(), table.max_entries()
    )
    if ric_enc.offset >= len(buf):
        raise Error(
            "qpack: QPACK_DECOMPRESSION_FAILED: field section prefix"
            " truncated before Sign / Delta Base"
        )
    # Sign + Delta Base (1-bit sign + 7-bit prefix).
    var sign_set = (buf[ric_enc.offset] & UInt8(0x80)) != UInt8(0)
    var delta = decode_integer(buf, ric_enc.offset, 7)
    var base: UInt64
    if sign_set:
        # RFC 9204 4.5.1.2: Sign 1 with Required Insert Count <= Delta
        if UInt64(delta.value) >= ric:
            raise Error(
                "qpack: QPACK_DECOMPRESSION_FAILED: Delta Base "
                + String(delta.value)
                + " not below Required Insert Count "
                + String(ric)
            )
        base = ric - UInt64(delta.value) - 1
    else:
        base = ric + UInt64(delta.value)
    # Blocked-stream guard: a reference past what we've received fails.
    if ric > table.insert_count():
        raise Error("qpack: field section blocked on missing inserts")
    var pos = delta.offset
    while pos < len(buf):
        var b0 = buf[pos]
        if (b0 & UInt8(0x80)) != UInt8(0):
            # Indexed Field Line: 1Txxxxxx
            var t_static = (b0 & UInt8(0x40)) != UInt8(0)
            var ip = decode_integer(buf, pos, 6)
            if t_static:
                if ip.value < 0 or ip.value >= QPACK_STATIC_TABLE_SIZE:
                    raise Error("qpack: static index out of range")
                var sname = String(static_name(ip.value))
                var svalue = String(static_value(ip.value))
                _charge_field(
                    used,
                    sname.byte_length(),
                    svalue.byte_length(),
                    max_field_section_size,
                )
                headers.append(QpackHeader(sname^, svalue^))
            else:
                var dyn = table.get_abs(_pre_base_abs(base, ric, ip.value))
                _charge_field(
                    used,
                    dyn.name.byte_length(),
                    dyn.value.byte_length(),
                    max_field_section_size,
                )
                headers.append(dyn^)
            pos = ip.offset
            continue
        if (b0 & UInt8(0x40)) != UInt8(0):
            # Literal Field Line With Name Reference: 01NTxxxx
            var t_static = (b0 & UInt8(0x10)) != UInt8(0)
            var ip = decode_integer(buf, pos, 4)
            var name: String
            if t_static:
                if ip.value < 0 or ip.value >= QPACK_STATIC_TABLE_SIZE:
                    raise Error("qpack: static name index out of range")
                name = String(static_name(ip.value))
            else:
                name = table.get_abs(_pre_base_abs(base, ric, ip.value)).name
            var lit = _decode_string_literal(buf, ip.offset, 7, UInt8(0x80))
            _charge_field(
                used,
                name.byte_length(),
                lit[0].byte_length(),
                max_field_section_size,
            )
            headers.append(QpackHeader(name, lit[0]))
            pos = lit[1]
            continue
        if (b0 & UInt8(0x20)) != UInt8(0):
            # Literal Field Line With Literal Name: 001Nhxxx
            var name_lit = _decode_string_literal(buf, pos, 3, UInt8(0x08))
            var value_lit = _decode_string_literal(
                buf, name_lit[1], 7, UInt8(0x80)
            )
            _charge_field(
                used,
                name_lit[0].byte_length(),
                value_lit[0].byte_length(),
                max_field_section_size,
            )
            headers.append(QpackHeader(name_lit[0], value_lit[0]))
            pos = value_lit[1]
            continue
        if (b0 & UInt8(0x10)) != UInt8(0):
            # Indexed Field Line With Post-Base Index: 0001xxxx
            var ip = decode_integer(buf, pos, 4)
            var dyn = table.get_abs(_post_base_abs(base, ric, ip.value))
            _charge_field(
                used,
                dyn.name.byte_length(),
                dyn.value.byte_length(),
                max_field_section_size,
            )
            headers.append(dyn^)
            pos = ip.offset
            continue
        # Literal Field Line With Post-Base Name Reference: 0000Nxxx
        var ip = decode_integer(buf, pos, 3)
        var name = table.get_abs(_post_base_abs(base, ric, ip.value)).name
        var lit = _decode_string_literal(buf, ip.offset, 7, UInt8(0x80))
        _charge_field(
            used,
            name.byte_length(),
            lit[0].byte_length(),
            max_field_section_size,
        )
        headers.append(QpackHeader(name, lit[0]))
        pos = lit[1]
    return headers^


struct QpackDecoder(Copyable):
    """Owns the inbound dynamic table + the Insert Count Increment owed back to the peer on the decoder stream.
    """

    var table: QpackDynamicTable
    var pending_increment: Int

    def __init__(out self, capacity: UInt64 = 0):
        self.table = QpackDynamicTable(capacity)
        self.pending_increment = 0

    def feed_encoder_stream(mut self, buf: Span[UInt8, _]) raises -> Int:
        """Apply encoder-stream bytes; accumulate the Insert Count Increment to send.
        """
        var n = apply_encoder_instructions(self.table, buf)
        self.pending_increment += n
        return n

    def take_increment(mut self, mut out: List[UInt8]) -> Bool:
        """Emit a pending Insert Count Increment onto the decoder stream (if any).
        """
        if self.pending_increment <= 0:
            return False
        encode_insert_count_increment(out, self.pending_increment)
        self.pending_increment = 0
        return True

    def decode(
        self,
        buf: Span[UInt8, _],
        max_field_section_size: UInt64 = QPACK_DEFAULT_MAX_FIELD_SECTION_SIZE,
    ) raises -> List[QpackHeader]:
        """Decode a field section against the dynamic table, capped at ``max_field_section_size`` decoded bytes.
        """
        return decode_field_section_dynamic(
            buf, self.table, max_field_section_size
        )


struct QpackEncoder(Copyable):
    """Owns the outbound dynamic table; ``insert`` appends an encoder-stream instruction and updates the local table mirror.
    """

    var table: QpackDynamicTable

    def __init__(out self, capacity: UInt64 = 0):
        self.table = QpackDynamicTable(capacity)

    def set_capacity(mut self, cap: UInt64, mut enc_stream: List[UInt8]) raises:
        encode_set_capacity(enc_stream, cap)
        self.table.set_capacity(cap)

    def insert(
        mut self, name: String, value: String, mut enc_stream: List[UInt8]
    ) -> Bool:
        """Insert (name, value), emitting an Insert With Literal Name instruction.
        """
        var h = QpackHeader(name, value)
        if self.table.size + entry_size(h) > self.table.capacity:
            return False
        encode_insert_with_literal_name(enc_stream, name, value)
        return self.table.insert(h^)

    def encode(self, headers: List[QpackHeader], mut out: List[UInt8]) raises:
        """Encode a field section against no dynamic entries (Required Insert Count 0): static references and literals only, until
        """
        var no_entries = QpackDynamicTable(UInt64(0))
        encode_field_section_dynamic(headers, no_entries, out)
