"""QUIC transport-parameter codec (RFC 9000 §18 + §19.1.1)."""

from std.collections import List, Optional
from std.collections.span import Span

from .varint import (
    Varint,
    decode_varint,
    encode_varint,
    varint_encoded_length,
)


# ── Parameter id constants (RFC 9000 §18.2 master table) ──────────────────


comptime _MAX_STREAMS_LIMIT: UInt64 = UInt64(1) << 60
"""RFC 9000 §18.2: initial_max_streams_* cannot exceed 2^60."""

comptime TP_ID_ORIGINAL_DCID: Int = 0x00
comptime TP_ID_MAX_IDLE_TIMEOUT: Int = 0x01
comptime TP_ID_STATELESS_RESET_TOKEN: Int = 0x02
comptime TP_ID_MAX_UDP_PAYLOAD_SIZE: Int = 0x03
comptime TP_ID_INITIAL_MAX_DATA: Int = 0x04
comptime TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: Int = 0x05
comptime TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: Int = 0x06
comptime TP_ID_INITIAL_MAX_STREAM_DATA_UNI: Int = 0x07
comptime TP_ID_INITIAL_MAX_STREAMS_BIDI: Int = 0x08
comptime TP_ID_INITIAL_MAX_STREAMS_UNI: Int = 0x09
comptime TP_ID_ACK_DELAY_EXPONENT: Int = 0x0A
comptime TP_ID_MAX_ACK_DELAY: Int = 0x0B
comptime TP_ID_DISABLE_ACTIVE_MIGRATION: Int = 0x0C
comptime TP_ID_PREFERRED_ADDRESS: Int = 0x0D
comptime TP_ID_ACTIVE_CONNECTION_ID_LIMIT: Int = 0x0E
comptime TP_ID_INITIAL_SCID: Int = 0x0F
comptime TP_ID_RETRY_SCID: Int = 0x10
comptime TP_ID_MAX_DATAGRAM_FRAME_SIZE: Int = 0x20
"""RFC 9221 §3: max DATAGRAM frame size the endpoint will accept."""
comptime TP_ID_MIN_ACK_DELAY: Int = 0xFF04DE1B
"""The draft-ietf-quic-ack-frequency minimum: the smallest ACK delay (microseconds)"""

# Default values from RFC 9000 §18.2 (used when a parameter is
# absent on the wire). Encoders should NOT emit a parameter whose
# value equals the default; the receiver assumes the default for
# any absent id.
comptime DEFAULT_MAX_UDP_PAYLOAD_SIZE: UInt64 = UInt64(65527)
comptime DEFAULT_ACK_DELAY_EXPONENT: UInt64 = UInt64(3)
comptime DEFAULT_MAX_ACK_DELAY: UInt64 = UInt64(25)
comptime DEFAULT_ACTIVE_CONNECTION_ID_LIMIT: UInt64 = UInt64(2)


# ── Typed parameter carrier ────────────────────────────────────────────────


@fieldwise_init
struct TransportParameters(Copyable):
    """Decoded QUIC transport parameters (RFC 9000 §18)."""

    var original_destination_connection_id: List[UInt8]
    var max_idle_timeout: Optional[UInt64]
    var stateless_reset_token: List[UInt8]
    var max_udp_payload_size: Optional[UInt64]
    var initial_max_data: Optional[UInt64]
    var initial_max_stream_data_bidi_local: Optional[UInt64]
    var initial_max_stream_data_bidi_remote: Optional[UInt64]
    var initial_max_stream_data_uni: Optional[UInt64]
    var initial_max_streams_bidi: Optional[UInt64]
    var initial_max_streams_uni: Optional[UInt64]
    var ack_delay_exponent: Optional[UInt64]
    var max_ack_delay: Optional[UInt64]
    var disable_active_migration: Bool
    var active_connection_id_limit: Optional[UInt64]
    var initial_source_connection_id: List[UInt8]
    var retry_source_connection_id: List[UInt8]
    var max_datagram_frame_size: Optional[UInt64]
    """RFC 9221 §3 max_datagram_frame_size (id 0x20)."""
    var min_ack_delay: Optional[UInt64]


def empty_transport_parameters() -> TransportParameters:
    """Return a :class:`TransportParameters` with every field cleared (every Optional is ``None`` and every byte buffer is
    """
    return TransportParameters(
        original_destination_connection_id=List[UInt8](),
        max_idle_timeout=None,
        stateless_reset_token=List[UInt8](),
        max_udp_payload_size=None,
        initial_max_data=None,
        initial_max_stream_data_bidi_local=None,
        initial_max_stream_data_bidi_remote=None,
        initial_max_stream_data_uni=None,
        initial_max_streams_bidi=None,
        initial_max_streams_uni=None,
        ack_delay_exponent=None,
        max_ack_delay=None,
        disable_active_migration=False,
        active_connection_id_limit=None,
        initial_source_connection_id=List[UInt8](),
        retry_source_connection_id=List[UInt8](),
        max_datagram_frame_size=None,
        min_ack_delay=None,
    )


# ── Peer send-limit view ───────────────────────────────────────────────────


@fieldwise_init
struct PeerSendLimits(Copyable):
    """The subset of a peer's transport parameters that constrains what"""

    var max_data: UInt64
    var max_stream_data_bidi_remote: UInt64
    var max_stream_data_uni: UInt64
    var max_udp_payload_size: UInt64
    var max_datagram_frame_size: UInt64
    var max_streams_bidi: UInt64
    var max_streams_uni: UInt64


def _opt_or(value: Optional[UInt64], default: UInt64) -> UInt64:
    """Return ``value`` if populated, else the RFC default."""
    if Bool(value):
        return value.value()
    return default


def derive_peer_send_limits(params: TransportParameters) -> PeerSendLimits:
    """Project a decoded :class:`TransportParameters` onto the send-constraining :class:`PeerSendLimits` view, applying the
    """
    return PeerSendLimits(
        max_data=_opt_or(params.initial_max_data, UInt64(0)),
        max_stream_data_bidi_remote=_opt_or(
            params.initial_max_stream_data_bidi_remote, UInt64(0)
        ),
        max_stream_data_uni=_opt_or(
            params.initial_max_stream_data_uni, UInt64(0)
        ),
        max_udp_payload_size=_opt_or(
            params.max_udp_payload_size, DEFAULT_MAX_UDP_PAYLOAD_SIZE
        ),
        max_datagram_frame_size=_opt_or(
            params.max_datagram_frame_size, UInt64(0)
        ),
        max_streams_bidi=_opt_or(params.initial_max_streams_bidi, UInt64(0)),
        max_streams_uni=_opt_or(params.initial_max_streams_uni, UInt64(0)),
    )


# ── Encoder helpers ────────────────────────────────────────────────────────


def _emit_varint_param(mut out: List[UInt8], id: Int, value: UInt64) raises:
    """Emit one varint-valued parameter (``varint(id) || varint(len) || varint(value)``).
    """
    var value_bytes = encode_varint(value)
    var id_bytes = encode_varint(UInt64(id))
    var len_bytes = encode_varint(UInt64(len(value_bytes)))
    for i in range(len(id_bytes)):
        out.append(id_bytes[i])
    for i in range(len(len_bytes)):
        out.append(len_bytes[i])
    for i in range(len(value_bytes)):
        out.append(value_bytes[i])


def _emit_bytes_param(mut out: List[UInt8], id: Int, value: List[UInt8]) raises:
    """Emit one byte-string parameter (``varint(id) || varint(len) || bytes``).
    """
    var id_bytes = encode_varint(UInt64(id))
    var len_bytes = encode_varint(UInt64(len(value)))
    for i in range(len(id_bytes)):
        out.append(id_bytes[i])
    for i in range(len(len_bytes)):
        out.append(len_bytes[i])
    for i in range(len(value)):
        out.append(value[i])


def _emit_flag_param(mut out: List[UInt8], id: Int) raises:
    """Emit one zero-length flag parameter (``varint(id) || varint(0)``)."""
    var id_bytes = encode_varint(UInt64(id))
    for i in range(len(id_bytes)):
        out.append(id_bytes[i])
    out.append(UInt8(0x00))


# ── Top-level encoder ──────────────────────────────────────────────────────


def encode_transport_parameters(
    params: TransportParameters,
) raises -> List[UInt8]:
    """Serialise ``params`` to bytes."""
    var out = List[UInt8]()
    if len(params.original_destination_connection_id) > 0:
        _emit_bytes_param(
            out,
            TP_ID_ORIGINAL_DCID,
            params.original_destination_connection_id,
        )
    if Bool(params.max_idle_timeout):
        _emit_varint_param(
            out, TP_ID_MAX_IDLE_TIMEOUT, params.max_idle_timeout.value()
        )
    if len(params.stateless_reset_token) > 0:
        if len(params.stateless_reset_token) != 16:
            raise Error(
                "quic transport_params: stateless_reset_token must be 16 bytes"
            )
        _emit_bytes_param(
            out,
            TP_ID_STATELESS_RESET_TOKEN,
            params.stateless_reset_token,
        )
    if Bool(params.max_udp_payload_size):
        _emit_varint_param(
            out,
            TP_ID_MAX_UDP_PAYLOAD_SIZE,
            params.max_udp_payload_size.value(),
        )
    if Bool(params.initial_max_data):
        _emit_varint_param(
            out, TP_ID_INITIAL_MAX_DATA, params.initial_max_data.value()
        )
    if Bool(params.initial_max_stream_data_bidi_local):
        _emit_varint_param(
            out,
            TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            params.initial_max_stream_data_bidi_local.value(),
        )
    if Bool(params.initial_max_stream_data_bidi_remote):
        _emit_varint_param(
            out,
            TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            params.initial_max_stream_data_bidi_remote.value(),
        )
    if Bool(params.initial_max_stream_data_uni):
        _emit_varint_param(
            out,
            TP_ID_INITIAL_MAX_STREAM_DATA_UNI,
            params.initial_max_stream_data_uni.value(),
        )
    if Bool(params.initial_max_streams_bidi):
        _emit_varint_param(
            out,
            TP_ID_INITIAL_MAX_STREAMS_BIDI,
            params.initial_max_streams_bidi.value(),
        )
    if Bool(params.initial_max_streams_uni):
        _emit_varint_param(
            out,
            TP_ID_INITIAL_MAX_STREAMS_UNI,
            params.initial_max_streams_uni.value(),
        )
    if Bool(params.ack_delay_exponent):
        var v = params.ack_delay_exponent.value()
        if v > UInt64(20):
            raise Error(
                "quic transport_params: ack_delay_exponent > 20"
                " (RFC 9000 §18.2)"
            )
        _emit_varint_param(out, TP_ID_ACK_DELAY_EXPONENT, v)
    if Bool(params.max_ack_delay):
        var v = params.max_ack_delay.value()
        if v >= UInt64(1 << 14):
            raise Error(
                "quic transport_params: max_ack_delay >= 2^14 ms"
                " (RFC 9000 §18.2)"
            )
        _emit_varint_param(out, TP_ID_MAX_ACK_DELAY, v)
    if params.disable_active_migration:
        _emit_flag_param(out, TP_ID_DISABLE_ACTIVE_MIGRATION)
    if Bool(params.active_connection_id_limit):
        var v = params.active_connection_id_limit.value()
        if v < UInt64(2):
            raise Error(
                "quic transport_params: active_connection_id_limit < 2"
                " (RFC 9000 §18.2)"
            )
        _emit_varint_param(out, TP_ID_ACTIVE_CONNECTION_ID_LIMIT, v)
    if len(params.initial_source_connection_id) > 0:
        _emit_bytes_param(
            out,
            TP_ID_INITIAL_SCID,
            params.initial_source_connection_id,
        )
    if len(params.retry_source_connection_id) > 0:
        _emit_bytes_param(
            out,
            TP_ID_RETRY_SCID,
            params.retry_source_connection_id,
        )
    if Bool(params.max_datagram_frame_size):
        _emit_varint_param(
            out,
            TP_ID_MAX_DATAGRAM_FRAME_SIZE,
            params.max_datagram_frame_size.value(),
        )
    if Bool(params.min_ack_delay):
        _emit_varint_param(
            out, TP_ID_MIN_ACK_DELAY, params.min_ack_delay.value()
        )
    return out^


# ── Decoder ────────────────────────────────────────────────────────────────


def _read_param_varint(data: Span[UInt8, _]) raises -> UInt64:
    """Decode a varint-shaped parameter value; rejects trailing bytes inside the parameter slice.
    """
    var v = decode_varint(data)
    if v.consumed != len(data):
        raise Error("quic transport_params: varint param has trailing bytes")
    return v.value


def decode_transport_parameters(
    buf: Span[UInt8, _]
) raises -> TransportParameters:
    """Parse a transport-parameters extension payload."""
    var out = empty_transport_parameters()
    var seen = List[Int]()
    var pos = 0
    var n = len(buf)
    while pos < n:
        var id_var = decode_varint(buf[pos:])
        pos += id_var.consumed
        if pos >= n:
            raise Error(
                "quic transport_params: truncated; missing length varint"
            )
        var len_var = decode_varint(buf[pos:])
        pos += len_var.consumed
        var value_len = Int(len_var.value)
        if pos + value_len > n:
            raise Error("quic transport_params: value truncated")
        var id = Int(id_var.value)
        # Reject duplicates (§18 -- "If an endpoint receives
        # transport parameters from its peer that contain
        # duplicates ... it MUST treat receipt as a connection
        # error of type TRANSPORT_PARAMETER_ERROR").
        for i in range(len(seen)):
            if seen[i] == id:
                raise Error("quic transport_params: duplicate id " + String(id))
        seen.append(id)
        var value = buf[pos : pos + value_len]
        pos += value_len
        if id == TP_ID_ORIGINAL_DCID:
            for i in range(value_len):
                out.original_destination_connection_id.append(value[i])
        elif id == TP_ID_MAX_IDLE_TIMEOUT:
            out.max_idle_timeout = Optional[UInt64](_read_param_varint(value))
        elif id == TP_ID_STATELESS_RESET_TOKEN:
            if value_len != 16:
                raise Error(
                    "quic transport_params: stateless_reset_token must"
                    " be 16 bytes"
                )
            for i in range(value_len):
                out.stateless_reset_token.append(value[i])
        elif id == TP_ID_MAX_UDP_PAYLOAD_SIZE:
            var v = _read_param_varint(value)
            if v < UInt64(1200):
                raise Error(
                    "quic transport_params: max_udp_payload_size < 1200"
                    " (RFC 9000 §18.2)"
                )
            out.max_udp_payload_size = Optional[UInt64](v)
        elif id == TP_ID_INITIAL_MAX_DATA:
            out.initial_max_data = Optional[UInt64](_read_param_varint(value))
        elif id == TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL:
            out.initial_max_stream_data_bidi_local = Optional[UInt64](
                _read_param_varint(value)
            )
        elif id == TP_ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE:
            out.initial_max_stream_data_bidi_remote = Optional[UInt64](
                _read_param_varint(value)
            )
        elif id == TP_ID_INITIAL_MAX_STREAM_DATA_UNI:
            out.initial_max_stream_data_uni = Optional[UInt64](
                _read_param_varint(value)
            )
        elif id == TP_ID_INITIAL_MAX_STREAMS_BIDI:
            var v = _read_param_varint(value)
            if v > _MAX_STREAMS_LIMIT:
                raise Error(
                    "quic transport_params: initial_max_streams_bidi > 2^60"
                    " (RFC 9000 §18.2)"
                )
            out.initial_max_streams_bidi = Optional[UInt64](v)
        elif id == TP_ID_INITIAL_MAX_STREAMS_UNI:
            var v = _read_param_varint(value)
            if v > _MAX_STREAMS_LIMIT:
                raise Error(
                    "quic transport_params: initial_max_streams_uni > 2^60"
                    " (RFC 9000 §18.2)"
                )
            out.initial_max_streams_uni = Optional[UInt64](v)
        elif id == TP_ID_ACK_DELAY_EXPONENT:
            var v = _read_param_varint(value)
            if v > UInt64(20):
                raise Error("quic transport_params: ack_delay_exponent > 20")
            out.ack_delay_exponent = Optional[UInt64](v)
        elif id == TP_ID_MAX_ACK_DELAY:
            var v = _read_param_varint(value)
            if v >= UInt64(1 << 14):
                raise Error("quic transport_params: max_ack_delay >= 2^14 ms")
            out.max_ack_delay = Optional[UInt64](v)
        elif id == TP_ID_DISABLE_ACTIVE_MIGRATION:
            if value_len != 0:
                raise Error(
                    "quic transport_params: disable_active_migration"
                    " must be zero-length"
                )
            out.disable_active_migration = True
        elif id == TP_ID_ACTIVE_CONNECTION_ID_LIMIT:
            var v = _read_param_varint(value)
            if v < UInt64(2):
                raise Error(
                    "quic transport_params: active_connection_id_limit < 2"
                )
            out.active_connection_id_limit = Optional[UInt64](v)
        elif id == TP_ID_PREFERRED_ADDRESS:
            # RFC 9000 §18.2: IPv4 address (4) + port (2), IPv6 address
            # (16) + port (2), CID length (1), CID (1..20), reset token
            # (16). A violation is a TRANSPORT_PARAMETER_ERROR (§7.4).
            if value_len < 25:
                raise Error(
                    "quic transport_params: preferred_address too short"
                    " (RFC 9000 §18.2)"
                )
            var pa_cid_len = Int(value[24])
            if pa_cid_len < 1 or pa_cid_len > 20:
                raise Error(
                    "quic transport_params: preferred_address connection ID"
                    " length not in 1..20 (RFC 9000 §18.2)"
                )
            if value_len != 41 + pa_cid_len:
                raise Error(
                    "quic transport_params: preferred_address length does not"
                    " match its connection ID (RFC 9000 §18.2)"
                )
        elif id == TP_ID_INITIAL_SCID:
            for i in range(value_len):
                out.initial_source_connection_id.append(value[i])
        elif id == TP_ID_RETRY_SCID:
            for i in range(value_len):
                out.retry_source_connection_id.append(value[i])
        elif id == TP_ID_MAX_DATAGRAM_FRAME_SIZE:
            out.max_datagram_frame_size = Optional[UInt64](
                _read_param_varint(value)
            )
        elif id == TP_ID_MIN_ACK_DELAY:
            out.min_ack_delay = Optional[UInt64](_read_param_varint(value))
        # Any other id is silently dropped (RFC 9000 §7.4.2).
    return out^


# ── Peer-parameter checks (RFC 9000 §7.3, §18.2) ───────────────────────────


def transport_parameter_present(buf: Span[UInt8, _], id: Int) -> Bool:
    """Whether parameter ``id`` occurs in the TLV list ``buf``."""
    var pos = 0
    var n = len(buf)
    var found = False
    try:
        while pos < n:
            var id_var = decode_varint(buf[pos:])
            pos += id_var.consumed
            if pos >= n:
                return False
            var len_var = decode_varint(buf[pos:])
            pos += len_var.consumed
            var value_len = Int(len_var.value)
            if value_len < 0 or pos + value_len > n:
                return False
            pos += value_len
            if Int(id_var.value) == id:
                found = True
    except:
        return False
    return found


def check_client_transport_params(
    buf: Span[UInt8, _], client_scid: List[UInt8]
) raises:
    """Validate the transport parameters a server received from a client."""
    var tp: TransportParameters
    try:
        tp = decode_transport_parameters(buf)
    except e:
        raise Error("QUIC TRANSPORT_PARAMETER_ERROR: client " + String(e))
    if transport_parameter_present(buf, TP_ID_ORIGINAL_DCID):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: client sent"
            " original_destination_connection_id"
        )
    if transport_parameter_present(buf, TP_ID_STATELESS_RESET_TOKEN):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: client sent stateless_reset_token"
        )
    if transport_parameter_present(buf, TP_ID_PREFERRED_ADDRESS):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: client sent preferred_address"
        )
    if transport_parameter_present(buf, TP_ID_RETRY_SCID):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: client sent"
            " retry_source_connection_id"
        )
    if not transport_parameter_present(buf, TP_ID_INITIAL_SCID):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: client sent no"
            " initial_source_connection_id"
        )
    if tp.initial_source_connection_id != client_scid:
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: client"
            " initial_source_connection_id does not match its Initial"
            " Source Connection ID"
        )


def check_server_transport_params(
    buf: Span[UInt8, _],
    first_dcid: List[UInt8],
    server_scid: List[UInt8],
    retried: Bool,
    retry_scid: List[UInt8],
) raises:
    """Validate the transport parameters a client received from a server."""
    var tp: TransportParameters
    try:
        tp = decode_transport_parameters(buf)
    except e:
        raise Error("QUIC TRANSPORT_PARAMETER_ERROR: server " + String(e))
    if (
        not transport_parameter_present(buf, TP_ID_ORIGINAL_DCID)
        or tp.original_destination_connection_id != first_dcid
    ):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: server"
            " original_destination_connection_id"
        )
    if (
        not transport_parameter_present(buf, TP_ID_INITIAL_SCID)
        or tp.initial_source_connection_id != server_scid
    ):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: server"
            " initial_source_connection_id"
        )
    var has_retry_scid = transport_parameter_present(buf, TP_ID_RETRY_SCID)
    if has_retry_scid != retried or (
        retried and tp.retry_source_connection_id != retry_scid
    ):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: server retry_source_connection_id"
        )
    if len(server_scid) == 0 and transport_parameter_present(
        buf, TP_ID_PREFERRED_ADDRESS
    ):
        raise Error(
            "QUIC TRANSPORT_PARAMETER_ERROR: server sent preferred_address"
            " with a zero-length connection ID"
        )
