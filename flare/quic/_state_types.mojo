"""QUIC stream state, the per-stream record, and the events a frame batch produces."""

from std.collections import List, Optional

from ._frame_types import (
    EcnCounts,
    CryptoFrame,
    ResetStreamFrame,
    StopSendingFrame,
    StreamFrame,
)


# ── Stream state machine (RFC 9000 §3) ─────────────────────────────────────


comptime STREAM_STATE_IDLE: Int = 0
comptime STREAM_STATE_OPEN: Int = 1
comptime STREAM_STATE_HALF_CLOSED_LOCAL: Int = 2
comptime STREAM_STATE_HALF_CLOSED_REMOTE: Int = 3
comptime STREAM_STATE_RESET_SENT: Int = 4
comptime STREAM_STATE_RESET_RECVD: Int = 5
comptime STREAM_STATE_CLOSED: Int = 6


@fieldwise_init
struct Stream(Copyable, ImplicitlyCopyable):
    """Per-stream state for one bidi or uni QUIC stream."""

    var id: UInt64
    var state: Int
    var send_offset: UInt64
    var recv_offset: UInt64
    var max_send_data: UInt64
    var max_recv_data: UInt64
    var fin_sent: Bool
    var fin_received: Bool
    # (RFC 9000 sec 3.1, 3.2), which the single ``state`` cannot show:
    var peer_reset: Bool
    var send_reset: Bool


def new_stream(id: UInt64, max_data: UInt64) -> Stream:
    """Build a fresh :class:`Stream` in the OPEN state."""
    return Stream(
        id=id,
        state=STREAM_STATE_OPEN,
        send_offset=UInt64(0),
        recv_offset=UInt64(0),
        max_send_data=max_data,
        max_recv_data=max_data,
        fin_sent=False,
        fin_received=False,
        peer_reset=False,
        send_reset=False,
    )


@fieldwise_init
struct ConnectionEvents(Copyable):
    """Per-tick output of the connection state machine."""

    var handshake_done: Bool
    var connection_closed: Bool
    var error_code: UInt64
    var finished_streams: List[UInt64]
    var new_streams: List[UInt64]
    var crypto_frames: List[CryptoFrame]
    var stream_chunks: List[StreamFrame]
    var next_deadline_us: UInt64
    var path_responses: List[List[UInt8]]
    var retire_connection_ids: List[UInt64]
    var retired_local_cids: List[UInt64]
    var path_validated: Bool
    var acked_ranges: List[UInt64]
    var datagrams: List[List[UInt8]]
    var stop_sending_resets: List[StopSendingFrame]
    var reset_streams: List[ResetStreamFrame]
    var ack_ecn: List[EcnCounts]


def empty_events() -> ConnectionEvents:
    return ConnectionEvents(
        handshake_done=False,
        connection_closed=False,
        error_code=UInt64(0),
        finished_streams=List[UInt64](),
        new_streams=List[UInt64](),
        crypto_frames=List[CryptoFrame](),
        stream_chunks=List[StreamFrame](),
        next_deadline_us=UInt64(0),
        path_responses=List[List[UInt8]](),
        retire_connection_ids=List[UInt64](),
        retired_local_cids=List[UInt64](),
        path_validated=False,
        acked_ranges=List[UInt64](),
        datagrams=List[List[UInt8]](),
        stop_sending_resets=List[StopSendingFrame](),
        reset_streams=List[ResetStreamFrame](),
        ack_ecn=List[EcnCounts](),
    )
