"""``flare.uds`` — Unix domain socket primitives."""

from .frame_mux import (
    Frame,
    FrameDemux,
    FrameKind,
    FrameMux,
    decode_frame,
    encode_frame,
)
from .listener import UnixListener, accept_uds_fd
from .stream import UnixStream
