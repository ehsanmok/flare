"""Happy-eyeballs HTTP/3-vs-HTTP/2 *connection* race."""

from std.memory import Layout, Pointer, alloc

from flare.runtime._thread import ThreadHandle, _OpaquePtr, _null_ptr


comptime RACE_NONE: Int = -1
"""Neither leg established a connection."""
comptime RACE_H2: Int = 0
"""The h2/h1 TLS leg connected (h3 did not, or lost)."""
comptime RACE_H3: Int = 1
"""The h3/QUIC leg connected (preferred winner)."""


# A connect leg establishes (and, for h3, pools) the connection for one
# protocol. Args: ``(client_addr, is_h3, url) -> Bool`` (True on a
# successful establish). The URL is passed as a String (re-parsed in the
# leg) because Url is move-only and each leg needs its own copy. ``thin``
# (non-capturing) so it can be stored in a struct field and passed as a
# value; supplied by the client module so this file needs no HttpClient
# import (avoids an import cycle).
comptime _ConnectFn = def(Int, Bool, String) raises thin -> Bool


struct _RaceResult(Movable):
    """One leg's outcome: whether the connection established, plus an error message on failure.
    """

    var ok: Bool
    var err: String

    def __init__(out self):
        self.ok = False
        self.err = String("")


struct _RaceArg(Movable):
    """Inputs handed to one race worker."""

    var leg: _ConnectFn
    var client_addr: Int
    var result_addr: Int
    var is_h3: Bool
    var url: String

    def __init__(
        out self,
        leg: _ConnectFn,
        client_addr: Int,
        result_addr: Int,
        is_h3: Bool,
        url: String,
    ):
        self.leg = leg
        self.client_addr = client_addr
        self.result_addr = result_addr
        self.is_h3 = is_h3
        self.url = url


def _race_worker(arg: _OpaquePtr) -> _OpaquePtr:
    """Pthread start routine: establish one leg's connection via the stored ``leg`` function and stash the outcome.
    """
    var a = arg.unsafe_bitcast[_RaceArg]()
    var result = Pointer[_RaceResult, MutUntrackedOrigin](
        unsafe_from_address=a[].result_addr
    )
    try:
        result[].ok = a[].leg(a[].client_addr, a[].is_h3, a[].url)
    except e:
        result[].err = String(e)
    return _null_ptr()


def race_http3_h2_connect(
    leg: _ConnectFn,
    client_addr: Int,
    url: String,
) raises -> Int:
    """Race the h3 and h2/h1 connection legs concurrently and return the winning protocol (:data:`RACE_H3` preferred, then :data:`RACE_H2`,
    """
    var h3_res = alloc(Layout[_RaceResult](count=1)).unsafe_leak()
    h3_res.unsafe_write(_RaceResult())
    var h2_res = alloc(Layout[_RaceResult](count=1)).unsafe_leak()
    h2_res.unsafe_write(_RaceResult())

    var h3_arg = alloc(Layout[_RaceArg](count=1)).unsafe_leak()
    h3_arg.unsafe_write(_RaceArg(leg, client_addr, Int(h3_res), True, url))
    var h2_arg = alloc(Layout[_RaceArg](count=1)).unsafe_leak()
    h2_arg.unsafe_write(_RaceArg(leg, client_addr, Int(h2_res), False, url))

    var h3_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(h3_arg)
    )
    var h2_ptr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(h2_arg)
    )

    var h3_thread = ThreadHandle.spawn[_race_worker](h3_ptr)
    var h2_thread = ThreadHandle.spawn[_race_worker](h2_ptr)

    # Join is a happens-before barrier: after both return, the result
    # cells are safe to read without atomics, and no worker outlives
    # its handle.
    h3_thread.join()
    h2_thread.join()

    var winner = RACE_NONE
    if h3_res[].ok:
        winner = RACE_H3
    elif h2_res[].ok:
        winner = RACE_H2

    h3_arg.unsafe_deinit_pointee()
    h3_arg.unsafe_free()
    h2_arg.unsafe_deinit_pointee()
    h2_arg.unsafe_free()
    h3_res.unsafe_deinit_pointee()
    h3_res.unsafe_free()
    h2_res.unsafe_deinit_pointee()
    h2_res.unsafe_free()

    return winner
