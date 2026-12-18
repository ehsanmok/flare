"""Multi-worker QUIC: which worker owns a connection ID, and the inbox a worker forwards another worker's packets through."""

from std.collections import List
from std.ffi import c_int, c_uint
from std.memory import Layout, Pointer, alloc, stack_allocation
from std.sys.info import CompilationTarget

from flare.net import SocketAddr
from flare.net._libc import SOL_SOCKET, _setsockopt
from flare.runtime.handoff import (
    _MUTEX_BYTES,
    _mutex_init,
    _mutex_lock,
    _mutex_unlock,
)


comptime _INBOX_MAX_BYTES: Int = 4 * 1024 * 1024
comptime _SO_ATTACH_REUSEPORT_CBPF: c_int = 51

# Classic BPF opcodes (<linux/filter.h>).
comptime _BPF_LD_W_LEN: UInt16 = 0x0080
comptime _BPF_LD_B_ABS: UInt16 = 0x0030
comptime _BPF_LD_W_ABS: UInt16 = 0x0020
comptime _BPF_JMP_JGE_K: UInt16 = 0x0035
comptime _BPF_JMP_JSET_K: UInt16 = 0x0045
comptime _BPF_ALU_XOR_K: UInt16 = 0x00A4
comptime _BPF_ALU_MOD_K: UInt16 = 0x0094
comptime _BPF_RET_A: UInt16 = 0x0016
comptime _SKF_AD_RXHASH: UInt32 = 0xFFFFF014


@fieldwise_init
struct _SockFilter(Copyable, ImplicitlyCopyable):
    var code: UInt16
    var jt: UInt8
    var jf: UInt8
    var k: UInt32


@fieldwise_init
struct _SockFprog(Copyable, ImplicitlyCopyable):
    var length: UInt16
    var pad16: UInt16
    var pad32: UInt32
    var filter: Int


def cid_owner(key: List[UInt8], cid: List[UInt8], workers: Int) raises -> Int:
    """The worker that owns ``cid`` among ``workers``.

    Encodes ownership in ``cid[0] ^ key[0] mod workers`` so the Linux
    ``SO_ATTACH_REUSEPORT_CBPF`` filter can route 1-RTT and Handshake packets
    directly to the owning worker socket in kernel space with zero forwarding.
    """
    if workers <= 1 or len(cid) == 0:
        return 0
    var mask = key[0] if len(key) > 0 else UInt8(0)
    return Int(cid[0] ^ mask) % workers


def attach_quic_reuseport_cbpf(
    fd: c_int, workers: Int, key: List[UInt8]
) -> Bool:
    """Attach a Linux ``SO_ATTACH_REUSEPORT_CBPF`` filter steering QUIC packets
    by DCID byte 0 (1-RTT short header byte[1], Handshake/0-RTT byte[6]) and
    Initial packets by ``SKF_AD_CPU % workers`` directly to the owning worker.
    """
    comptime if not CompilationTarget.is_linux():
        return False
    if workers <= 1 or Int(fd) < 0:
        return False
    var secret = UInt32(key[0]) if len(key) > 0 else UInt32(0)
    var w = UInt32(workers)
    var insns = stack_allocation[19, _SockFilter]()
    # 0..1: need at least 2 bytes for short header flag + DCID[0]
    insns[unsafe_offset=0] = _SockFilter(_BPF_LD_W_LEN, 0, 0, 0)
    insns[unsafe_offset=1] = _SockFilter(_BPF_JMP_JGE_K, 0, 14, 2)
    # 2..3: byte[0] bit 7 selects Long Header (1) vs Short Header (0)
    insns[unsafe_offset=2] = _SockFilter(_BPF_LD_B_ABS, 0, 0, 0)
    insns[unsafe_offset=3] = _SockFilter(_BPF_JMP_JSET_K, 4, 0, 0x80)
    # 4..7: 1-RTT Short Header -> (byte[1] ^ secret) % workers
    insns[unsafe_offset=4] = _SockFilter(_BPF_LD_B_ABS, 0, 0, 1)
    insns[unsafe_offset=5] = _SockFilter(_BPF_ALU_XOR_K, 0, 0, secret)
    insns[unsafe_offset=6] = _SockFilter(_BPF_ALU_MOD_K, 0, 0, w)
    insns[unsafe_offset=7] = _SockFilter(_BPF_RET_A, 0, 0, 0)
    # 8..15: Long Header -> steer by DCID[0] at byte[6] (Initial has a random
    # >=8B client DCID giving uniform spread across all workers 0..w-1;
    # Handshake/0-RTT carry our minted SCID[0] steering to the exact owner).
    insns[unsafe_offset=8] = _SockFilter(_BPF_LD_W_LEN, 0, 0, 0)
    insns[unsafe_offset=9] = _SockFilter(_BPF_JMP_JGE_K, 0, 6, 7)
    insns[unsafe_offset=10] = _SockFilter(_BPF_LD_B_ABS, 0, 0, 5)
    insns[unsafe_offset=11] = _SockFilter(_BPF_JMP_JGE_K, 0, 4, 1)
    insns[unsafe_offset=12] = _SockFilter(_BPF_LD_B_ABS, 0, 0, 6)
    insns[unsafe_offset=13] = _SockFilter(_BPF_ALU_XOR_K, 0, 0, secret)
    insns[unsafe_offset=14] = _SockFilter(_BPF_ALU_MOD_K, 0, 0, w)
    insns[unsafe_offset=15] = _SockFilter(_BPF_RET_A, 0, 0, 0)
    # 16..18: short/empty-DCID fallback -> SKF_AD_RXHASH % workers
    insns[unsafe_offset=16] = _SockFilter(_BPF_LD_W_ABS, 0, 0, _SKF_AD_RXHASH)
    insns[unsafe_offset=17] = _SockFilter(_BPF_ALU_MOD_K, 0, 0, w)
    insns[unsafe_offset=18] = _SockFilter(_BPF_RET_A, 0, 0, 0)

    var prog = stack_allocation[1, _SockFprog]()
    prog[unsafe_offset=0] = _SockFprog(
        UInt16(19), UInt16(0), UInt32(0), Int(insns)
    )
    var rc = _setsockopt(
        fd,
        SOL_SOCKET,
        _SO_ATTACH_REUSEPORT_CBPF,
        prog.unsafe_bitcast[UInt8](),
        c_uint(16),
    )
    return rc == 0


struct DatagramInbox(Movable):
    """Datagrams forwarded to one worker by the others."""

    var mu: Pointer[UInt8, MutUntrackedOrigin]
    var data: List[UInt8]
    var lens: List[Int]
    var peers: List[SocketAddr]

    def __init__(out self):
        self.mu = alloc(Layout[UInt8](length=_MUTEX_BYTES)).unsafe_leak()
        for i in range(_MUTEX_BYTES):
            self.mu[unsafe_offset=i] = UInt8(0)
        _ = _mutex_init(self.mu)
        self.data = List[UInt8]()
        self.lens = List[Int]()
        self.peers = List[SocketAddr]()

    def push(mut self, datagram: Span[UInt8, _], peer: SocketAddr) -> Bool:
        """Queue one datagram; False (dropped) when the inbox is full."""
        _mutex_lock(self.mu)
        var ok = len(self.data) + len(datagram) <= _INBOX_MAX_BYTES
        if ok:
            self.data.extend(datagram)
            self.lens.append(len(datagram))
            self.peers.append(peer)
        _mutex_unlock(self.mu)
        return ok

    def take(
        mut self,
        mut data: List[UInt8],
        mut lens: List[Int],
        mut peers: List[SocketAddr],
    ):
        """Move everything queued into the (emptied) caller lists."""
        data.clear()
        lens.clear()
        peers.clear()
        _mutex_lock(self.mu)
        swap(data, self.data)
        swap(lens, self.lens)
        swap(peers, self.peers)
        _mutex_unlock(self.mu)


def new_inbox_table(workers: Int) -> Int:
    """Heap-allocate one :class:`DatagramInbox` per worker; returns the address of the table of their addresses.
    """
    var table = alloc(Layout[Int](length=workers)).unsafe_leak()
    for w in range(workers):
        var box = alloc(Layout[DatagramInbox](length=1)).unsafe_leak()
        box.unsafe_write(DatagramInbox())
        table[unsafe_offset=w] = Int(box)
    return Int(table)


def inbox_at(
    table: Int, worker: Int
) -> Pointer[DatagramInbox, MutUntrackedOrigin]:
    """The inbox of ``worker`` in a table from :func:`new_inbox_table`."""
    var t = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=table
    ).unsafe_bitcast[Int]()
    return Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=t[unsafe_offset=worker]
    ).unsafe_bitcast[DatagramInbox]()


def free_inbox_table(table: Int, workers: Int):
    """Free a table from :func:`new_inbox_table`, once no worker uses it."""
    if table == 0:
        return
    for w in range(workers):
        var box = inbox_at(table, w)
        box.unsafe_deinit_pointee()
        box.unsafe_bitcast[UInt8]().unsafe_free()
    Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=table).unsafe_free()
