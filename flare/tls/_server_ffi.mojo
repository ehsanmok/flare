"""Mojo bindings for the server-side TLS FFI helpers."""

from std.ffi import c_int, OwnedDLHandle, _get_global
from std.memory import Layout, OptionalPointer, Pointer, alloc

from ..net import _find_flare_lib
from ..net.cstr import EMPTY_PASS, EMPTY_REJECT, c_str_addr
from ..utils.dylib import dl_sym, pinned_flare_lib


# ── FFI handle wrappers ────────────────────────────────────────────────────


# ── Borrow helpers (one per FFI export) ───────────────────────────────────
#
# Every helper takes ``read lib: OwnedDLHandle`` and does both
# ``get_function`` and the call inside the borrow, so the dylib


def _do_ssl_ctx_new_server(
    imm lib: OwnedDLHandle, var cert_path: String, var key_path: String
) raises -> Int:
    var f = dl_sym[def(Int, Int) thin abi("C") -> Int](
        lib, "flare_ssl_ctx_new_server"
    )
    var cert_c = c_str_addr(cert_path, EMPTY_REJECT, "TLS certificate path")
    var key_c = c_str_addr(key_path, EMPTY_REJECT, "TLS key path")
    var addr = f(cert_c, key_c)
    _ = cert_path^
    _ = key_path^
    if addr == 0:
        raise Error("flare_ssl_ctx_new_server failed (see TLS error log)")
    return addr


def _do_ssl_ctx_free(imm lib: OwnedDLHandle, addr: Int) raises:
    var f = dl_sym[def(Int) thin abi("C") -> None](lib, "flare_ssl_ctx_free")
    f(addr)


def _do_ssl_ctx_reload(
    imm lib: OwnedDLHandle,
    addr: Int,
    var cert_path: String,
    var key_path: String,
) raises:
    var f = dl_sym[def(Int, Int, Int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_reload"
    )
    var cert_c = c_str_addr(cert_path, EMPTY_REJECT, "TLS certificate path")
    var key_c = c_str_addr(key_path, EMPTY_REJECT, "TLS key path")
    var rc = Int(f(addr, cert_c, key_c))
    # Anchor the owned buffers past the call (see _do_ssl_ctx_new_server).
    _ = cert_path^
    _ = key_path^
    if rc != 0:
        raise Error("flare_ssl_ctx_reload failed")


def _do_ssl_ctx_set_cert(
    imm lib: OwnedDLHandle,
    addr: Int,
    var host: String,
    var cert_path: String,
    var key_path: String,
) raises:
    var f = dl_sym[def(Int, Int, Int, Int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_set_cert"
    )
    var host_c = c_str_addr(host, EMPTY_PASS, "TLS certificate host")
    var cert_c = c_str_addr(cert_path, EMPTY_REJECT, "TLS certificate path")
    var key_c = c_str_addr(key_path, EMPTY_REJECT, "TLS key path")
    var rc = Int(f(addr, host_c, cert_c, key_c))
    _ = host^
    _ = cert_path^
    _ = key_path^
    if rc != 0:
        raise Error("flare_ssl_ctx_set_cert failed")


def _do_ssl_ctx_set_alpn(
    imm lib: OwnedDLHandle, addr: Int, protos: List[UInt8]
) raises:
    var f = dl_sym[def(Int, Int, c_int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_set_alpn_server"
    )
    if Int(f(addr, Int(protos.unsafe_ptr()), c_int(len(protos)))) != 0:
        raise Error("flare_ssl_ctx_set_alpn_server failed")


def _do_ssl_ctx_set_verify_client_cert(
    imm lib: OwnedDLHandle, addr: Int, var ca_path: String
) raises:
    var f = dl_sym[def(Int, Int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_set_verify_client_cert"
    )
    var ca_c = c_str_addr(ca_path, EMPTY_REJECT, "client CA bundle path")
    var rc = Int(f(addr, ca_c))
    # Anchor the owned buffer past the call (see _do_ssl_ctx_new_server).
    _ = ca_path^
    if rc != 0:
        raise Error("flare_ssl_ctx_set_verify_client_cert failed")


def _do_ssl_ctx_enable_session_tickets(
    imm lib: OwnedDLHandle, addr: Int, lifetime_s: Int
) raises:
    var f = dl_sym[def(Int, c_int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_enable_session_tickets"
    )
    if Int(f(addr, c_int(lifetime_s))) != 0:
        raise Error("flare_ssl_ctx_enable_session_tickets failed")


def _do_ssl_ctx_disable_session_tickets(
    imm lib: OwnedDLHandle, addr: Int
) raises:
    var f = dl_sym[def(Int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_disable_session_tickets"
    )
    if Int(f(addr)) != 0:
        raise Error("flare_ssl_ctx_disable_session_tickets failed")


def _do_ssl_ctx_set_min_proto(
    imm lib: OwnedDLHandle, addr: Int, version: Int
) raises:
    var f = dl_sym[def(Int, c_int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_set_min_proto"
    )
    if Int(f(addr, c_int(version))) != 0:
        raise Error("flare_ssl_ctx_set_min_proto: unsupported TLS version")


def _do_ssl_new_accept(
    imm lib: OwnedDLHandle, ctx_addr: Int, fd: Int
) raises -> Int:
    var f = dl_sym[def(Int, c_int) thin abi("C") -> Int](
        lib, "flare_ssl_new_accept"
    )
    return f(ctx_addr, c_int(fd))


def _do_ssl_do_handshake(imm lib: OwnedDLHandle, ssl_addr: Int) raises -> Int:
    var f = dl_sym[def(Int) thin abi("C") -> c_int](
        lib, "flare_ssl_do_handshake"
    )
    return Int(f(ssl_addr))


comptime SSL_IO_WANT_READ: Int = -1
comptime SSL_IO_WANT_WRITE: Int = -2
comptime SSL_IO_CLOSED: Int = -3
comptime SSL_IO_FATAL: Int = -4
comptime SSL_IO_EOF_UNCLEAN: Int = -5
comptime SSL_IO_EMPTY: Int = -6


def _do_ssl_read_ex(
    imm lib: OwnedDLHandle, ssl_addr: Int, buf_ptr: Int, buf_len: Int
) raises -> Int:
    var f = dl_sym[def(Int, Int, c_int) thin abi("C") -> c_int](
        lib, "flare_ssl_read_ex"
    )
    return Int(f(ssl_addr, buf_ptr, c_int(buf_len)))


def _do_ssl_pending(imm lib: OwnedDLHandle, ssl_addr: Int) raises -> Int:
    var f = dl_sym[def(Int) thin abi("C") -> c_int](lib, "flare_ssl_pending")
    return Int(f(ssl_addr))


def _do_ssl_has_pending(imm lib: OwnedDLHandle, ssl_addr: Int) raises -> Int:
    var f = dl_sym[def(Int) thin abi("C") -> c_int](
        lib, "flare_ssl_has_pending"
    )
    return Int(f(ssl_addr))


def _do_ssl_write_ex(
    imm lib: OwnedDLHandle, ssl_addr: Int, buf_ptr: Int, buf_len: Int
) raises -> Int:
    var f = dl_sym[def(Int, Int, c_int) thin abi("C") -> c_int](
        lib, "flare_ssl_write_ex"
    )
    return Int(f(ssl_addr, buf_ptr, c_int(buf_len)))


def _do_ssl_get_alpn_selected(
    imm lib: OwnedDLHandle, ssl_addr: Int
) raises -> String:
    var f = dl_sym[def(Int, Int, c_int) thin abi("C") -> c_int](
        lib, "flare_ssl_get_alpn_selected"
    )
    var buf = List[UInt8](capacity=64)
    buf.resize(64, UInt8(0))
    var n = Int(f(ssl_addr, Int(buf.unsafe_ptr()), c_int(64)))
    if n <= 0:
        return ""
    return String(unsafe_from_utf8=Span[UInt8, _](buf[:n]))


def _do_ssl_get_sni_host(
    imm lib: OwnedDLHandle, ssl_addr: Int
) raises -> String:
    var f = dl_sym[def(Int, Int, c_int) thin abi("C") -> c_int](
        lib, "flare_ssl_get_sni_host"
    )
    var buf = List[UInt8](capacity=256)
    buf.resize(256, UInt8(0))
    var n = Int(f(ssl_addr, Int(buf.unsafe_ptr()), c_int(256)))
    if n <= 0:
        return ""
    return String(unsafe_from_utf8=Span[UInt8, _](buf[:n]))


def _do_ssl_free(imm lib: OwnedDLHandle, ssl_addr: Int) raises:
    var f = dl_sym[def(Int) thin abi("C") -> None](lib, "flare_ssl_free")
    f(ssl_addr)


comptime _FnSslIoEx = def(Int, Int, c_int) thin abi("C") -> c_int
comptime _FnSslSetExt = def(Int, Int, c_int) thin abi("C") -> None
comptime _FnSslRbioReadExt = def(Int, Int, c_int, Int, c_int, Int) thin abi(
    "C"
) -> c_int
comptime _FnSslInt = def(Int) thin abi("C") -> c_int
comptime _FnSslIntFd = def(Int, c_int) thin abi("C") -> c_int
comptime _FnSslWriteFlush = def(Int, c_int, Int, c_int, c_int) thin abi(
    "C"
) -> c_int
comptime _FnSslWrite2Flush = def(
    Int, c_int, Int, c_int, Int, c_int, c_int
) thin abi("C") -> c_int
comptime _FnSslFree = def(Int) thin abi("C") -> None
comptime _FnSslNewAccept = def(Int, c_int) thin abi("C") -> Int
comptime _FnSslNewAcceptMem = def(Int) thin abi("C") -> Int


struct _TlsHotFns(Copyable, ImplicitlyCopyable, Movable):
    """Cached OpenSSL C-shim pointers resolved once per process."""

    var new_accept: _FnSslNewAccept
    var new_accept_mem: _FnSslNewAcceptMem
    var read_ex: _FnSslIoEx
    var read_raw_mem: _FnSslIoEx
    var write_ex: _FnSslIoEx
    var rbio_write: _FnSslIoEx
    var rbio_set_ext: _FnSslSetExt
    var rbio_finish_ext: _FnSslInt
    var rbio_read_ext: _FnSslRbioReadExt
    var wbio_pending: _FnSslInt
    var wbio_read: _FnSslIoEx
    var wbio_flush_fd: _FnSslIntFd
    var write_flush: _FnSslWriteFlush
    var write2_flush: _FnSslWrite2Flush
    var pending: _FnSslInt
    var has_pending: _FnSslInt
    var do_handshake: _FnSslInt
    var get_alpn: _FnSslIoEx
    var get_sni: _FnSslIoEx
    var free: _FnSslFree

    def __init__(out self, imm lib: OwnedDLHandle) raises:
        self.new_accept = dl_sym[_FnSslNewAccept](lib, "flare_ssl_new_accept")
        self.new_accept_mem = dl_sym[_FnSslNewAcceptMem](
            lib, "flare_ssl_new_accept_mem"
        )
        self.read_ex = dl_sym[_FnSslIoEx](lib, "flare_ssl_read_ex")
        self.read_raw_mem = dl_sym[_FnSslIoEx](lib, "flare_ssl_read_raw_mem")
        self.write_ex = dl_sym[_FnSslIoEx](lib, "flare_ssl_write_ex")
        self.rbio_write = dl_sym[_FnSslIoEx](lib, "flare_ssl_rbio_write")
        self.rbio_set_ext = dl_sym[_FnSslSetExt](lib, "flare_ssl_rbio_set_ext")
        self.rbio_finish_ext = dl_sym[_FnSslInt](
            lib, "flare_ssl_rbio_finish_ext"
        )
        self.rbio_read_ext = dl_sym[_FnSslRbioReadExt](
            lib, "flare_ssl_rbio_read_ext"
        )
        self.wbio_pending = dl_sym[_FnSslInt](lib, "flare_ssl_wbio_pending")
        self.wbio_read = dl_sym[_FnSslIoEx](lib, "flare_ssl_wbio_read")
        self.wbio_flush_fd = dl_sym[_FnSslIntFd](lib, "flare_ssl_wbio_flush_fd")
        self.write_flush = dl_sym[_FnSslWriteFlush](
            lib, "flare_ssl_write_flush"
        )
        self.write2_flush = dl_sym[_FnSslWrite2Flush](
            lib, "flare_ssl_write2_flush"
        )
        self.pending = dl_sym[_FnSslInt](lib, "flare_ssl_pending")
        self.has_pending = dl_sym[_FnSslInt](lib, "flare_ssl_has_pending")
        self.do_handshake = dl_sym[_FnSslInt](lib, "flare_ssl_do_handshake")
        self.get_alpn = dl_sym[_FnSslIoEx](lib, "flare_ssl_get_alpn_selected")
        self.get_sni = dl_sym[_FnSslIoEx](lib, "flare_ssl_get_sni_host")
        self.free = dl_sym[_FnSslFree](lib, "flare_ssl_free")


def _tls_hot_fns_init() -> OptionalPointer[NoneType, UntrackedOrigin[mut=True]]:
    try:
        var fns = _TlsHotFns(pinned_flare_lib["tls"]()[])
        var cell = alloc(Layout[_TlsHotFns](count=1)).unsafe_leak()
        cell.unsafe_write(fns^)
        return Pointer[NoneType, UntrackedOrigin[mut=True]](
            unsafe_from_address=Int(cell)
        )
    except:
        return OptionalPointer[NoneType, UntrackedOrigin[mut=True]]()


def _tls_hot_fns_keep(p: OptionalPointer[NoneType, UntrackedOrigin[mut=True]]):
    pass


def _tls_hot_fns() raises -> Pointer[_TlsHotFns, MutUntrackedOrigin]:
    """Process-wide cached OpenSSL hot-path FFI table (resolved once)."""
    var p = _get_global[
        "flare_tls_hot_fns", _tls_hot_fns_init, _tls_hot_fns_keep
    ]()
    if not p:
        raise Error("flare: cannot load libflare_tls.so")
    return Pointer[_TlsHotFns, MutUntrackedOrigin](
        unsafe_from_address=Int(p.value())
    )


struct ServerCtx(Movable):
    """Server-side ``SSL_CTX`` wrapper."""

    var _addr: Int

    var _lib: OwnedDLHandle

    def __init__(out self, var lib: OwnedDLHandle, addr: Int):
        self._lib = lib^
        self._addr = addr

    def __deinit__(deinit self):
        if self._addr != 0:
            try:
                _do_ssl_ctx_free(self._lib, self._addr)
            except:
                pass

    @staticmethod
    def new(cert_path: String, key_path: String) raises -> ServerCtx:
        """Construct a server ``SSL_CTX`` configured with TLS 1.2+ / forward-secret AEAD ciphers and the supplied cert /
        """
        var lib = OwnedDLHandle(_find_flare_lib())
        var addr = _do_ssl_ctx_new_server(lib, cert_path, key_path)
        try:
            _do_ssl_ctx_disable_session_tickets(lib, addr)
        except e:
            _do_ssl_ctx_free(lib, addr)
            raise e^
        return ServerCtx(lib^, addr)

    def reload(self, cert_path: String, key_path: String) raises:
        """Reload cert + key without restarting."""
        _do_ssl_ctx_reload(self._lib, self._addr, cert_path, key_path)

    def set_cert(
        self, host: String, cert_path: String, key_path: String
    ) raises:
        """Serve this pair to clients whose SNI is ``host`` (``""`` for the default, ``*.example.com`` for one-label wildcards),
        """
        _do_ssl_ctx_set_cert(self._lib, self._addr, host, cert_path, key_path)

    def key_matches(self) raises -> Bool:
        """Whether the context's certificate and private key match."""
        var f = dl_sym[def(Int) thin abi("C") -> c_int](
            self._lib, "flare_ssl_ctx_check_private_key"
        )
        return Int(f(self._addr)) == 1

    def set_alpn(self, protos: List[UInt8]) raises:
        """Set the wire-format ALPN protocols list."""
        _do_ssl_ctx_set_alpn(self._lib, self._addr, protos)

    def set_verify_client_cert(self, ca_path: String) raises:
        """Enable mTLS — clients must present a cert signed by a CA in ``ca_path``.
        """
        _do_ssl_ctx_set_verify_client_cert(self._lib, self._addr, ca_path)

    def enable_session_tickets(self, lifetime_s: Int) raises:
        """Turn on RFC 5077 / RFC 8446 §4.6.1 session ticket emission with the given lifetime in seconds.
        """
        _do_ssl_ctx_enable_session_tickets(self._lib, self._addr, lifetime_s)

    def disable_session_tickets(self) raises:
        """Turn session resumption off: no RFC 5077 tickets, no TLS 1.3 NewSessionTicket messages and no server-side session cache, so no
        """
        _do_ssl_ctx_disable_session_tickets(self._lib, self._addr)

    def set_min_protocol(self, version: Int) raises:
        """Refuse protocol versions below ``version`` (``TLS_PROTOCOL_TLS12`` or ``TLS_PROTOCOL_TLS13``); anything else
        """
        _do_ssl_ctx_set_min_proto(self._lib, self._addr, version)

    def addr(self) -> Int:
        """Underlying ``SSL_CTX*`` as an Int."""
        return self._addr


def server_ssl_new_accept(ctx: ServerCtx, fd: Int) raises -> Int:
    """Wrap ``SSL_new + SSL_set_fd + SSL_set_accept_state`` into a single FFI call.
    """
    return _do_ssl_new_accept(ctx._lib, ctx._addr, fd)


def server_ssl_do_handshake(ctx: ServerCtx, ssl_addr: Int) raises -> Int:
    """Drive ``SSL_accept`` one step and return the next-step code."""
    return _do_ssl_do_handshake(ctx._lib, ssl_addr)


def server_ssl_read_ex(
    ctx: ServerCtx, ssl_addr: Int, mut buf: List[UInt8], max_bytes: Int
) raises -> Int:
    """Non-blocking ``SSL_read`` of up to ``max_bytes`` into ``buf``."""
    if max_bytes <= 0:
        return 0
    var old_len = len(buf)
    buf.resize(old_len + max_bytes, UInt8(0))
    var dst = Int(buf.unsafe_ptr()) + old_len
    var n = _do_ssl_read_ex(ctx._lib, ssl_addr, dst, max_bytes)
    if n > 0:
        buf.resize(old_len + n, UInt8(0))
    else:
        buf.resize(old_len, UInt8(0))
    return n


def server_ssl_write_ex(
    ctx: ServerCtx, ssl_addr: Int, bytes: Span[UInt8, _], off: Int = 0
) raises -> Int:
    """Non-blocking ``SSL_write`` of ``bytes[off:]``."""
    var n = len(bytes) - off
    if n <= 0:
        return 0
    var ptr = Int(bytes.unsafe_ptr()) + off
    return _do_ssl_write_ex(ctx._lib, ssl_addr, ptr, n)


def server_ssl_get_alpn_selected(
    ctx: ServerCtx, ssl_addr: Int
) raises -> String:
    """Return the negotiated ALPN protocol, or empty string if none was negotiated.
    """
    return _do_ssl_get_alpn_selected(ctx._lib, ssl_addr)


def server_ssl_get_sni_host(ctx: ServerCtx, ssl_addr: Int) raises -> String:
    """Return the SNI hostname the client sent, or empty string if no SNI extension was present.
    """
    return _do_ssl_get_sni_host(ctx._lib, ssl_addr)


def server_ssl_free(ctx: ServerCtx, ssl_addr: Int) raises:
    """Release an ``SSL*`` allocated via ``server_ssl_new_accept``."""
    if ssl_addr == 0:
        return
    _do_ssl_free(ctx._lib, ssl_addr)
