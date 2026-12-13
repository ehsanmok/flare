"""`flare.tls.rustls_quic` -- rustls QUIC binding surface."""

from std.collections import List, Optional
from std.ffi import OwnedDLHandle

from ._rustls_quic_ffi import (
    _do_acceptor_new,
    _do_acceptor_free,
    _do_accept,
    _do_connector_new,
    _do_connector_new_native_roots,
    _do_connector_free,
    _do_connect,
    _do_session_free,
    _do_feed_crypto,
    _do_take_crypto,
    _do_is_handshake_complete,
    _do_alpn,
    _do_peer_transport_params,
    _do_have_keys,
    _do_install_early_keys,
    _do_is_early_data_accepted,
    _do_packet_encrypt,
    _do_packet_decrypt,
    _do_header_encrypt,
    _do_header_decrypt,
    _do_key_update,
    _do_packet_decrypt_1rtt,
    RustlsQuicPacketFns,
    _do_last_error,
    _find_rustls_quic_lib,
    _encode_alpn_wire,
)


struct QuicEncryptionLevel:
    """RFC 9001 §4.1 packet protection levels."""

    comptime INITIAL: Int = 0

    comptime EARLY_DATA: Int = 1

    comptime HANDSHAKE: Int = 2

    comptime APPLICATION: Int = 3


struct RustlsQuicConfig(Copyable, Defaultable):
    """Server-side rustls QUIC configuration carrier."""

    var cert_chain_pem: String

    var private_key_pem: String

    var alpn_protocols: List[String]

    var max_early_data_size: UInt32

    var session_resumption_enabled: Bool

    def __init__(out self):
        self.cert_chain_pem = String("")
        self.private_key_pem = String("")
        self.alpn_protocols = List[String]()
        self.max_early_data_size = UInt32(0)
        self.session_resumption_enabled = True


struct RustlsQuicError(Copyable):
    """Typed error carrier for the rustls QUIC binding."""

    var kind: Int

    var reason: String

    @staticmethod
    def not_built() -> Self:
        """The Rust crate is not built; the reactor should treat this as a configuration error (not a per-packet
        """
        return Self(
            kind=RustlsQuicErrorKind.NOT_BUILT,
            reason=String(
                "rustls QUIC binding: the rustls Rust crate"
                " (flare/tls/ffi/rustls_wrapper) is not built."
                " Run `pixi run -e dev build-rustls-quic` to"
                " build it, or `pixi install` to re-trigger the"
                " activation script."
            ),
        )

    def __init__(out self, kind: Int, reason: String):
        self.kind = kind
        self.reason = reason


struct RustlsQuicErrorKind:
    """RFC 9000 §20.2 + RFC 9001 §4.8 cryptographic-error enumeration plus the local "not built" sentinel.
    """

    comptime NOT_BUILT: Int = 0

    comptime HANDSHAKE_INCOMPLETE: Int = 1

    comptime PROTOCOL_VIOLATION: Int = 2

    comptime CERTIFICATE_INVALID: Int = 3

    comptime INTERNAL_ERROR: Int = 4


struct RustlsQuicAcceptor(Movable):
    """Factory for per-connection rustls QUIC sessions."""

    var config: RustlsQuicConfig

    var _opaque_handle: Int

    var _lib: OwnedDLHandle

    var _fns: RustlsQuicPacketFns

    def __init__(out self, var config: RustlsQuicConfig) raises:
        """Construct an acceptor from the supplied config."""
        var lib = OwnedDLHandle(_find_rustls_quic_lib())
        var cert_bytes = List[UInt8]()
        for b in config.cert_chain_pem.as_bytes():
            cert_bytes.append(b)
        var key_bytes = List[UInt8]()
        for b in config.private_key_pem.as_bytes():
            key_bytes.append(b)
        var alpn_wire = _encode_alpn_wire(config.alpn_protocols)
        var handle = _do_acceptor_new(
            lib,
            cert_bytes,
            key_bytes,
            alpn_wire,
            config.max_early_data_size,
        )
        self._fns = RustlsQuicPacketFns(lib)
        self._lib = lib^
        self._opaque_handle = handle
        self.config = config^

    def __deinit__(deinit self):
        if self._opaque_handle != 0:
            try:
                _do_acceptor_free(self._lib, self._opaque_handle)
            except:
                pass

    def free_session(self, handle: Int):
        """Release a per-connection rustls session previously produced by :func:`flare.tls._rustls_quic_ffi._do_accept`
        """
        try:
            _do_session_free(self._lib, handle)
        except:
            pass

    def accept(self, dst_cid: List[UInt8]) raises -> RustlsQuicSession:
        """Create a new per-connection session bound to the client's Destination Connection ID.
        """
        if self._opaque_handle == 0:
            var detail = _do_last_error(self._lib)
            raise Error(
                String(
                    "RustlsQuicAcceptor.accept: acceptor handle is"
                    " NULL (typically because the supplied PEM"
                    " cert or key failed to parse, or the ALPN"
                    " wire-format encoding raised); last_error="
                )
                + detail
            )
        var tp = List[UInt8]()
        var session_handle = _do_accept(self._lib, self._opaque_handle, tp)
        if session_handle == 0:
            var detail = _do_last_error(self._lib)
            raise Error(String("RustlsQuicAcceptor.accept failed: ") + detail)
        var session_lib = OwnedDLHandle(_find_rustls_quic_lib())
        return RustlsQuicSession._wrap(
            session_lib^, session_handle, dst_cid.copy()
        )


struct RustlsQuicConnector(Movable):
    """Client-role factory for per-connection rustls QUIC sessions."""

    var alpn_protocols: List[String]

    var _opaque_handle: Int

    var _lib: OwnedDLHandle

    def __init__(
        out self, ca_pem: String, var alpn_protocols: List[String]
    ) raises:
        """Build a connector from a trust-anchor PEM bundle + ALPN list."""
        var lib = OwnedDLHandle(_find_rustls_quic_lib())
        var ca_bytes = List[UInt8]()
        for b in ca_pem.as_bytes():
            ca_bytes.append(b)
        var alpn_wire = _encode_alpn_wire(alpn_protocols)
        var handle = _do_connector_new(lib, ca_bytes, alpn_wire)
        self._lib = lib^
        self._opaque_handle = handle
        self.alpn_protocols = alpn_protocols^

    def __init__(
        out self,
        var alpn_protocols: List[String],
        use_system_roots: Bool,
    ) raises:
        """Build a connector trusting the operating system's CA bundle (loaded at runtime via rustls-native-certs) instead of
        """
        var lib = OwnedDLHandle(_find_rustls_quic_lib())
        var alpn_wire = _encode_alpn_wire(alpn_protocols)
        var handle = Int(0)
        if use_system_roots:
            handle = _do_connector_new_native_roots(lib, alpn_wire)
        self._lib = lib^
        self._opaque_handle = handle
        self.alpn_protocols = alpn_protocols^

    @staticmethod
    def with_system_roots(
        var alpn_protocols: List[String],
    ) raises -> RustlsQuicConnector:
        """Build a connector trusting the OS CA bundle (rustls-native-certs) -- the public-internet h3 client path
        """
        return RustlsQuicConnector(alpn_protocols^, use_system_roots=True)

    def __deinit__(deinit self):
        if self._opaque_handle != 0:
            try:
                _do_connector_free(self._lib, self._opaque_handle)
            except:
                pass

    def free_session(self, handle: Int):
        """Release a per-connection session through the connector's pinned library handle (mirror of
        """
        try:
            _do_session_free(self._lib, handle)
        except:
            pass

    def connect(
        self,
        server_name: String,
        transport_params: List[UInt8] = List[UInt8](),
    ) raises -> RustlsQuicSession:
        """Open a client-role session against ``server_name`` (SNI)."""
        if self._opaque_handle == 0:
            var detail = _do_last_error(self._lib)
            raise Error(
                String(
                    "RustlsQuicConnector.connect: connector handle is"
                    " NULL (typically because the supplied CA PEM"
                    " failed to parse, or the ALPN wire-format"
                    " encoding raised); last_error="
                )
                + detail
            )
        var name_bytes = List[UInt8]()
        for b in server_name.as_bytes():
            name_bytes.append(b)
        var session_handle = _do_connect(
            self._lib, self._opaque_handle, name_bytes, transport_params
        )
        if session_handle == 0:
            var detail = _do_last_error(self._lib)
            raise Error(String("RustlsQuicConnector.connect failed: ") + detail)
        var session_lib = OwnedDLHandle(_find_rustls_quic_lib())
        return RustlsQuicSession._wrap(
            session_lib^, session_handle, List[UInt8]()
        )


struct RustlsQuicSession(Movable):
    """Per-connection rustls handle."""

    var dst_cid: List[UInt8]

    var _opaque_session_handle: Int

    var _lib: OwnedDLHandle

    var _fns: RustlsQuicPacketFns

    var _level: Int

    def __init__(out self, dst_cid: List[UInt8]) raises:
        """Build a session carrier with a NULL handle. Every FFI-touching method raises on a NULL handle.
        """
        self._lib = OwnedDLHandle(_find_rustls_quic_lib())
        self._fns = RustlsQuicPacketFns(self._lib)
        self.dst_cid = dst_cid.copy()
        self._opaque_session_handle = 0
        self._level = QuicEncryptionLevel.INITIAL

    def __init__(
        out self,
        var lib: OwnedDLHandle,
        handle: Int,
        var dst_cid: List[UInt8],
    ):
        """Internal: wrap a real Rust-side ``Box<Session>*`` that :meth:`RustlsQuicAcceptor.accept` just produced.
        """
        self._fns = RustlsQuicPacketFns(lib)
        self._lib = lib^
        self._opaque_session_handle = handle
        self.dst_cid = dst_cid^
        self._level = QuicEncryptionLevel.INITIAL

    @staticmethod
    def _wrap(
        var lib: OwnedDLHandle, handle: Int, var dst_cid: List[UInt8]
    ) -> Self:
        """Internal: wrap a real Rust-side ``Box<Session>*`` that :meth:`RustlsQuicAcceptor.accept` just produced.
        """
        return Self(lib^, handle, dst_cid^)

    def __deinit__(deinit self):
        if self._opaque_session_handle != 0:
            try:
                _do_session_free(self._lib, self._opaque_session_handle)
            except:
                pass

    def feed_crypto(mut self, level: Int, data: List[UInt8]) raises:
        """Feed inbound CRYPTO frame bytes at ``level``."""
        if self._opaque_session_handle == 0:
            raise Error(
                "RustlsQuicSession.feed_crypto: NULL session handle"
                " (construct via RustlsQuicAcceptor.accept for the"
                " production path)"
            )
        var rc = _do_feed_crypto(
            self._lib, self._opaque_session_handle, level, data
        )
        if rc != 0:
            var detail = _do_last_error(self._lib)
            raise Error(
                String("flare_rustls_quic_feed_crypto rc=")
                + String(rc)
                + ": "
                + detail
            )
        # take_crypto output for packetization; commit 4/4 will
        if level > self._level:
            self._level = level

    def take_crypto(self, level: Int) raises -> List[UInt8]:
        """Drain pending outbound CRYPTO frame bytes at ``level``."""
        if self._opaque_session_handle == 0:
            raise Error(
                "RustlsQuicSession.take_crypto: NULL session handle"
                " (construct via RustlsQuicAcceptor.accept for the"
                " production path)"
            )
        return _do_take_crypto(self._lib, self._opaque_session_handle, level)

    def is_handshake_complete(self) -> Bool:
        """Whether the 1-RTT keys are derived."""
        try:
            return _do_is_handshake_complete(
                self._lib, self._opaque_session_handle
            )
        except:
            return False

    def selected_alpn(self) raises -> String:
        """ALPN identifier the rustls side picked."""
        return _do_alpn(self._lib, self._opaque_session_handle)

    def peer_transport_params(self) raises -> List[UInt8]:
        """The peer's raw ``quic_transport_parameters`` extension bytes (RFC 9000 §7.4), or an empty list if rustls has not
        """
        if self._opaque_session_handle == 0:
            return List[UInt8]()
        return _do_peer_transport_params(self._lib, self._opaque_session_handle)

    def current_level(self) -> Int:
        """Current outbound encryption level. Useful for tests confirming the level machine compiles.
        """
        return self._level

    def have_keys(self, level: Int) -> Bool:
        """Whether rustls has installed per-level keys at the given encryption level (2 = Handshake, 3 = 1-RTT).
        """
        if self._opaque_session_handle == 0:
            return False
        try:
            return (
                _do_have_keys(self._lib, self._opaque_session_handle, level)
                == 1
            )
        except:
            return False

    def install_early_keys(self) -> Bool:
        """Capture rustls's 0-RTT (EarlyData) keys into the session, if available (RFC 9001 §4.1; wraps
        """
        if self._opaque_session_handle == 0:
            return False
        try:
            return (
                _do_install_early_keys(self._lib, self._opaque_session_handle)
                == 1
            )
        except:
            return False

    def is_early_data_accepted(self) -> Bool:
        """Whether the server signalled it will process the client's 0-RTT data (RFC 8446 §4.2.10; client-role only).
        """
        if self._opaque_session_handle == 0:
            return False
        try:
            return (
                _do_is_early_data_accepted(
                    self._lib, self._opaque_session_handle
                )
                == 1
            )
        except:
            return False

    def packet_encrypt(
        self,
        level: Int,
        packet_number: UInt64,
        header: List[UInt8],
        mut payload: List[UInt8],
    ) raises -> List[UInt8]:
        """Encrypt ``payload`` in place at ``level`` via rustls's ``Keys.local.packet.encrypt_in_place`` (RFC 9001 §5.3).
        """
        if self._opaque_session_handle == 0:
            raise Error("RustlsQuicSession.packet_encrypt: NULL session handle")
        return _do_packet_encrypt(
            self._fns,
            self._opaque_session_handle,
            level,
            packet_number,
            header,
            payload,
        )

    def packet_decrypt(
        self,
        level: Int,
        packet_number: UInt64,
        header: List[UInt8],
        mut payload: List[UInt8],
    ) raises -> Int:
        """Verify + strip the AEAD tag from ``payload`` in place at ``level`` via rustls's
        """
        if self._opaque_session_handle == 0:
            raise Error("RustlsQuicSession.packet_decrypt: NULL session handle")
        return _do_packet_decrypt(
            self._fns,
            self._opaque_session_handle,
            level,
            packet_number,
            header,
            payload,
        )

    def packet_decrypt_1rtt(
        self,
        key_phase: Int,
        packet_number: UInt64,
        header: List[UInt8],
        mut payload: List[UInt8],
    ) raises -> Int:
        """Open a 1-RTT ``payload`` in place under the header's key phase bit (RFC 9001 sec 6.3).
        """
        if self._opaque_session_handle == 0:
            raise Error("RustlsQuicSession.packet_decrypt_1rtt: NULL session")
        return _do_packet_decrypt_1rtt(
            self._fns,
            self._opaque_session_handle,
            key_phase,
            packet_number,
            header,
            payload,
        )

    def key_update(self) raises -> Int:
        """Start a 1-RTT key update (RFC 9001 sec 6.1); returns the new key phase bit.
        """
        if self._opaque_session_handle == 0:
            raise Error("RustlsQuicSession.key_update: NULL session")
        return _do_key_update(self._lib, self._opaque_session_handle)

    def header_encrypt(
        self,
        level: Int,
        sample: List[UInt8],
        first_byte_addr: Int,
        pn_addr: Int,
        pn_len: Int,
    ) raises:
        """Apply QUIC header protection (RFC 9001 §5.4) to the packet's first byte + packet-number bytes via rustls's
        """
        if self._opaque_session_handle == 0:
            raise Error("RustlsQuicSession.header_encrypt: NULL session handle")
        _do_header_encrypt(
            self._fns,
            self._opaque_session_handle,
            level,
            Span(sample),
            first_byte_addr,
            pn_addr,
            pn_len,
        )

    def header_decrypt(
        self,
        level: Int,
        sample: List[UInt8],
        first_byte_addr: Int,
        pn_addr: Int,
        pn_len: Int,
    ) raises:
        """Remove QUIC header protection (RFC 9001 §5.4) from the packet's first byte + packet-number bytes via
        """
        if self._opaque_session_handle == 0:
            raise Error("RustlsQuicSession.header_decrypt: NULL session handle")
        _do_header_decrypt(
            self._fns,
            self._opaque_session_handle,
            level,
            Span(sample),
            first_byte_addr,
            pn_addr,
            pn_len,
        )
