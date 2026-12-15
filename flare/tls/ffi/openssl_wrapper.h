/**
 * flare TLS - minimal OpenSSL wrapper for Mojo FFI.
 *
 * Exposes a C API over the OpenSSL SSL_CTX / SSL lifecycle so Mojo
 * can call it without knowing about C++ name mangling or OpenSSL
 * object internals.
 *
 * Requires OpenSSL 3.x — compile-time enforced.
 */

#pragma once

#include <stdint.h>
#include <sys/types.h>  /* ssize_t, size_t */

#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER < 0x30000000L
#error "flare requires OpenSSL 3.x or later"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handles */
typedef void* flare_ssl_ctx_t;
typedef void* flare_ssl_t;
typedef void* flare_ssl_session_t;

/* ── Client context lifecycle ──────────────────────────────────────────────── */

flare_ssl_ctx_t flare_ssl_ctx_new(void);
void            flare_ssl_ctx_free(flare_ssl_ctx_t ctx);

/* Enforce TLS 1.2+, forward-secret AEAD ciphers (must call after ctx_new) */
int  flare_ssl_ctx_set_security_policy(flare_ssl_ctx_t ctx);

int  flare_ssl_ctx_set_verify_peer(flare_ssl_ctx_t ctx, int enabled);
int  flare_ssl_ctx_load_ca_bundle(flare_ssl_ctx_t ctx, const char* path);
int  flare_ssl_ctx_load_cert_key(flare_ssl_ctx_t ctx,
                                  const char* cert_path,
                                  const char* key_path);

/* ── Session lifecycle ─────────────────────────────────────────────────────── */

flare_ssl_t flare_ssl_new(flare_ssl_ctx_t ctx, int fd);
void        flare_ssl_free(flare_ssl_t ssl);

int flare_ssl_connect(flare_ssl_t ssl, const char* server_name);
int flare_ssl_shutdown(flare_ssl_t ssl);

/**
 * ``flare_ssl_connect`` with the failure classified rather than
 * flattened to -1. Returns 0 on a completed handshake, or a
 * ``FLARE_SSL_IO_*`` sentinel (see below): WANT_READ / WANT_WRITE when
 * the handshake needs more I/O -- which on a *blocking* fd means the
 * socket's ``SO_RCVTIMEO`` / ``SO_SNDTIMEO`` expired -- or FATAL, with
 * the reason in ``flare_ssl_last_error()``.
 *
 * ``flare_ssl_connect`` cannot report the timeout: an expiry leaves the
 * OpenSSL error queue empty, so it is indistinguishable there from a
 * protocol failure that also left nothing behind.
 */
int flare_ssl_connect_ex(flare_ssl_t ssl, const char* server_name);

/* ── I/O ───────────────────────────────────────────────────────────────────── */

int flare_ssl_read(flare_ssl_t ssl, uint8_t* buf, int len);
int flare_ssl_write(flare_ssl_t ssl, const uint8_t* buf, int len);

/* ── Non-blocking I/O (reactor state machine) ──────────────────────────────── */

/* Sentinel return codes for the ``_ex`` I/O helpers. Positive values
 * are byte counts; these negatives disambiguate the non-fatal
 * "call again after the matching readiness edge" cases (mapped from
 * ``SSL_get_error``) from a clean TLS shutdown and a fatal error, so
 * a non-blocking reactor never has to guess at ``errno``. */
#define FLARE_SSL_IO_WANT_READ  (-1)
#define FLARE_SSL_IO_WANT_WRITE (-2)
#define FLARE_SSL_IO_CLOSED     (-3)  /* peer close_notify (clean EOF) */
#define FLARE_SSL_IO_FATAL      (-4)
#define FLARE_SSL_IO_EOF_UNCLEAN (-5)  /* EOF with no close_notify (blocking read) */
#define FLARE_SSL_IO_EMPTY      (-6)  /* mem-BIO rbio empty and !SSL_has_pending */

/**
 * Non-blocking ``SSL_read``. Returns the number of plaintext bytes
 * read (>0), or one of the ``FLARE_SSL_IO_*`` sentinels: WANT_READ /
 * WANT_WRITE (re-arm the matching interest and call again), CLOSED
 * (the peer sent close_notify -- clean end of stream), or FATAL.
 *
 * A TLS record can require a write during a read (mid-stream
 * renegotiation / key update), hence WANT_WRITE is possible here.
 */
int flare_ssl_read_ex(flare_ssl_t ssl, uint8_t* buf, int len);

/**
 * Decrypted application bytes already buffered inside ``SSL`` and
 * readable without touching the socket (``SSL_pending``). A reactor
 * read loop uses it to tell "the record layer is dry" from "this read
 * stopped short of a whole record": only the former means an empty
 * socket can wait for a readiness edge without stranding plaintext.
 */
int flare_ssl_pending(flare_ssl_t ssl);

/**
 * Whether a further ``SSL_read`` can return plaintext without touching
 * the socket: buffered processed data or a complete record already read
 * from the fd (``SSL_pending`` covers only the former). Returns 0 when
 * nothing is buffered -- which includes the case where the socket itself
 * holds unread ciphertext -- and for a null handle. Reads no socket and
 * touches no error queue.
 */
int flare_ssl_has_pending(flare_ssl_t ssl);

/**
 * Non-blocking ``SSL_write``. Returns the number of plaintext bytes
 * consumed (>0), or a ``FLARE_SSL_IO_*`` sentinel. WANT_READ is
 * possible here for the symmetric reason (a write can need to read a
 * handshake record first).
 */
int flare_ssl_write_ex(flare_ssl_t ssl, const uint8_t* buf, int len);

/**
 * ``SSL_read`` for a *blocking* fd, with the retryable case split out.
 * Returns bytes read (>0), 0 at end of stream, WANT_READ / WANT_WRITE
 * when the socket's own ``SO_RCVTIMEO`` / ``SO_SNDTIMEO`` expired
 * mid-record, or FATAL.
 *
 * ``flare_ssl_read`` cannot report the timeout -- it arrives as
 * ``SSL_ERROR_WANT_READ`` on an empty error queue, so the caller gets
 * an error with no reason attached. ``flare_ssl_read_ex`` reports it,
 * but treats a peer that vanished without ``close_notify`` as FATAL
 * (OpenSSL 3.x raises ``SSL_ERROR_SSL`` / "unexpected eof while
 * reading" there), which for a blocking reader draining a body to EOF
 * is a regression. This keeps ``flare_ssl_read``'s end-of-stream
 * contract and adds only the timeout split.
 */
int flare_ssl_read_blocking(flare_ssl_t ssl, uint8_t* buf, int len);

/* ── Introspection ─────────────────────────────────────────────────────────── */

const char* flare_ssl_get_version(flare_ssl_t ssl);
const char* flare_ssl_get_cipher(flare_ssl_t ssl);
int         flare_ssl_get_peer_cert_subject(flare_ssl_t ssl, char* buf, int buf_size);

/* ── Session resumption (TLS tickets, RFC 5077 + RFC 8446 §4.6.1) ───────── */

/**
 * Enable client-side session caching on a client ``SSL_CTX``.
 *
 * Sets ``SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL`` plus a
 * ``new_session_cb`` that stashes the most recent ``SSL_SESSION``
 * into per-ctx ex_data. The application retrieves it via
 * ``flare_ssl_ctx_take_session`` after a post-handshake read
 * round-trip (TLS 1.3 NewSessionTicket arrives interleaved with
 * application data).
 *
 * Idempotent — safe to call more than once on the same ctx.
 *
 * @return 0 on success, -1 on failure.
 */
int flare_ssl_ctx_enable_client_session_cache(flare_ssl_ctx_t ctx);

/**
 * Take the most recently captured session from this client ctx,
 * transferring ownership to the caller. Returns NULL if no session
 * has been captured yet (or if the caller already took it). The
 * caller must pair every non-NULL return with a
 * ``flare_ssl_session_free`` once done with it.
 */
flare_ssl_session_t flare_ssl_ctx_take_session(flare_ssl_ctx_t ctx);

/** Free a session handle returned by ``flare_ssl_ctx_take_session``. */
void flare_ssl_session_free(flare_ssl_session_t sess);

/**
 * Apply a saved session to a fresh ``SSL`` before
 * ``flare_ssl_connect``. The ``SSL`` keeps its own reference; the
 * caller still owns ``sess`` and must free it (after every
 * planned reuse).
 *
 * @return 0 on success, -1 on failure.
 */
int flare_ssl_set_session(flare_ssl_t ssl, flare_ssl_session_t sess);

/**
 * Returns 1 if the most recent handshake on ``ssl`` resumed a
 * prior session (full handshake skipped), 0 otherwise.
 */
int flare_ssl_session_reused(flare_ssl_t ssl);

/**
 * Server-side: enable session ticket emission (RFC 5077 / RFC
 * 8446 §4.6.1) with the given lifetime in seconds. Sets a fixed
 * session-id-context (required by OpenSSL whenever tickets are
 * on) and clears ``SSL_OP_NO_TICKET`` if it was set.
 *
 * @return 0 on success, -1 on failure.
 */
int flare_ssl_ctx_enable_session_tickets(flare_ssl_ctx_t ctx, int lifetime_s);

/**
 * Server-side: turn resumption off. Sets ``SSL_OP_NO_TICKET``, sends zero
 * TLS 1.3 NewSessionTicket messages (``SSL_CTX_set_num_tickets(ctx, 0)``) and
 * disables the server session cache (``SSL_SESS_CACHE_OFF``), so no session
 * is issued and none can be resumed.
 *
 * @return 0 on success, -1 on failure.
 */
int flare_ssl_ctx_disable_session_tickets(flare_ssl_ctx_t ctx);

/* Raise the minimum protocol version: TLS1_2_VERSION (0x0303) or
 * TLS1_3_VERSION (0x0304). Anything else fails; returns 0 on success. */
int flare_ssl_ctx_set_min_proto(flare_ssl_ctx_t ctx, int version);

/* ── Error ─────────────────────────────────────────────────────────────────── */

const char* flare_ssl_last_error(void);

/* ── Server-side context lifecycle ─────────────────────────────────────── */

/**
 * Create a server-side ``SSL_CTX`` configured with TLS 1.2+,
 * forward-secret AEAD ciphers, and the supplied certificate
 * chain + private key. Combines ``SSL_CTX_new(TLS_server_method())``
 * + min-proto-version + cipher list + ``load_cert_key`` + optional
 * client-cert verification.
 *
 * @param cert_path  PEM full chain (leaf first, then intermediates).
 * @param key_path   PEM private key matching ``cert_path``.
 * @return Opaque ctx handle; NULL on failure (use
 *         ``flare_ssl_last_error()`` for the message).
 */
flare_ssl_ctx_t flare_ssl_ctx_new_server(
    const char* cert_path, const char* key_path
);

/**
 * Reload cert + key on an existing server ``SSL_CTX``. In-flight
 * sessions that already loaded an ``SSL`` from the old ctx see
 * the previous cert (OpenSSL holds the cert on the SSL via
 * ``SSL_use_certificate``); new handshakes pick up the reloaded
 * cert. Used for cert rotation without restart.
 *
 * @return 0 on success, -1 on failure.
 */
int flare_ssl_ctx_reload(
    flare_ssl_ctx_t ctx, const char* cert_path, const char* key_path
);

/* Serve cert_path / key_path to clients whose SNI is ``host`` ("" for the
 * default, "*.example.com" for one-label wildcards), replacing any entry
 * for it. Safe while other threads handshake on ctx; a bad pair changes
 * nothing. 0 on success, -1 on failure. */
int flare_ssl_ctx_set_cert(
    flare_ssl_ctx_t ctx, const char* host, const char* cert_path,
    const char* key_path
);

/* 1 when the context's certificate and private key match, else 0. */
int flare_ssl_ctx_check_private_key(flare_ssl_ctx_t ctx);

/**
 * Set ALPN protocols for server-side selection.
 *
 * ``protos`` is the wire-format ALPN list:
 * ``len_byte || protocol_bytes || len_byte || protocol_bytes || ...``.
 * For example, advertising ``["h2", "http/1.1"]`` produces:
 * ``\x02h2\x08http/1.1``.
 *
 * The selection callback picks the first server-listed protocol
 * matching the client's advertised list (server preference wins
 * on ties — RFC 7301 §3.2 SHOULD recommendation).
 *
 * @return 0 on success, -1 on failure.
 */
int flare_ssl_ctx_set_alpn_server(
    flare_ssl_ctx_t ctx, const uint8_t* protos, int protos_len
);

/* Client-side ALPN: tell OpenSSL which protocols to advertise on
 * the ClientHello. Wire-format: ``len_byte || proto ||
 * len_byte || proto || ...`` (same as the server-side blob).
 *
 * Returns 0 on success, -1 on failure (set_error() set).
 * OpenSSL's SSL_CTX_set_alpn_protos uses 0/1 return values
 * inverted from typical OpenSSL idioms; this wrapper normalises
 * to the rest of the file's "0 ok, -1 err" convention. */
int flare_ssl_ctx_set_alpn_protos(
    flare_ssl_ctx_t ctx, const uint8_t* protos, int protos_len
);

/**
 * Enable mTLS client-cert verification.
 *
 * Sets ``SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`` and
 * loads ``ca_path`` as the trust anchor for client certs.
 *
 * @return 0 on success, -1 on failure (cert load failure, etc.).
 */
int flare_ssl_ctx_set_verify_client_cert(
    flare_ssl_ctx_t ctx, const char* ca_path
);

/* ── Server-side session lifecycle ──────────────────────────────────────── */

/**
 * Create an ``SSL`` for an accepted server-side connection.
 *
 * Wraps ``SSL_new`` + ``SSL_set_fd`` + ``SSL_set_accept_state``.
 * The caller drives the handshake via ``flare_ssl_do_handshake``
 * on each readable / writable edge.
 *
 * @return Opaque handle; NULL on failure.
 */
flare_ssl_t flare_ssl_new_accept(flare_ssl_ctx_t ctx, int fd);

/**
 * Create an ``SSL`` for an accepted server-side connection backed by
 * OpenSSL memory BIOs (``BIO_s_mem``) instead of a socket fd, so an
 * async ``io_uring`` loop can feed received ciphertext via
 * ``flare_ssl_rbio_write`` and drain encrypted output via
 * ``flare_ssl_wbio_pending`` / ``flare_ssl_wbio_read``.
 *
 * Uses the exact same ``SSL_CTX`` policy (TLS 1.2+/1.3, AEAD ciphers,
 * ALPN, SNI, mTLS, ticket settings) as ``flare_ssl_new_accept``.
 *
 * @return Opaque handle; NULL on failure.
 */
flare_ssl_t flare_ssl_new_accept_mem(flare_ssl_ctx_t ctx);

/** Feed ``len`` ciphertext bytes from the network into the SSL's read BIO. */
int flare_ssl_rbio_write(flare_ssl_t ssl, const uint8_t* buf, int len);

/**
 * Attach a borrowed read-only ciphertext slice directly to the SSL's read BIO
 * for zero-copy ``SSL_read`` / ``SSL_do_handshake``. Must be paired with
 * ``flare_ssl_rbio_finish_ext`` before ``buf`` is recycled or freed.
 */
void flare_ssl_rbio_set_ext(flare_ssl_t ssl, const uint8_t* buf, int len);

/**
 * Detach the borrowed ciphertext slice attached by ``flare_ssl_rbio_set_ext``,
 * spilling any unconsumed partial-record tail into the BIO's internal buffer.
 */
int flare_ssl_rbio_finish_ext(flare_ssl_t ssl);

/** Return number of ciphertext bytes buffered in the SSL's write BIO. */
int flare_ssl_wbio_pending(flare_ssl_t ssl);

/** Drain up to ``len`` ciphertext bytes from the SSL's write BIO into ``buf``. */
int flare_ssl_wbio_read(flare_ssl_t ssl, uint8_t* buf, int len);

/**
 * Flush all ciphertext currently in ``wbio`` directly to ``fd`` using
 * non-blocking ``send(MSG_NOSIGNAL | MSG_DONTWAIT)`` with zero extra copies.
 *
 * @return 0 if all ciphertext was sent (wbio is now empty),
 *         >0 number of unsent ciphertext bytes remaining in wbio after EAGAIN,
 *         -1 on fatal socket error.
 */
int flare_ssl_wbio_flush_fd(flare_ssl_t ssl, int fd);

/**
 * Encrypt ``len`` plaintext bytes via ``SSL_write`` into ``wbio`` and, if
 * ``allow_inline`` is non-zero, immediately flush ``wbio`` to ``fd``.
 *
 * @return 0 if all ciphertext was flushed (or wbio is empty),
 *         >0 number of ciphertext bytes remaining in wbio,
 *         -1 on fatal SSL or socket error.
 */
int flare_ssl_write_flush(
    flare_ssl_t ssl, int fd, const uint8_t* buf, int len, int allow_inline
);

/**
 * Encrypt a two-piece response (``hdr`` + ``body``) coalescing ``hdr`` with
 * the leading bytes of ``body`` into the first 16 KiB TLS record (avoiding an
 * extra record/AEAD init and avoiding copying ``body`` into an intermediate
 * response buffer), then optionally flush ``wbio`` inline to ``fd``.
 */
int flare_ssl_write2_flush(
    flare_ssl_t ssl,
    int fd,
    const uint8_t* hdr,
    int hdr_len,
    const uint8_t* body,
    int body_len,
    int allow_inline
);

/**
 * Fast memory-BIO ``SSL_read``: returns ``FLARE_SSL_IO_EMPTY`` in O(1)
 * without touching ``SSL_read`` when ``FlareReadBio`` has no unread
 * ciphertext and ``SSL_has_pending(ssl) == 0``.
 */
int flare_ssl_read_raw_mem(flare_ssl_t ssl, uint8_t* buf, int len);

/**
 * Fused ``rbio_set_ext`` + ``SSL_read`` + conditional ``rbio_finish_ext``.
 *
 * Attaches ``in_buf[0..in_len)`` to ``FlareReadBio`` and executes one
 * ``SSL_read`` into ``out_buf[0..out_cap)``.
 *
 * - If ``n > 0`` and no unread bytes remain in ``in_buf``, spill, or OpenSSL's
 *   internal record buffer: detaches ``in_buf``, sets ``*more_out = 0``, and
 *   returns ``n`` (caller needs neither a follow-up read nor ``rbio_finish_ext``).
 * - If ``n > 0`` and more bytes remain: leaves ``in_buf`` attached, sets
 *   ``*more_out = 1``, and returns ``n`` (caller MUST call ``rbio_finish_ext``
 *   before ``in_buf`` is invalidated).
 * - If ``n <= 0``: spills any unconsumed tail of ``in_buf``, detaches it,
 *   sets ``*more_out = 0``, and returns the ``FLARE_SSL_IO_*`` classification.
 */
int flare_ssl_rbio_read_ext(
    flare_ssl_t ssl,
    const uint8_t* in_buf,
    int in_len,
    uint8_t* out_buf,
    int out_cap,
    int* more_out
);

/**
 * Drive ``SSL_accept`` (server side) or ``SSL_connect`` (client
 * side, equivalent to ``flare_ssl_connect``) one step.
 *
 * Reactor-friendly return values:
 *
 *   0  — handshake complete (``SSL_is_init_finished`` is true).
 *   1  — WANT_READ: caller waits for the socket to be readable
 *        and calls ``flare_ssl_do_handshake`` again.
 *   2  — WANT_WRITE: caller waits for the socket to be writable
 *        and calls ``flare_ssl_do_handshake`` again.
 *  -1  — fatal error (use ``flare_ssl_last_error`` for the
 *        message; close the connection).
 */
int flare_ssl_do_handshake(flare_ssl_t ssl);

/* ── Server-side introspection ─────────────────────────────────────────── */

/**
 * Copy the negotiated ALPN protocol into ``buf``.
 *
 * @return Number of bytes written (excluding NUL), or 0 if no
 *         ALPN protocol was negotiated, or -1 if ``buf`` was too
 *         small.
 */
int flare_ssl_get_alpn_selected(flare_ssl_t ssl, char* buf, int buf_size);

/**
 * Copy the SNI hostname the client sent in the Client Hello into
 * ``buf``.
 *
 * @return Number of bytes written (excluding NUL), or 0 if the
 *         client sent no SNI, or -1 if ``buf`` was too small.
 */
int flare_ssl_get_sni_host(flare_ssl_t ssl, char* buf, int buf_size);

/* ── Test server (loopback echo server — for use in test code only) ────────── */

/**
 * Opaque handle for a test TLS echo server.
 * Created by flare_test_server_new, freed by flare_test_server_free.
 */
typedef void* flare_test_server_t;

/**
 * Create and bind a loopback TLS echo server.
 *
 * Binds to 127.0.0.1:<port> (use 0 for ephemeral port assignment).
 * Calls listen(2) with backlog 16. Does NOT accept yet.
 *
 * @param cert_path  PEM server certificate path.
 * @param key_path   PEM server private key path.
 * @param ca_path    PEM CA bundle for client cert verification,
 *                   or NULL to skip client cert verification.
 * @param port       TCP port to bind (0 = OS assigns ephemeral port).
 * @return           Opaque server handle, or NULL on failure.
 */
flare_test_server_t flare_test_server_new(
    const char* cert_path,
    const char* key_path,
    const char* ca_path,
    int         port
);

/** Free a test server and close its listening socket. */
void flare_test_server_free(flare_test_server_t srv);

/* ── Socket utilities (work around Mojo external_call variadic ABI bug) ──── */

/**
 * Set or clear the O_NONBLOCK flag on a socket via fcntl(F_SETFL).
 *
 * Mojo's external_call cannot reliably pass the third argument to variadic
 * C functions (like fcntl) on macOS/arm64.  This non-variadic wrapper is
 * properly compiled by the C++ compiler and avoids the bug.
 *
 * @param fd     File descriptor of the socket.
 * @param enable 1 to enable non-blocking mode, 0 to disable.
 * @return 0 on success, -1 on failure (errno is set).
 */
int flare_set_nonblocking(int fd, int enable);

/**
 * Thin wrapper around read(2). Works on any fd (socket, pipe, eventfd).
 *
 * The Mojo stdlib declares ``external_call["read", ...]`` with its own
 * signature for ``FileDescriptor``; routing through this wrapper lets
 * flare's reactor use a distinct symbol name.
 *
 * @param fd    File descriptor to read from.
 * @param buf   Destination buffer.
 * @param count Maximum bytes to read.
 * @return Number of bytes read on success (0 on EOF), -1 on error
 *         (errno set; EAGAIN/EWOULDBLOCK for nonblocking fds).
 */
ssize_t flare_read(int fd, void* buf, size_t count);

/**
 * Thin wrapper around write(2). Works on any fd (socket, pipe, eventfd).
 *
 * See ``flare_read`` for why the wrapper exists.
 *
 * @param fd    File descriptor to write to.
 * @param buf   Source buffer.
 * @param count Number of bytes to write.
 * @return Number of bytes written on success, -1 on error (errno set).
 */
ssize_t flare_write(int fd, const void* buf, size_t count);

/**
 * Non-blocking connect + poll — the core of connect_timeout().
 *
 * 1. Sets fd to non-blocking mode.
 * 2. Calls connect(fd, addr, addrlen).
 * 3. If EINPROGRESS: waits up to timeout_ms with poll(POLLOUT).
 * 4. On timeout: returns -2 (caller should raise ConnectionTimeout).
 * 5. On success: restores blocking mode, returns 0.
 * 6. On failure: returns errno (positive int).
 *
 * @param fd         Socket fd (must already be created).
 * @param addr       Pointer to sockaddr (cast to void* for C compatibility).
 * @param addrlen    Size of the sockaddr struct.
 * @param timeout_ms Maximum wait in milliseconds.
 * @return 0 on success, -2 on timeout, positive errno on error.
 */
int flare_connect_timeout(int fd, const void* addr, unsigned addrlen,
                          int timeout_ms);

/** Return the actual bound port (useful when port=0 was passed to _new). */
int flare_test_server_port(flare_test_server_t srv);

/**
 * Accept one connection, echo all received bytes back, then close.
 *
 * This function blocks until a client connects, performs the TLS handshake,
 * reads data (until EOF or 64 KB), writes the same data back, and closes.
 * Intended to be called in a forked child process.
 *
 * @return 0 on success, -1 on error.
 */
int flare_test_server_echo_once(flare_test_server_t srv);

/**
 * Accept ``n`` sequential connections, echo each one, then return.
 * Same per-connection semantics as ``flare_test_server_echo_once``;
 * differs only in that the same ``SSL_CTX`` is reused across all
 * accepts so cached session tickets / IDs survive between
 * connections (the resumption tests rely on this).
 *
 * @return 0 on success, -1 on error.
 */
int flare_test_server_echo_n(flare_test_server_t srv, int n);

/* ── HMAC-SHA256 (signed cookies / sessions) ─────────────────────────────── */

/**
 * Compute HMAC-SHA256(key, msg) and write the 32-byte tag into out.
 *
 * @param key      Secret key bytes (any length; HMAC handles >block_size).
 * @param key_len  Length of key in bytes.
 * @param msg      Message bytes.
 * @param msg_len  Length of message in bytes.
 * @param out_32   Caller-allocated 32-byte buffer for the digest.
 * @return 0 on success, -1 on failure.
 */
int flare_hmac_sha256(const uint8_t* key, size_t key_len,
                      const uint8_t* msg, size_t msg_len,
                      uint8_t* out_32);

/**
 * Verify HMAC-SHA256(key, msg) == mac_32 in constant time.
 *
 * Uses ``CRYPTO_memcmp`` so the comparison time does not leak which byte
 * differs.
 *
 * @param key      Secret key bytes.
 * @param key_len  Length of key in bytes.
 * @param msg      Message bytes.
 * @param msg_len  Length of message in bytes.
 * @param mac_32   Caller-supplied 32-byte tag to compare against.
 * @return 1 if MACs match, 0 if they differ, -1 on FFI failure.
 */
int flare_hmac_sha256_verify(const uint8_t* key, size_t key_len,
                              const uint8_t* msg, size_t msg_len,
                              const uint8_t* mac_32);

/* ── SHA-256 and PBKDF2-HMAC-SHA256 (SCRAM-SHA-256, RFC 5802 / 7677) ───── */

/** SHA-256(data) into out_32. @return 0 on success, -1 on failure. */
int flare_sha256(const uint8_t* data, size_t len, uint8_t* out_32);

/**
 * PBKDF2-HMAC-SHA256(pass, salt, iterations) with a 32-byte output
 * (SCRAM's Hi()). @return 0 on success, -1 on failure (iterations < 1).
 */
int flare_pbkdf2_hmac_sha256(const uint8_t* pass, size_t pass_len,
                             const uint8_t* salt, size_t salt_len,
                             int iterations, uint8_t* out_32);

/* ── QUIC AEAD (RFC 9001 §5.3) ──────────────────────────────────────────── */

/*
 * QUIC packet AEAD seal / open against OpenSSL EVP_CIPHER_CTX with
 * deterministic IV-XOR per RFC 9001 §5.3:
 *
 *   nonce = iv XOR (zero-padded packet number, big-endian, 12 bytes)
 *
 * The caller passes the 12-byte ``iv`` derived from the QUIC key
 * schedule (``hkdf_expand_label(secret, "quic iv", "", 12)``) and
 * the packet number as a ``uint64_t``; the FFI builds the nonce
 * locally so callers cannot accidentally double-XOR. The packet
 * number is BE-encoded into the low 8 bytes of the nonce buffer
 * (the upper 4 bytes stay as the iv prefix) before the XOR.
 *
 * Cipher selection (``cipher_id`` parameter):
 *
 *   1  AES-128-GCM     (16-byte key, 16-byte tag) -- RFC 9001 §5.1
 *   2  AES-256-GCM     (32-byte key, 16-byte tag)
 *   3  ChaCha20-Poly1305 (32-byte key, 16-byte tag)
 *
 * The tag is appended to the ciphertext: ``ct || tag``. The caller
 * supplies ``out`` with capacity ``plaintext_len + tag_len``;
 * ``written`` receives the actual byte count.
 *
 * Returns 0 on success, -1 on cipher misconfiguration (wrong key
 * length, NULL pointers, bad cipher_id), -2 on AEAD tag failure
 * (decrypt only -- the ciphertext was modified / forged or the
 * packet number / aad does not match the sealer's).
 */

/* Cipher IDs -- stable across versions; the Mojo side maps these to
 * ``QuicAead`` enum values. */
#define FLARE_QUIC_AEAD_AES_128_GCM      1
#define FLARE_QUIC_AEAD_AES_256_GCM      2
#define FLARE_QUIC_AEAD_CHACHA20_POLY1305 3

/* All RFC 9001 AEADs use a 16-byte authentication tag (RFC 9001 §5.3
 * second paragraph: "The output tag length is 16 octets, the default
 * for these AEAD algorithms"). */
#define FLARE_QUIC_AEAD_TAG_LEN 16

/* QUIC AEAD nonce is 12 bytes for all three ciphers (RFC 9001 §5.3,
 * referring to RFC 5116 §3.1 default and ChaCha20-Poly1305 spec).
 * The FFI builds the nonce internally from ``iv`` + ``pn``. */
#define FLARE_QUIC_AEAD_NONCE_LEN 12

/*
 * Seal a QUIC packet payload.
 *
 * @param cipher_id    One of ``FLARE_QUIC_AEAD_*`` constants.
 * @param key          AEAD key (length per ``cipher_id``).
 * @param key_len      Length of ``key``; must match the cipher.
 * @param iv           12-byte AEAD IV from the key schedule.
 * @param pn           Packet number to be XOR'd into the nonce
 *                     (BE-encoded into the low 8 bytes).
 * @param aad          Associated data (the QUIC packet header,
 *                     including the header-protection-recovered
 *                     first byte and packet number).
 * @param aad_len      Length of ``aad``.
 * @param plaintext    Plaintext bytes to encrypt.
 * @param plaintext_len Length of ``plaintext``.
 * @param out          Caller-allocated buffer; capacity must be
 *                     >= ``plaintext_len + FLARE_QUIC_AEAD_TAG_LEN``.
 * @param out_cap      Capacity of ``out``.
 * @param written      Receives the number of bytes written into ``out``
 *                     on success (== plaintext_len + tag_len).
 * @return 0 on success, -1 on misconfiguration.
 */
int flare_quic_aead_seal(int cipher_id,
                          const uint8_t* key, size_t key_len,
                          const uint8_t* iv,
                          uint64_t pn,
                          const uint8_t* aad, size_t aad_len,
                          const uint8_t* plaintext, size_t plaintext_len,
                          uint8_t* out, size_t out_cap,
                          size_t* written);

/*
 * Open a QUIC packet ciphertext + tag.
 *
 * The ciphertext buffer ``ct`` must hold ``ct || tag`` (the layout
 * ``flare_quic_aead_seal`` produces). On success the recovered
 * plaintext is written to ``out`` and ``written`` receives the
 * plaintext length (== ``ct_len - FLARE_QUIC_AEAD_TAG_LEN``).
 *
 * @return 0 on success; -1 on misconfiguration; -2 on AEAD tag
 *         failure (RFC 9001 §5.3 invalid packet -- caller drops).
 */
int flare_quic_aead_open(int cipher_id,
                          const uint8_t* key, size_t key_len,
                          const uint8_t* iv,
                          uint64_t pn,
                          const uint8_t* aad, size_t aad_len,
                          const uint8_t* ct, size_t ct_len,
                          uint8_t* out, size_t out_cap,
                          size_t* written);

/* ── QUIC header protection mask (RFC 9001 §5.4) ───────────────────────── */

/*
 * QUIC header protection takes a 16-byte sample from the
 * ciphertext (starting at packet-number-offset + 4 -- see RFC 9001
 * §5.4.2 for exact byte placement) and derives a 5-byte mask that
 * XORs into the protected header bits:
 *
 *   byte[0] low 4 bits (long header) or low 5 bits (short header)
 *   byte[pn_offset .. pn_offset + pn_length] (1-4 bytes)
 *
 * Mask construction per cipher (RFC 9001 §5.4.3 / §5.4.4):
 *
 *   AES-128-ECB sample -> first 5 bytes of AES-ECB(hp_key, sample)
 *   AES-256-ECB sample -> first 5 bytes of AES-ECB(hp_key, sample)
 *   ChaCha20 sample    -> ChaCha20(hp_key, counter=u32le(sample[0..4]),
 *                                  nonce=sample[4..16]) over 5 zero bytes
 *
 * Cipher IDs reuse the AEAD constants for AES (a 16-byte sample
 * for AES-128, 32-byte key for AES-256); ChaCha20 has its own.
 */

/* Header-protection cipher IDs.  Distinct from AEAD IDs because the
 * mask path is different (single-block ECB for AES, raw ChaCha20
 * stream for ChaCha20-Poly1305 AEAD). */
#define FLARE_QUIC_HP_AES_128 1
#define FLARE_QUIC_HP_AES_256 2
#define FLARE_QUIC_HP_CHACHA20 3

/* Sample length is 16 bytes for all three ciphers (RFC 9001 §5.4.2). */
#define FLARE_QUIC_HP_SAMPLE_LEN 16

/* Mask length is 5 bytes -- 1 for the header byte, up to 4 for the
 * packet number (RFC 9001 §5.4.1). */
#define FLARE_QUIC_HP_MASK_LEN 5

/*
 * Derive the 5-byte header-protection mask from a 16-byte sample.
 *
 * @param cipher_id  One of FLARE_QUIC_HP_* constants.
 * @param hp_key     Header-protection key (16 bytes for AES-128,
 *                   32 bytes for AES-256, 32 bytes for ChaCha20).
 * @param hp_key_len Length of hp_key; must match cipher_id.
 * @param sample     16-byte sample from the ciphertext.
 * @param out_5      Caller-allocated 5-byte buffer for the mask.
 * @return 0 on success, -1 on misconfiguration.
 */
int flare_quic_hp_mask(int cipher_id,
                        const uint8_t* hp_key, size_t hp_key_len,
                        const uint8_t* sample,
                        uint8_t* out_5);

/*
 * Test-only: build the deterministic AEAD nonce from ``iv`` + ``pn``.
 *
 * Mirrors the internal nonce-construction step the seal / open
 * functions run before calling OpenSSL, so test code can pin the
 * exact bytes the AEAD sees against the RFC 9001 Appendix A vectors
 * without instrumenting the cpp.
 *
 * @param iv      12-byte AEAD IV.
 * @param pn      Packet number.
 * @param out_12  Caller-allocated 12-byte buffer for the nonce.
 * @return 0 on success, -1 on NULL pointer.
 */
int flare_quic_aead_build_nonce(const uint8_t* iv, uint64_t pn,
                                 uint8_t* out_12);

#ifdef __cplusplus
}
#endif
