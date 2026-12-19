/**
 * flare TLS - OpenSSL 3.x wrapper implementation.
 *
 * Compile-time check: this file refuses to build against OpenSSL < 3.0.
 *
 * Build (macOS / Linux):
 *   clang++ -O2 -fPIC -shared -o libflare_tls.so openssl_wrapper.cpp \
 *       -I$CONDA_PREFIX/include -L$CONDA_PREFIX/lib -lssl -lcrypto
 */

#include "openssl_wrapper.h"
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <dlfcn.h>
#include <pthread.h>
#include <string.h>
#include <string>
#include <map>
#include <memory>
#include <mutex>

/* POSIX for test server and socket utilities */
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>

/* Compile-time version gate */
#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "flare requires OpenSSL 3.x or later (OPENSSL_VERSION_NUMBER < 0x30000000L)"
#endif

/* Per-thread error buffer — no global mutable state. A pthread key rather
 * than thread_local: a TLS segment in a library loaded with dlopen bumps
 * glibc's TLS generation, and that leaves every other library's dynamic
 * TLS access (the allocator's included) on __tls_get_addr's slow path. */
static pthread_key_t last_error_key;
static pthread_once_t last_error_once = PTHREAD_ONCE_INIT;

/* This library must never be unloaded: the error key's destructor and the
 * callbacks it hands OpenSSL are code in this image, and both can run after
 * the caller's handle is gone. Callers load it with dlopen and dlclose it
 * when their handle drops. Linux builds link with -z nodelete; macOS has no
 * such flag, and since the shim lost its TLS segment (which dyld refuses to
 * unload) the last dlclose really unmaps it, and the next call into it
 * crashes. A RTLD_NODELETE reference taken at load time is the portable
 * spelling of -z nodelete. */
__attribute__((constructor)) static void pin_self() {
    Dl_info info;
    if (dladdr(reinterpret_cast<void*>(&pin_self), &info) && info.dli_fname)
        (void)dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE);
}

static void last_error_key_init() {
    pthread_key_create(&last_error_key, [](void* p) {
        delete static_cast<std::string*>(p);
    });
}

static std::string& last_error() {
    pthread_once(&last_error_once, last_error_key_init);
    auto* s = static_cast<std::string*>(pthread_getspecific(last_error_key));
    if (!s) {
        s = new std::string();
        pthread_setspecific(last_error_key, s);
    }
    return *s;
}

static void capture_openssl_errors() {
    char buf[512] = {0};
    unsigned long e;
    std::string msg;
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        if (!msg.empty()) msg += "; ";
        msg += buf;
    }
    last_error() = msg;
}

static void set_error(const char* msg) {
    last_error() = msg;
}

/* Cipher list providing forward secrecy + AEAD authentication for TLS 1.2 */
static const char* FORWARD_SECRET_CIPHERS =
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305";

// ── SIGPIPE ──────────────────────────────────────────────────────────────────
//
// SSL_set_fd gives OpenSSL a socket BIO, and the socket BIO writes with
// plain write(2): no MSG_NOSIGNAL. A write after the peer has gone raises
// SIGPIPE, and its default action ends the process, so one client that
// disconnected mid-response killed the whole server. The cleartext paths
// already pass MSG_NOSIGNAL; this closes the TLS one.
//
// The disposition is changed only if it is still SIG_DFL, so a handler
// or an explicit SIG_IGN the application installed is left alone. With
// SIGPIPE ignored the write fails with EPIPE, which the caller already
// reports as an error.

static pthread_once_t flare_sigpipe_once = PTHREAD_ONCE_INIT;

static void flare_ignore_default_sigpipe(void) {
    struct sigaction cur;
    if (sigaction(SIGPIPE, nullptr, &cur) != 0) return;
    if ((cur.sa_flags & SA_SIGINFO) == 0 && cur.sa_handler == SIG_DFL) {
        struct sigaction ign;
        memset(&ign, 0, sizeof(ign));
        ign.sa_handler = SIG_IGN;
        sigemptyset(&ign.sa_mask);
        sigaction(SIGPIPE, &ign, nullptr);
    }
}

static void flare_sigpipe_guard(void) {
    pthread_once(&flare_sigpipe_once, flare_ignore_default_sigpipe);
}

// ── Context lifecycle ────────────────────────────────────────────────────────

flare_ssl_ctx_t flare_ssl_ctx_new(void) {
    flare_sigpipe_guard();
    ERR_clear_error();
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        capture_openssl_errors();
        return nullptr;
    }
    return static_cast<void*>(ctx);
}

void flare_ssl_ctx_free(flare_ssl_ctx_t ctx) {
    if (ctx) SSL_CTX_free(static_cast<SSL_CTX*>(ctx));
}

int flare_ssl_ctx_set_security_policy(flare_ssl_ctx_t ctx) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    ERR_clear_error();
    /* Minimum TLS 1.2 */
    if (SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION) != 1) {
        capture_openssl_errors(); return -1;
    }
    /* Belt-and-suspenders: also set options to block older versions */
    SSL_CTX_set_options(c, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3
                            | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    /* Forward-secret AEAD cipher suites only for TLS 1.2 */
    if (SSL_CTX_set_cipher_list(c, FORWARD_SECRET_CIPHERS) != 1) {
        capture_openssl_errors(); return -1;
    }
    /* TLS 1.3 ciphersuites are always AEAD + forward-secret; keep defaults */
    return 0;
}

int flare_ssl_ctx_set_verify_peer(flare_ssl_ctx_t ctx, int enabled) {
    SSL_CTX_set_verify(
        static_cast<SSL_CTX*>(ctx),
        enabled ? SSL_VERIFY_PEER : SSL_VERIFY_NONE,
        nullptr
    );
    return 0;
}

int flare_ssl_ctx_load_ca_bundle(flare_ssl_ctx_t ctx, const char* path) {
    ERR_clear_error();
    if (!path || path[0] == '\0') {
        if (SSL_CTX_set_default_verify_paths(static_cast<SSL_CTX*>(ctx)) != 1) {
            capture_openssl_errors(); return -1;
        }
        return 0;
    }
    if (SSL_CTX_load_verify_locations(static_cast<SSL_CTX*>(ctx), path, nullptr) != 1) {
        capture_openssl_errors(); return -1;
    }
    return 0;
}

int flare_ssl_ctx_load_cert_key(flare_ssl_ctx_t ctx,
                                 const char* cert_path,
                                 const char* key_path) {
    ERR_clear_error();
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (SSL_CTX_use_certificate_file(c, cert_path, SSL_FILETYPE_PEM) != 1) {
        capture_openssl_errors(); return -1;
    }
    if (SSL_CTX_use_PrivateKey_file(c, key_path, SSL_FILETYPE_PEM) != 1) {
        capture_openssl_errors(); return -1;
    }
    if (SSL_CTX_check_private_key(c) != 1) {
        capture_openssl_errors(); return -1;
    }
    return 0;
}

// ── Session lifecycle ────────────────────────────────────────────────────────

flare_ssl_t flare_ssl_new(flare_ssl_ctx_t ctx, int fd) {
    flare_sigpipe_guard();
    ERR_clear_error();
    SSL* ssl = SSL_new(static_cast<SSL_CTX*>(ctx));
    if (!ssl) { capture_openssl_errors(); return nullptr; }
    if (SSL_set_fd(ssl, fd) != 1) {
        capture_openssl_errors(); SSL_free(ssl); return nullptr;
    }
    return static_cast<void*>(ssl);
}

void flare_ssl_free(flare_ssl_t ssl) {
    if (ssl) SSL_free(static_cast<SSL*>(ssl));
}

/* Set SNI and the name the certificate is checked against. Returns 0,
 * or -1 with last_error() set.
 *
 * Both return values used to be ignored. A failed SSL_set1_host left the
 * handshake verifying the chain but no name, so any trusted certificate
 * for any host was accepted: fail-open. An IP literal was sent as SNI,
 * which RFC 6066 sec 3 forbids, and matched against DNS names instead of
 * the certificate's IP addresses. */
static int flare_ssl_set_peer_name(SSL* s, const char* server_name) {
    if (!server_name || server_name[0] == '\0') return 0;
    ASN1_OCTET_STRING* ip = a2i_IPADDRESS(server_name);
    if (ip) {
        ASN1_OCTET_STRING_free(ip);
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s), server_name)
            != 1) {
            capture_openssl_errors();
            set_error("cannot set the IP address to verify");
            return -1;
        }
        return 0;
    }
    if (SSL_set_tlsext_host_name(s, server_name) != 1) {
        capture_openssl_errors();
        set_error("cannot set SNI");
        return -1;
    }
    if (SSL_set1_host(s, server_name) != 1) {
        capture_openssl_errors();
        set_error("cannot set the hostname to verify");
        return -1;
    }
    return 0;
}

/* Drive the handshake. Returns SSL_connect's raw return so callers can
 * classify it themselves. */
static int flare_ssl_connect_raw(SSL* s) {
    ERR_clear_error();
    return SSL_connect(s);
}

/* Stash why a handshake failed into last_error(). This drains the
 * error queue, so SSL_get_error must run before it, never after. */
static void flare_ssl_connect_capture(SSL* s) {
    capture_openssl_errors();
    /* Annotate certificate verification failures with "verify:" prefix */
    long verify_err = SSL_get_verify_result(s);
    if (verify_err != X509_V_OK) {
        const char* v = X509_verify_cert_error_string(verify_err);
        last_error() = std::string("verify:") + v;
    }
}

int flare_ssl_connect(flare_ssl_t ssl, const char* server_name) {
    SSL* s = static_cast<SSL*>(ssl);
    if (flare_ssl_set_peer_name(s, server_name) != 0) return -1;
    if (flare_ssl_connect_raw(s) != 1) {
        flare_ssl_connect_capture(s);
        return -1;
    }
    return 0;
}

int flare_ssl_connect_ex(flare_ssl_t ssl, const char* server_name) {
    SSL* s = static_cast<SSL*>(ssl);
    /* Idempotent (set1 replaces), so a retry after WANT_READ /
     * WANT_WRITE may run it again. */
    if (flare_ssl_set_peer_name(s, server_name) != 0) {
        return FLARE_SSL_IO_FATAL;
    }
    int ret = flare_ssl_connect_raw(s);
    if (ret == 1) return 0;
    /* Classify first: capture_openssl_errors() empties the queue that
     * SSL_get_error reads. A blocking fd with SO_RCVTIMEO armed reports
     * the expiry as WANT_READ (recv returned EAGAIN), which
     * flare_ssl_connect cannot separate from a protocol failure --
     * both leave the error queue empty and last_error() blank. */
    int err = SSL_get_error(s, ret);
    if (err == SSL_ERROR_WANT_READ)  return FLARE_SSL_IO_WANT_READ;
    if (err == SSL_ERROR_WANT_WRITE) return FLARE_SSL_IO_WANT_WRITE;
    flare_ssl_connect_capture(s);
    return FLARE_SSL_IO_FATAL;
}

int flare_ssl_shutdown(flare_ssl_t ssl) {
    if (!ssl) return 0;
    return SSL_shutdown(static_cast<SSL*>(ssl));
}

// ── I/O ─────────────────────────────────────────────────────────────────────

int flare_ssl_read(flare_ssl_t ssl, uint8_t* buf, int len) {
    ERR_clear_error();
    int n = SSL_read(static_cast<SSL*>(ssl), buf, len);
    if (n < 0) capture_openssl_errors();
    return n;
}

int flare_ssl_write(flare_ssl_t ssl, const uint8_t* buf, int len) {
    ERR_clear_error();
    int n = SSL_write(static_cast<SSL*>(ssl), buf, len);
    if (n < 0) capture_openssl_errors();
    return n;
}

// Map an SSL_get_error result on a <= 0 SSL_read/SSL_write return into
// the reactor-friendly FLARE_SSL_IO_* sentinel. Shared by the _ex
// helpers so read and write classify identically.
static int flare_ssl_io_classify(SSL* s, int ret) {
    int err = SSL_get_error(s, ret);
    if (err == SSL_ERROR_WANT_READ)  return FLARE_SSL_IO_WANT_READ;
    if (err == SSL_ERROR_WANT_WRITE) return FLARE_SSL_IO_WANT_WRITE;
    if (err == SSL_ERROR_ZERO_RETURN) return FLARE_SSL_IO_CLOSED;
    // SSL_ERROR_SYSCALL with ret==0 is an unclean EOF (peer vanished
    // without close_notify); treat like a closed stream so the reactor
    // tears the connection down rather than looping. Everything else is
    // a genuine protocol / library fatal.
    if (err == SSL_ERROR_SYSCALL && ret == 0) return FLARE_SSL_IO_CLOSED;
    capture_openssl_errors();
    return FLARE_SSL_IO_FATAL;
}

int flare_ssl_read_ex(flare_ssl_t ssl, uint8_t* buf, int len) {
    ERR_clear_error();
    SSL* s = static_cast<SSL*>(ssl);
    int n = SSL_read(s, buf, len);
    if (n > 0) return n;
    return flare_ssl_io_classify(s, n);
}

int flare_ssl_pending(flare_ssl_t ssl) {
    if (!ssl) return 0;
    return SSL_pending(static_cast<SSL*>(ssl));
}

int flare_ssl_has_pending(flare_ssl_t ssl) {
    if (ssl == NULL) return 0;
    return SSL_has_pending(static_cast<SSL*>(ssl));
}

int flare_ssl_read_blocking(flare_ssl_t ssl, uint8_t* buf, int len) {
    ERR_clear_error();
    SSL* s = static_cast<SSL*>(ssl);
    int n = SSL_read(s, buf, len);
    if (n > 0) return n;
    int err = SSL_get_error(s, n);
    /* On a blocking fd these two mean the socket's own SO_RCVTIMEO /
     * SO_SNDTIMEO expired -- recv/send returned EAGAIN mid-record. */
    if (err == SSL_ERROR_WANT_READ)  return FLARE_SSL_IO_WANT_READ;
    if (err == SSL_ERROR_WANT_WRITE) return FLARE_SSL_IO_WANT_WRITE;
    /* close_notify is a clean end of stream. Any other zero return is
     * the peer going away without one: OpenSSL 3.x reports that as
     * SSL_ERROR_SSL / "unexpected eof while reading", older releases as
     * SSL_ERROR_SYSCALL. It is reported separately, so a reader whose
     * framing is the end of the stream can tell a finished body from a
     * truncated one. Readers that do not care treat both as EOF. */
    if (n == 0) {
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        ERR_clear_error();
        return FLARE_SSL_IO_EOF_UNCLEAN;
    }
    capture_openssl_errors();
    return FLARE_SSL_IO_FATAL;
}

int flare_ssl_write_ex(flare_ssl_t ssl, const uint8_t* buf, int len) {
    ERR_clear_error();
    SSL* s = static_cast<SSL*>(ssl);
    int n = SSL_write(s, buf, len);
    if (n > 0) return n;
    return flare_ssl_io_classify(s, n);
}

// ── Introspection ────────────────────────────────────────────────────────────

const char* flare_ssl_get_version(flare_ssl_t ssl) {
    return SSL_get_version(static_cast<SSL*>(ssl));
}

const char* flare_ssl_get_cipher(flare_ssl_t ssl) {
    return SSL_get_cipher(static_cast<SSL*>(ssl));
}

int flare_ssl_get_peer_cert_subject(flare_ssl_t ssl, char* buf, int buf_size) {
    X509* cert = SSL_get_peer_certificate(static_cast<SSL*>(ssl));
    if (!cert) {
        set_error("no peer certificate");
        return -1;
    }
    X509_NAME* name = X509_get_subject_name(cert);
    if (!name) {
        X509_free(cert);
        set_error("no subject name in peer certificate");
        return -1;
    }
    X509_NAME_oneline(name, buf, buf_size);
    X509_free(cert);
    return 0;
}

// ── Session resumption (RFC 5077 tickets / RFC 8446 §4.6.1) ───────────────

/* Per-CTX storage for the most recent client-side session.
 * Allocated by ``flare_ssl_ctx_enable_client_session_cache`` and
 * attached to the ctx via ``SSL_CTX_set_ex_data`` so the
 * ``new_session_cb`` can populate it without a global mutex.
 *
 * Lifetime: the ctx ex_data slot holds a pointer; the matching
 * ``free_func`` we register with ``SSL_CTX_get_ex_new_index``
 * frees both the pending session (if any) and the slot itself
 * when the ctx is freed. */
struct FlareCtxResume {
    SSL_SESSION* pending;
};

static int flare_resume_ex_idx = -1;

/* Free callback for the ex_data slot — called by SSL_CTX_free.
 * (CRYPTO_EX_free signature: void (*)(void*, void*, CRYPTO_EX_DATA*,
 *                                     int, long, void*)). */
static void flare_resume_free_cb(
    void* /*parent*/, void* ptr, CRYPTO_EX_DATA* /*ad*/,
    int /*idx*/, long /*argl*/, void* /*argp*/
) {
    FlareCtxResume* r = static_cast<FlareCtxResume*>(ptr);
    if (!r) return;
    if (r->pending) SSL_SESSION_free(r->pending);
    delete r;
}

/* OpenSSL new_session callback. Called once per arrived
 * NewSessionTicket. We stash the latest session on the ctx; the
 * application retrieves via flare_ssl_ctx_take_session.
 * Returning 1 transfers ownership of ``sess`` to the callback. */
static int flare_new_session_cb(SSL* ssl, SSL_SESSION* sess) {
    SSL_CTX* ctx = SSL_get_SSL_CTX(ssl);
    if (!ctx) return 0;
    FlareCtxResume* r = static_cast<FlareCtxResume*>(
        SSL_CTX_get_ex_data(ctx, flare_resume_ex_idx)
    );
    if (!r) return 0;
    if (r->pending) SSL_SESSION_free(r->pending);
    r->pending = sess; /* take ownership */
    return 1;
}

int flare_ssl_ctx_enable_client_session_cache(flare_ssl_ctx_t ctx) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c) { set_error("ctx is null"); return -1; }
    if (flare_resume_ex_idx < 0) {
        flare_resume_ex_idx = SSL_CTX_get_ex_new_index(
            0, nullptr, nullptr, nullptr, flare_resume_free_cb
        );
        if (flare_resume_ex_idx < 0) {
            set_error("SSL_CTX_get_ex_new_index failed");
            return -1;
        }
    }
    /* Allocate the slot if not already present. Re-entrant-safe:
     * if the user happens to call enable twice, we keep the
     * existing slot. */
    FlareCtxResume* r = static_cast<FlareCtxResume*>(
        SSL_CTX_get_ex_data(c, flare_resume_ex_idx)
    );
    if (!r) {
        r = new FlareCtxResume{nullptr};
        if (SSL_CTX_set_ex_data(c, flare_resume_ex_idx, r) != 1) {
            delete r;
            capture_openssl_errors();
            return -1;
        }
    }
    SSL_CTX_set_session_cache_mode(
        c, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE
    );
    SSL_CTX_sess_set_new_cb(c, flare_new_session_cb);
    return 0;
}

flare_ssl_session_t flare_ssl_ctx_take_session(flare_ssl_ctx_t ctx) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c || flare_resume_ex_idx < 0) return nullptr;
    FlareCtxResume* r = static_cast<FlareCtxResume*>(
        SSL_CTX_get_ex_data(c, flare_resume_ex_idx)
    );
    if (!r || !r->pending) return nullptr;
    SSL_SESSION* sess = r->pending;
    r->pending = nullptr; /* transfer ownership to caller */
    return static_cast<void*>(sess);
}

void flare_ssl_session_free(flare_ssl_session_t sess) {
    if (sess) SSL_SESSION_free(static_cast<SSL_SESSION*>(sess));
}

int flare_ssl_set_session(flare_ssl_t ssl, flare_ssl_session_t sess) {
    SSL* s = static_cast<SSL*>(ssl);
    if (!s || !sess) { set_error("ssl/sess is null"); return -1; }
    if (SSL_set_session(s, static_cast<SSL_SESSION*>(sess)) != 1) {
        capture_openssl_errors();
        return -1;
    }
    return 0;
}

int flare_ssl_session_reused(flare_ssl_t ssl) {
    SSL* s = static_cast<SSL*>(ssl);
    if (!s) return 0;
    return SSL_session_reused(s);
}

int flare_ssl_ctx_enable_session_tickets(flare_ssl_ctx_t ctx, int lifetime_s) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c) { set_error("ctx is null"); return -1; }
    /* Make sure tickets are on (clear NO_TICKET if it was set) and
     * undo the ``set_num_tickets(ctx, 0)`` left by the off default.
     * 2 is OpenSSL's own default for TLS 1.3. */
    SSL_CTX_clear_options(c, SSL_OP_NO_TICKET);
    if (SSL_CTX_set_num_tickets(c, 2) != 1) {
        capture_openssl_errors();
        return -1;
    }
    /* Set a stable session-id-context. Required by OpenSSL whenever
     * the server uses session tickets / IDs; otherwise the server
     * will refuse resumption with SSL_R_SESSION_ID_CONTEXT_UNINITIALIZED. */
    static const unsigned char kSidCtx[] = "flare-srv";
    if (SSL_CTX_set_session_id_context(
            c, kSidCtx, sizeof(kSidCtx) - 1
        ) != 1) {
        capture_openssl_errors();
        return -1;
    }
    /* Lifetime: SSL_CTX_set_timeout for TLS 1.2 sessions; OpenSSL
     * 3.x also derives the TLS 1.3 ticket lifetime from this when
     * the ticket-key callback isn't installed. Cap to a sane
     * positive value. */
    long lt = (lifetime_s > 0) ? static_cast<long>(lifetime_s) : 7200;
    SSL_CTX_set_timeout(c, lt);
    /* Server-side cache mode: the default
     * SSL_SESS_CACHE_SERVER is what we want (cache so SSL_SESSION
     * lookups during resumption succeed even when a peer presents
     * a session ID instead of a ticket). */
    SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_SERVER);
    return 0;
}

int flare_ssl_ctx_disable_session_tickets(flare_ssl_ctx_t ctx) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c) { set_error("ctx is null"); return -1; }
    /* TLS 1.2: no stateless (RFC 5077) tickets. TLS 1.3: with
     * SSL_OP_NO_TICKET OpenSSL would fall back to stateful tickets that
     * point into the server cache, so also send zero NewSessionTicket
     * messages. SSL_SESS_CACHE_OFF stops the server caching sessions, so
     * a session-id resumption (TLS 1.2) has nothing to find either. */
    SSL_CTX_set_options(c, SSL_OP_NO_TICKET);
    if (SSL_CTX_set_num_tickets(c, 0) != 1) {
        capture_openssl_errors();
        return -1;
    }
    SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
    return 0;
}

int flare_ssl_ctx_set_min_proto(flare_ssl_ctx_t ctx, int version) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c) { set_error("ctx is null"); return -1; }
    /* Fail closed: TLS 1.0 / 1.1 are never re-enabled. */
    if (version < TLS1_2_VERSION || version > TLS1_3_VERSION) {
        set_error("flare_ssl_ctx_set_min_proto: version must be TLS 1.2 or 1.3");
        return -1;
    }
    if (SSL_CTX_set_min_proto_version(c, version) != 1) {
        capture_openssl_errors();
        return -1;
    }
    return 0;
}

// ── Error ────────────────────────────────────────────────────────────────────

const char* flare_ssl_last_error(void) {
    return last_error().c_str();
}

// ── Server-side context lifecycle ─────────────────────────────────────────

flare_ssl_ctx_t flare_ssl_ctx_new_server(
    const char* cert_path, const char* key_path
) {
    flare_sigpipe_guard();
    ERR_clear_error();
    if (!cert_path || !key_path) {
        set_error("flare_ssl_ctx_new_server: cert_path / key_path required");
        return nullptr;
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { capture_openssl_errors(); return nullptr; }
    /* Enforce TLS 1.2+ floor + forward-secret AEAD ciphers. */
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3
                            | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1
                            | SSL_OP_CIPHER_SERVER_PREFERENCE);
    if (SSL_CTX_set_cipher_list(ctx, FORWARD_SECRET_CIPHERS) != 1) {
        capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
    }
    (void)SSL_CTX_set_ciphersuites(
        ctx,
        "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
    );
    SSL_CTX_set_mode(
        ctx,
        SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
    );
    /* Cert + key. */
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1) {
        capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1) {
        capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
    }
    /* Eagerly initialize CertStore and cert_cb before any worker thread
     * clones SSL handles from this SSL_CTX, eliminating the lazy-init race
     * on the first concurrent flare_ssl_ctx_reload() call. */
    if (flare_ssl_ctx_set_cert(ctx, "", cert_path, key_path) != 0) {
        SSL_CTX_free(ctx);
        return nullptr;
    }
    return static_cast<void*>(ctx);
}

/* Certificates a server context serves, by SNI host ("" is the default).
 * The map is immutable and replaced whole under the mutex, and the cert
 * callback installs the chosen entry on each connection, so a reload
 * never touches state another thread's handshake is reading. */
namespace {
struct FlareCert {
    X509* leaf = nullptr;
    EVP_PKEY* key = nullptr;
    STACK_OF(X509)* chain = nullptr;
    ~FlareCert() {
        if (leaf) X509_free(leaf);
        if (key) EVP_PKEY_free(key);
        if (chain) sk_X509_pop_free(chain, X509_free);
    }
};
using CertMap = std::map<std::string, std::shared_ptr<FlareCert>>;
struct CertStore {
    std::mutex mu;
    std::shared_ptr<const CertMap> certs;
};

int store_index() {
    static int idx = -1;
    static std::once_flag once;
    std::call_once(once, [] {
        idx = SSL_CTX_get_ex_new_index(
            0, nullptr, nullptr, nullptr,
            [](void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) {
                delete static_cast<CertStore*>(ptr);
            });
    });
    return idx;
}

std::string lower(const char* s) {
    std::string out(s);
    for (auto& c : out) c = (char)tolower((unsigned char)c);
    return out;
}

int pick_cert(SSL* s, void* arg) {
    auto* st = static_cast<CertStore*>(arg);
    std::shared_ptr<const CertMap> m;
    {
        std::lock_guard<std::mutex> g(st->mu);
        m = st->certs;
    }
    if (!m) return 1;
    const char* sn = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
    auto it = m->end();
    if (sn) {
        std::string host = lower(sn);
        it = m->find(host);
        auto dot = host.find('.');
        if (it == m->end() && dot != std::string::npos)
            it = m->find("*" + host.substr(dot));
    }
    if (it == m->end()) it = m->find("");
    if (it == m->end()) return 1;
    const FlareCert& c = *it->second;
    return SSL_use_cert_and_key(s, c.leaf, c.key, c.chain, 1) == 1 ? 1 : 0;
}

std::shared_ptr<FlareCert> load_cert(const char* cert_path, const char* key_path) {
    auto c = std::make_shared<FlareCert>();
    c->chain = sk_X509_new_null();
    BIO* cb = BIO_new_file(cert_path, "r");
    BIO* kb = BIO_new_file(key_path, "r");
    bool ok = c->chain && cb && kb;
    if (ok) ok = (c->leaf = PEM_read_bio_X509_AUX(cb, nullptr, nullptr, nullptr));
    while (ok) {
        X509* extra = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
        if (!extra) break;
        if (!sk_X509_push(c->chain, extra)) { X509_free(extra); ok = false; }
    }
    if (ok) {
        ERR_clear_error();  /* the loop ends on a benign "no start line" */
        ok = (c->key = PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr));
    }
    if (ok) ok = X509_check_private_key(c->leaf, c->key) == 1;
    if (cb) BIO_free(cb);
    if (kb) BIO_free(kb);
    if (!ok) { capture_openssl_errors(); return nullptr; }
    return c;
}
}  // namespace

int flare_ssl_ctx_set_cert(
    flare_ssl_ctx_t ctx, const char* host, const char* cert_path,
    const char* key_path
) {
    ERR_clear_error();
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c || !host || !cert_path || !key_path) {
        set_error("flare_ssl_ctx_set_cert: ctx / host / cert / key required");
        return -1;
    }
    /* Loaded and checked before anything is installed: a bad pair leaves
     * the context serving what it served. */
    auto cert = load_cert(cert_path, key_path);
    if (!cert) return -1;
    int idx = store_index();
    auto* st = static_cast<CertStore*>(SSL_CTX_get_ex_data(c, idx));
    if (!st) {
        st = new CertStore();
        if (SSL_CTX_set_ex_data(c, idx, st) != 1) {
            delete st;
            capture_openssl_errors();
            return -1;
        }
        SSL_CTX_set_cert_cb(c, pick_cert, st);
    }
    std::lock_guard<std::mutex> g(st->mu);
    auto next = std::make_shared<CertMap>(st->certs ? *st->certs : CertMap());
    (*next)[lower(host)] = cert;
    st->certs = next;
    return 0;
}

int flare_ssl_ctx_reload(
    flare_ssl_ctx_t ctx, const char* cert_path, const char* key_path
) {
    return flare_ssl_ctx_set_cert(ctx, "", cert_path, key_path);
}

int flare_ssl_ctx_check_private_key(flare_ssl_ctx_t ctx) {
    ERR_clear_error();
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c) return 0;
    return SSL_CTX_check_private_key(c) == 1 ? 1 : 0;
}

/* ALPN selection callback. ``arg`` carries our wire-format
 * server protos list. Picks the first server-listed protocol
 * matching the client's advertised list. */
static int alpn_select_cb(
    SSL* /*ssl*/,
    const unsigned char** out, unsigned char* outlen,
    const unsigned char* in, unsigned int inlen,
    void* arg
) {
    /* arg is a pointer to a heap-allocated wire-format protos
     * blob; first byte is the total length, then the wire bytes.
     * (Format: ``len_byte || proto || len_byte || proto || ...``
     * for both server and client; OpenSSL exposes the same shape.) */
    auto* server_blob = static_cast<unsigned char*>(arg);
    if (!server_blob) return SSL_TLSEXT_ERR_NOACK;
    unsigned int server_len = static_cast<unsigned int>(server_blob[0]);
    const unsigned char* server_protos = server_blob + 1;

    /* Walk server protocols in preference order. For each,
     * scan the client's list for a match. */
    unsigned int si = 0;
    while (si < server_len) {
        unsigned int slen = server_protos[si];
        const unsigned char* sp = server_protos + si + 1;
        unsigned int ci = 0;
        while (ci < inlen) {
            unsigned int clen = in[ci];
            const unsigned char* cp = in + ci + 1;
            if (clen == slen && memcmp(sp, cp, slen) == 0) {
                *out = sp;
                *outlen = static_cast<unsigned char>(slen);
                return SSL_TLSEXT_ERR_OK;
            }
            ci += 1 + clen;
        }
        si += 1 + slen;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

int flare_ssl_ctx_set_alpn_server(
    flare_ssl_ctx_t ctx, const uint8_t* protos, int protos_len
) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c) { set_error("ctx is null"); return -1; }
    if (protos_len <= 0 || protos_len > 255) {
        set_error("ALPN protos blob must be 1..255 bytes");
        return -1;
    }
    /* Stash the protos blob on the SSL_CTX ex_data so the
     * callback can read it. We allocate a single buffer of
     * (1 + protos_len) bytes: the first byte holds protos_len,
     * the rest is the wire-format blob. Lifetime: until
     * SSL_CTX_free; no per-handshake allocation. */
    auto* blob = static_cast<unsigned char*>(
        OPENSSL_malloc(static_cast<size_t>(1 + protos_len))
    );
    if (!blob) { set_error("alloc failed"); return -1; }
    blob[0] = static_cast<unsigned char>(protos_len);
    memcpy(blob + 1, protos, static_cast<size_t>(protos_len));
    /* Note: we leak the blob on SSL_CTX_free since OpenSSL
     * doesn't expose a cleanup hook for the alpn_select_cb arg.
     * For long-lived servers this is at most one leaked
     * (1 + 255) byte allocation per ctx, paid once. */
    SSL_CTX_set_alpn_select_cb(c, alpn_select_cb, blob);
    return 0;
}

/* Client-side ALPN: tell OpenSSL which protocols to advertise on
 * the ClientHello. Wire-format same as the server callback's
 * input: ``len_byte || proto || len_byte || proto || ...``.
 *
 * Returns 0 on success, -1 on failure. (OpenSSL's
 * SSL_CTX_set_alpn_protos returns 0 on success and 1 on
 * failure -- we normalise to the standard "0 ok, -1 err"
 * convention used by the rest of this wrapper.) */
int flare_ssl_ctx_set_alpn_protos(
    flare_ssl_ctx_t ctx, const uint8_t* protos, int protos_len
) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c) { set_error("ctx is null"); return -1; }
    if (protos_len <= 0 || protos_len > 255) {
        set_error("ALPN protos blob must be 1..255 bytes");
        return -1;
    }
    /* SSL_CTX_set_alpn_protos copies the bytes internally so
     * we don't need to keep our blob alive past this call. */
    if (SSL_CTX_set_alpn_protos(
            c, protos, static_cast<unsigned int>(protos_len)
        ) != 0) {
        set_error("SSL_CTX_set_alpn_protos failed");
        return -1;
    }
    return 0;
}

int flare_ssl_ctx_set_verify_client_cert(
    flare_ssl_ctx_t ctx, const char* ca_path
) {
    SSL_CTX* c = static_cast<SSL_CTX*>(ctx);
    if (!c || !ca_path || ca_path[0] == '\0') {
        set_error("ctx + ca_path required for client-cert verify");
        return -1;
    }
    if (SSL_CTX_load_verify_locations(c, ca_path, nullptr) != 1) {
        capture_openssl_errors(); return -1;
    }
    SSL_CTX_set_verify(
        c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr
    );
    return 0;
}

// ── Server-side session lifecycle ─────────────────────────────────────────

flare_ssl_t flare_ssl_new_accept(flare_ssl_ctx_t ctx, int fd) {
    flare_sigpipe_guard();
    ERR_clear_error();
    SSL* ssl = SSL_new(static_cast<SSL_CTX*>(ctx));
    if (!ssl) { capture_openssl_errors(); return nullptr; }
    if (SSL_set_fd(ssl, fd) != 1) {
        capture_openssl_errors(); SSL_free(ssl); return nullptr;
    }
    SSL_set_accept_state(ssl);
    return static_cast<void*>(ssl);
}

struct FlareReadBio {
    const uint8_t* ext_ptr;
    int ext_len;
    int ext_pos;
    uint8_t* spill;
    int spill_len;
    int spill_pos;
    int spill_cap;
};

static int flare_rbio_append_spill(
    FlareReadBio* rb, const uint8_t* data, int len
) {
    if (len <= 0) return 0;
    if (rb->spill_pos > 0) {
        int rem = rb->spill_len - rb->spill_pos;
        if (rem > 0) {
            memmove(rb->spill, rb->spill + rb->spill_pos, (size_t)rem);
        }
        rb->spill_pos = 0;
        rb->spill_len = rem;
    }
    int need = rb->spill_len + len;
    if (need > rb->spill_cap) {
        int new_cap = rb->spill_cap > 0 ? rb->spill_cap * 2 : 4096;
        while (new_cap < need) new_cap *= 2;
        uint8_t* next = static_cast<uint8_t*>(
            realloc(rb->spill, (size_t)new_cap)
        );
        if (!next) return -1;
        rb->spill = next;
        rb->spill_cap = new_cap;
    }
    memcpy(rb->spill + rb->spill_len, data, (size_t)len);
    rb->spill_len += len;
    return len;
}

static int flare_rbio_create(BIO* b) {
    FlareReadBio* rb = new (std::nothrow) FlareReadBio{
        nullptr, 0, 0, nullptr, 0, 0, 0
    };
    if (!rb) return 0;
    BIO_set_data(b, rb);
    BIO_set_init(b, 1);
    return 1;
}

static int flare_rbio_destroy(BIO* b) {
    if (!b) return 0;
    FlareReadBio* rb = static_cast<FlareReadBio*>(BIO_get_data(b));
    if (rb) {
        if (rb->spill) free(rb->spill);
        delete rb;
        BIO_set_data(b, nullptr);
    }
    BIO_set_init(b, 0);
    return 1;
}

static int flare_rbio_read(BIO* b, char* out, int outl) {
    if (!out || outl <= 0) return 0;
    FlareReadBio* rb = static_cast<FlareReadBio*>(BIO_get_data(b));
    if (!rb) return -1;
    BIO_clear_retry_flags(b);
    int total = 0;
    int srem = rb->spill_len - rb->spill_pos;
    if (srem > 0) {
        int take = srem < outl ? srem : outl;
        memcpy(out, rb->spill + rb->spill_pos, (size_t)take);
        rb->spill_pos += take;
        if (rb->spill_pos >= rb->spill_len) {
            rb->spill_pos = 0;
            rb->spill_len = 0;
        }
        total += take;
        out += take;
        outl -= take;
    }
    if (outl > 0 && rb->ext_pos < rb->ext_len) {
        int erem = rb->ext_len - rb->ext_pos;
        int take = erem < outl ? erem : outl;
        memcpy(out, rb->ext_ptr + rb->ext_pos, (size_t)take);
        rb->ext_pos += take;
        total += take;
    }
    if (total == 0) {
        BIO_set_retry_read(b);
        return -1;
    }
    return total;
}

static int flare_rbio_write(BIO* b, const char* in, int inl) {
    if (!in || inl <= 0) return 0;
    FlareReadBio* rb = static_cast<FlareReadBio*>(BIO_get_data(b));
    if (!rb) return -1;
    return flare_rbio_append_spill(
        rb, reinterpret_cast<const uint8_t*>(in), inl
    );
}

static long flare_rbio_ctrl(BIO* b, int cmd, long /*num*/, void* /*ptr*/) {
    FlareReadBio* rb = static_cast<FlareReadBio*>(BIO_get_data(b));
    switch (cmd) {
        case BIO_CTRL_PENDING: {
            if (!rb) return 0;
            return (long)((rb->spill_len - rb->spill_pos)
                          + (rb->ext_len - rb->ext_pos));
        }
        case BIO_CTRL_RESET:
            if (rb) {
                rb->ext_ptr = nullptr;
                rb->ext_len = 0;
                rb->ext_pos = 0;
                rb->spill_pos = 0;
                rb->spill_len = 0;
            }
            return 1;
        case BIO_CTRL_FLUSH:
            return 1;
        case BIO_CTRL_EOF:
            return 0;
        default:
            return 0;
    }
}

static BIO_METHOD* flare_rbio_method() {
    static std::once_flag once;
    static BIO_METHOD* meth = nullptr;
    std::call_once(once, []() {
        int idx = BIO_get_new_index();
        BIO_METHOD* m = BIO_meth_new(idx | BIO_TYPE_SOURCE_SINK, "flare_rbio");
        if (m) {
            BIO_meth_set_create(m, flare_rbio_create);
            BIO_meth_set_destroy(m, flare_rbio_destroy);
            BIO_meth_set_read(m, flare_rbio_read);
            BIO_meth_set_write(m, flare_rbio_write);
            BIO_meth_set_ctrl(m, flare_rbio_ctrl);
        }
        meth = m;
    });
    return meth;
}

struct FlareWriteBio {
    uint8_t* data;
    int len;
    int pos;
    int cap;
    int direct_fd;
    int direct_err;
};

struct FlareDirectFdGuard {
    FlareWriteBio* wb;
    ~FlareDirectFdGuard() {
        if (wb) wb->direct_fd = -1;
    }
};

static int flare_wbio_create(BIO* b) {
    FlareWriteBio* wb = new (std::nothrow) FlareWriteBio{
        nullptr, 0, 0, 0, -1, 0
    };
    if (!wb) return 0;
    BIO_set_data(b, wb);
    BIO_set_init(b, 1);
    return 1;
}

static int flare_wbio_destroy(BIO* b) {
    if (!b) return 0;
    FlareWriteBio* wb = static_cast<FlareWriteBio*>(BIO_get_data(b));
    if (wb) {
        if (wb->data) free(wb->data);
        delete wb;
        BIO_set_data(b, nullptr);
    }
    BIO_set_init(b, 0);
    return 1;
}

static int flare_wbio_write(BIO* b, const char* in, int inl) {
    if (!in || inl <= 0) return 0;
    FlareWriteBio* wb = static_cast<FlareWriteBio*>(BIO_get_data(b));
    if (!wb) return -1;
    const int orig_inl = inl;
    if (wb->direct_fd >= 0 && wb->pos >= wb->len) {
        wb->pos = 0;
        wb->len = 0;
#ifdef MSG_NOSIGNAL
        const int flags = MSG_NOSIGNAL | MSG_DONTWAIT;
#else
        const int flags = MSG_DONTWAIT;
#endif
        int off = 0;
        while (off < inl) {
            ssize_t sent = send(
                wb->direct_fd, in + off, (size_t)(inl - off), flags
            );
            if (sent > 0) {
                off += static_cast<int>(sent);
                continue;
            }
            if (sent < 0 && errno == EINTR) continue;
            if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            wb->direct_err = 1;
            wb->direct_fd = -1;
            return -1;
        }
        if (off == inl) return orig_inl;
        /* Partial write / EAGAIN: disable direct mode and buffer only the unsent tail. */
        wb->direct_fd = -1;
        in += off;
        inl -= off;
    }
    if (wb->pos > 0 && wb->pos >= wb->len) {
        wb->pos = 0;
        wb->len = 0;
    }
    if (wb->pos > 0 && wb->len + inl > wb->cap) {
        int rem = wb->len - wb->pos;
        if (rem > 0) {
            memmove(wb->data, wb->data + wb->pos, (size_t)rem);
        }
        wb->pos = 0;
        wb->len = rem;
    }
    int need = wb->len + inl;
    if (need > wb->cap) {
        int new_cap = wb->cap > 0 ? wb->cap * 2 : 32768;
        while (new_cap < need) new_cap *= 2;
        uint8_t* next = static_cast<uint8_t*>(
            realloc(wb->data, (size_t)new_cap)
        );
        if (!next) return -1;
        wb->data = next;
        wb->cap = new_cap;
    }
    memcpy(wb->data + wb->len, in, (size_t)inl);
    wb->len += inl;
    return orig_inl;
}

static int flare_wbio_read(BIO* b, char* out, int outl) {
    if (!out || outl <= 0) return 0;
    FlareWriteBio* wb = static_cast<FlareWriteBio*>(BIO_get_data(b));
    if (!wb) return -1;
    BIO_clear_retry_flags(b);
    int rem = wb->len - wb->pos;
    if (rem <= 0) {
        wb->pos = 0;
        wb->len = 0;
        BIO_set_retry_read(b);
        return -1;
    }
    int take = rem < outl ? rem : outl;
    memcpy(out, wb->data + wb->pos, (size_t)take);
    wb->pos += take;
    if (wb->pos >= wb->len) {
        wb->pos = 0;
        wb->len = 0;
    }
    return take;
}

static long flare_wbio_ctrl(BIO* b, int cmd, long /*num*/, void* /*ptr*/) {
    FlareWriteBio* wb = static_cast<FlareWriteBio*>(BIO_get_data(b));
    switch (cmd) {
        case BIO_CTRL_PENDING:
            return wb ? (long)(wb->len - wb->pos) : 0;
        case BIO_CTRL_RESET:
            if (wb) {
                wb->pos = 0;
                wb->len = 0;
            }
            return 1;
        case BIO_CTRL_FLUSH:
            return 1;
        case BIO_CTRL_EOF:
            return 0;
        default:
            return 0;
    }
}

static BIO_METHOD* flare_wbio_method() {
    static std::once_flag once;
    static BIO_METHOD* meth = nullptr;
    std::call_once(once, []() {
        int idx = BIO_get_new_index();
        BIO_METHOD* m = BIO_meth_new(idx | BIO_TYPE_SOURCE_SINK, "flare_wbio");
        if (m) {
            BIO_meth_set_create(m, flare_wbio_create);
            BIO_meth_set_destroy(m, flare_wbio_destroy);
            BIO_meth_set_read(m, flare_wbio_read);
            BIO_meth_set_write(m, flare_wbio_write);
            BIO_meth_set_ctrl(m, flare_wbio_ctrl);
        }
        meth = m;
    });
    return meth;
}

flare_ssl_t flare_ssl_new_accept_mem(flare_ssl_ctx_t ctx) {
    flare_sigpipe_guard();
    ERR_clear_error();
    SSL* ssl = SSL_new(static_cast<SSL_CTX*>(ctx));
    if (!ssl) { capture_openssl_errors(); return nullptr; }
    BIO_METHOD* rm = flare_rbio_method();
    BIO_METHOD* wm = flare_wbio_method();
    BIO* rbio = rm ? BIO_new(rm) : nullptr;
    BIO* wbio = wm ? BIO_new(wm) : nullptr;
    if (!rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        capture_openssl_errors();
        SSL_free(ssl);
        return nullptr;
    }
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_mode(
        ssl,
        SSL_MODE_ENABLE_PARTIAL_WRITE
            | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
    );
    SSL_set_read_ahead(ssl, 1);
    SSL_set_accept_state(ssl);
    return static_cast<void*>(ssl);
}

int flare_ssl_rbio_write(flare_ssl_t ssl, const uint8_t* buf, int len) {
    if (!ssl || !buf || len <= 0) return 0;
    BIO* rbio = SSL_get_rbio(static_cast<SSL*>(ssl));
    if (!rbio) return -1;
    return BIO_write(rbio, buf, len);
}

void flare_ssl_rbio_set_ext(flare_ssl_t ssl, const uint8_t* buf, int len) {
    if (!ssl) return;
    BIO* rbio = SSL_get_rbio(static_cast<SSL*>(ssl));
    if (!rbio) return;
    FlareReadBio* rb = static_cast<FlareReadBio*>(BIO_get_data(rbio));
    if (!rb) return;
    rb->ext_ptr = (len > 0) ? buf : nullptr;
    rb->ext_len = (len > 0) ? len : 0;
    rb->ext_pos = 0;
}

int flare_ssl_rbio_finish_ext(flare_ssl_t ssl) {
    if (!ssl) return 0;
    BIO* rbio = SSL_get_rbio(static_cast<SSL*>(ssl));
    if (!rbio) return 0;
    FlareReadBio* rb = static_cast<FlareReadBio*>(BIO_get_data(rbio));
    if (!rb) return 0;
    int rc = 0;
    if (rb->ext_ptr && rb->ext_pos < rb->ext_len) {
        int rem = rb->ext_len - rb->ext_pos;
        if (flare_rbio_append_spill(rb, rb->ext_ptr + rb->ext_pos, rem) < 0) {
            rc = -1;
        }
    }
    rb->ext_ptr = nullptr;
    rb->ext_len = 0;
    rb->ext_pos = 0;
    return rc;
}

int flare_ssl_wbio_pending(flare_ssl_t ssl) {
    if (!ssl) return 0;
    BIO* wbio = SSL_get_wbio(static_cast<SSL*>(ssl));
    if (!wbio) return 0;
    FlareWriteBio* wb = static_cast<FlareWriteBio*>(BIO_get_data(wbio));
    if (!wb) return 0;
    int rem = wb->len - wb->pos;
    return rem > 0 ? rem : 0;
}

int flare_ssl_wbio_read(flare_ssl_t ssl, uint8_t* buf, int len) {
    if (!ssl || !buf || len <= 0) return 0;
    BIO* wbio = SSL_get_wbio(static_cast<SSL*>(ssl));
    if (!wbio) return 0;
    int n = BIO_read(wbio, buf, len);
    return n > 0 ? n : 0;
}

int flare_ssl_wbio_flush_fd(flare_ssl_t ssl, int fd) {
    if (!ssl) return 0;
    BIO* wbio = SSL_get_wbio(static_cast<SSL*>(ssl));
    if (!wbio) return 0;
    FlareWriteBio* wb = static_cast<FlareWriteBio*>(BIO_get_data(wbio));
    if (!wb) return 0;
    int rem = wb->len - wb->pos;
    if (rem <= 0) {
        wb->pos = 0;
        wb->len = 0;
        return 0;
    }
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL | MSG_DONTWAIT;
#else
    const int flags = MSG_DONTWAIT;
#endif
    while (wb->pos < wb->len) {
        ssize_t sent = send(
            fd, wb->data + wb->pos, (size_t)(wb->len - wb->pos), flags
        );
        if (sent > 0) {
            wb->pos += static_cast<int>(sent);
            continue;
        }
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        return -1;
    }
    if (wb->pos >= wb->len) {
        wb->pos = 0;
        wb->len = 0;
        return 0;
    }
    return wb->len - wb->pos;
}

int flare_ssl_write_flush(
    flare_ssl_t ssl, int fd, const uint8_t* buf, int len, int allow_inline
) {
    SSL* s = static_cast<SSL*>(ssl);
    if (!s) return -1;
    BIO* wbio = SSL_get_wbio(s);
    FlareWriteBio* wb =
        wbio ? static_cast<FlareWriteBio*>(BIO_get_data(wbio)) : nullptr;
    if (allow_inline != 0 && wb && wb->pos >= wb->len) {
        wb->pos = 0;
        wb->len = 0;
        wb->direct_err = 0;
        wb->direct_fd = fd;
    }
    FlareDirectFdGuard guard{wb};
    if (buf && len > 0) {
        int off = 0;
        while (off < len) {
            int n = SSL_write(s, buf + off, len - off);
            if (n > 0) {
                off += n;
                continue;
            }
            int err = SSL_get_error(s, n);
            if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                break;
            }
            ERR_clear_error();
            return -1;
        }
    }
    if (wb) {
        wb->direct_fd = -1;
        if (wb->direct_err) {
            wb->direct_err = 0;
            ERR_clear_error();
            return -1;
        }
        int rem = wb->len - wb->pos;
        if (rem <= 0) {
            wb->pos = 0;
            wb->len = 0;
            return 0;
        }
        if (allow_inline == 0) return rem;
    }
    if (allow_inline != 0) {
        return flare_ssl_wbio_flush_fd(ssl, fd);
    }
    return flare_ssl_wbio_pending(ssl);
}

int flare_ssl_write2_flush(
    flare_ssl_t ssl,
    int fd,
    const uint8_t* hdr,
    int hdr_len,
    const uint8_t* body,
    int body_len,
    int allow_inline
) {
    SSL* s = static_cast<SSL*>(ssl);
    if (!s) return -1;
    BIO* wbio = SSL_get_wbio(s);
    FlareWriteBio* wb =
        wbio ? static_cast<FlareWriteBio*>(BIO_get_data(wbio)) : nullptr;
    if (allow_inline != 0 && wb && wb->pos >= wb->len) {
        wb->pos = 0;
        wb->len = 0;
        wb->direct_err = 0;
        wb->direct_fd = fd;
    }
    FlareDirectFdGuard guard{wb};
    int body_off = 0;
    if (hdr && hdr_len > 0) {
        if (body && body_len > 0 && hdr_len < 16384) {
            uint8_t first[16384];
            int take = 16384 - hdr_len;
            if (take > body_len) take = body_len;
            memcpy(first, hdr, (size_t)hdr_len);
            memcpy(first + hdr_len, body, (size_t)take);
            int tot = hdr_len + take;
            int off = 0;
            while (off < tot) {
                int n = SSL_write(s, first + off, tot - off);
                if (n > 0) {
                    off += n;
                    continue;
                }
                int err = SSL_get_error(s, n);
                if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                    break;
                }
                ERR_clear_error();
                return -1;
            }
            if (off < tot) {
                if (wb) {
                    wb->direct_fd = -1;
                    if (wb->direct_err) {
                        wb->direct_err = 0;
                        ERR_clear_error();
                        return -1;
                    }
                    if (wb->pos >= wb->len) {
                        wb->pos = 0;
                        wb->len = 0;
                        return 0;
                    }
                }
                if (allow_inline != 0) return flare_ssl_wbio_flush_fd(ssl, fd);
                return flare_ssl_wbio_pending(ssl);
            }
            body_off = take;
        } else {
            int off = 0;
            while (off < hdr_len) {
                int n = SSL_write(s, hdr + off, hdr_len - off);
                if (n > 0) {
                    off += n;
                    continue;
                }
                int err = SSL_get_error(s, n);
                if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                    break;
                }
                ERR_clear_error();
                return -1;
            }
            if (off < hdr_len) {
                if (wb) {
                    wb->direct_fd = -1;
                    if (wb->direct_err) {
                        wb->direct_err = 0;
                        ERR_clear_error();
                        return -1;
                    }
                    if (wb->pos >= wb->len) {
                        wb->pos = 0;
                        wb->len = 0;
                        return 0;
                    }
                }
                if (allow_inline != 0) return flare_ssl_wbio_flush_fd(ssl, fd);
                return flare_ssl_wbio_pending(ssl);
            }
        }
    }
    if (body && body_off < body_len) {
        while (body_off < body_len) {
            int n = SSL_write(s, body + body_off, body_len - body_off);
            if (n > 0) {
                body_off += n;
                continue;
            }
            int err = SSL_get_error(s, n);
            if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                break;
            }
            ERR_clear_error();
            return -1;
        }
    }
    if (wb) {
        wb->direct_fd = -1;
        if (wb->direct_err) {
            wb->direct_err = 0;
            ERR_clear_error();
            return -1;
        }
        int rem = wb->len - wb->pos;
        if (rem <= 0) {
            wb->pos = 0;
            wb->len = 0;
            return 0;
        }
        if (allow_inline == 0) return rem;
    }
    if (allow_inline != 0) {
        return flare_ssl_wbio_flush_fd(ssl, fd);
    }
    return flare_ssl_wbio_pending(ssl);
}

int flare_ssl_read_raw_mem(flare_ssl_t ssl, uint8_t* buf, int len) {
    SSL* s = static_cast<SSL*>(ssl);
    if (!s) return FLARE_SSL_IO_FATAL;
    BIO* rbio = SSL_get_rbio(s);
    FlareReadBio* rb =
        rbio ? static_cast<FlareReadBio*>(BIO_get_data(rbio)) : nullptr;
    if (rb && rb->ext_pos >= rb->ext_len && rb->spill_pos >= rb->spill_len
        && !SSL_has_pending(s)) {
        return FLARE_SSL_IO_EMPTY;
    }
    int n = SSL_read(s, buf, len);
    if (n > 0) return n;
    return flare_ssl_io_classify(s, n);
}

int flare_ssl_rbio_read_ext(
    flare_ssl_t ssl,
    const uint8_t* in_buf,
    int in_len,
    uint8_t* out_buf,
    int out_cap,
    int* more_out
) {
    if (more_out) *more_out = 0;
    SSL* s = static_cast<SSL*>(ssl);
    if (!s) return FLARE_SSL_IO_FATAL;
    BIO* rbio = SSL_get_rbio(s);
    FlareReadBio* rb =
        rbio ? static_cast<FlareReadBio*>(BIO_get_data(rbio)) : nullptr;
    if (!rb) return FLARE_SSL_IO_FATAL;
    rb->ext_ptr = (in_len > 0) ? in_buf : nullptr;
    rb->ext_len = (in_len > 0) ? in_len : 0;
    rb->ext_pos = 0;
    int n = SSL_read(s, out_buf, out_cap);
    if (n > 0) {
        if (rb->ext_pos >= rb->ext_len && rb->spill_pos >= rb->spill_len
            && !SSL_has_pending(s)) {
            rb->ext_ptr = nullptr;
            rb->ext_len = 0;
            rb->ext_pos = 0;
            return n;
        }
        if (more_out) *more_out = 1;
        return n;
    }
    int cls = flare_ssl_io_classify(s, n);
    if (rb->ext_ptr && rb->ext_pos < rb->ext_len) {
        int rem = rb->ext_len - rb->ext_pos;
        if (flare_rbio_append_spill(rb, rb->ext_ptr + rb->ext_pos, rem) < 0) {
            cls = FLARE_SSL_IO_FATAL;
        }
    }
    rb->ext_ptr = nullptr;
    rb->ext_len = 0;
    rb->ext_pos = 0;
    return cls;
}

int flare_ssl_do_handshake(flare_ssl_t ssl) {
    SSL* s = static_cast<SSL*>(ssl);
    if (!s) { set_error("ssl is null"); return -1; }
    ERR_clear_error();
    int rc = SSL_do_handshake(s);
    if (rc == 1) {
        return 0;  /* handshake complete */
    }
    int err = SSL_get_error(s, rc);
    if (err == SSL_ERROR_WANT_READ)  return 1;
    if (err == SSL_ERROR_WANT_WRITE) return 2;
    capture_openssl_errors();
    return -1;
}

// ── Server-side introspection ────────────────────────────────────────────

int flare_ssl_get_alpn_selected(
    flare_ssl_t ssl, char* buf, int buf_size
) {
    SSL* s = static_cast<SSL*>(ssl);
    if (!s || !buf || buf_size <= 0) return -1;
    const unsigned char* alpn = nullptr;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(s, &alpn, &alpn_len);
    if (!alpn || alpn_len == 0) return 0;
    if (static_cast<int>(alpn_len) >= buf_size) return -1;
    memcpy(buf, alpn, alpn_len);
    buf[alpn_len] = '\0';
    return static_cast<int>(alpn_len);
}

int flare_ssl_get_sni_host(
    flare_ssl_t ssl, char* buf, int buf_size
) {
    SSL* s = static_cast<SSL*>(ssl);
    if (!s || !buf || buf_size <= 0) return -1;
    const char* host = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
    if (!host) return 0;
    int n = static_cast<int>(strlen(host));
    if (n >= buf_size) return -1;
    memcpy(buf, host, static_cast<size_t>(n));
    buf[n] = '\0';
    return n;
}

// ── Test server ──────────────────────────────────────────────────────────────

struct FlareTestServer {
    int       listen_fd;
    SSL_CTX*  ctx;
    int       port;
};

flare_test_server_t flare_test_server_new(
    const char* cert_path,
    const char* key_path,
    const char* ca_path,
    int         port
) {
    ERR_clear_error();

    /* Build server SSL_CTX */
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { capture_openssl_errors(); return nullptr; }

    /* Enforce TLS 1.2+ and forward-secret ciphers on server too */
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3
                             | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    SSL_CTX_set_cipher_list(ctx, FORWARD_SECRET_CIPHERS);

    /* Load server cert + key */
    if (SSL_CTX_use_certificate_file(ctx, cert_path, SSL_FILETYPE_PEM) != 1) {
        capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1) {
        capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
    }

    /* Optional: require client cert (mTLS) */
    if (ca_path && ca_path[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, ca_path, nullptr) != 1) {
            capture_openssl_errors(); SSL_CTX_free(ctx); return nullptr;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    }

    /* Enable session tickets on the test server by default so the
     * resumption tests can drive a second handshake against
     * the same ctx and observe SSL_session_reused() == 1. The
     * lifetime is the OpenSSL default (7200s). Production callers
     * use ``flare_ssl_ctx_enable_session_tickets`` on a
     * properly-configured server ctx via ``ServerCtx``. */
    flare_ssl_ctx_enable_session_tickets(ctx, 7200);

    /* Create and bind TCP listening socket */
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        set_error("socket() failed");
        SSL_CTX_free(ctx);
        return nullptr;
    }

    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        set_error("bind() failed");
        close(listen_fd);
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (listen(listen_fd, 16) != 0) {
        set_error("listen() failed");
        close(listen_fd);
        SSL_CTX_free(ctx);
        return nullptr;
    }

    /* Read back actual port if ephemeral was requested */
    socklen_t len = sizeof(addr);
    getsockname(listen_fd, (struct sockaddr*)&addr, &len);
    int actual_port = ntohs(addr.sin_port);

    FlareTestServer* srv = new FlareTestServer{listen_fd, ctx, actual_port};
    return static_cast<void*>(srv);
}

void flare_test_server_free(flare_test_server_t srv_ptr) {
    if (!srv_ptr) return;
    FlareTestServer* srv = static_cast<FlareTestServer*>(srv_ptr);
    close(srv->listen_fd);
    SSL_CTX_free(srv->ctx);
    delete srv;
}

int flare_test_server_port(flare_test_server_t srv_ptr) {
    if (!srv_ptr) return -1;
    return static_cast<FlareTestServer*>(srv_ptr)->port;
}

int flare_test_server_echo_once(flare_test_server_t srv_ptr) {
    if (!srv_ptr) return -1;
    FlareTestServer* srv = static_cast<FlareTestServer*>(srv_ptr);

    /* Accept one TCP connection */
    int client_fd = accept(srv->listen_fd, nullptr, nullptr);
    if (client_fd < 0) { set_error("accept() failed"); return -1; }

    /* Wrap with TLS */
    SSL* ssl = SSL_new(srv->ctx);
    if (!ssl) { capture_openssl_errors(); close(client_fd); return -1; }
    SSL_set_fd(ssl, client_fd);

    if (SSL_accept(ssl) != 1) {
        capture_openssl_errors();
        SSL_free(ssl);
        close(client_fd);
        return -1;
    }

    /* Echo loop: read up to 64 KB then write same bytes back */
    uint8_t buf[65536];
    int total = 0;
    int n;
    while ((n = SSL_read(ssl, buf + total, (int)sizeof(buf) - total)) > 0) {
        total += n;
        if (total >= (int)sizeof(buf)) break;
    }

    /* Write all bytes back */
    int sent = 0;
    while (sent < total) {
        int w = SSL_write(ssl, buf + sent, total - sent);
        if (w <= 0) break;
        sent += w;
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(client_fd);
    return 0;
}

int flare_test_server_echo_n(flare_test_server_t srv_ptr, int n) {
    /* Sequential N-connection variant of flare_test_server_echo_once.
     * The same SSL_CTX is reused across all accepts, which is the
     * point: session tickets cached in the ctx survive between
     * accepts and the second client can resume via SSL_set_session.
     *
     * Unlike flare_test_server_echo_once (read-until-EOF, then
     * write-all-back), this variant does PER-MESSAGE echo so a
     * client can do a connect / write 1 / read 1 / close round
     * trip without deadlocking on a half-closed write-side. The
     * resumption tests rely on the round trip to give the
     * NewSessionTicket time to arrive at the client. */
    if (!srv_ptr || n <= 0) return -1;
    FlareTestServer* srv = static_cast<FlareTestServer*>(srv_ptr);
    for (int i = 0; i < n; i++) {
        int client_fd = accept(srv->listen_fd, nullptr, nullptr);
        if (client_fd < 0) { set_error("accept() failed"); return -1; }
        SSL* ssl = SSL_new(srv->ctx);
        if (!ssl) {
            capture_openssl_errors();
            close(client_fd);
            return -1;
        }
        SSL_set_fd(ssl, client_fd);
        if (SSL_accept(ssl) != 1) {
            capture_openssl_errors();
            SSL_free(ssl);
            close(client_fd);
            return -1;
        }
        uint8_t buf[65536];
        int rn;
        /* Per-message echo: every successful read is written back
         * immediately. Loop terminates on EOF / client close. */
        while ((rn = SSL_read(ssl, buf, (int)sizeof(buf))) > 0) {
            int sent = 0;
            while (sent < rn) {
                int w = SSL_write(ssl, buf + sent, rn - sent);
                if (w <= 0) break;
                sent += w;
            }
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(client_fd);
    }
    return 0;
}

/* ── Socket utilities ────────────────────────────────────────────────────── */

int flare_set_nonblocking(int fd, int enable) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    int new_flags = enable ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return fcntl(fd, F_SETFL, new_flags);
}

/* Thin wrappers around read(2) / write(2).
 *
 * Mojo's stdlib already declares ``external_call["read", ...]`` and
 * ``external_call["write", ...]`` with its own signature for
 * ``FileDescriptor``; that collides with flare's reactor FFI at the MLIR
 * lowering stage. Routing through these C wrappers under distinct symbol
 * names sidesteps the conflict without measurable overhead (the wrappers
 * compile to a single jmp on x86_64 and a plain b on arm64).
 */
ssize_t flare_read(int fd, void* buf, size_t count) {
    return ::read(fd, buf, count);
}

ssize_t flare_write(int fd, const void* buf, size_t count) {
    return ::write(fd, buf, count);
}

int flare_connect_timeout(int fd, const void* addr, unsigned addrlen,
                          int timeout_ms) {
    /* 1. Set non-blocking */
    if (flare_set_nonblocking(fd, 1) < 0) return errno;

    /* 2. Initiate connect */
    int rc = connect(fd, (const struct sockaddr*)addr, (socklen_t)addrlen);
    if (rc == 0) {
        /* Immediate success (rare — possible for loopback) */
        flare_set_nonblocking(fd, 0);
        return 0;
    }
    int err = errno;
    if (err != EINPROGRESS) {
        flare_set_nonblocking(fd, 0);
        return err;
    }

    /* 3. poll(POLLOUT, timeout_ms) */
    struct pollfd pfd;
    pfd.fd     = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int nready = poll(&pfd, 1, timeout_ms);

    if (nready == 0) {
        flare_set_nonblocking(fd, 0);
        return -2; /* timeout */
    }
    if (nready < 0) {
        int poll_err = errno;
        flare_set_nonblocking(fd, 0);
        return poll_err;
    }

    /* 4. Check SO_ERROR for deferred connection errors */
    int so_err  = 0;
    socklen_t so_len = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0)
        so_err = errno;

    flare_set_nonblocking(fd, 0);
    return so_err; /* 0 = success, positive errno = error */
}

/* ── HMAC-SHA256 ──────────────────────────────────────────────────────────── */

#include <openssl/hmac.h>
#include <openssl/crypto.h>

extern "C" int flare_hmac_sha256(const uint8_t* key, size_t key_len,
                                  const uint8_t* msg, size_t msg_len,
                                  uint8_t* out_32) {
    if (!out_32) return -1;
    unsigned int out_len = 32;
    /* Empty key/msg are valid HMAC inputs (RFC 4231 vectors 1, 2). */
    const uint8_t* k = (key && key_len > 0) ? key : (const uint8_t*)"";
    const uint8_t* m = (msg && msg_len > 0) ? msg : (const uint8_t*)"";
    unsigned char* rc = HMAC(EVP_sha256(), k, (int)key_len, m,
                              msg_len, out_32, &out_len);
    if (!rc || out_len != 32) {
        capture_openssl_errors();
        return -1;
    }
    return 0;
}

extern "C" int flare_hmac_sha256_verify(const uint8_t* key, size_t key_len,
                                         const uint8_t* msg, size_t msg_len,
                                         const uint8_t* mac_32) {
    if (!mac_32) return -1;
    uint8_t computed[32];
    int rc = flare_hmac_sha256(key, key_len, msg, msg_len, computed);
    if (rc != 0) return -1;
    /* Constant-time comparison: HMAC verify must not leak prefix length
     * via early-return on first mismatching byte. */
    return CRYPTO_memcmp(computed, mac_32, 32) == 0 ? 1 : 0;
}

/* ── SHA-256 / PBKDF2-HMAC-SHA256 ──────────────────────────────────────── */

#include <climits>
#include <openssl/evp.h>

extern "C" int flare_sha256(const uint8_t* data, size_t len, uint8_t* out_32) {
    if (!out_32) return -1;
    unsigned int out_len = 0;
    const uint8_t* d = (data && len > 0) ? data : (const uint8_t*)"";
    if (EVP_Digest(d, len, out_32, &out_len, EVP_sha256(), nullptr) != 1
        || out_len != 32) {
        capture_openssl_errors();
        return -1;
    }
    return 0;
}

extern "C" int flare_pbkdf2_hmac_sha256(const uint8_t* pass, size_t pass_len,
                                        const uint8_t* salt, size_t salt_len,
                                        int iterations, uint8_t* out_32) {
    if (!out_32 || iterations < 1 || pass_len > INT_MAX || salt_len > INT_MAX)
        return -1;
    const char* p = (pass && pass_len > 0) ? (const char*)pass : "";
    const uint8_t* s = (salt && salt_len > 0) ? salt : (const uint8_t*)"";
    if (PKCS5_PBKDF2_HMAC(p, (int)pass_len, s, (int)salt_len, iterations,
                          EVP_sha256(), 32, out_32) != 1) {
        capture_openssl_errors();
        return -1;
    }
    return 0;
}

/* ── QUIC AEAD (RFC 9001 §5.3) ──────────────────────────────────────────── */

#include <openssl/evp.h>

namespace {

/* Pick the OpenSSL EVP_CIPHER for the cipher_id + validate key length.
 * Returns NULL on misconfiguration. */
const EVP_CIPHER* quic_aead_cipher(int cipher_id, size_t key_len) {
    switch (cipher_id) {
        case FLARE_QUIC_AEAD_AES_128_GCM:
            return (key_len == 16) ? EVP_aes_128_gcm() : nullptr;
        case FLARE_QUIC_AEAD_AES_256_GCM:
            return (key_len == 32) ? EVP_aes_256_gcm() : nullptr;
        case FLARE_QUIC_AEAD_CHACHA20_POLY1305:
            return (key_len == 32) ? EVP_chacha20_poly1305() : nullptr;
        default:
            return nullptr;
    }
}

/* RFC 9001 §5.3 nonce construction: nonce = iv XOR (pn padded BE to 12).
 *
 * The packet number is BE-encoded into the *low* 8 bytes of a 12-byte
 * zero buffer; the upper 4 bytes stay zero so the XOR leaves the
 * iv's first 4 bytes unchanged. This matches every RFC 9001 / RFC 9369
 * test vector. */
void build_nonce(const uint8_t* iv, uint64_t pn, uint8_t out[12]) {
    uint8_t pn_be[12] = {0};
    pn_be[4]  = (uint8_t)((pn >> 56) & 0xff);
    pn_be[5]  = (uint8_t)((pn >> 48) & 0xff);
    pn_be[6]  = (uint8_t)((pn >> 40) & 0xff);
    pn_be[7]  = (uint8_t)((pn >> 32) & 0xff);
    pn_be[8]  = (uint8_t)((pn >> 24) & 0xff);
    pn_be[9]  = (uint8_t)((pn >> 16) & 0xff);
    pn_be[10] = (uint8_t)((pn >>  8) & 0xff);
    pn_be[11] = (uint8_t)( pn        & 0xff);
    for (int i = 0; i < 12; i++) out[i] = iv[i] ^ pn_be[i];
}

} /* anonymous namespace */

extern "C" int flare_quic_aead_build_nonce(const uint8_t* iv, uint64_t pn,
                                             uint8_t* out_12) {
    if (!iv || !out_12) return -1;
    build_nonce(iv, pn, out_12);
    return 0;
}

extern "C" int flare_quic_aead_seal(int cipher_id,
                                     const uint8_t* key, size_t key_len,
                                     const uint8_t* iv,
                                     uint64_t pn,
                                     const uint8_t* aad, size_t aad_len,
                                     const uint8_t* plaintext, size_t plaintext_len,
                                     uint8_t* out, size_t out_cap,
                                     size_t* written) {
    if (!key || !iv || !out || !written) return -1;
    if (aad_len > 0 && !aad) return -1;
    if (plaintext_len > 0 && !plaintext) return -1;
    /* Caller MUST size out for ciphertext + 16-byte tag. */
    if (out_cap < plaintext_len + FLARE_QUIC_AEAD_TAG_LEN) return -1;

    const EVP_CIPHER* cipher = quic_aead_cipher(cipher_id, key_len);
    if (!cipher) return -1;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        capture_openssl_errors();
        return -1;
    }

    uint8_t nonce[FLARE_QUIC_AEAD_NONCE_LEN];
    build_nonce(iv, pn, nonce);

    int rc = -1;
    int outl = 0;
    do {
        if (EVP_EncryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) != 1) break;
        /* All three RFC 9001 ciphers use a 12-byte IV by default; the
         * SET_IVLEN call is harmless for ChaCha20-Poly1305 and required
         * for the AES-GCM variants on OpenSSL < 1.1.0 (current pin is
         * 3.6.1 but we keep the call for cross-version safety). */
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                FLARE_QUIC_AEAD_NONCE_LEN, nullptr) != 1) break;
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1) break;
        if (aad_len > 0) {
            if (EVP_EncryptUpdate(ctx, nullptr, &outl, aad, (int)aad_len) != 1) break;
        }
        int ct_written = 0;
        if (EVP_EncryptUpdate(ctx, out, &ct_written, plaintext,
                              (int)plaintext_len) != 1) break;
        int final_written = 0;
        if (EVP_EncryptFinal_ex(ctx, out + ct_written, &final_written) != 1) break;
        const size_t ct_total = (size_t)ct_written + (size_t)final_written;
        if (ct_total != plaintext_len) break;
        /* Append the 16-byte tag. */
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                FLARE_QUIC_AEAD_TAG_LEN,
                                out + ct_total) != 1) break;
        *written = ct_total + FLARE_QUIC_AEAD_TAG_LEN;
        rc = 0;
    } while (0);

    if (rc != 0) capture_openssl_errors();
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

/* ── QUIC header protection mask (RFC 9001 §5.4) ───────────────────────── */

namespace {

/* AES-ECB mask: one-block encrypt of the sample, take first 5 bytes
 * (RFC 9001 §5.4.3). The single-block ECB call here is safe -- the
 * sample is treated as a one-time tweak, never directly encrypted
 * data. The Mojo side guarantees fresh samples per packet. */
int aes_ecb_mask(const EVP_CIPHER* cipher,
                  const uint8_t* hp_key,
                  const uint8_t* sample,
                  uint8_t out_5[5]) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        capture_openssl_errors();
        return -1;
    }
    int rc = -1;
    do {
        /* ECB has no IV; padding off so we get exactly 16 bytes out
         * from 16 bytes in. */
        if (EVP_EncryptInit_ex(ctx, cipher, nullptr, hp_key, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) break;
        uint8_t block[16];
        int outl = 0;
        if (EVP_EncryptUpdate(ctx, block, &outl, sample, 16) != 1) break;
        if (outl != 16) break;
        int finall = 0;
        uint8_t pad_tail[16];
        if (EVP_EncryptFinal_ex(ctx, pad_tail, &finall) != 1) break;
        if (finall != 0) break;
        /* RFC 9001 §5.4.3: mask is the first 5 bytes of the ECB
         * encryption of the sample. */
        for (int i = 0; i < 5; i++) out_5[i] = block[i];
        rc = 0;
    } while (0);
    if (rc != 0) capture_openssl_errors();
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

/* ChaCha20 mask: run the cipher as a stream cipher with the sample
 * split into counter (4-byte LE) + nonce (12 bytes), then encrypt
 * 5 zero bytes -- the output is the mask (RFC 9001 §5.4.4). */
int chacha20_mask(const uint8_t* hp_key,
                   const uint8_t* sample,
                   uint8_t out_5[5]) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        capture_openssl_errors();
        return -1;
    }
    int rc = -1;
    do {
        const EVP_CIPHER* chacha = EVP_chacha20();
        if (!chacha) break;
        /* EVP_chacha20's IV is the 16-byte counter || nonce blob;
         * RFC 9001 §5.4.4 splits the sample as
         *   counter = u32 LE of sample[0..4]
         *   nonce   = sample[4..16]
         * OpenSSL takes them concatenated low-counter-first, which
         * matches the sample layout exactly. */
        if (EVP_EncryptInit_ex(ctx, chacha, nullptr, hp_key, sample) != 1) break;
        if (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) break;
        const uint8_t zeros[5] = {0, 0, 0, 0, 0};
        int outl = 0;
        if (EVP_EncryptUpdate(ctx, out_5, &outl, zeros, 5) != 1) break;
        if (outl != 5) break;
        int finall = 0;
        uint8_t pad_tail[5];
        if (EVP_EncryptFinal_ex(ctx, pad_tail, &finall) != 1) break;
        if (finall != 0) break;
        rc = 0;
    } while (0);
    if (rc != 0) capture_openssl_errors();
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

} /* anonymous namespace */

extern "C" int flare_quic_hp_mask(int cipher_id,
                                    const uint8_t* hp_key, size_t hp_key_len,
                                    const uint8_t* sample,
                                    uint8_t* out_5) {
    if (!hp_key || !sample || !out_5) return -1;
    switch (cipher_id) {
        case FLARE_QUIC_HP_AES_128:
            if (hp_key_len != 16) return -1;
            return aes_ecb_mask(EVP_aes_128_ecb(), hp_key, sample, out_5);
        case FLARE_QUIC_HP_AES_256:
            if (hp_key_len != 32) return -1;
            return aes_ecb_mask(EVP_aes_256_ecb(), hp_key, sample, out_5);
        case FLARE_QUIC_HP_CHACHA20:
            if (hp_key_len != 32) return -1;
            return chacha20_mask(hp_key, sample, out_5);
        default:
            return -1;
    }
}

extern "C" int flare_quic_aead_open(int cipher_id,
                                     const uint8_t* key, size_t key_len,
                                     const uint8_t* iv,
                                     uint64_t pn,
                                     const uint8_t* aad, size_t aad_len,
                                     const uint8_t* ct, size_t ct_len,
                                     uint8_t* out, size_t out_cap,
                                     size_t* written) {
    if (!key || !iv || !ct || !out || !written) return -1;
    if (aad_len > 0 && !aad) return -1;
    if (ct_len < FLARE_QUIC_AEAD_TAG_LEN) return -1;
    const size_t pt_len = ct_len - FLARE_QUIC_AEAD_TAG_LEN;
    if (out_cap < pt_len) return -1;

    const EVP_CIPHER* cipher = quic_aead_cipher(cipher_id, key_len);
    if (!cipher) return -1;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        capture_openssl_errors();
        return -1;
    }

    uint8_t nonce[FLARE_QUIC_AEAD_NONCE_LEN];
    build_nonce(iv, pn, nonce);

    int rc = -1;
    int outl = 0;
    do {
        if (EVP_DecryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                FLARE_QUIC_AEAD_NONCE_LEN, nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1) break;
        if (aad_len > 0) {
            if (EVP_DecryptUpdate(ctx, nullptr, &outl, aad, (int)aad_len) != 1) break;
        }
        int pt_written = 0;
        if (EVP_DecryptUpdate(ctx, out, &pt_written, ct, (int)pt_len) != 1) break;
        /* Set the expected tag *before* DecryptFinal_ex; OpenSSL needs
         * it to validate the AEAD output. */
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                FLARE_QUIC_AEAD_TAG_LEN,
                                (void*)(ct + pt_len)) != 1) break;
        int final_written = 0;
        int final_rc = EVP_DecryptFinal_ex(ctx, out + pt_written, &final_written);
        if (final_rc != 1) {
            /* Tag verification failed -- this is the RFC 9001 §5.3
             * "invalid packet" path. Distinct from misconfiguration
             * so callers can drop quietly rather than abort. */
            rc = -2;
            break;
        }
        *written = (size_t)pt_written + (size_t)final_written;
        if (*written != pt_len) break;
        rc = 0;
    } while (0);

    if (rc == -1) capture_openssl_errors();
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}
