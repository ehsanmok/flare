---
title: Threat Model
section: Architecture & Reference
order: 7
summary: Attack classes, parser defenses, resource budgets, and trust boundaries for Flare deployments.
---

# Threat model

What flare protects against, what it does not, and where the
boundaries are. This document is the long-form companion to
[`security.md`](security.md): the table there lists *what each
layer enforces*; this page lists *what attackers can try and how
flare responds*.

Scope: flare is a library + runtime. The threat model below
assumes flare is deployed as a process under an unprivileged
user, behind a network boundary you control (cloud LB, nginx,
ALB, or a public IP with iptables). What sits on the other side
of flare -- your handlers, your database, your storage -- is
yours; flare protects the wire, the parser, and the request-
lifecycle invariants.

## Assets

| Asset | Why it matters |
|---|---|
| Process memory | Contains in-flight request bodies, headers, possibly secrets held in handler state. |
| TLS private keys | A compromise here ends the trust story. |
| Server identity (cert) | Trust + signing chain. |
| Application state | Whatever the handler-captured state carries (typically DB pools, signing keys, session secrets). |
| Logs | May contain PII, request IDs, and (in dev) error messages with user input. |
| Disk (cache, sessions) | `FilesystemCacheStore`, `InMemorySessionStore` overflows, etc. |

## Trust boundaries

| Boundary | Who is on the other side | flare's response |
|---|---|---|
| Process / kernel | Anyone with `ptrace` rights, root, or the same uid. | flare cannot defend against root; depend on Linux user isolation + seccomp at the orchestrator layer. |
| Process / OpenSSL | The host's libssl + libcrypto. | flare pins major versions via pixi; CVE response is a pixi bump. |
| Process / zlib + libdeflate + brotli + FFI shims | The host's libz + libdeflate + libbrotli + the flare-built `libflare_*.so`. | The flare shims are built from `flare/{http,tls}/ffi/*.c` at activation time; they're trivially auditable. |
| flare / network | Anyone on the public internet (worst case). | Everything below. |
| flare / database (`flare.pg`) | The PostgreSQL server, and anyone on the path to it when `PgConfig.tls` is `None`. | The server is semi-trusted: every byte it sends is bounded and checked. See A4. |
| flare / cache (`flare.redis`) | The Redis server, and anyone on the path to it when `RedisConfig.tls` is `None`. | The server is semi-trusted: every reply is bounded and checked against the one reply its command accepts. See A5. |

## Adversaries

We model four. Mitigations downgrade gracefully: the things
that stop A1 also help against A2 and A3. A4 is the other direction:
the database flare connects to.

### A1. Anonymous internet attacker

A worst-case adversary: anyone who can open a TCP / TLS / UDP
connection to the public address. No knowledge of the app, no
existing credentials.

| Attack | Mitigation in flare |
|---|---|
| Malformed HTTP/1.1 request (header injection, smuggling, CRLF). | `flare.http.proto` is a sans-I/O parser with RFC 7230 / 9112 token validation. CR / LF / NUL rejected at parse time; multiple `Content-Length` rejected. TE-chunked-with-CL rejected. Conformance suite under `tests/conformance/h1/` covers the negative cases. The strict default is the only wire policy currently enforced and is the production-safe pick. `_ExperimentalH1LeniencyConfig` is a **future-policy** carrier — its leading underscore + `_Experimental` prefix mark it as an unstable surface; only `allow_lf_only_line_endings` and `allow_obs_fold` have parser-side plumbing today, and even those default off. The rest of the named relaxations are not yet wired alongside the per-flag plumbing; do not rely on them changing parser behavior today. |
| Slowloris-style header flood. | `ServerConfig.max_header_list_size` caps the header bytes the server will accept before closing; default 8 KiB. The reactor's per-connection read timeout (configurable) shuts the socket on stalls. A stalled connection holds one 8 KiB read buffer from its first byte until that timeout, and none once it is idle between requests. A busy keep-alive connection moves its idle deadline without re-arming its wheel timer; a timer that fires before the deadline is re-armed for the remainder, so no connection outlives its deadline by more than one wheel tick and none is closed before it (`formal/Flare/Kernels/IdleDeadline.lean`: `fire_agrees`, `timer_not_late`; `formal/Flare/Machine.lean`: `no_close_before_deadline`). |
| WebSocket upgrade-head flood (standalone `WsServer`). | The standalone server reads the HTTP/1.1 upgrade head under the same 8 KiB bound as `flare.http`: the request line, every header line and the blank line share one budget. A head past the cap is refused with `431 Request Header Fields Too Large` and the connection is closed, so an endless request line or an endless run of short header lines can no longer grow the reader's buffers, and the refusal goes out while the flood is still in flight. A peer that closes mid-head is a closed connection, never the blank line that ends the headers. The cap bounds memory, not time: the standalone accept loop has no handshake deadline, so a peer that stalls mid-head still parks its worker until it sends or disconnects. |
| Large body upload to exhaust memory. | `ServerConfig.max_body_bytes` (default 10 MiB) is checked at the parser layer before allocating. Multipart streaming is opt-in; the default body-buffering path enforces the cap. |
| Unbounded work per reactor event (read amplification). | One HTTP/2 reactor event pulls at most 1 MiB of plaintext into the connection's inbound list; the level-triggered reactor raises another event for the rest, so a peer that keeps its socket full cannot make a single event allocate or run without limit. The TLS fill applies the same bound but never stops with bytes still buffered inside `SSL`: `SSL_read` lifts a whole record into OpenSSL even when it returns less than asked for, so a mid-record stop with the socket drained would strand the decrypted remainder with no readiness edge to fetch it. The fill ends after a short read, or at the bound, only once `SSL_has_pending()` is zero, and keeps going while OpenSSL does hold bytes, so a bounded fill loses nothing. |
| HTTP/2 rapid-reset flood (CVE-2023-44487). | The driver counts inbound `RST_STREAM` frames and trips `GOAWAY(ENHANCE_YOUR_CALM)` once the connection-lifetime flood threshold is crossed; `SETTINGS_MAX_CONCURRENT_STREAMS = 100` is also advertised. Cancellation cost is constant; no goroutine-per-stream allocation lurks behind the abstraction. |
| HTTP/2 priority frame abuse. | flare's H2 driver ignores PRIORITY (RFC 9113 §5.3.1 deprecation); never builds the priority tree, so priority-tree attacks have no surface. |
| HPACK decoding DoS (HEADERS / CONTINUATION bomb). | The H2 driver enforces `SETTINGS_MAX_HEADER_LIST_SIZE` on the inbound HEADERS + CONTINUATION accumulation (falling back to a 1 MiB hard cap when the setting is unset); an oversized block is RST'd with `ENHANCE_YOUR_CALM`, and CONTINUATION frames per block are capped (CVE-2024-27316). The dynamic table size is capped via SETTINGS. |
| HPACK Huffman DoS (compression oracle). | Decode work is bounded per input byte and linear in input length: each symbol costs one root-table lookup or, for codes of 9..30 bits, at most 21 comparisons and one lookup, and the at most 37 bits left after the last byte go through the per-length walk (at most 26 lookups for each symbol it finds, plus one failed walk), with no allocation beyond the caller's output buffer. The input itself is bounded by `SETTINGS_MAX_HEADER_LIST_SIZE` (HPACK) and `Http3Config.max_field_section_size` (QPACK). The decoder branches on the code bits, so its timing is not constant per byte. |
| permessage-deflate zip-bomb. | Per-message decompressed-size cap (default 16 MiB) is enforced before allocation. Exceeding the cap raises and the WS connection is closed with 1009 (`MESSAGE_TOO_BIG`). Both the no-context-takeover and context-takeover code paths honour the cap. |
| TLS downgrade. | TLS 1.2+ only, weak ciphers disabled (`flare.tls.config` whitelist). No TLS 1.0 / 1.1 fallback path exists. |
| TLS session-ticket replay. | Tickets are opt-in: every server context starts with tickets and the server session cache off, and `TlsServerConfig.enable_session_tickets` is the only way to turn them on. Left at its default (`False`), a `TlsAcceptor` issues no tickets, keeps no server session cache and resumes nothing; the cert/key form of `HttpServer.bind_tls` always runs that way. When opted in, flare emits new tickets on every handshake; the ticket key belongs to the `TlsAcceptor`'s `SSL_CTX` and `TlsAcceptor.reload()` replaces that context, so it rotates the key and empties the session cache: a ticket or cached session issued before a reload does not resume after it (the peer does a full handshake). Without a reload the key lives as long as the process. |
| WS unmasked client frame. | `WsConnection.recv` enforces the RFC 6455 §5.1 client-side mask requirement; an unmasked frame is answered with CLOSE 1002 and `recv` raises `WsProtocolError`. |
| WS UTF-8 violation in TEXT frame. | `WsConnection.recv` runs the UTF-8 validator on every final (unfragmented) TEXT frame; invalid sequences write CLOSE 1007 (`INVALID_FRAME_PAYLOAD_DATA`) and fail the connection. `WsConnection.recv_message` reassembles a fragmented message and validates it as a whole, with the same 1007 close. |
| QUIC amplification: a spoofed Initial aimed at a victim address. | Until the peer's address is validated the server sends at most 3x the bytes it received from it (RFC 9000 sec 8.1), retransmissions and the padded 1200-byte Initial included. An Initial in a datagram under 1200 bytes is dropped (sec 14.1). `QuicServerConfig.require_address_validation` makes every new connection prove its address with an HMAC Retry token first. A Version Negotiation reply is sent only to datagrams of at least 1200 bytes, never to a Version Negotiation packet. |
| QUIC handshake-state exhaustion (Initial flood). | `QuicServerConfig.max_connections` caps live slots; under a flood, enable Retry so no handshake state is committed for an unvalidated address. A draining server refuses new connections. |
| QUIC 0-RTT replay. | 0-RTT is off by default. When enabled it is accepted only on a resumed ClientHello rustls approves, under a per-connection packet-number and byte budget (`EarlyDataReplayGuard`), and a listener-wide strike set refuses a first flight replayed as a fresh connection (RFC 9001 sec 9.2). The h3 client sends only idempotent methods in 0-RTT. |
| QUIC connection-ID exhaustion / linkability. | The server issues at most 4 CIDs per connection whatever larger `active_connection_id_limit` the peer allows, unroutes every issued CID when the connection ends, and treats retiring a CID never issued as PROTOCOL_VIOLATION. A peer that issues more CIDs than flare's limit of 2 is closed with CONNECTION_ID_LIMIT_ERROR. |
| QUIC stateless-reset spoofing. | Reset tokens are `HMAC-SHA256(listener key, CID)[:16]`; the key is 32 random bytes per listener, so a token cannot be predicted from the CID. Stateless resets are sized below the triggering packet so two endpoints cannot loop. |
| QUIC flow-control memory pinning. | A stream's receive limit is granted a window (auto-tuned, at most 16 MiB) ahead of what has arrived, but connection-level MAX_DATA is granted only as requests are answered, so unanswered request bodies are bounded by 64 MiB per connection; a request body over `Http3RequestReader.max_body_bytes` (10 MiB) is an error. Data past a limit closes the connection with FLOW_CONTROL_ERROR. |
| QUIC forged key update. | A packet in the other key phase rotates the keys only if it authenticates under the next key generation; a forged phase bit fails AEAD and changes nothing (RFC 9001 sec 6.3). |
| QUIC optimistic ACK / ACK of unsent packets. | An ACK naming a packet number never sent in its space closes the connection with PROTOCOL_VIOLATION (RFC 9000 sec 13.1), so a peer cannot inflate the congestion window or force retransmission storms. |
| Request flood from one client across many connections and workers. | Opt-in `PerClientRateLimit[Inner]`: one token bucket per peer IP (or a custom key), refilled exactly under one lock and shared by every worker, so a client gets at most `burst + rate * t` admissions however its connections are spread; the excess gets an empty `429` + `Retry-After` from its own bucket and never reaches the handler. The table is capped at `max_keys` with memory fixed at construction; a drained bucket is never evicted, so rotating keys cannot reset it. Residual risks: an attacker holding `max_keys` distinct keys used within `burst / rate` seconds makes new clients get `503` until a bucket refills (fail closed; size `max_keys` above the distinct clients per window); the default key puts every client behind one proxy or NAT in one bucket, gives an IPv6 client a /64 of keys, and may see one dual-stack client as `1.2.3.4` and `::ffff:1.2.3.4`; HTTP/3 and the opt-in io_uring buffer-ring loop carry a placeholder `req.peer`, so there the default key shares one bucket among all clients; the key hash is seeded from the CSPRNG but is not a keyed PRF, so chosen custom keys can lengthen one chain (bounded by `max_keys`). |
| URL-injected control characters (`\0`, CR, LF, `@` in IP literals). | `flare.net` + `flare.dns` reject these *before* the bytes reach libc. |
| Reflected or stored XSS through a rendered template value. | Every `{{ ... }}` value, record fields (`{{ f.id }}`) included, is HTML-escaped by default over the five OWASP bytes; `{{ ... | safe }}` is the only raw form and is explicit at the template site, so a value can never become template syntax. Template source is developer input, never peer input. Source bytes (1 MiB), control-tag nesting (64) and rendered output (1 MiB) are capped; exceeding one raises a typed `TemplateError` instead of parsing, overflowing the stack or emitting a truncated page, and a failed `Template.render_into` leaves the caller's buffer at its entry length. A field the template declares but a row omits renders empty (a data-shape default, not a trust decision). |

### A2. Authenticated abuser

Same wire access as A1, plus a valid app credential (session
cookie, API key, etc).

| Attack | Mitigation |
|---|---|
| Path traversal via static files. | `FileServer` rejects `..`, NUL, absolute paths at the request layer; only resolves relative paths under the declared root. On Linux, when the path after the root has no `..` component, each file is first opened with `openat2(RESOLVE_NO_SYMLINKS)`, which refuses every symlink (magic links included) anywhere in the path; with no link followed and no `..`, the file is under the root, with no gap between check and open, and a success or a plain miss (`ENOENT` / `ENOTDIR`) is final. Any other refusal (a symlink anywhere in the path, the root's own spelling included, a kernel without `openat2`) falls back to the realpath check below, which decides exactly as it does alone; for those paths the gap between `realpath` and `open` remains. In the fallback, every request's path is resolved with `realpath` and must lie under the root; the root is resolved once in `FileServer.new` and stands in for the root only while it is still the same directory (device and inode) the root names; otherwise the root is resolved anew, so a re-pointed root symlink confines requests to its new target exactly as before. With `precompressed=True`, the `.br` / `.gz` sibling path is the resolved file path plus a fixed suffix (never request-supplied) and opens through the same check as the identity file, so a sibling symlinked out of root is never served. |
| Cookie tampering on signed sessions. | `signed_cookie_*` and `Session[T]` use HMAC-SHA256; invalid HMACs are rejected at the extractor layer, so the handler never sees a forged session. Key rotation is supported via `signed_cookie_decode_keys` (multiple keys, oldest-last). |
| Replay of stolen session cookie. | Every session store expires sessions server-side: `CookieSessionStore` signs an absolute expiry into the cookie, `InMemorySessionStore` and `BackedSessionStore` stamp the server-side entry, all with `ttl_s` defaulting to one day (`DEFAULT_SESSION_TTL_S`; `ttl_s=0` opts out). Expiry bounds a replay window, it does not revoke: revoking one session earlier needs `BackedSessionStore.destroy` or a key rotation, which is app-level support. flare does not bind sessions to TLS exporter or client IP; that decision is application policy. |
| CSRF. | flare does not ship CSRF middleware. SameSite cookie attributes are honoured (`Cookie.same_site`), but the framework cannot defend against application-level CSRF on its own. **You must** require a CSRF token on state-changing requests. |
| XSS via reflected error message. | Sanitised-error policy: 4xx responses use a fixed status reason; the raised message is logged with the request id but not echoed. The Compress middleware and StaticResponse path do not auto-link or interpret content. |
| Open redirect via Location header. | `Redirect` honours absolute URLs verbatim. **Validate the redirect target** if you build it from user input. |

### A3. Malicious peer in a proxy/server chain

flare deployed as a sidecar, gateway, or origin behind a CDN. The
attacker controls something in the chain (a compromised upstream,
a malicious origin, a hostile WS client).

| Attack | Mitigation |
|---|---|
| Request smuggling between flare and an upstream. | flare's H1 parser rejects ambiguous framing (TE+CL, multiple CL). When fronting another HTTP server, prefer HTTP/2 to the upstream where possible -- the H1 ambiguity surface is the issue, not flare. |
| H2 frame fuzzing from peer. | `fuzz/fuzz_h2_frame.mojo` exercises the codec for >= 200K runs per cycle. The current corpus has zero open crashes. |
| HPACK fuzzing from peer. | Mirror harness: `fuzz/fuzz_hpack_decoder.mojo`; same coverage discipline. |
| WS frame fuzzing from client. | `fuzz/fuzz_ws_frame.mojo` plus `fuzz/fuzz_permessage_deflate_context.mojo` cover the wire codec + the LZ77 lifecycle. |
| Hostile origin in proxy mode. | flare is not a forward proxy; we do not parse upstream responses as separate requests. If you write a proxy on top of flare, *you* own the response parsing surface. |
| Untrusted cert (mTLS scenario). | `TlsAcceptor.with_client_cert_verification` enforces a CA bundle; if it isn't set, mTLS is not active and the cert is not consulted. There is no "trust on first use" behaviour. |

### A4. The database server (`flare.pg`)

The PostgreSQL client ([features.md](features.md#postgresql-client)) talks to a server the application
chose, so the server is semi-trusted. In scope: a compromised or buggy
database, an attacker on the network path when TLS is off or
unverified, and an HTTP client that uses the application's database
calls to exhaust the pool.

| Attack | Mitigation |
|---|---|
| Malformed, truncated or oversized server messages. | A bounds-checked frame splitter and exact-fit decoders; each session state accepts a fixed set of message types and anything else fails the connection for good (`PROTOCOL`). `fuzz_pg_wire`, `fuzz_pg_session`, `prop_pg_wire_roundtrip`; Lean models `Pg/Frame.lean` and `Kernels/PgSession.lean`. |
| Memory or CPU pinning by the server. | `max_result_bytes` counts every server byte of one call, notices included, in connection setup as well as statements; at most 1664 columns; SCRAM iterations accepted only in 4096..100 000 and the salt up to 64 bytes, so one login costs one bounded PBKDF2. Buffers kept by an idle connection are capped at 64 KiB each. |
| Auth downgrade or server impersonation. | SCRAM-SHA-256 only. AuthenticationOk is accepted only after the server's SCRAM signature verified (constant-time compare). Cleartext, MD5 and a `-PLUS`-only offer are refused with `AUTH`. `trust` is refused too unless the pool sets `PgConfig.allow_trust`; then only an AuthenticationOk as the first reply to the startup message (after the TLS handshake when `tls` is set) is accepted, never once SCRAM has started, and nothing is sent. |
| TLS stripping. | With `PgConfig.tls` set there is no plaintext fallback: the startup message (user, database) is produced only after the handshake, including CA and host name checks, succeeded. A "no" to the TLS request, or any byte sent after the "yes" before the handshake, fails the connection. |
| SQL injection. | Parameters travel as length-prefixed `Bind` values, never inside SQL. SQL is registered with `PgPool.prepare` before the pool is shared and cannot be built per request. NUL is refused in SQL and in config text. |
| An HTTP client exhausts the pool or memory. | `max_connections` per worker, `max_waiters` and `max_wait_ms` (both answered with `UNAVAILABLE`, a 503 in the handler), behind them `max_parked_per_worker` and `handler_timeout_ms`. |
| Stale rows or an open transaction on a reused connection. | A connection returns to the pool only at ReadyForQuery "idle" with nothing left unread, and is leased to one call at a time. A request that goes away mid-statement closes its connection. |
| A session outlives a credential or `pg_hba` change; backends stay pinned after a burst. | `PgConfig.max_lifetime_ms` bounds how long one authenticated connection is reused. It is retired at idle or when its statement returns, never mid-statement, and the next one redoes TLS and SCRAM with a new session and statement cache. `idle_timeout_ms` returns idle backends to the server. Both are operator config (off by default) and use the local monotonic clock; no server byte or HTTP input reaches the decision. A client pacing requests just over the idle timeout forces at most one reconnect per period per worker. Lean `Kernels/PgPool.lean` (`reap_only_idle`, `take_not_due`, `giveBack_live_fresh`). |
| A dead database is hammered with reconnects. | After a transport failure a sub-pool waits 50 ms, doubling to 1 s, before it opens another connection; calls inside the window fail fast. |
| A spoofed or failing DNS answer for `PgConfig.host`. | The answer only picks the address; with verified TLS the certificate must match the configured host name (the default `server_name`), never a name or address from the answer, and nothing identifying is sent before that check. Without verified TLS a spoofed answer is the address attacker above (SCRAM still authenticates the server; `allow_trust` does not). The name is operator config, never HTTP input: NUL and over 1024 bytes are refused at construction, and `resolve` refuses CR, LF, `@` and over-long labels before libc sees it. A failed or empty lookup is `UNAVAILABLE` and starts the reconnect backoff, so lookups are spaced like connects; at most one lookup thread runs per worker and pool, inside a reserved pool slot, so `max_connections`, `max_waiters` and `max_wait_ms` bound the calls behind it. The resolver's message, the name and the addresses never reach a `Response`. |
| Leaked secrets. | The password lives in the pool's config block (zeroed when the pool is freed) and briefly in the SCRAM client, which zeroes it after key derivation (or at AuthenticationOk when a `trust` server asked for none). It is never placed in a `PgError` or a log line. `PgError.message` is capped at 256 printable bytes and is for logs only; `flare.pg` never writes server text, SQLSTATE or SQL into a `Response`. |

Residual risks:

- **No channel binding.** With `TlsConfig.insecure()` (`verify=NONE`)
  the channel is encrypted but the server is not authenticated, and
  SCRAM without channel binding does not stop a relay. Use verified TLS.
- **`tls=None` is plaintext.** Statements and results are readable and
  changeable by anyone on the path.
- **`allow_trust` does not authenticate the server.** With it, anyone
  who can answer on the database address can reply AuthenticationOk,
  then read every statement and forge results, even when the real
  server uses SCRAM. It is off by default; use it only on a local or
  otherwise trusted network, or with verified TLS.
- **An abandoned statement keeps running on the server.** flare closes
  the connection but sends no cancel request, so the backend can stay
  busy until the statement ends, and a client that repeatedly starts a
  slow statement and disconnects can hold more backends than workers ×
  `max_connections` for a while. Bound it on the server with
  `statement_timeout` or `client_connection_check_interval`
  ([features.md](features.md#a-request-that-goes-away-mid-statement)).

### A5. The Redis server (`flare.redis`)

The Redis client talks to a server the application chose, so the server
is semi-trusted. In scope: a compromised or buggy Redis, an attacker on
the network path when TLS is off, and an HTTP client that uses the
application's cache calls to exhaust the pool.

| Attack | Mitigation |
|---|---|
| Malformed, truncated or oversized replies. | A bounds-checked decoder that accepts scalar replies only (`+`, `-`, `:`, `$n`, `$-1`); aggregates and every other type byte are `PROTOCOL`. Each command accepts one reply shape (AUTH and SET: `+OK`; GET: a bulk string or nil; DEL: `:0` or `:1`); anything else closes the connection. EOF after part of a reply is `PROTOCOL`, not a retryable loss. `fuzz_redis_resp`, `prop_redis_resp`; Lean models `Redis/Resp.lean` and `Kernels/RedisSession.lean`. |
| Memory or CPU pinning by the server. | A bulk length over `max_reply_bytes` is `LIMIT` from the header alone, before any payload is buffered; a line over 1024 bytes is `LIMIT` while its bytes still arrive. Reading stops at the first whole reply, so a connection buffers at most one reply and one 16 KiB read. The decoder scans the header only, never the payload. An idle connection keeps at most 64 KiB of buffer. |
| Response desynchronisation or cache poisoning through a reused connection. | One command is in flight per connection. A connection returns to the pool only when its command was written whole, exactly one accepted reply arrived and nothing followed it; bytes that arrive later are caught by the idle check before the next lease. A request released mid-command (peer close, deadline, drain) closes its connection, so a late reply can never answer another request. |
| Command injection through keys or values. | Arguments travel as length-prefixed bulk strings. A key is 1 to 1024 bytes, a value at most `max_reply_bytes`, a TTL at most ten years; all are checked before any I/O. |
| TLS stripping or server impersonation. | With `RedisConfig.tls` set, TLS starts at the first byte with the chain and `server_name` verified; `verify=NONE`, a missing `server_name`, client certificates and ALPN are refused at construction. There is no plaintext fallback, and the AUTH command is encoded only after the handshake succeeded. |
| An HTTP client exhausts the pool or memory. | `max_connections` per worker, `max_waiters` and `max_wait_ms` (both `UNAVAILABLE`, a 503 in the handler), behind them `max_parked_per_worker` and `handler_timeout_ms`, which also bounds connect, TLS, AUTH and a reply that drips in. |
| A dead Redis is hammered with reconnects. | After a transport failure before a connection is ready, a sub-pool waits 50 ms, doubling to 1 s, before it opens another; calls inside the window fail fast. |
| Leaked secrets. | The password lives in the pool's config block (zeroed when the pool is freed) and in the connection's AUTH buffer (zeroed once written, and on close). `RedisError.message` is always a fixed flare string and `code` is at most 32 upper-case letters, so neither can echo a key, a value or the password; `flare.redis` never writes into a `Response`. |

Residual risks:

- **`tls=None` is plaintext.** AUTH, keys and values are readable and
  changeable by anyone on the path. Use it only on loopback or a trusted
  network; otherwise set `RedisConfig.tls`.
- **An abandoned SET or DEL may still have been applied.** flare closes
  the connection of a request that went away mid-command, but Redis may
  already have run the command.
- **A refused AUTH does not back off.** Each call opens a connection and
  fails with `AUTH`; the per-worker cap bounds how many at once.
- **SET always expires.** There is no SET without a TTL; a shared cache
  entry cannot be stored forever by mistake.
- **No connect timeout of its own.** A Redis that accepts and then says
  nothing holds the call until `handler_timeout_ms`; leave that timeout
  on.

## Non-goals

These are real classes of risk; flare does not address them, and
shipping flare does not buy you protection against them.

- **CSRF**: application-layer; flare provides the SameSite knob
  and the signed-cookie primitive but no CSRF middleware.
- **DDoS at the network layer**: requires a CDN / scrubbing
  provider / firewall. flare's per-connection caps mitigate
  *some* L7 abuse (slowloris, header flood) but cannot defend
  against bandwidth saturation or SYN floods.
- **Side channels at the CPU level (Spectre / L1TF)**: out of
  scope for an application library; depend on host kernel
  mitigations.
- **PII / GDPR concerns**: flare logs whatever you tell it to.
  Audit your `StructuredLogger` config and your handler logs;
  the framework cannot know which fields are PII.
- **Secret storage**: flare does not provide secret management.
  Inject secrets via env / mounted files / a sidecar; do not
  hard-code them.

## Disclosure

Security issues: open a private security advisory on the GitHub
repo. Do not file a public issue. The maintainer triages within
72 hours and responds with a fix plan within one week of
acknowledgement.

For non-disclosable bugs (the issue is already public, an open
PR is fixing it), the normal issue tracker is fine.

## Verification cadence

| What | When | Where |
|---|---|---|
| Sanitiser builds (asan + tsan) | Every cycle, before release. | `pixi run tests-asan` / `pixi run tests-tsan` |
| Fuzz corpora (92 harnesses, 9M+ runs combined) | Every cycle, >= 200K runs each. | `pixi run fuzz-all` |
| Conformance fixtures (h1 + ws) | Every cycle. | `pixi run test-conformance-h1` + `pixi run test-conformance-ws` |
| Soak (24 h) | Once per minor release on EPYC 7R32. | `SOAK_DURATION_SECS=86400 pixi run --environment bench bench-soak-mixed` (output under `benchmark/results/`) |
| Cross-arch soak (Apple Silicon) | Once per minor release. | Same task on the M2 host. |
| Threat-model review | Every minor; doc-level only between minors. | This page. |
