# Architecture

MASQUE is a suite of IETF specifications that multiplexes TCP and UDP proxy tunnels over a single HTTP/3 connection rather than opening one TCP connection per tunnel. From the network, the multiplexed tunnels look like ordinary HTTP/3 traffic over QUIC and TLS 1.3.

```
CONNECT-UDP (RFC 9298)                    UDP proxying semantics
├── Extended CONNECT (RFC 9220)
└── HTTP Datagrams + Capsules (RFC 9297)
    └── QUIC DATAGRAM frames (RFC 9221)
classic CONNECT (RFC 9114 §4.4)           TCP proxying semantics

HTTP/3 (RFC 9114) + QPACK (RFC 9204)
QUIC (RFC 9000), secured by TLS 1.3 (RFC 9001 / RFC 8446)
UDP
```

Above the blank line, RFC 9298 builds on Extended CONNECT (RFC 9220) and HTTP Datagrams (RFC 9297), which in turn map onto QUIC DATAGRAM frames (RFC 9221), whereas classic TCP CONNECT uses RFC 9114 §4.4 alone. Below the blank line, every tunnel shares the same HTTP/3, QUIC, TLS 1.3 and UDP stack.

## The path of a request

`src/quic/` owns the `quinn` endpoint and builds per-connection QUIC transport parameters from `[limits]`: stream credits, idle timeout, keep-alive period, path MTU bounds, congestion controller and initial RTT. `SIGHUP` reloads rebuild those parameters for connections accepted afterward without disturbing open connections.

Rather than letting `quinn::Endpoint::server` call a bare `std::net::UdpSocket::bind` (which leaves OS default socket buffers untouched; see [UDP socket buffers](deployment.md#udp-socket-buffers)), `Server::bind` creates the UDP socket itself, requests `limits.socket_recv_buffer` and `limits.socket_send_buffer` via `setsockopt`, and reads back the granted sizes so kernel clamping becomes an immediate startup warning. Because both buffer sizes belong to the bound socket rather than to individual connections, they are the only `[limits]` keys that `SIGHUP` cannot reload.

`src/systemd.rs` implements the service manager's notification protocol independently of `src/quic/`. `main` sends `READY=1` once `Server::bind` succeeds and before entering the accept loop, satisfying `Type=notify` ([systemd](deployment.md#systemd)). Watchdog `WATCHDOG=1` heartbeats are polled inside the accept-loop future itself rather than on a detached task, ensuring heartbeats stop if the accept thread, every Tokio worker thread, or the `quinn` endpoint driver lock stalls ([The watchdog](deployment.md#the-watchdog)).

Once a QUIC connection is accepted, `h3api::Connection::handshake` opens the server's HTTP/3 control stream and sends a `SETTINGS` frame advertising **both** `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`) and `SETTINGS_H3_DATAGRAM` (`0x33`). Surge requires both identifiers and disconnects immediately after the TLS handshake if either is missing. The `SETTINGS` frame also advertises `SETTINGS_MAX_FIELD_SECTION_SIZE` (`MAX_FIELD_SECTION_SIZE` = 64 KiB), `0` for both QPACK dynamic-table settings, and one reserved grease setting of the form `0x1f * N + 0x21` (RFC 9114 §7.2.4.1).

`src/conn.rs` runs the per-connection stream accept loop, validates and authenticates each request, and dispatches on the `:protocol` pseudo-header:

- **`:protocol` absent, method `CONNECT`**: classic TCP tunnel (`src/tunnel/tcp.rs`).
- **`:protocol` = `connect-udp`**: UDP tunnel (`src/tunnel/udp.rs`).
- **`:protocol` = `volto-fec`**: per-connection FEC control stream when negotiated (`src/quic/fec/control.rs`).
- **Any other `:protocol` or method**: `501 Not Implemented` (RFC 9220), logged with the verbatim `:protocol` token sent by the peer (`connect-ip`, `webtransport`, and unknown extensions alike).

Two `400 Bad Request` structural checks run *before* authentication: forbidden connection-specific HTTP fields (RFC 9114 §4.2) and requests carrying more credential headers than `auth::MAX_CREDENTIAL_VALUES` (one `Proxy-Authorization` and one `Authorization`, preventing batched password guesses on a single stream). Authentication runs immediately after those `400` checks and *before* `:protocol` routing so unauthenticated peers always receive `407` without learning which `:protocol` extensions the server supports.

Shared tunnel setup lives in single-purpose modules under `src/tunnel/`, re-exported through `src/tunnel/mod.rs`:

| Module | Responsibility |
|---|---|
| `tunnel/request.rs` | `:protocol` dispatch plus shared host and port parsing |
| `tunnel/context.rs` | Per-connection policy and configuration snapshot |
| `tunnel/resolve.rs` | Dual-family DNS lookup orchestration (`resolve_within`) |
| `tunnel/admit.rs` | Destination IP/port policy and local-address bind checks |
| `tunnel/walk.rs` | Happy Eyeballs staggered dialing (`first_reachable_then`) |
| `tunnel/slow.rs` | Process-wide table of recently unresponsive TCP target addresses |
| `tunnel/status.rs` | HTTP refusal responses and RFC 9209 `Proxy-Status` formatting |
| `tunnel/quota.rs` | Per-connection `max_targets_per_conn` slot accounting and RAII guards |

### TLS

TLS 1.3 runs exclusively on AWS-LC's `libssl` via volto's custom `quinn` crypto provider in `src/tls/awslc/`. `libssl` drives the TLS 1.3 state machine and exports per-level traffic secrets, which the provider converts into QUIC packet and header protection keys through `aws-lc-rs` (compiled from the same AWS-LC source). `src/tls/awslc/` is the only module in `src/` permitted to use `unsafe` (enforced mechanically by `tests/it_release_assets/source.rs` alongside `#![forbid(unsafe_code)]` on both binary roots).

The release binary compiles no other TLS stack: `rustls` lacks server-side Encrypted Client Hello and is kept strictly in `[dev-dependencies]` so integration test clients exercise an independent TLS implementation against the server. PEM parsing and leaf SAN validation reuse `rustls-pki-types` and `rustls-webpki`. `src/tls/awslc/` also provides the client TLS backend used by [`bauta`](#the-client).

The server speaks TLS 1.3 only, offering the three standard TLS 1.3 AEAD cipher suites, the ALPN tokens in `server.alpn`, and four post-quantum key exchange groups in client-preference order: `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` (the three hybrids of RFC 10024) and pure `ML-KEM-1024`. Clients offering no ML-KEM group fail with `handshake_failure`, and clients sharing no ALPN token fail with `no_application_protocol`. Session tickets and 0-RTT are disabled so every connection performs a fresh forward-secret handshake.

When `server.ml_dsa_cert` and `server.ml_dsa_key` are configured, the ClientHello callback inspects the peer's offered signature algorithms: any client offering an algorithm compatible with `server.key` receives `server.cert` byte-for-byte unchanged, while a client offering ML-DSA exclusively receives `server.ml_dsa_cert`. When `server.ech_key` is set, `libssl` also decrypts Encrypted Client Hello (accepting `server.ech_previous_key` for decryption only during rotations, never emitting `retry_configs`).

### Encrypted Client Hello and the SNI gate

`src/gate.rs` wraps the UDP socket as an `AsyncUdpSocket` below `quinn` (and above `quic/unbatch.rs` on Linux GRO). When both `[security].expected_sni` and `server.ech_key` are unset, the gate passes traffic straight through except during graceful shutdown, when it silently drops every datagram starting with a QUIC Initial packet.

`quinn` on its own is protocol-conformant rather than stealthy: an unknown QUIC version draws a Version Negotiation packet, a client Initial with a Destination Connection ID shorter than 8 bytes (RFC 9000 §7.2) draws a `CONNECTION_CLOSE`, and an unknown short-header packet can draw a Stateless Reset. With the gate active, packets that would trigger the first two responses are discarded before `quinn` sees them. Stateless Resets are suppressed unconditionally even when the gate is off: `src/quic/cid.rs` wraps the connection ID generator so `validate` always fails `quinn`'s stateless-reset check, causing `quinn` to drop unknown short-header packets silently.

Rather than compacting rejected datagrams out of a multi-packet receive batch (which would shift later buffers and metadata), the gate blinds a rejected datagram in place by overwriting its Destination Connection ID length byte with a value above RFC 9000 §17.2's 20-byte maximum. `quinn`'s packet decoder immediately discards the malformed header with zero wire reply.

This pre-QUIC drop intentionally departs from two RFC `SHOULD` clauses so unauthenticated port scanners observe a dead UDP port:

- RFC 9000 §5.2.2 (`SHOULD` send Version Negotiation on unsupported versions >= 1200 bytes): suppressed silently when the gate is active.
- RFC 6066 §3 (`SHOULD` either abort with `unrecognized_name(112)` or continue): dropped silently at the socket when complete in the first flight, and aborted with `unrecognized_name(112)` at the TLS layer if split across packets without ECH.

#### Stateless mode (`expected_sni` without `ech_key`)

Without an ECH key, the gate inspects only the first packet of each UDP datagram without keeping per-peer state. Short-header packets, non-Initial long-header packets, and Initials in datagrams smaller than 1200 bytes pass through because `quinn` already drops unknown or undersized packets silently (RFC 9000 §14.1).

For a candidate version-1 Initial >= 1200 bytes, the gate verifies a Destination Connection ID length >= 8 bytes, derives the Initial protection keys directly from that Destination Connection ID (RFC 9001 §5.2), decrypts the packet, and validates frame syntax and allowed Initial frame types (RFC 9000 §17.2.2). If offset-0 `CRYPTO` frames contain a complete `server_name` extension (RFC 6066 §3), the host name is matched ASCII case-insensitively (ignoring one trailing root dot, with no wildcards).

Because post-quantum key shares often split a ClientHello across two Initial packets (and `quinn` also processes coalesced Initials behind the first packet via `coalesced_frames` in `gate/initial.rs`), an incomplete first-packet ClientHello is deliberately passed through so large handshakes do not break. The TLS `ClientHello` callback in `src/tls/awslc/` enforces `expected_sni` a second time on the reassembled handshake, aborting mismatches with a fatal `unrecognized_name(112)` alert before sending any server certificate.

#### Stateful flight hold (`ech_key` configured)

Judging Encrypted Client Hello requires the complete outer ClientHello because HPKE uses the entire outer ClientHello as associated data (RFC 9849 §5.2), which spans at least two Initial packets with post-quantum key shares. When `ech_key` is set, `src/gate/hold.rs` copies new Initial datagrams out of the receive batch, blinds them in place for that poll, and reassembles `CRYPTO` bytes keyed by Destination Connection ID and source address.

To ensure the ClientHello judged by the gate is identical to the one `quinn` will deliver to TLS, the hold drops any flight containing coalesced Initials with mismatched Destination or Source Connection IDs, mismatched retry tokens, non-zero Reserved Bits, or packet numbers `quinn` would reject. The hold is strictly bounded in time, concurrency and memory:

- `HOLD_LIFETIME` = 8 s maximum age per incomplete flight.
- `HOLD_FLIGHTS` = 64 handshakes held concurrently (evicting the oldest flight when full).
- `HOLD_TOTAL_BYTES` = 4 MiB maximum buffered datagram and `CRYPTO` bytes across all held flights.

Once the outer ClientHello is complete, the ECH extension's `config_id` selects `ech_key` or `ech_previous_key` (at most one HPKE open per flight). Flights with unopenable ECH extensions are dropped silently without RFC 9849 §7.1 `retry_configs` so the private ECHConfigList is never leaked to probes; flights without ECH are dropped when `require_ech = true` and checked against `expected_sni` otherwise.

To block cross-address replay of a captured valid ECH flight while still allowing legitimate client retransmissions from the same source address, the gate records admitted HPKE `enc` values paired with their source address in an in-memory bounded generation map. That replay table recognizes the most recent 524,288 admitted handshakes (retaining none older than 1,048,576 handshakes), consumes at most 34 MiB steady-state (42.5 MiB briefly during table rotation), persists across `SIGHUP` reloads, and resets on process restart.

Admitted flights release their buffered datagrams in arrival order on the next poll (re-polled immediately by `quinn`'s endpoint driver). Note one deliberate fast path: a masked `bauta` first Initial already authenticated by the obfuscation layer bypasses the socket hold and ECH pre-check while the server is not draining so `quinn` can acknowledge multi-packet ML-DSA flights packet by packet, while the TLS `ClientHello` callback still enforces `require_ech`, ECH decryption and inner-SNI `expected_sni` before writing any server handshake message.

### Obfuscation

When `server.obfuscation_key` is set, `src/quic/obfuscation.rs` sits below `gate.rs` (and above `quic/unbatch.rs` on Linux GRO) so both the gate and `quinn` operate on plain QUIC packets. The mask adds zero bytes to any datagram, preserving path MTU, GSO and GRO unchanged.

Each masked datagram uses its final 16 bytes (which in `quinn` always hold the trailing AEAD authentication tag of the last packet, avoiding IV reuse) as the 128-bit IV for an AES-256-CTR keystream derived from `obfuscation_key`:

- **Long-header datagrams**: every byte before the final 16-byte IV is XORed with the AES-256-CTR keystream, hiding the outer long header as well as any coalesced packet headers in the middle of the datagram.
- **Short-header datagrams**: only the first 32 bytes are XORed, covering the entire QUIC short header (at most 25 bytes), while all subsequent bytes are already header-protected AEAD ciphertext.

On receive, the layer stays completely stateless across peer IP addresses so plain QUIC clients (Surge, sing-box) and masked `bauta` clients share the same UDP port seamlessly. A datagram that already begins with a valid QUIC v1 long header or a short header carrying a locally issued server Connection ID passes straight up untouched. Otherwise, the receiver unmasks a 32-byte stack copy, checks the unmasked header form, and on a match unmasks the datagram in place (continuing the AES-256-CTR keystream past byte 32 only if the unmasked form bit indicates a long header). Outbound datagrams are masked whenever their Destination Connection ID matches `bauta`'s keyed Connection ID generator.

To prevent active probes from eliciting a handshake by replaying or forging masked packets, `bauta` constructs the 16-byte Destination Connection ID of its first Initial packet from three fields:

```
[ 4-byte Unix timestamp (seconds) | 4 random bytes | 8-byte HMAC-SHA256 tag ]
```

The server admits a masked client Initial only if all three checks pass: the 8-byte HMAC tag verifies under a subkey derived from `obfuscation_key`, the timestamp lies within `+-120` seconds of the server's wall clock, and the datagram's final 16-byte tail is not present in the server's 4096-entry active replay set (~352 KiB). Legitimate QUIC retransmissions carry a fresh packet number and therefore a distinct 16-byte AEAD tail, whereas byte-for-byte wire replays hit the set and pass upward unmasked as random noise (drawing nothing when the SNI gate is active). While all 4096 slots are occupied by timestamps within the 120 s window, new masked first Initials are refused. This timestamp check is the single wall-clock read permitted in `src/` by `tests/it_clock.rs` (alongside the non-wall sleep clocks in `src/quic/clocks.rs`).

### Forward error correction

When `server.fec` is enabled alongside `server.obfuscation_key`, `src/quic/fec.rs` (`Protected`) sits directly beneath `Obfuscated` in the server socket stack (and in `bauta`'s `ClientSockets` stack without `Gate`):

```
runtime socket   OS UDP socket
Unbatched        quic/unbatch.rs: splits Linux GRO batches into one datagram per buffer
Protected        quic/fec.rs: 14-byte trailer, burst repair generation, linear-code recovery
Obfuscated       quic/obfuscation.rs: AES-256-CTR header/long-packet masking
Gate             gate.rs: pre-QUIC SNI and ECH screening
quinn            QUIC endpoint
```

`Obfuscated` owns `Protected` directly and routes only masked `bauta` transmits through it; unmasked transmits to standard clients bypass `Protected` completely. Because `Protected` sits below `Obfuscated`, the 14-byte FEC trailer wraps the already-masked datagram and encrypts its own header fields using per-flow subkeys derived from `obfuscation_key` and a server-chosen flow salt. The coding math and loss-rate controller live in `src/fec/`, completely decoupled from sockets and QUIC.

#### Sliding-window random linear code and control stream

`src/fec/` implements the sliding-window random linear code of RFC 8681 using the pseudorandom coefficient generator of RFC 8681 and RFC 8682. After each burst of up to 32 protected source datagrams, the sender emits repair datagrams whose linear combinations span up to 64 recent source datagrams within `0.75 * RTT`, allowing a later burst's repairs to recover losses from an earlier burst. Isolated small bursts whose window covers no prior burst receive boosted repair ratios (up to 4 repairs for a single lone datagram at maximum repair level), and an active window going idle for `0.75 * RTT` emits up to 2 trailing quiet repairs.

Flows are negotiated over HTTP/3 in `src/quic/fec/control.rs` (`quic/fec/message.rs` defines the `FLOW`, `REPORT`, and `FRAMING` capsules):

1. Both endpoints advertise a private HTTP/3 `SETTINGS` identifier when `fec = true`.
2. After authenticating, `bauta` opens one extended `CONNECT` stream with `:protocol` = `volto-fec` (consuming no `max_targets_per_conn` slot; unnegotiated requests return `501`, duplicate streams on one connection return `409`, and requests beyond 2048 active server flows return `503`).
3. The server replies `200` and sends a `FLOW` capsule carrying the flow ID, random salt, and dormant-unframed capability bit.
4. Each endpoint runs a 1 s control loop (accelerating to 100 ms during initial convergence while inbound packet rate >= 80 packets/s until ~600 packet fates are observed), updating the flow's RTT and peer socket address and sending a `REPORT` capsule whenever its desired repair count (`0..=32`), token-bucket ceiling (clamped by the server to at most 16 MB burst and 4 MB/s rate), or framing state changes.

#### Dormant unframed mode

When both peers advertise the dormant capability flag in `FLOW` and `REPORT`, a sending direction whose peer reports a settled repair count of `0` stops attaching the 14-byte trailer, clears open burst state, and sends a `paused` `FRAMING` capsule. After two 1 s ticks allow in-flight framed packets to arrive, the receiver disables incoming trailer checks for that flow; when all registered flows on an endpoint are dormant, `Protected` bypasses outgoing framing, incoming AES trailer verification, and client scratch-buffer copies completely.

While dormant, each sender tick monitors `quinn` path packet-loss deltas over a sliding baseline. Upon observing `>= 1%` loss with at least 2 lost packets (or receiving a non-zero `REPORT`), the sender transmits a `wake` `FRAMING` capsule and waits for the peer's `ready` `FRAMING` capsule (which resets the peer's decoder and fate window while preserving cumulative close-line counters) before re-attaching 14-byte trailers.

#### MTU and buffer memory bounds

To keep framed packets within the path MTU, `bauta` subtracts 14 bytes from its DPLPMTUD ceiling and advertises `max_udp_payload_size = 1422` (`1342` behind `server.socks5_proxy`), capping both directions at `<= 1436` wire bytes (`1356` behind `socks5_proxy`); any packet that a trailer would push past `mtu_upper_bound` is sent unframed. Because `quinn` sizes client receive buffers from `max_udp_payload_size` (1422 B), `bauta` reads active framed flows through a 1514-byte scratch buffer and copies stripped payloads into `quinn`'s buffer, whereas the server's 1472-byte endpoint buffers receive framed 1436-byte packets directly with zero extra allocation or copy.

Weighed under a counting allocator (`tests/it_weights.rs`), one active FEC flow peaks at `811,472` bytes (~800 KiB) with every source, repair and reallocated framing buffer at maximum size (about 198 MiB across 256 concurrent flows at default `max_connections`, and bounded globally by the 2048-flow cap).

### Congestion control and loss recovery

`src/congestion/` implements volto's own `bbr` controller rather than `quinn-proto`'s built-in BBR (which overestimates bottleneck bandwidth on bursty ACK trains and overshoots relay queues). `bbr` measures actual delivery rate per round trip and paces the congestion window at `gain * bandwidth * min_rtt`, maintaining a 240 kB minimum window floor outside loss recovery and `min_rtt` probes.

- **Startup and steady gains**: connections begin at BBR's `2.89` startup gain (additionally bounded by `initial_window + bytes_acked` slow-start growth) until delivery rate plateaus, or until a non-growing round trip after 100 packets loses `> 1.5x` base loss or carries an ECN CE mark (re-entering startup if bandwidth drops below 50% of peak and then climbs for three consecutive RTTs). Steady-state gain is `1.25` (queuing at most `0.25 * BDP`); if non-base loss reaches `>= 1%`, the controller tests lower gains down to `1.05` and keeps the lower gain only if loss drops as a shallow buffer predicts (resetting to `1.25` via the gain guard if bandwidth falls below 75% of peak).
- **Minimum RTT and base-loss compensation**: `min_rtt` expires after 10 s unless refreshed (requiring three distinct-arrival-time lower ACK samples within 1 s to step downward), or arms a single guarded early probe after 11 consecutive non-app-limited steady-state rounds whose lowest non-silent RTT exceeds both the surviving steady-gain ceiling (plus 0.125 `min_rtt`) and the Little's-Law drain time of the active window (preventing sustained uplink-ACK queueing or lasting RTT rises from starving the window for 10 s while resetting only when `min_rtt` lowers), triggering a `>= 200` ms (and `>= 1` RTT, capped at 10 s) drain probe at `0.5 * BDP` once not application-limited, costing ~1.4% throughput. Packet loss observed during those half-rate probes when arrival rate dropped proportionally measures the path's rate-independent random loss; taking the minimum `p` of the last four readings (capped at `40%`), steady cwnd scales by `(1 + p/4) / (1 - p)` so expected *delivered* bytes stay at `1.25 * BDP` (note that micro-buffers smaller than `quinn`'s 10-packet send burst can still bias `p` upward).
- **`silence_sends` post-outage probing**: strict RFC 9002 §7 allows exceeding a full cwnd only on Probe Timeout (PTO), whose exponential doubling left 60 ms paths silent for ~26 s after a 15 s outage. With `limits.silence_sends = true` (and unconditionally on `bauta` uplinks via `Closer::wake_driver`), once cwnd stays full (within 3 packets, ignoring sub-half-MTU ACK-only batches) for `max(1 s, 2 * srtt)` with zero ACKs and data queued, `bbr` permits one full-MTU data packet past cwnd every `1.0..1.5` s for up to 20 packets before handing probing back to `quinn`'s 1200-byte PTO probes.
- **Time-based loss detection and MTU black-hole recovery**: across all three controllers (`bbr`, `cubic`, `newreno`), volto disables RFC 9002's 3-packet reordering threshold (which causes spurious loss storms on jittery UDP relays) and declares packets lost solely by age at `5/4 * RTT` (matching RACK-TLP, RFC 8985), trading `+0.25 * RTT` slower loss repair on non-reordering paths for immunity to minor packet reordering. When loss bursts trip `quinn`'s DPLPMTUD black-hole detector, volto lowers its cooldown from 60 s to `BLACK_HOLE_COOLDOWN` = 10 s before re-probing upward so CONNECT-UDP sessions drop oversized target packets as briefly as possible.

### Panic boundaries

volto wraps per-connection and socket I/O boundaries in `catch_unwind` (while keeping `overflow-checks = true` in `[profile.release.package.volto]`) so an unexpected arithmetic panic or callback fault isolates the smallest safe scope rather than taking down unrelated tunnels. Every panic still prints the standard library's `panicked at` trace to stderr (filed at `err` under systemd).

| Boundary | Behavior on fault | `log_id` and sampling |
|---|---|---|
| UDP socket receive error (non-reset) | Endpoint cannot continue; logs at `ERROR` and exits with status `1` for systemd `Restart=on-failure` | `log_id=9lq1eh39` (every exit) |
| Server receive-path panic | Shared endpoint state may be inconsistent; logs `side="receive"` and exits with status `1` | `log_id=5oyrlnag` (every exit) |
| Server send-path panic (1st..16th) | Drops the offending outbound datagram and keeps serving; the 17th send panic logs `side="send"` on `log_id=5oyrlnag` and exits `1` | `log_id=8vd0bqqa` (power-of-two `panics=`) |
| Client (`bauta`) receive-path panic | Shared client endpoint state may be inconsistent; logs `side="receive"`, fails every socket sharing the endpoint, and triggers `log_id=c4m9x2p7` | `log_id=t4r9w2m7` (every exit) |
| Client (`bauta`) send-path panic (1st..16th) | Drops the offending outbound datagram and keeps serving; the 17th send panic logs `side="send"` on `log_id=t4r9w2m7` and triggers `log_id=c4m9x2p7` | `log_id=v8k3n6p2` (power-of-two `panics=`) |
| Client (`bauta`) endpoint loss (socket panic or fatal non-reset receive error) | Closes the SOCKS5 listener and link, logs at `ERROR`, and exits with status `1` for Surge to respawn | `log_id=c4m9x2p7` (every exit) |
| Client (`bauta`) Network.framework FFI callback panic | Catches unwind before C/`libdispatch`, fails only that `NwSocket` flow (`Report::Broken`), and lets the supervisor open a replacement flow (or fall back to a plain UDP socket after 5 zero-datagram failures) | `log_id=k8n3w5p2` (power-of-two `panics=`) |
| Congestion controller callback panic | Closes only that QUIC connection with `H3_INTERNAL_ERROR` (unless `quinn` already migrated to a fresh path controller) | `log_id=pwvkbp0x` (power-of-two `panics=`) |
| HTTP/3 connection/stream task panic | Closes only that QUIC connection with `H3_INTERNAL_ERROR` | `log_id=7dbwuq34` (power-of-two `panics=`) |
| AWS-LC TLS handshake callback panic | Sends TLS `internal_error` alert to that peer alone and serves subsequent handshakes normally | `log_id=q3v8ktd2` (power-of-two `panics=`) |

In particular, an unrecoverable socket receive error logs `log_id=9lq1eh39` at `err`, and an AWS-LC handshake callback panic logs `log_id=q3v8ktd2` at `err` with the peer's address.

### Pre-authentication and memory bounds

Every resource an unauthenticated peer can touch is bounded simultaneously in time, concurrency and memory, and lifted only after one request on the connection passes HTTP Basic authentication.

#### Pre-authentication time and window bounds

- **Per-step idle bound (`limits.max_idle_timeout`)**: bounds the QUIC/TLS handshake, the HTTP/3 `SETTINGS` handshake (`Handle::start`), reading each peer unidirectional stream's type (`h3/control.rs`), reading request `HEADERS` (`Resolver::resolve`, resetting expired streams with `H3_REQUEST_INCOMPLETE`), and flushing any pre-tunnel response (`Stream::respond_within`, resetting stalled streams with `H3_REQUEST_CANCELLED`), because QUIC-level keep-alive `PING` ACKs keep transport idle timers alive even when the peer's application layer stalls or withholds stream credit. Target DNS lookups and TCP connects draw separately on `limits.connect_timeout`.
- **Connection authentication deadline (`2 * limits.max_idle_timeout`)**: armed once at handshake completion and never re-armed by opening streams; closes connections that never authenticate with `H3_NO_ERROR` (`reason=idle`), lifted permanently once the first request authenticates.
- **Stream and flow-control ramp**: handshakes advertise `INITIAL_BIDI_STREAMS` = 16 concurrent bidirectional streams (capping unauthenticated `HEADERS` buffering twice over because `16 * 64 KiB` equals `HEADERS_BUFFER_BUDGET` = 1 MiB) and `INITIAL_CONNECTION_RECEIVE_WINDOW` = 1 MiB, with per-stream credit set to `STREAM_RECEIVE_WINDOW` = 2 MiB for standard peers and `MASKED_STREAM_RECEIVE_WINDOW` = 8 MiB for masked `bauta` handshakes admitted by `obfuscation_key`. The first authenticated request raises bidirectional stream credit to `limits.max_streams_bidi` and connection receive window to `CONNECTION_RECEIVE_WINDOW` = 16 MiB before resolving its target.

#### Unauthenticated receive budget

Flow-control windows bound stream offsets rather than heap bytes: a 1-byte slice inside a received UDP buffer pins the entire datagram allocation, small out-of-order `STREAM` or `CRYPTO` fragments allocate ~96..230 bytes of `quinn` reassembly bookkeeping each (up to 2048 fragments across 35 buffers), unread `DATAGRAM` frames queue inside `quinn` (~57 B each) when a peer withholds its unidirectional `SETTINGS` stream, and tiny control packets (`PING`, `PATH_CHALLENGE`, `NEW_CONNECTION_ID`, `RETIRE_CONNECTION_ID`) allocate unacknowledged reply records in `quinn` (up to ~940 B of heap per 46-byte packet).

On Linux GRO, where the kernel packs up to 64 UDP datagrams into one receive buffer, `src/quic/unbatch.rs` copies each datagram into its own `Bytes` allocation at the socket boundary so retaining one slice never pins 63 sibling datagrams (on macOS, where the socket never coalesces datagrams, `unbatch.rs` is omitted). Above `unbatch.rs`, `src/quic/unauthenticated.rs` polls every 100 ms and charges each unauthenticated connection for:

```
charge = rx_udp_bytes
       + rx_datagrams * UNAUTHENTICATED_DATAGRAM_CHARGE   (`UNAUTHENTICATED_DATAGRAM_CHARGE` = 1024 B)
       + rx_frames    * UNAUTHENTICATED_FRAME_CHARGE      (`UNAUTHENTICATED_FRAME_CHARGE` = 256 B)
```

where `rx_frames` counts decoded `STREAM`, `CRYPTO` and `DATAGRAM` frames. Measured on `quinn-proto` 0.11.19 (macOS system allocator and `mimalloc`), those weights hold worst-case heap amplification under `0.88` heap bytes per charged unit (cutting a 256-connection 1-byte-piece flood from 316 MB to 84 MB, and an unread-`DATAGRAM` flood from 288 MB to 70 MB).

- **Per-connection cap**: `UNAUTHENTICATED_RECEIVE_BUDGET` = 9 MiB (`1.32x` the ~7.14 MB maximum charge of a full 3.4 MB pre-auth flight split into 1.2 KB single-frame datagrams), closing violators with `H3_NO_ERROR` (`reason=receive_budget`).
- **Process-wide cap and floor**: `UNAUTHENTICATED_RECEIVE_TOTAL` = 16 MiB across all unauthenticated connections, closing any unauthenticated connection whose charge exceeds `UNAUTHENTICATED_RECEIVE_FLOOR` = 128 KiB when its 100 ms check observes the global sum above 16 MiB. Real clients finish first-request authentication (`auth_count=`) at `9.6..33.1` KB on loopback and `24.9..32.0` KB in release builds (`bauta` classical and ML-DSA), and a lossy 16-request RFC handshake estimates at ~91 KB (`128 KiB` gives `1.44x` margin). Above 128 connections (`256` default), `129+` floor-level connections can hold the global sum at `16 MiB + max_connections * 128 KiB` (`48 MiB` at `max_connections = 256`), clamping every unauthenticated peer at 128 KiB.
- **100 ms poll and multi-worker channel window**: traffic arriving inside a single 100 ms poll interval (measured at +87 MB peak across 256 simultaneous 400-datagram gap floods on loopback, ~276 MB total) or queued in `quinn`'s unbounded endpoint-to-connection channel under multi-worker Tokio runtimes (+5..23 MB at 700 Mbit/s against a single connection) is reclaimed as soon as the 100 ms check closes the connection.

#### Unauthenticated and process-wide memory breakdown

| Scope | Component | Per connection | At `max_connections = 256` / global |
|---|---|---|---|
| Per unauthenticated connection | `quinn` 1-RTT connection state | ~0.19 MB | ~49 MB |
| Per unauthenticated connection | TLS session + HTTP/3 control tasks | ~49 KiB | ~12.3 MiB |
| Per unauthenticated connection | 16 bidi request tasks (~4.5 KiB waiting refusal) + 16 uni stream tasks (~1.3 KiB) | ~93 KiB | ~23.2 MiB |
| Per unauthenticated connection | Early HTTP Datagram hold (`EARLY_DATAGRAMS` = 8 of <= 1472 B) | ~11.5 KiB | ~2.9 MiB |
| Per unauthenticated connection | Counted receive term (`48 MiB` worst-case charge -> `quinn` buffers + incremental H3 frame buffers) | bounded by floor/budget | ~99..110 MB (`<= 189 MB` macOS / `<= 200 MB` mimalloc steady total) |
| Process-wide singleton | SNI/ECH gate flight hold (`HOLD_TOTAL_BYTES`) | n/a | <= 6 MiB (~4 MiB payload + bookkeeping) |
| Process-wide singleton | ECH HPKE `enc` replay table | n/a | <= 34 MiB (42.5 MiB during map rotation) |
| Process-wide singleton | Obfuscation 16-byte tail replay table (when `obfuscation_key` set) | n/a | ~352 KiB (4096 entries) |
| Process-wide singleton | `quinn` `NEW_TOKEN` bloom/token log | n/a | <= 10 MiB |
| Process-wide singleton | Unaccepted handshake buffers (`UNACCEPTED_BUFFER` = 64 KiB per attempt, `UNACCEPTED_BUFFER_TOTAL` = 2 MiB total across `UNACCEPTED_CONNECTIONS` = 4096 handshakes) | n/a | ~11 MB first-packet state + ~32..62 MB small-packet `DatagramConnectionEvent` heap ceiling |

#### Closing period, eviction, Retry, and handshake CPU

`quinn` retains closed connections for `3 * PTO` (which a malicious peer can stretch past 100 s via late ACKs and `max_ack_delay = 16383` ms). Departing deliberately from RFC 9000 §10.2's `SHOULD NOT` for unauthenticated connections only (safe because volto never emits Stateless Resets), `src/quic/drivers.rs` aborts `quinn`'s driver task `UNAUTHENTICATED_CLOSING_PERIOD` = 3 s after an unauthenticated connection closes, and counts that connection as a closing slot under `max_connections` until `quinn` drops it.

When `max_connections` is full of live connections, an unvalidated newcomer receives a stateless `Retry` (RFC 9000 §8.1; repeat clients presenting `NEW_TOKEN` and HMAC-verified masked `bauta` Initials skip `Retry`), preventing spoofed single-packet floods from evicting real handshakes. Validated newcomers reclaim all closing slots immediately and then evict the oldest unauthenticated connection (`H3_NO_ERROR`, `reason=evicted`), refusing handshakes only when all live slots are authenticated.

Handshake CPU is intentionally unthrottled so floods never drop honest clients' Initials prematurely: `quinn` signs server TLS flights sequentially under the endpoint lock (~163..253 us for P-384 and ~244..333 us for ML-DSA-87 on Linux runners, saturating one core at ~2,500..5,000 accepts/s). Under `UNACCEPTED_CONNECTIONS` = 4096 handshakes, arrivals exceeding the single-core accept rate drop excess Initials at the tail in ~0.8..1.6 s rather than queuing 65,536 stale handshakes for 26 s.

#### Authenticated tunnel and stream memory bounds

Once a connection authenticates, per-tunnel and `quinn` stream buffers scale with `max_connections * max_targets_per_conn`:

| Authenticated structure | Bound and allocator behavior |
|---|---|
| CONNECT-UDP session (~173 KiB ceiling; ~10.84 GiB if all `256 * 256` slots saturate simultaneously) | `RECV_BLOCK_SIZE` = 16 KiB target read block (plus at most `1.15x` `quinn`'s 1 MiB datagram send buffer pinned in flight); `INBOUND_QUEUE_DEPTH` = 64 entries of <= 1472 B (~92 KiB) plus 1 in-flight datagram; and up to 64 KiB incremental capsule assembly buffer (packets > 2 KiB use a per-worker-thread 62 KiB scratch buffer) |
| TCP tunnel relay blocks (4 GiB if all `256 * 256` slots active) | Starts at `RELAY_BUF_SIZE` = 16 KiB and switches after first traffic to one shared `RELAY_BLOCK_SIZE` = 64 KiB slice-allocated block per tunnel |
| `quinn` per-connection stream send window (`SEND_WINDOW` = 10 MB) | Bulk >= 16 KiB reads hold ~`1.33x` window (~13.3 MB); pathological 1-byte target reads to a non-ACKing client hold up to `2.67x` in relay blocks plus 32-byte `quinn-proto` `SendBuffer` segment handles (`133..240` MB per connection, measured at 160 MB allocated / 113 MB resident) |
| Batched stream reader (`READ_AHEAD_CHUNKS` = 32 chunks) | Takes up to 32 `quinn` chunks per `writev` (~45 KB transient during bulk upload; up to 2 MiB per stalled non-reading TCP target beyond the 16 MiB connection receive window) |
| `quinn-proto` finished and reset stream state | Finished stream `Recv` states retain reassembly queue capacity for reuse across `max_streams_bidi` slots (~57 KB/stream measured, ~59 MB at 1024 streams, ~235 MB theoretical max); server-reset streams retain ~157 B each in `quinn-proto` until connection close |
| Early `HEADERS` drop and target host caps | Decoded `Request` headers (`MAX_FIELD_SECTION_SIZE` = 64 KiB, ~125 KB heap for 1-byte fields) are dropped *before* awaiting response stream credit (holding 5.4 MB instead of 137 MB across 1024 stalled streams), keeping only `:authority` (<= 263 B) or UDP host (<= 255 B, `tunnel::MAX_HOST_LEN`) |

### Target address selection

Both TCP and UDP tunnels resolve names through `resolve_within` in `src/tunnel/resolve.rs` so `[limits].ip_family_preference` applies identically before policy admission or dialing. Under `"ipv4"` (the default) or `"ipv6"`, the preferred family resolves first and dialing starts immediately without waiting for the secondary family; the secondary lookup launches concurrently if the connection has a spare lookup permit, or lazily if the preferred family yields no reachable address (`"system"` runs a single combined `getaddrinfo` call).

`tunnel::first_reachable_then` (`src/tunnel/walk.rs`) dials candidate addresses in RFC 8305 §5 Happy Eyeballs order: the first address starts immediately, each subsequent address starts after `CONNECT_ATTEMPT_DELAY` = 250 ms or immediately upon an in-flight failure, and at most `MAX_ATTEMPTS_IN_FLIGHT` = 4 in flight run concurrently per request (each extra in-flight attempt holding a `max_targets_per_conn` slot so file descriptors stay strictly bounded) under one shared `connect_timeout`. When a target has only one resolved usable address that is not remembered as slow and the first attempt is still pending after `SINGLE_ADDRESS_RETRY_DELAY` = 350 ms (with no secondary family lookup still pending), the walk starts one parallel retry to that same address using a spare slot so a single dropped outbound TCP SYN does not stall for Linux's 1,000 ms initial SYN RTO.

`tunnel::SlowAddresses` (`src/tunnel/slow.rs`) records TCP target IPs whose dial was in flight for at least 250 ms when another address won or `connect_timeout` expired (up to `SLOW_ADDRESS_CAPACITY` = 256 entries process-wide, expiring after `SLOW_ADDRESS_LIFETIME` = 900 s). TCP walks sort remembered slow addresses after fresh candidates and shorten the stagger behind a slow address to `REMEMBERED_ATTEMPT_DELAY` = 100 ms (RFC 8305 §5 Minimum Connection Attempt Delay). CONNECT-UDP sockets bind immediately without waiting for a peer handshake, so UDP sessions preserve unmodified resolution order.

### The name lookup budget

`tokio::net::lookup_host` executes blocking `getaddrinfo` calls on Tokio's process-wide blocking thread pool, and timed-out C resolver calls cannot be cancelled until the OS stub resolver gives up tens of seconds later. To stop one client's black-holed domains from exhausting blocking threads for other connections, `src/net/resolve.rs` rations lookups in two tiers:

- **One dedicated reserved lookup permit per connection** (backed by a server-wide reserved pool sized to startup `limits.max_connections`, capped at 1024, so rapid connection churn cannot exceed the thread pool).
- **A bounded shared server-wide pool**, capped per connection, allowing parallel page-load DNS resolution while preventing any single client from monopolizing shared threads.

Crucially, lookup permits are owned and dropped by the spawned blocking thread when `getaddrinfo` actually returns rather than when the waiting HTTP/3 request times out at `connect_timeout`. IP literals bypass the resolver and consume zero permits.

### TCP tunnels

`src/tunnel/tcp.rs` resolves `:authority`, verifies every candidate IP against destination policy and the kernel own-address check, and either sends `200` before dialing (`limits.answer_before_connect = true`, resetting failed connects afterward with `H3_CONNECT_ERROR` or host-exhaustion `H3_INTERNAL_ERROR`) or dials first in RFC 9114 §4.4 order (`answer_before_connect = false` or negotiated `session_auth = true`, returning `502`/`503`/`504`/`500` with `Proxy-Status`). Once connected, `src/tunnel/tcp/relay.rs` runs two independent pumps coordinated through a shared `watch` teardown state with full RFC 9114 §4.4 half-close semantics:

| Stream or socket event | Relay action |
|---|---|
| Client sends stream `FIN` | Calls `shutdown(Write)` on the target TCP socket without closing the read half |
| Target TCP socket reaches `EOF` | Finishes the HTTP/3 response stream (`FIN`) and waits for client QUIC acknowledgement |
| Target TCP `RST` or I/O error | Resets the HTTP/3 stream with `H3_CONNECT_ERROR` (preserving an already-finished clean response) |
| Client resets stream or sends `STOP_SENDING` | Resets the target TCP socket abortively and cancels the remaining HTTP/3 direction with `H3_REQUEST_CANCELLED` (RFC 9114 §4.4) |

While both directions remain open, neither pump uses a timer. Once one direction closes cleanly (`FIN`/`EOF`), each *write* in the surviving half-closed direction must complete within `limits.udp_session_timeout` (enforcing a floor of roughly one `RELAY_BLOCK_SIZE` = 64 KiB block per timeout so stalled peers cannot leak sockets forever), whereas a half-closed tunnel parked in a *read* waits indefinitely while watching continuously for client `STOP_SENDING`.

Because closing a draining QUIC connection immediately drops unacknowledged tail bytes queued after `SendStream::finish`, the response pump waits after finishing its stream (once the upload pump has also exited) until the client acknowledges all sent data, aborting with `H3_REQUEST_CANCELLED` only if an entire `udp_session_timeout` passes with zero connection-level QUIC ACKs from the peer.

### UDP tunnels

`src/tunnel/udp/setup.rs` parses RFC 9298's default well-known URI template (`/.well-known/masque/udp/{target_host}/{target_port}/`), accepting percent-encoded unbracketed IPv6 literals (`2001%3Adb8%3A%3A42`) as well as bracketed IPv6, digits-only ports in `1..=65535` with no sign or leading zero, and hosts up to 255 bytes (`tunnel::MAX_HOST_LEN`) validated by the exact same `tunnel::parse_host` rules as TCP `:authority` (rejecting IPv6 zone indices and stray `%` escapes with `400`).

Two ordering rules govern CONNECT-UDP setup: DNS resolution and policy admission **must** finish before the status is sent (returning `502` `dns_error` or `403` on failure), and `200` is then sent **immediately** once the connected UDP socket binds without waiting for any target reply.

Connected target UDP sockets filter stray source IPs in the kernel. Sessions expire after `[limits].udp_session_timeout` (default `DEFAULT_UDP_SESSION_TIMEOUT` = 180 s, RFC 9298 §3.1 minimum recommendation 120 s) measured strictly by full packets crossing the proxy (dripping incomplete capsule bytes never re-arms the clock), batching up to 32 ready packets per loop iteration while watching `STOP_SENDING` on the request stream and waiting for final stream-close acknowledgement just like TCP tunnels.

## Datagram routing

`src/h3/router.rs` and the per-connection background tasks in `src/h3/control.rs` demultiplex inbound QUIC `DATAGRAM` frames onto bounded per-session channels via non-blocking `try_send` (dropping excess packets on slow sessions as UDP requires rather than stalling sibling sessions), while `h3/control.rs` concurrently reads up to `MAX_PEER_UNI_STREAMS` = 16 concurrent peer unidirectional streams. Outbound UDP packets bypass the router and write slices of each session's `RECV_BLOCK_SIZE` = 16 KiB buffer (`src/tunnel/udp/block.rs`) directly to `quinn::Connection`.

Every HTTP Datagram carries two hand-rolled varint header fields (`src/datagram.rs`, `src/varint.rs`):

- **Quarter Stream ID (`stream_id / 4`, RFC 9297 §2.1)**: identifies the owning client-initiated bidirectional request stream. Invalid varints or stream IDs `> 2^60 - 1` close the connection with `H3_DATAGRAM_ERROR` (`0x33`, RFC 9297 §2.1 `MUST`). Unclaimed IDs at or below the highest claimed stream ID drop silently, whereas IDs *above* every claimed stream so far (early UDP datagrams arriving in the same flight as `CONNECT-UDP` headers) are buffered in a connection hold of at most `EARLY_DATAGRAMS` = 8 entries for up to `EARLY_DATAGRAM_HOLD` = 333 ms under the routing lock and drained in order as soon as the session claims its `DatagramReceiver`.
- **Context ID (RFC 9298 §5)**: `0` denotes a raw UDP payload; unknown or truncated Context IDs drop silently without closing the connection, incrementing `dropped_datagrams=` (`dropped_other=`) on the connection close line.

## The capsule stream

The request stream body of a CONNECT-UDP tunnel carries a sequence of RFC 9297 §3 TLV capsules (`Type varint + Length varint + Value`), decoded incrementally by `src/capsule.rs`:

- Requests and `200` responses carry `Capsule-Protocol: ?1` and omit `Content-Length`, `Content-Type` and `Transfer-Encoding`.
- Unknown capsule types stream-discard their declared length without allocating memory, while truncated capsules or `DATAGRAM` capsules ending before their Context ID reset the stream with `H3_MESSAGE_ERROR` (RFC 9297 §3.3; oversized `DATAGRAM` capsules reset with `H3_DATAGRAM_ERROR`).
- `DATAGRAM` capsules (`0x00`) provide a reliable stream fallback when QUIC `DATAGRAM` frames are unnegotiated (never a per-packet fallback for oversized target UDP packets, which are dropped to preserve end-to-end unreliability and inner PMTUD).

Because RFC 9297 §2.1.1 forbids sending QUIC datagrams before receiving the peer's `SETTINGS_H3_DATAGRAM`, `h3/control.rs` publishes peer datagram support in one shared atomic read per packet so early sessions switch seamlessly from capsules to QUIC datagrams, and new CONNECT-UDP setups on datagram-capable QUIC connections wait up to `PEER_SETTINGS_WAIT` = 333 ms past handshake completion for the peer's initial `SETTINGS` frame before sending `200`.

## The HTTP/3 layer

volto implements HTTP/3 in-tree at `src/h3/` scoped strictly to CONNECT and CONNECT-UDP proxying:

- **Incremental frame decoder (`RFC 9114 §7`)**: streams `DATA` chunks directly from `quinn` without copying (batching up to `READ_AHEAD_CHUNKS` = 32 chunks per wake-up on established tunnels for single-`writev` TCP relays), validates frame type legality *before* checking frame length (`SETTINGS`, `GOAWAY`, `CANCEL_PUSH`, `MAX_PUSH_ID` and `PUSH_PROMISE` on request streams, or `HEADERS` after a `CONNECT` `200`, close the connection immediately with `H3_FRAME_UNEXPECTED`), skips unknown frames without allocating, and caps skipped grease/unknown frames before `HEADERS` with `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
- **Static-only QPACK (`RFC 9204`) and Huffman decoding (`RFC 7541 Appendix B`)**: advertises `0` for `SETTINGS_QPACK_MAX_TABLE_CAPACITY` and `SETTINGS_QPACK_BLOCKED_STREAMS` (eliminating dynamic-table state and head-of-line blocking; dynamic references fail with `QPACK_DECOMPRESSION_FAILED`, prohibited encoder/decoder instructions fail per RFC 9204 §3.2.2/§4.3.1/§4.4.1/§4.4.3, and uncompressed response headers avoid Huffman encoding overhead).
- **Control and critical streams**: enforces `SETTINGS` and `GOAWAY` ordering and closes the connection with `H3_CLOSED_CRITICAL_STREAM` if the peer closes or sends `STOP_SENDING` on the control or QPACK streams (RFC 9114 §6.2.1, RFC 9204 §4.2).
- **Request validation and `src/h3/message.rs`**: validates RFC 9114 §4.1.2/§4.3/§4.4, RFC 8441 §4 and RFC 3986 §2.1 percent-encoding once into a compact in-tree `Request`/`Fields` representation (answering tunnel-visible malformed headers such as forbidden `Proxy-Connection`/`Keep-Alive`/`Transfer-Encoding`/`Upgrade` or CONNECT-UDP `Content-Length`/`Content-Type` with `400` and clean stream close, while `Connection` fails at decode with `H3_MESSAGE_ERROR` and server push frames fail with `H3_ID_ERROR`).
- **Priority response headroom and bounded `HEADERS` buffering**: temporarily raises `quinn`'s `SEND_WINDOW` = 10 MB by `ANSWER_ROOM` = 64 KiB while pausing tunnel relay writes whenever an HTTP header frame is written (and for one non-blocking poll of a split tunnel stream's first `<= 16 KiB` `DATA` frame) so `200` answers and initial handshake payloads never queue behind saturated bulk relays. Non-`DATA` frames are capped at `MAX_FIELD_SECTION_SIZE` = 64 KiB per frame and `HEADERS_BUFFER_BUDGET` = 1 MiB across a connection's in-flight request streams (growing buffers incrementally to at most `2 * received_bytes` rather than pre-allocating declared lengths, cutting a 256-connection 1-byte-announcement flood from 312 MB to 40 MB and answering overshoots at stream level with `431` + `H3_EXCESSIVE_LOAD`).

## The h3api facade

`src/h3api.rs` is the sole HTTP/3 boundary visible outside `src/h3/` (enforced mechanically by `tests/it_release_assets/source.rs::only_the_facade_names_h3`). `conn.rs`, `quic/` and `tunnel/` interact only with `bytes`, `quicapi`, and the re-exported `h3api` types (`Connection`, `ClientConnection`, `Stream`, `Request`, `Status`, `Fields`). Note that `h3api::Connection::handshake` consumes its `quicapi::Connection`, so callers that also transmit QUIC datagrams clone the connection handle first.

## The quicapi facade

`src/quicapi.rs` enforces the matching single-import rule for `quinn`, `quinn_proto` and `quinn_udp` across `src/`, integration tests (except `tests/common/` for dev-only `rustls` helpers), `fuzz/` and `nwflow/` (`tests/it_release_assets/source.rs::only_the_facade_names_quinn`). `quicapi` re-exports items with `#[doc(no_inline)]` and wraps nothing, acting as a single inventory of `quinn` types and provider trait seams (`AsyncUdpSocket`, congestion `Controller`, `crypto::Session`, `ConnectionIdGenerator`) for dependency upgrades.

## The client

`src/client/` and `src/bin/bauta/` implement `bauta` ([bauta](bauta.md)), sharing `quic/`, `h3api`, `datagram.rs`, `capsule.rs`, `congestion/`, `fec/` and the client half of `tls/awslc/` (which pins the server leaf certificate exclusively by SHA-256 digest while `libssl` verifies `CertificateVerify`).

| Client module | Responsibility |
|---|---|
| `client/config.rs` | TOML schema validation, TLS/ECH configuration assembly, and pre-encoded `proxy-authorization` header construction |
| `client/link.rs`, `link/flights.rs` | Persistent QUIC connection manager, multi-first-flight racer, `GOAWAY` rotation and `H3_REQUEST_REJECTED` 16 KiB replay, and FEC control-task startup |
| `client/proxy.rs` | Upstream SOCKS5 `UDP ASSOCIATE` transport wrapper (`ClientSockets::wrap`) and automatic TCP control-channel reconnection |
| `client/sleep.rs`, `quic/received.rs`, `quic/clocks.rs` | Sleep-aware monotonic silence detection across macOS/Linux system suspend |
| `client/surge.rs` | Concurrent `surge-cli dns lookup` and `surge-cli dump summary` runner and parser |
| `client/socks5.rs`, `handshake.rs`, `tcp.rs`, `udp.rs` | Loopback SOCKS5 wire codec, 10 s greeting/request reader, early-data TCP relay, and UDP association flow table |
| `quic/client.rs`, `quic/nw.rs`, `nwflow/` | Client endpoint builder (`ClientSockets` layering `Unbatched`, `Protected`, `Obfuscated`, `Received`), macOS Network.framework flow supervisor (`quic/nw/decide.rs`), and isolated C/FFI crate `nwflow/` (including `sendmsg_x`) |

`bauta` uses the server's QUIC defaults with five adjustments: 30 s `max_idle_timeout`, `quinn`'s fixed keep-alive disabled in favor of jittered `8..12` s RFC 9114 §7.2.8 control-stream keep-alives driven by `client/link.rs` only during idle intervals, `0` server-initiated bidirectional streams, 16 MiB stream / 64 MiB connection receive windows, and `server.initial_rtt_ms` (plus `-14` B MTU adjustment under `server.fec`, or `-80+` B behind `server.socks5_proxy`). On `network-framework`, a single supervisor task drives path migration via `rebind_abstract` on ready candidate flows and falls back permanently to a plain UDP socket after five consecutive zero-datagram flow failures.

#### Multi-first-flight schedule and outage recovery

During a 10 s connection attempt, `link/flights.rs` launches up to four independent QUIC handshakes from the same socket: flight 1 at `0` s, flight 2 at a jittered `1.5..2.1` s (centered on `1.8` s) and flight 3 at a jittered `4.5..6.5` s (centered on `5.5` s) if zero server datagrams have arrived, plus up to two immediate flights on Network.framework path-ready/viable events spaced `>= 0.5` s apart. With default `initial_rtt_ms = 333`, `quinn` retransmits each active flight on its own PTO schedule, producing up to 11 sends over a dead 10 s window (at `0, 1, 3, 7` s; around `1.8, 2.8, 4.8, 8.8` s; and around `5.5, 6.5, 8.5` s, each `>= 2 x 1200` B) instead of 4 sends for a single flight.

On loopback outage benchmarks (dropping all packets for the first `N` seconds of an attempt over `"socket"`), staggered flights cut post-outage connection recovery from `1.12` s to `0.92` s after a 2 s outage, from `4.11` s to `0.12` s after a 3 s outage, from `2.11` s to `0.62` s after a 5 s outage, and from `2.12` s (requiring a second attempt) to `0.62` s after an 8 s outage (a 12 s outage exceeds the 10 s attempt budget either way).

#### Sleep clock rule

While macOS sleeps, `tokio::time::Instant` pauses (freezing `quinn`'s idle timer, keep-alives and PTOs), whereas the server's clock runs on and closes the idle connection `30..50` s after `bauta`'s last packet. `quic/clocks.rs` therefore compares awake time against a sleep-counting clock (`CLOCK_MONOTONIC` on macOS, `CLOCK_BOOTTIME` on Linux).

`client/sleep.rs` closes the connection (`reason=slept`) before handing it to a request (and on each `8..12` s keep-alive tick while awake) whenever `>= 30` s elapsed since the last server packet on the sleep-counting clock and system sleep accounted for `>= 10` s (one nominal keep-alive interval) of that span. Because the kernel can buffer inbound short-header packets across sleep and deliver them to `quinn` upon wake, `quic/received.rs` also timestamps the gap *between* consecutive received short-header datagrams so buffered wake packets still trigger closure of a dead server session. Forward `CLOCK_MONOTONIC` jumps register as sleep (`>= 1` s clears failed-attempt backoff, `>= 10` s arms the 30 s silence close, and `>= 20` s aborts any handshake attempt in progress with `the machine slept during the attempt`).

#### ML-DSA ClientHello padding and masked first-flight randomization

Before client address validation completes, RFC 9000 §8.1 restricts a QUIC server to sending at most `3x` the bytes received from the client, and a post-quantum ML-DSA server certificate flight exceeds `3x` an ordinary two-datagram (~2400 B) ClientHello. When `server.ml_dsa_certificate_sha256` is configured, `bauta` appends an ignored reserved QUIC transport parameter to pad its ClientHello across four 1200-byte datagrams (`14,400` B of 3x server send budget, fitting a single-SAN self-signed ML-DSA-87 or ML-DSA-65 flight in 1 RTT), or three 1200-byte datagrams (`10,800` B budget) when `server.ml_dsa_algorithm = "ml-dsa-44"`.

When `server.obfuscation_key` is set, `bauta` additionally draws a fresh per-attempt `initial_mtu` in `1200..1360` bytes (clamped to the effective path ceiling) and randomizes its reserved ClientHello transport-parameter padding (preserving at least three or four Initial datagrams for 1-RTT ML-DSA handshakes and varying the final Initial datagram for both classical and ML-DSA handshakes), while leaving 1-RTT DPLPMTUD and data packets unpadded.

Each extra Initial datagram must arrive before TLS completes (a loss adds one PTO), chains with intermediates or many SANs still take an extra round trip, and both the ML-DSA-only signature list and padding transport parameter sit outside ECH unless masked by `server.obfuscation_key`.

### One SOCKS5 connection

`client/tcp.rs` passes domain names straight to the server without local DNS resolution, replies SOCKS5 success immediately once the link provides an open QUIC connection, and transmits the `CONNECT` headers together with any already-read client bytes in the first `DATA` frame. Non-`2xx` server statuses, stream resets, link drops or `bauta` shutdown abort the local TCP socket with `RST`, while clean EOFs propagate half-close (`FIN` -> `shutdown(Write)`) in both directions.

### One UDP association

`client/udp.rs` binds an ephemeral loopback UDP port matching the SOCKS5 control TCP connection's loopback IP, accepts datagrams with fragment `0` from the first local sender address only, and keeps the association alive until the control TCP socket closes. Raising `SO_SNDBUF` above macOS's 9216-byte default avoids drops on large replies, and macOS batches up to 8 queued replies per syscall via `nwflow`'s `sendmsg_x`.

Each distinct target opens one RFC 9298 `CONNECT-UDP` flow, streaming early payloads as `DATAGRAM` capsules behind the request headers (avoiding the 5..8% first-packet drop rate seen when concurrent startups overflow the server's 8-slot `EARLY_DATAGRAMS` hold) and switching to QUIC `DATAGRAM` frames after `200` whenever payloads fit. Flows idle out after 180 s, cache `4xx` refusals for 180 s and `5xx`/timeout failures for 5 s, cap per-association target entries at 256 (LRU), and cap total open UDP flows across all associations at 128 (half of the server's default 256 tunnel quota, evicting the association's own oldest flow first so one association cannot starve another).

## Testing

Build prerequisites appear under [Building](deployment.md#building). Run the test tiers locally on Linux or macOS:

```sh
cargo test --locked                                # unit, property, doc, scrub and integration tests
cargo test --locked --test it_policy               # single integration test binary
cargo test --locked --test it_stress -- --ignored  # heavy concurrency and slot-leak soak tier
./tests/interop/run-local.sh                       # external multi-stack interop suite
```

CI splits verification across workflows so hosted macOS runner availability can never block a Linux server release:

- **`ci.yml` (Linux)**: runs `rustfmt`, `clippy`, MSRV, `fuzz` workspace type-checking, the full `cargo test --locked` suite (using `tests/common/h3client.rs` and in-memory `rcgen` certificates), `tests/systemd-check.sh` on both `ubuntu-latest` and `ubuntu-24.04` (systemd 255), and the external `interop` suite.
- **`bauta.yml` (macOS, `paths`-filtered)** and **`bauta-release.yml` (`bauta-v*` tags)**: lint macOS-only `cfg(target_os = "macos")` code and `nwflow/` (`cargo test --manifest-path nwflow/Cargo.toml`), run every client-driving test target (enforced by `it_release_assets`), and build/verify universal `aarch64` + `x86_64` binaries (`MACOSX_DEPLOYMENT_TARGET=11.0`, `lipo`, `codesign --verify --strict`) via `.github/actions/bauta-universal` without ever marking a `bauta` release as GitHub `latest`.

Integration tests assert **on-wire protocol behavior** rather than private struct fields, anchored by two non-negotiable baselines plus the documentation and differential gates:

- **Quarter-Stream-ID cross-talk baseline**: 20 concurrent CONNECT-UDP sessions on one QUIC connection in `tests/it_udp.rs` (`concurrent_sessions_do_not_cross_talk`), mirrored in Go, `aioquic` and `sing-box`, each proving zero cross-session packet delivery.
- **QUIC connection migration (`tests/it_migration.rs`)**: rebinds the client UDP address mid-transfer and verifies open tunnels survive and new streams still open (relying on `quinn`'s 8-byte non-zero server Connection IDs per RFC 9308 §9), paired with `it_soak` / `it_stress` quota-leak checks.
- **Documentation and release gates (`it_docs`, `it_release_assets`, `it_scrub`, `it_log_lines`)**: verify TOML/doc key parity, crate constant quotes (`IDENT = value`), anchor resolution, `script/masque.service` command/directive parity, release workflow/manifest invariants, log ID/level accounting, and zero CJK or private literals.
- **External interop suite (`tests/interop/`)**: drives a real `volto` binary across four independent HTTP/3 and QUIC stacks (plus `bauta` against a `quic-go`/`masque-go` server in `tests/interop/bauta/`):
  - **Go `masque-go` (`quic-go`)**: CONNECT-UDP echo, 3-session cross-talk baseline, `Proxy-Status`, `407`, and `require_ech` acceptance/rejection.
  - **Python `aioquic`**: TCP `CONNECT` with RFC 9114 §4.4 half-close, silent drop of unknown Context IDs, early pre-request UDP datagrams, 3-session cross-talk baseline, `407` and `Proxy-Status`.
  - **`sing-box` (`http` v3 outbound)**: subprocess driven via SOCKS5 for TCP half-close, DNS host targets, 4 MiB bidirectional SHA-256 transfers, 8-session UDP cross-talk baseline, refusals, `407`, and ECH tunnels.
  - **`curl` (`ngtcp2` + `nghttp3`)**: built from pinned sources (`tests/interop/curl/build.sh`) testing 1 MiB HTTP/1.1 over TCP `CONNECT`, end-to-end HTTP/3-over-CONNECT-UDP, `407` and denied ports.
- **QPACK differential oracle (`tests/interop/difforacle/`, `tests/it_diff_oracle.rs`)**: pins every RFC 9204 Appendix A static-table entry and field-section verdict against `ls-qpack` (`pylsqpack`).
- **Coverage-guided fuzzing (`fuzz/`, `.github/workflows/fuzz.yml`) and property tests (`tests/it_props.rs`, `tests/it_fuzz/`)**: 17 `libFuzzer` targets (6 pre-authentication targets with failing inputs withheld from public CI logs by `fuzz/withhold-input.awk`: `fec`, `gate`, `hold`, `obfuscation`, `tls`, `tls_client`; 10 additional CI targets: `auth`, `authority`, `capsule`, `control`, `controller`, `datagram`, `frame`, `huffman`, `qpack`, `request`; and local `socks5`), smoke-tested on PRs and run daily on nightly alongside stable-Rust property suites on every push.
- **Two-tier formal verification (`src/formal/`, `src/congestion/probes/tests.rs`, `src/fec/rule/tests.rs`, `src/h3/client/tests.rs`, `src/h3/connection/tests.rs`, `src/h3/control/tests.rs`, `src/h3/control/qpack.rs`, `src/h3/frame/budget.rs`, `src/h3/frame/recv.rs`, `src/h3/frame/tests.rs`, `src/h3/handle.rs`, `src/h3/router/tests.rs`, `src/h3/settings/tests.rs`, `src/h3/stream/writer/tests.rs`, `src/quic/fec/control/tests.rs`, `src/quic/fec/message/tests.rs`, `src/quic/fec/sender/tests.rs`, `src/quic/nw/socket/tests.rs`, `src/quic/obfuscation/first.rs`, `src/tls/awslc/session/tests.rs`, `src/tunnel/tcp/relay/tests.rs`, `src/tunnel/udp/block/tests.rs`, `src/tunnel/udp/session/tests.rs`, `src/tunnel/walk.rs`, `src/kani/`, `src/client/link/state.rs`, `src/client/udp/flow.rs`, `src/congestion/base_loss.rs`, `src/congestion/probes.rs`, `src/jitter.rs`, `src/percent.rs`, `src/h3/answers.rs`, `src/h3/client.rs`, `src/h3/connection.rs`, `src/h3/error.rs`, `src/h3/frame/placement.rs`, `src/h3/huffman.rs`, `src/h3/message.rs`, `src/h3/qpack.rs`, `src/h3/router/window.rs`, `src/h3/stream/writer.rs`, `src/tls/awslc/client.rs`, `src/tunnel/quota.rs`, `src/tunnel/udp/session/state.rs`, `.github/workflows/kani.yml`)**: 74 exhaustive breadth-first reachable-state model checkers run in `cargo test` covering `AuthGate`/`UnauthenticatedTotal` byte conservation, `Authenticator` dual-header precedence and inline `Denials` charge conservation, `Roster` living/closing slot eviction and `SIGHUP` cap lowering, `conn::request::session_branch` pre-authentication isolation, `quic::flights::Plan` handshake flight bounds, `tunnel::context::AuthFailures` per-user bucket isolation and sticky cap, `Quota` GOAWAY drain and wakeup invariants, `tunnel::tcp::relay` two-pump RFC 9114 §4.4 half-close and teardown transitions, `tunnel::udp::block::PacketBlock` lifecycle, replenishment, and overflow spill conservation, `tunnel::udp::session` dual-session shared `Unanswered` amplification and `burst_continues` invariants, `config::filter` longest-prefix specificity and own-target silencing rules, `subscriber::third_party::ThirdPartyLines` D97 doubling sampler persistence across `SIGHUP` reloads, `CapsuleDecoder` chunk-split state and skipped-payload O(1) memory invariants, `h3::frame::placement`, `FrameDecoder` chunk-split/budget transitions, `h3::frame::recv::Woken` zero-lost-wakeup and task-migration transitions, `h3::connection::RequestAdmission` GOAWAY out-of-order stream admission and monotonicity, `h3::client` `DatagramSender` PMTU ceiling and non-blocking `send_keep_alive` partial-write framing, `h3::ControlRules`, `h3::settings` inline-to-overflow duplicate/parse rules, `h3::answers` monotonic cursor and drain bounds, `h3::stream::writer` byte-budgeted first-`DATA` `ANSWER_ROOM` admission and window conservation, and `QpackProgress` RFC 9114/9204 placement/monotonicity/continuation rules, `gate::hold::alike::Numbers` packet-number deduplication parity, multi-word `gate::initial::Stream` CRYPTO reassembly permutations, `gate::hold::Hold` byte conservation and single-packet eviction resistance, `gate::replay::Replay` two-generation rotation and anti-replay invariants, `gate::policy::Expected` reload and drain-latching invariants, `tls::awslc::session::OuterCapture` ClientHello reassembly and cap bounds, URI template `percent` ASCII/hex-escape domains, FEC `Flows` atomic counter conservation, FEC `Queue` FIFO backfill and spare-pool conservation, FEC `Fates` conservation, `repairs` ladder, and `MAX_AGE` expiry, FEC `Message` multi-capsule stream and chunk-split parity, FEC over-ceiling `unprotected_epoch` handoff deferral, FEC `ceiling::Bucket` half-depth hysteresis, FEC `LoopState` dormancy, epoch, and `PolicerGuard` self-congestion transitions, FEC `Encoder` burst/window/quiet-repair invariants, FEC `Sender` burst/quiet/wraparound lifecycle invariants, FEC `Decoder` ring wraparound and reduced row-echelon pivot invariants, `Silence`/`Watch` ticket conservation, BBR `Startup` exit and restart liveness, BBR `Gain` bounds/backoff/hold/guard/floor-ratchet transitions, BBR `BaseLoss` ring/carry/clearing lifecycles, BBR `DeliveryRate` filter-expiry and app-limited guard transitions, BBR `LowSamples`/`Arrivals` 3-timestamp confirmation and EWMA silence thresholds, BBR `recovery` floor/growth/exit lifecycles, BBR `ProbeSchedule` confirmation, D150 handoff, and `InflationProbe` early-probe latch transitions, BBR `Record` interval and mean accounting, `congestion::guard` failure monotonicity and closing override precedence, composed `Bbr`/`Guarded`/`Watch` end-to-end window-floor and path-migration `clone_box` conservation, UDP `Unanswered`, `DatagramRoom`, and `Permits` budget conservation, pre-authentication log `Budget` conservation, `SlowAddresses` eviction order, `AddressProber` socket-slot reuse and error classification, `Refusals` interval delta conservation, `bauta` `StallRule::Inner` active-probe and stall transitions, `bauta` `Link` state/retry/outage transitions, `bauta` TCP `Replay` single-retry byte fidelity, `bauta` `udp::Table` flow-generation and cache-timer invariants, `bauta` `nw::decide::Decide` flow-supervisor candidate/rebind/fallback invariants, `bauta` `NwSocket::SendState` queue/drain/failure-streak/wakeup conservation, `quic::received::Stamps` and `client::sleep::{Heard, closing_points}` two-clock post-wake silence and gap transitions, `quic::unbatch::Held` GRO refill and partial `hand_up` FIFO conservation, `BufferBudget` charge conservation and atomicity, `h3::router` claimed-window `BTreeSet` parity, datagram conservation, and early-hold FIFO release/expiry bounds, dormant FEC framing protocol transitions, and `obfuscation::first::Tails` anti-replay window invariants; complemented in CI by 94 bit-precise symbolic bounded model-checking proofs (`#[cfg(kani)]`, CBMC + Kissat) across `src/kani/` (69 proofs covering QUIC varint codecs and `peek_two`/`varint_len_of_first` framing, `TypeLength` chunk-split invariance, HTTP/3 `DATA_HEADER_ROOM` stack frame sealing and `names::{root_relative, host_name}` DNS/trailing-dot normalization, SOCKS5 wire framing, borrowed `request_ref`/`udp_header_ref`, and stack `reply_buf`/`udp_associate_request_buf` round-trip bounds, TLS ClientHello/ECH `hello` parser totality and range bounds, `capsule` DATAGRAM header/decoder bounds, `base64` round-trip and strict framing, `auth::basic_token` case-insensitive prefix parsing and `h3::settings::Seen` inline duplicate detection, RFC 3986 `parse_port`, `parse_host`, and `split_authority` canonical bounds, connection-specific header precedence, `ProxyError` D89 next-hop non-disclosure, RFC 9000 packet-number expansion, Initial header/fragment/bitmap/zero-padding/`Numbers` deduplication bounds, `obfuscation::mask` header/split/IV bounds, `unbatch::Held::hand_up` GRO slice/order bounds, `keep_alive_valid`, `fd_budget`, `is_crypto_error`, `DropCounts::total`, `datagram::Count` saturation, `Roster` packed `(living, closing)` counts, `WithheldLines` saturating summation, `client_limits` initial-MTU clamping, `socket_buffer_was_capped_with`, `logfmt::Sampler`, `systemd::heartbeat`, `clocks::{passed_between, slept_between}`/`sleep::closing`, and DNS `blocking_pool_size`/`received::forms` overflow-free exactness, `Received::count` and `budget_trip` monotonicity/floor immunity, HTTP Datagram `MAX_QUARTER_STREAM_ID` bounds, destination `Policy` `is_private`/`routed_form`/never-allowed/default-deny private transition/blackhole/CIDR mask/`own_address_probes_array` and `conn::request::session_branch` bounds, 25-bit FEC modular sequence-ring laws, `GF(2^8)` field axioms and slice ops, `TinyMt32` seeding/tempering and `Encoder::close_counts` bounds, FEC `Decoder` ring-slot bijection, FEC `Fates` bitmask/batch invariants, FEC `trailer::Fields` bijection, FEC `Message` stack capsule codec round-trip and totality, FEC `rule::need`, `code::key`, `bounded_age`, and `segments_fit` bounds, FEC `control::settling` rate, `PolicerGuard` bounds/regimes, and pause-drain bounds, dormant FEC path-loss wakeup thresholds, `bauta` `StallRule::Inner`, SOCKS5 proxy MTU overhead, `TransportLimits::derive` MTU monotonicity, TCP `Replay` cap/single-retry, UDP `Unanswered`/`DatagramRoom` budgets, and `Link` retry-ladder/jitter bounds, and BBR `cap_for`/`DeliveryRate`/`Gain`/`LowSamples`/`Arrivals`/`Silence` window-fullness/`guarded_window`/`Startup`/`Recovery` bounds), `src/client/link/state.rs` (`retry_holds_points` `u64` path-event wraparound and `MEASURABLE_SLEEP` threshold), `src/client/udp/flow.rs` (`port_digits` decimal thresholds and `encoded_template_host_len` ASCII bounds), `src/congestion/base_loss.rs` (4-slot `BaseLoss` ring, `OUTAGE_PPM` rejection, `BOUND_PPM` clamping, and D150 reset bounds), `src/congestion/probes.rs` (`ProbeSchedule` D117 early-repeat, confirming countdown, D150 handoff, and `InflationProbe` / `rtt_inflated` bounds), `src/jitter.rs` (`sample_u64` Lemire scaling bounds), `src/percent.rs` (RFC 3986 `write_template_host` stack-sink escaping and round-trip bounds), `src/h3/answers.rs` (`ANSWER_ROOM` send-window transition and conservation bounds), `src/h3/client.rs` (`write_keep_alive_step` partial-write framing and `check_datagram_limit` lazy PMTUD refresh), `src/h3/stream/writer.rs` (byte-budgeted `take_first_data_room` and synchronous `ANSWER_ROOM` window conservation), `src/h3/connection.rs` (`GOAWAY` `next_request_id` and stack frame encoding bounds), `src/h3/error.rs` (`Violation` scope and fatal critical-stream escalation bounds), `src/h3/frame/budget.rs` (`BufferBudget::try_charge` cap and rollback bounds), `src/h3/frame/placement.rs` (RFC 9114 stream-kind frame placement and HTTP/2 reserved-type bounds), `src/h3/handle.rs` (`encode_control_preface_inline` stack-inline SETTINGS framing and 61-byte capacity boundary), `src/h3/huffman.rs` (RFC 7541 Appendix B canonical Huffman table bijectivity), `src/h3/message.rs` (HTTP/3 status, lowercase token, and field-value syntax bounds), `src/h3/qpack.rs` (QPACK prefixed-integer round-trip and totality), `src/h3/control/qpack.rs` (`QpackProgress` stream instruction and 62-bit continuation bounds), `src/h3/router/window.rs` (`ClaimedWindow` slot/record bounds), `src/tls/awslc/client.rs` (two-byte QUIC varint ClientHello padding bounds), `src/tunnel/quota.rs` (packed `(pending, live)` zero-bleed and exact `counts -> 0` drain-wake bounds), `src/tunnel/udp/session/state.rs` (`burst_continues` and `Amplification` bounds), `src/tunnel/walk.rs` (`WalkFlags` bitfield isolation and state transitions), and `src/quic/obfuscation/first.rs` (`ahead` modular window arithmetic).
