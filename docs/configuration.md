# Configuration

volto reads one TOML configuration file passed via `--config` (or `-c`):

```sh
volto --config /etc/volto/config.toml
volto -c /etc/volto/config.toml
```

Only `[server]` is required; every other table and key has a compiled default. Unknown keys are rejected at startup across every table (`deny_unknown_fields`), so typos fail loudly instead of falling back silently to defaults (which matters on rollbacks; see [Version compatibility](#version-compatibility)). A commented reference file ships at [`script/config.example.toml`](https://github.com/vcarus/volto/blob/main/script/config.example.toml).

Validate any file offline with `--check-config` ([Checking a file without starting the server](#checking-a-file-without-starting-the-server)). `SIGHUP` reloads the file atomically and keeps the live configuration running if validation fails ([Reloading](deployment.md#reloading)).

## A minimal file

`install-selfsigned.sh` derives `/etc/volto/config.toml` from `script/config.example.toml` ([Installing](deployment.md#installing)). Written by hand, a minimal configuration is:

```toml
[server]
listen = "0.0.0.0:443"
cert   = "/etc/volto/fullchain.pem"
key    = "/etc/volto/privkey.pem"

[auth]
users = [{ username = "user1", password = "…" }]
```

## `[server]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `listen` | string | required | UDP `"ip:port"` to bind (for example `"0.0.0.0:443"`). Startup-only; volto opens no TCP listener |
| `cert` | path | required | Primary PEM certificate chain, leaf first (classical key such as EC P-384). Reloadable |
| `key` | path | required | PEM private key for `cert` (PKCS#8, PKCS#1 or SEC1). Reloadable |
| `ml_dsa_cert` | path | none | Optional secondary PEM certificate chain with an ML-DSA leaf, served only to clients offering ML-DSA signature schemes exclusively; requires `ml_dsa_key`. Reloadable ([A second chain for ML-DSA](deployment.md#a-second-chain-for-ml-dsa)) |
| `ml_dsa_key` | path | none | PEM private key for `ml_dsa_cert`; requires `ml_dsa_cert`. Reloadable |
| `alpn` | array of strings | `["h3"]` | Advertised ALPN tokens (`1..=255` bytes each, non-empty); change only for interop debugging. Reloadable |
| `shutdown_grace` | seconds | `5` | Drain window (`0..3600`) after `SIGTERM` for open tunnels to finish (`0` closes immediately); keep systemd `TimeoutStopSec` above `shutdown_grace + 2` ([Graceful shutdown](deployment.md#graceful-shutdown)) |
| `ech_key` | path | none | ECH key file created by `volto ech-keygen`. Enables Encrypted Client Hello and silently drops handshakes whose ECH extension no configured key opens. Reloadable ([Encrypted Client Hello](#encrypted-client-hello)) |
| `ech_previous_key` | path | none | Previous ECH key file accepted during key rotation; requires `ech_key` with a different `config_id`. Reloadable ([Rotating the key](#rotating-the-key)) |
| `obfuscation_key` | string | none | Shared 32-byte base64 key masking all datagrams between `bauta` and this server while serving plain QUIC clients normally on the same port. Startup-only; requires host clocks within two minutes ([Obfuscation](#obfuscation)) |
| `fec` | bool | `false` | Enables negotiated forward error correction for authenticated `bauta` connections (reducing `bauta` packet sizes by 14 bytes to fit the trailer). Requires `obfuscation_key`; startup-only ([Forward error correction](#forward-error-correction)) |
| `session_auth` | bool | `false` | Allows `bauta` connections that negotiate the setting to authenticate once per QUIC connection and receive RFC 9114 §4.4 post-connect HTTP error statuses (`502`/`503`/`504`/`500` with `Proxy-Status`) instead of early `200` resets. Reloadable for new connections |

### Encrypted Client Hello

With `ech_key` configured, clients holding the server's private ECHConfigList encrypt their inner ClientHello so only the key's `public_name` appears in cleartext on the wire. Clients without the list still connect as plain TLS 1.3 unless [`[security].require_ech`](#security) is `true`. Because volto never publishes its ECHConfigList or sends RFC 9849 `retry_configs`, the ECH key acts as a pre-handshake credential verified by the socket gate before QUIC or TLS responds ([Encrypted Client Hello and the SNI gate](architecture.md#encrypted-client-hello-and-the-sni-gate)).

Generate an ECH key file with `volto ech-keygen --public-name <name> --out <file>` (see [Encrypted Client Hello](deployment.md#encrypted-client-hello) for installation steps and permissions, and `volto ech-config <file>` to reprint the base64 ECHConfigList, or `--details` to also print the decoded `config_id`, `kem`, `public_name`, and `max_name_length` to stderr). Optional flags `--config-id`, `--max-name-length` (default `0`), and `--replaces <old-file>` control the stored `ECHCONFIG` parameters. Each key file stores two matched PEM blocks (`PRIVATE KEY` X25519 PKCS#8 and `ECHCONFIG`), validated at startup, in `--check-config`, and on `SIGHUP` (including RFC 9849 §6.1.7 DNS host-name rules on `public_name`).

| ClientHello arriving with `ech_key` set | `require_ech = false` | `require_ech = true` |
|---|---|---|
| No ECH extension | Judged against `expected_sni` as usual | Silently dropped |
| Valid ECH opened by `ech_key` or `ech_previous_key` | Admitted (outer `public_name` ignored; inner SNI checked against `expected_sni` in TLS) | Admitted |
| Unopenable ECH (retired key, GREASE ECH, or corrupted payload) | Silently dropped (no `retry_configs` sent) | Silently dropped |
| Admitted ECH replayed from a different source address | Silently dropped (same-address client retransmissions pass) | Silently dropped |

Keep the outer `public_name` **out** of `[security].expected_sni`: listing `public_name` there would let probes copy the visible outer name, whereas TLS always checks `expected_sni` against the decrypted inner SNI.

#### Rotating the key

`ech_previous_key` keeps the outgoing ECH key active for decryption alongside `ech_key` while clients migrate to the new ECHConfigList. Both keys must have distinct `config_id` values (`volto ech-keygen --replaces` guarantees this automatically); follow the 4-step procedure in [Rotating the ECH key](deployment.md#rotating-the-ech-key).

### Obfuscation

Setting `obfuscation_key` (generated via `openssl rand -base64 32`) masks QUIC headers on every UDP datagram exchanged with `bauta` without adding wire overhead or affecting standard QUIC clients on the same port. Masked `bauta` connections also negotiate `MASKED_STREAM_RECEIVE_WINDOW` = 8 MiB per stream (versus `STREAM_RECEIVE_WINDOW` = 2 MiB for unmasked peers) so uploads sustain throughput under packet loss while keeping pre-authentication memory capped at `INITIAL_CONNECTION_RECEIVE_WINDOW` = 1 MiB and `UNAUTHENTICATED_RECEIVE_BUDGET` = 9 MiB. Obfuscation defeats stateless QUIC wire pattern matching; TLS 1.3 and QUIC still provide confidentiality and integrity, while packet lengths and inter-arrival timings remain observable.

Give every server its own unique `obfuscation_key` and restart `volto` after changing it (`obfuscation=true` appears on the startup log line). Because `bauta` authenticates its first Initial packet with a wall-clock Unix timestamp and an HMAC tag ([Obfuscation](architecture.md#obfuscation)), the client and server clocks must agree within **two minutes**. When clock skew exceeds two minutes or a packet is replayed, the server ignores the masked Initial and logs `refusing a masked first Initial` at `debug` with `reason="time"` (plus `server_ahead_seconds=`) or `reason="replay"`.

### Forward error correction

With `fec = true` (and `obfuscation_key` set), authenticated `bauta` clients with `server.fec = true` negotiate bidirectional sliding-window packet repair ([Forward error correction](architecture.md#forward-error-correction)). Both peers append a 14-byte trailer to protected datagrams, shrink their QUIC MTU by 14 bytes (`max_udp_payload_size = 1422` by default) so wire datagrams stay within `mtu_upper_bound` (1436 bytes), and adapt repair rates between 0 and 32 repairs per 32-datagram burst from live loss measurements. Clean paths send zero repairs and automatically pause the 14-byte trailer in dormant unframed mode.

Upload and memory are bounded per connection. Each repair packet matches the length of the longest covered source datagram, with isolated small bursts receiving up to 4 repairs for a single datagram and idle tails up to 2 extra repairs. The server sends repairs only for the bursts that open within its ceiling: a bucket per connection, no deeper than 16 MB and refilled at no more than 4 MB/s, that every datagram of the protected flow drains, and that a burst's repairs drain by the bytes they take beyond the burst's own datagrams. Each active FEC flow uses at most ~800 KiB of buffer memory (capped at 2048 concurrent flows process-wide and one flow per connection).

Clients that do not negotiate the private FEC setting see no behavioral change (`501` if unnegotiated, `409` on a duplicate flow stream, `503` at the 2048-flow cap). When a protected connection closes, its `connection closed` log line appends per-flow counters:

| Close-line field | Meaning |
|---|---|
| `fec_sent=`, `fec_protected=`, `fec_over=` | Outbound flow datagrams sent in total, admitted into protected bursts, and sent unprotected over the token-bucket ceiling |
| `fec_bursts=`, `fec_covered=` | Closed outbound bursts and cumulative source datagrams covered across all sent repairs |
| `fec_repairs_sent=`, `fec_repairs_extra=`, `fec_repairs_refused=` | Outbound repair packets accepted by the socket, extra small-burst/quiet-tail repairs beyond `ceil(R * k / 32)`, and repairs refused by the socket |
| `fec_arrived=`, `fec_lost=`, `fec_recovered=`, `fec_repairs_received=` | Inbound client source datagrams received, lost, reconstructed by FEC, and inbound repair packets received |
| `fec_asked=`, `fec_asked_most=` | Final and peak repair count per 32-datagram burst requested from the client |
| `fec_peer_lost=`, `fec_peer_recovered=` | Cumulative outbound source datagrams the client reported as lost and reconstructed by FEC in its control reports |

## `[auth]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `users` | array of tables | `[]` | Accepted `{ username, password }` entries. **An empty list disables authentication and creates an open proxy** (logged as a startup warning) |

Usernames and passwords must be non-empty, usernames must be unique, at most 32 bytes, and contain no `:` (RFC 7617). volto accepts HTTP Basic credentials in either `Proxy-Authorization` or `Authorization`, compares them in constant time, and answers failures with `407` and `Proxy-Authenticate: Basic`.

## `[limits]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `udp_session_timeout` | seconds | `180` | Idle timeout (`1..3600`; RFC 9298 §3.1 recommends `>= 120`) for UDP sessions when no packet crosses either way; also bounds stalled writes on half-closed TCP tunnels and final stream-FIN acknowledgement waits |
| `max_targets_per_conn` | integer | `256` | Concurrent TCP and UDP tunnels per QUIC connection (`1..65536`; excess requests return `503` with `error=connection_limit_reached`). Concurrent Happy Eyeballs dial attempts beyond the first also draw from this quota |
| `max_connections` | integer | `256` | Concurrent QUIC connections (`0` disables the cap and eviction), including unauthenticated connections in their 3 s closing drain. At the cap, validated newcomers reclaim closing slots and evict the oldest unauthenticated connection |
| `connect_timeout` | seconds | `5` | Per-request timeout (`0..3600`, `0` disables; `10` up to v2.1.0), applied once to DNS resolution and once across the whole Happy Eyeballs dial walk |
| `ip_family_preference` | string | `"ipv4"` | Address family tried first for resolved host names: `"ipv4"`, `"ipv6"` or `"system"` (RFC 6724 resolver order) |
| `answer_before_connect` | bool | `true` | Send TCP CONNECT `200` right after DNS and policy admission before the target TCP handshake completes (failed connects then reset the stream with `H3_CONNECT_ERROR` or `H3_INTERNAL_ERROR`); `false` uses RFC 9114 §4.4 post-connect responses |
| `max_streams_bidi` | integer | `1024` | Concurrent bidirectional streams (`1..65536`) granted **after** one request on the connection authenticates (connections start at a fixed `16` before authentication) |
| `max_idle_timeout` | seconds | `60` | QUIC connection idle timeout (`1..3600`); also bounds pre-tunnel handshakes, HEADERS reads and early responses, while unauthenticated connections must authenticate within `2 * max_idle_timeout` |
| `keep_alive_interval` | seconds | `20` | QUIC keep-alive period (`0` disables); **must be strictly less than `max_idle_timeout / 2`**. Values of `30` or higher emit a preflight warning because idle UDP conntrack entries on NATs and L4 UDP DNAT relays typically expire at 30 s even when `max_idle_timeout` is higher |
| `initial_mtu` | bytes | `1200` | Initial QUIC UDP payload size (`1200..1452`, `1242` in `script/config.example.toml`) sent before path feedback exists |
| `mtu_discovery` | bool | `true` | Enable upward DPLPMTUD probing (RFC 8899); `false` stops upward probes while keeping black-hole fallback to 1200 bytes |
| `mtu_upper_bound` | bytes | `1436` | Upper UDP payload ceiling (`initial_mtu..1472`) for DPLPMTUD; ignored when `mtu_discovery = false` |
| `congestion_control` | string | `"bbr"` | QUIC congestion controller: `"bbr"` (volto's BBR implementation), `"cubic"` or `"newreno"` |
| `silence_sends` | bool | `true` | Under `"bbr"`, send one queued data packet every `1.0..1.5` s (up to 20) after 1 s of full-window ACK silence for fast post-outage recovery; `false` keeps strict RFC 9002 PTO backoff |
| `initial_rtt_ms` | milliseconds | `333` | Assumed RTT before the first ACK (`10..10000`, `150` in `script/config.example.toml`), seeding `3 * initial_rtt_ms` handshake retransmission timers |
| `socket_recv_buffer` | bytes | `2097152` | Requested UDP `SO_RCVBUF` (`0..2147483647`, `0` keeps OS default; clamped by `net.core.rmem_max`). Startup-only |
| `socket_send_buffer` | bytes | `2097152` | Requested UDP `SO_SNDBUF` (`0..2147483647`, `0` keeps OS default; clamped by `net.core.wmem_max`). Startup-only |

### Notes that matter in practice

#### Reloadability and startup-only settings

All QUIC transport settings (`max_streams_bidi`, `max_idle_timeout`, `keep_alive_interval`, `initial_mtu`, `mtu_discovery`, `mtu_upper_bound`, `congestion_control`, `silence_sends`, `initial_rtt_ms`) plus per-connection policy (`connect_timeout`, `ip_family_preference`, `answer_before_connect`, `[security]`) are snapshotted when a connection is accepted. `SIGHUP` applies changes to connections accepted afterward while leaving existing connections untouched.

Five settings are bound at process startup and log a restart warning if changed on `SIGHUP`: `server.listen`, `server.obfuscation_key`, `server.fec`, `limits.socket_recv_buffer` and `limits.socket_send_buffer` ([UDP socket buffers](deployment.md#udp-socket-buffers)). `limits.max_connections` updates the live connection cap on reload, whereas the DNS blocking-thread pool size derived from `max_connections` (up to 1024 reserved threads) is fixed at startup.

#### Descriptors, connections, and memory sizing

- **File descriptors**: `max_connections * max_targets_per_conn + 64` must fit inside systemd's `LimitNOFILE` (`65600` vs `131072` at the defaults; see [File-descriptor budget](deployment.md#file-descriptor-budget)).
- **Connection cap, Retry, and eviction**: at `max_connections`, unvalidated newcomers receive a stateless QUIC `Retry` (RFC 9000 §8.1; authenticated repeat clients carrying `NEW_TOKEN` and HMAC-verified masked `bauta` Initials count as validated). Validated newcomers first reclaim unauthenticated closing slots (`UNAUTHENTICATED_CLOSING_PERIOD` = 3 s) and then evict the oldest connection that has never authenticated (`reason=evicted`), refusing handshakes only when every live slot holds an authenticated client.
- **Stream credit ramp**: new connections advertise `INITIAL_BIDI_STREAMS` = 16 concurrent bidirectional streams (and `MAX_PEER_UNI_STREAMS` = 16 concurrent unidirectional streams) until their first request authenticates, then raise credit to `max_streams_bidi` in one `MAX_STREAMS` frame (pre-allocating per-stream slots up to `max_streams_bidi`).
- **Memory footprint**: before authentication, each connection is capped at `UNAUTHENTICATED_RECEIVE_BUDGET` = 9 MiB and all unauthenticated connections share `UNAUTHENTICATED_RECEIVE_TOTAL` = 16 MiB (closing connections above `UNAUTHENTICATED_RECEIVE_FLOOR` = 128 KiB when the sum exceeds 16 MiB, charging raw bytes plus `UNAUTHENTICATED_DATAGRAM_CHARGE` = 1024 B per datagram and `UNAUTHENTICATED_FRAME_CHARGE` = 256 B per STREAM/CRYPTO/DATAGRAM frame; with `max_connections > 128`, 129 floor connections can hold the sum above 16 MiB). Authenticated tunnels scale with `max_connections * max_targets_per_conn` (up to ~64 KiB relay block per active TCP tunnel and ~173 KiB ceiling per saturated CONNECT-UDP session); see [Pre-authentication and memory bounds](architecture.md#pre-authentication-and-memory-bounds) for the full allocator and buffer breakdown.

#### Target dialing, IP family, and `answer_before_connect`

- **`connect_timeout` and DNS threads**: keep `connect_timeout` non-zero (default `5` s) so black-holed TCP SYNs cannot tie up a connection's `max_targets_per_conn` slots for two minutes. DNS timeouts return `504` (`error=dns_timeout`) immediately while two-tier lookup permits prevent lingering `getaddrinfo` calls from starving other clients ([The name lookup budget](architecture.md#the-name-lookup-budget)).
- **Happy Eyeballs dialing**: addresses are dialled with `CONNECT_ATTEMPT_DELAY` = 250 ms staggering (RFC 8305 §5) and at most `MAX_ATTEMPTS_IN_FLIGHT` = 4 in flight per request. TCP addresses that failed to answer within 250 ms are remembered for `SLOW_ADDRESS_LIFETIME` = 900 s (up to `SLOW_ADDRESS_CAPACITY` = 256 entries process-wide) and tried after other addresses with a shorter `REMEMBERED_ATTEMPT_DELAY` = 100 ms stagger.
- **`ip_family_preference`**: defaults to `"ipv4"` because RFC 6724 prefers IPv6 whenever any IPv6 route exists, which hurts dual-stack VPS hosts whose IPv6 egress is tunnelled or poorly peered (especially for CONNECT-UDP, which binds the first routable address without fallback). Set `"ipv6"` when native IPv6 is superior, or `"system"` to follow `/etc/gai.conf`.
- **`answer_before_connect`**: defaults to `true` so clients like Surge that wait for `200` before sending payload save up to one round trip per TCP tunnel. Set `false` (or use `server.session_auth = true` with `bauta`) when clients or diagnostics need explicit `502`/`503`/`504`/`500` `Proxy-Status` responses instead of post-`200` `H3_CONNECT_ERROR` / `H3_INTERNAL_ERROR` stream resets.

#### Congestion control, RTT, and path MTU

- **Keep `congestion_control = "bbr"` on long or lossy paths.** Loss-based controllers (`cubic`, `newreno`) treat random packet loss as congestion and collapse download throughput, whereas volto's BBR models delivery rate, minimum RTT and base path loss; keep `silence_sends = true` (`false` restores strict RFC 9002 PTO backoff) so downloads stalled by a brief outage resume within ~1.5 s instead of waiting for exponential PTO doubling. See [Congestion control and loss recovery](architecture.md#congestion-control-and-loss-recovery) for the BBR gain, base-loss and RACK-style time-loss equations.
- **`initial_rtt_ms`**: set to `1.5` to `2` times observed `rtt_ms` (`script/config.example.toml` ships `150` ms vs the `333` ms RFC 9002 fallback) so lost handshake packets retransmit faster without spurious retries.
- **`initial_mtu` and `mtu_upper_bound`**: `initial_mtu` is sent blind before feedback exists; `script/config.example.toml` ships `1242` (a 1270-byte IPv4 packet, under 1280 bytes), so lower `initial_mtu` to `1200` if clients reach the server over IPv6 (where `1242` becomes 1290 bytes). `mtu_upper_bound` defaults to `1436` (1464-byte IPv4 packet, proven clean with DF across relay paths); after a loss-burst black-hole trigger, volto falls back to 1200 bytes for `BLACK_HOLE_COOLDOWN` = 10 s before re-probing, and you should raise `mtu_upper_bound` toward `1472` only after bulk transfers confirm `mtu_black_holes=0`.

#### Fields on connection close lines

Every `INFO ... connection closed` and `WARN ... connection closed with error` line summarizes the connection's lifetime:

| Field group | Fields and meaning |
|---|---|
| Outcome & path | `reason=` (`evicted`, `drained`, `idle`, `receive_budget`, `peer_close`, `grace_expired` on `INFO`), `rtt_ms=`, `remote_now=`, settled `mtu=`, and `mtu_black_holes=` (DPLPMTUD fallbacks to 1200 bytes) |
| Tunnel activity | `tunnels=` (requests granted a tunnel slot), `failed_resolves=`, `failed_connects=`, and cumulative `failed_setup_ms=` spent waiting on failed DNS or target connects |
| Wire counters | `tx_bytes=`, `rx_bytes=` (total UDP wire bytes including framing, ACKs, padding and retransmissions), `sent_packets=`, and `lost_packets=` |
| Dropped inbound H3 datagrams | `dropped_datagrams=` total, split across `dropped_early=` (unclaimed > highest stream ID after `EARLY_DATAGRAM_HOLD` = 333 ms or full `EARLY_DATAGRAMS` = 8 entries), `dropped_unclaimed=` (unclaimed <= highest stream ID), `dropped_ended=` (closed session or > 4096 below highest claimed stream), `dropped_queue_full=` (session queue full), and `dropped_other=` (unknown or truncated Context ID) |
| First-auth receive charge | `auth_count=` (total pre-auth receive charge when the first request authenticated, absent if never authenticated), broken down into `auth_rx_bytes=`, `auth_rx_datagrams=` and `auth_rx_frames=` |

## `[security]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `allow_private_networks` | bool | `false` | Permit tunnels to loopback, RFC 1918, ULA, link-local, CGNAT and special-purpose ranges listed below. Keep `false` on public deployments |
| `denied_ports` | array of integers | `[25]` | Target ports (`1..=65535`) refused with `403` regardless of address. **Never add `53` or `123`** |
| `unanswered_packet_budget` | integer | `64` | Outbound UDP packets a session may send before receiving its first target reply (`0` disables; lifted for the session once one reply arrives) |
| `max_auth_failures` | integer | `5` | Failed credential guesses tolerated on one QUIC connection before closing it (`0` disables) |
| `require_ech` | bool | `false` | Silently drop every handshake without a valid ECH extension; requires `[server].ech_key`. Reloadable ([Encrypted Client Hello](#encrypted-client-hello)) |
| `expected_sni` | array of strings | `[]` | Allowed TLS SNI host names (`[]` accepts any). Non-empty enables the socket SNI gate ([The SNI gate](#the-sni-gate)) |

- **Per-connection snapshot**: `[security]` is snapshotted at connection accept; use `systemctl restart volto` rather than `reload` to enforce tightened rules on existing connections immediately ([Reloading](deployment.md#reloading)).
- **Address normalization**: IPv4-mapped (`::ffff:a.b.c.d`), well-known NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`) and Teredo (`2001::/32`) addresses are unwrapped and judged by their embedded IPv4 address, while local-use NAT64 (`64:ff9b:1::/48`, RFC 8215 §5) is treated as private space as a whole.
- **Unconditionally refused addresses**: multicast, broadcast and unspecified (`0.0.0.0`, `::`) addresses are never dialled regardless of `allow_private_networks` (names resolving solely to `0.0.0.0`/`::` are answered quietly; see [`[log]`](#log)).
- **This host's own non-loopback addresses are always refused** (`403` `destination_ip_prohibited`, RFC 9298 §7) via a kernel bind probe (`IP_BIND_ADDRESS_NO_PORT` on Linux), regardless of `allow_private_networks` (do not enable `ip_nonlocal_bind`, which makes every IP appear local; loopback `127.0.0.1`/`::1` follows `allow_private_networks`, and an external L4 relay IP is invisible to local interfaces).
- **Keep UDP/53 and UDP/123 open**: blocking port `53` breaks in-tunnel DNS and Surge's UDP relay test, and blocking port `123` breaks client NTP clock sync (volto warns if either is listed).
- **Connection-wide unanswered UDP cap**: alongside per-session `unanswered_packet_budget`, each connection holds a shared pool of `CONNECTION_UNANSWERED_MULTIPLIER` = 8 times `unanswered_packet_budget` (`512` packets by default); answered sessions refund their spend, while sessions hitting an exhausted connection pool close immediately.
- **Bucketed `max_auth_failures`**: counts individual failed credential headers (requests with > 2 credential headers return `400` immediately) across per-user, unknown-user, and missing-credential buckets; a valid login clears only its own user bucket and the missing-credential bucket, preventing an attacker with one valid account from subsidizing guesses against another user. Pair with [fail2ban](deployment.md#fail2ban) when `remote=` reflects real client IPs.

### Ranges refused unless `allow_private_networks` is on

Each range is refused with `403` while `allow_private_networks = false`. IPv4-mapped, well-known NAT64 (`64:ff9b::/96`), 6to4 and Teredo addresses are unwrapped to their embedded IPv4 address before matching this table.

| Range | What it is | Source | Note |
|---|---|---|---|
| `0.0.0.0/8` | "This network" | RFC 791 |  |
| `127.0.0.0/8`, `::1` | Loopback | RFC 1122, RFC 4291 |  |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Private use | RFC 1918 |  |
| `fc00::/7` | Unique local (ULA) | RFC 4193 |  |
| `169.254.0.0/16`, `fe80::/10` | Link-local | RFC 3927, RFC 4291 | `169.254.169.254` is the cloud metadata address |
| `168.63.129.16` | Azure platform services | Microsoft Azure documentation | Virtual IP reachable only inside Azure VMs for DNS, DHCP, guest agent and health probes |
| `fec0::/10` | Site-local, deprecated | RFC 3879 |  |
| `100.64.0.0/10` | Shared address space | RFC 6598 | Carrier-grade NAT internal space |
| `192.0.0.0/24` | IETF protocol assignments | RFC 6890 | Includes PCP/TURN anycast `192.0.0.9` and `192.0.0.10` |
| `2001::/23` | IETF protocol assignments | RFC 2928 | Refused whole (`2001:1::1`..`2001:1::3`, `2001:2::/48`, `2001:3::/32`, `2001:4:112::/48`, `2001:10::/28`, `2001:20::/28`, `2001:30::/28`), except Teredo `2001::/32` which is judged by its embedded IPv4 address |
| `192.52.193.0/24` | AMT relay discovery | RFC 7450 |  |
| `192.31.196.0/24`, `192.175.48.0/24`, `2620:4f:8000::/48` | AS112 DNS anycast | RFC 7535, RFC 7534 |  |
| `198.18.0.0/15` | Benchmarking | RFC 2544 |  |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20` | Documentation | RFC 5737, RFC 3849, RFC 9637 |  |
| `192.88.99.0/24` | 6to4 relay anycast, deprecated | RFC 7526 |  |
| `240.0.0.0/4` | Reserved | RFC 1112 |  |
| `100::/64` | Discard-only | RFC 6666 |  |
| `100:0:0:1::/64` | Dummy IPv6 prefix | RFC 9780 |  |
| `5f00::/16` | SRv6 SIDs | RFC 9602 |  |
| `64:ff9b:1::/48` | Local-use NAT64 | RFC 8215 | Refused whole because embedded IPv4 bit placement is operator-defined |
| `::/96` | IPv4-compatible, deprecated | RFC 4291 | Refused whole; never-allowed embedded addresses stay refused even when `allow_private_networks = true` |
| `::ffff:0:0:0/96` | IPv4-translated | RFC 2765 | `::ffff:0:a.b.c.d`; refused whole, with never-allowed embedded addresses always refused |
| `::/8` | Reserved by IETF | RFC 4291 | Remainder of `::/8` outside `::ffff:0:0/96` and `64:ff9b::/96` |
| `100::/8`, `200::/7`, `400::/6`, `800::/5`, `1000::/4`, `4000::/3`, `6000::/3`, `8000::/3`, `a000::/3`, `c000::/3`, `e000::/4`, `f000::/5`, `f800::/6`, `fe00::/9` | Reserved by IETF | RFC 4291, RFC 4048 | Refuses all non-global-unicast IPv6 outside `2000::/3` (except IPv4-mapped `::ffff:0:0/96` and well-known NAT64 `64:ff9b::/96`); multicast `ff00::/8` is always refused |

### The SNI gate

Setting non-empty `expected_sni` (`--sni-gate` on first install) activates a pre-QUIC socket filter that silently discards handshakes naming any unconfigured host, emitting no Version Negotiation, `CONNECTION_CLOSE` or TLS alert so port scans see a closed UDP port. Update every client's `sni=` in the same change window, because mismatched clients receive total silence.

- **Exact DNS matching**: ASCII case-insensitive with one optional trailing root dot, no wildcards and no IP literals (invalid DNS names, wildcards and IP literals are rejected at config load time; names uncovered by `server.cert` log a startup/reload warning).
- **Two-stage check without ECH**: stateless packet inspection drops wrong-SNI ClientHellos that fit in the first Initial packet; valid multi-packet post-quantum ClientHellos pass to TLS, where the ClientHello callback aborts wrong names with `unrecognized_name(112)` before sending a certificate (stateless mode can still ACK an Initial carrying no SNI yet).
- **Full-flight hold with `ech_key`**: the gate reassembles multi-packet Initial flights before QUIC sees them, bounded by `HOLD_LIFETIME` = 8 s, `HOLD_FLIGHTS` = 64 handshakes and `HOLD_TOTAL_BYTES` = 4 MiB ([Encrypted Client Hello](#encrypted-client-hello)).
- **No Stateless Reset and reloadable**: unknown short-header packets are always dropped silently without Stateless Resets (preserving NAT migration), Initials are dropped during shutdown drain, and `SIGHUP` updates `expected_sni` for new handshakes.

## `[log]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `level` | string | `"info"` | Tracing level (`trace`/`debug`/`info`/`warn`/`error`) or directive list (`"volto=debug,quinn=info"`). Filters disabling volto's own logs are rejected; filters hiding `WARN` mirror config warnings to stderr. Reloadable on `SIGHUP` unless `RUST_LOG` is set ([Logs](deployment.md#logs)) |
| `keylog` | bool | `false` | Write TLS traffic secrets to `$SSLKEYLOGFILE` for Wireshark packet decryption. **Debugging only; decrypts all sessions** |

- **Live reload and `debug` redaction**: `SIGHUP` updates `log.level` without dropping connections and logs `log.level changed, and the new filter is in force`. At `debug`, inbound request headers log header names while redacting credential values as `<scheme> <redacted N bytes>`.
- **`keylog` under systemd**: because `ProtectSystem=strict` makes the filesystem read-only, create `/var/lib/volto` (`0700 volto:volto`), add a drop-in with `Environment=SSLKEYLOGFILE=/var/lib/volto/keylog` and `ReadWritePaths=/var/lib/volto`, and delete both the drop-in and secret file immediately after debugging.
- **Stable `log_id` and syslog priorities**: when `$JOURNAL_STREAM` is set, volto prepends `<3>`..`<7>` syslog priorities, and every `info`+ line carries a permanent 8-character `log_id`.
- **Tunnel establishment and quiet blackholes**: `tcp tunnel established` logs `attempts` (Happy Eyeballs dials started) and `setup_ms` (time until both `200` and target TCP connect complete). Targets resolving exclusively to `0.0.0.0` or `::` (ad-blocker DNS blackholes) log at `INFO` and return `200` with immediate EOF rather than `403`, whereas private/loopback targets return `403` `destination_ip_prohibited`.
- **Log amplification bounds**: per-connection policy refusals, `max_targets_per_conn` warnings, local-address probe warnings, and 3rd-party crate warnings log on a power-of-two schedule (`1, 2, 4, 8, ...` with running totals), while unauthenticated connection lines share the process-wide 50 lines/s budget ([Logs](deployment.md#logs)).

### Lines for an investigation

Toggle narrow internal `debug` targets live via `SIGHUP` (when `RUST_LOG` is unset) without enabling noisy full-crate `debug` output, then revert and reload afterward:

```toml
[log]
level = "info,volto::congestion::record=debug"
```

Investigation targets expose internal telemetry whose fields may change across releases:

#### `volto::congestion::record`

Emits one `controller record at close` line per `bbr` connection right before `connection closed` on the server (and right before `the connection to the server ended` in `bauta`, joined by `remote=`):

- `window_limited_ms=`, `window_floor_ms=`, `window_floor_lossless_ms=`: post-startup milliseconds limited by BBR's cwnd, time spent at the 240 kB cwnd floor, and lossless floor time.
- `peak_bytes_per_sec=`: highest measured delivery rate while window-limited.
- `window_turnover_permille=`, `flight_over_min_rtt_permille=`: minimum-RTT multiples needed to deliver one cwnd (`1250` ideal at `1.25` gain) and in-flight ACK delay ratio (`-` if never window-limited).
- `base_loss_mean_ppm=`, `base_loss_peak_ppm=`, `gain_mean_permille=`: mean/peak base-loss compensation in ppm and mean steady pacing/cwnd gain (`1250` unless queue-loss reduction lowered it).
- `silence_samples=`: RTT samples excluded from min-RTT probing after ACK silences (expected on idle/interactive pauses as well as outages).
- `silence_sends=`: post-silence packets sent past a full cwnd every `1.0..1.5` s (up to 20 per stretch) under `[limits].silence_sends`.
- `gain_guard_firings=`: times a lowered steady gain reset to `1250` after delivery rate dropped below 75% of its peak.

#### `volto::tunnel`

Emits per-tunnel lifecycle and setup-failure diagnostics:

- `tcp tunnel closed`: `remote`, `stream_id`, `authority`, `to_target_bytes`, `to_client_bytes`, `life_ms`, and `ended` (`finished`, `client_abort`, `target_error`, `cut`).
- `udp session closed`: adds `quarter_stream_id`, `to_target_packets`, `to_client_packets`, and UDP-specific `ended` values (`idle_timeout`, `unanswered_budget`, `malformed`).
- Setup failures and slow-address reordering: `failed to resolve target`, `failed to connect to target`, `failed to open target UDP socket`, `... not established: the 200 was not sent`, and `target address that did not answer recently is tried after the others` (`address`, `ago_ms`).

## Checking a file without starting the server

```sh
volto --check-config --config /etc/volto/config.toml
```

Parses and validates the TOML schema, ranges, cross-field invariants (`keep_alive_interval < max_idle_timeout / 2`, `mtu_upper_bound >= initial_mtu`), file existence, PEM leaf certificates, ML-DSA key separation, ECH key pairs and `config_id` uniqueness, permission and configuration warnings (duplicate `expected_sni`/`alpn`/`denied_ports` entries, ECH `public_name` listed in `expected_sni`, unreachable `max_targets_per_conn > max_streams_bidi`), and `$RUST_LOG` validity without binding sockets. Exits `0` on valid files, `1` on config errors (matching startup's exact stderr diagnostic), and `2` on invalid CLI flags; [`script/deploy.sh`](deployment.md#before-the-swap) runs this check before every upgrade or rollback. It does not test port availability, private-key cryptographic pairing on non-PEM inputs, or the systemd unit's `RLIMIT_NOFILE`.

## Collecting a support bundle

```sh
volto --diagnostics --config /etc/volto/config.toml
```

Prints a single redacted report to stdout and exits `0` (cannot be combined with `--check-config`): binary version, effective parsed configuration tables with defaults applied (replacing every `[auth].users` password with `<redacted>` and `server.obfuscation_key` with `ObfuscationKey(<redacted>)`), `$RUST_LOG` status, static `[tls identity]` certificate and private-key preflight metadata (chain length, leaf SHA-256 fingerprint, algorithm, `not_before`/`not_after` timestamps, validity-window ordering, `expected_sni` coverage, and key-pair match checks for classical and ML-DSA pairs without reading the wall clock), decoded `[ech]` key summaries, `[derived budgets]` (file-descriptor budget against current soft `RLIMIT_NOFILE`, resolver blocking threads, unanswered UDP connection budget, pre-auth/authenticated stream and flow-control windows including both unmasked and masked per-stream receive windows, and pre-auth receive budgets), startup warnings (including duplicate `expected_sni`/`alpn`/`denied_ports`, ECH `public_name` listed in `expected_sni`, and unreachable `max_targets_per_conn > max_streams_bidi`), current shell `RLIMIT_NOFILE` plus live `volto` service `/proc/<pid>/limits` and `net.core.{r,w}mem_{default,max}` on Linux, and kernel `uname -srm`. Review host names and listen IPs before sharing publicly.

## Version compatibility

volto rejects unknown TOML keys by refusing the entire file (`deny_unknown_fields`), preventing a misspelled `[auth].users` key from silently reverting to `users = []` (an open proxy).

- **Upgrading is forward-compatible**: omitted new keys take their defaults, and installer/update scripts never rewrite `/etc/volto/config.toml` (only the legacy `congestion_control` values `"bbr-capped"` in v1.3.0 and `"bbr-uncapped"` in v1.8.0 were removed).
- **Rolling back requires commenting out newer keys**: an older binary fails at startup naming the exact line and column (with quoted field names redacted as `<redacted>` so passwords can never leak in parse errors). Run `/path/to/old/volto --check-config --config /etc/volto/config.toml` first or consult the table below:

| Key | Introduced in |
|---|---|
| `[limits].connect_timeout` | v0.2.6 |
| `[limits].socket_recv_buffer`, `[limits].socket_send_buffer` | v0.2.8 |
| `[limits].ip_family_preference` | v0.2.9 |
| `[limits].mtu_upper_bound` | v0.4.5 |
| `[security].expected_sni` | v0.9.0 |
| `[server].ech_key` | v1.6.0 |
| `[security].require_ech` | v1.6.0 |
| `[server].ech_previous_key` | v1.7.0 |
| `[limits].answer_before_connect` | v1.9.0 |
| `[server].obfuscation_key` | v2.1.0 |
| `[server].ml_dsa_cert`, `[server].ml_dsa_key` | v2.3.0 |
| `[server].fec` | v2.5.0 |
| `[limits].silence_sends` | v2.8.0 |
| `[server].session_auth` | v2.9.0 |

Everything else has been there since v0.1.0. Note that every install generated since v0.4.5 sets `mtu_upper_bound` live from `script/config.example.toml`.

### What is stable

Within a major version (from v1.0.0 onward), configuration keys and CLI flags follow four stability rules: keys keep their names and semantics, earlier same-major configs load cleanly, documented defaults may move in minor releases when noted (for example `mtu_upper_bound` `1452 -> 1436` in v1.2.0 and `connect_timeout` `10 -> 5` in v2.2.0, while old values remain settable; `"bbr-capped"` and `"bbr-uncapped"` were the sole exceptions), and keys are removed only after at least one minor release warns at startup.

v2.0.0 bumped the major version because TLS moved to post-quantum key exchange exclusively ([Clients](deployment.md#clients)); every v1.x configuration file loads on v2.x unchanged. Log message wording/fields (outside stable `log_id` tokens) and the internal `volto` Rust library API (exposed solely to share code with `bauta`, integration tests and `fuzz/`) are not public interfaces.
