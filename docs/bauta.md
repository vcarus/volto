# bauta

`bauta` is the companion client built from this repository for Surge on macOS. Surge starts `bauta` through an `external` policy and forwards traffic to its loopback SOCKS5 listener. `bauta` multiplexes SOCKS5 `CONNECT` streams as HTTP/3 CONNECT tunnels and SOCKS5 `UDP ASSOCIATE` flows as CONNECT-UDP sessions over a single QUIC connection to a `volto` server.

## What it changes

`bauta` answers a local SOCKS5 `CONNECT` immediately when a QUIC connection to the server is open, before the server replies to the HTTP/3 CONNECT request. The client's initial TCP payload travels right behind the CONNECT headers in the same flight, saving one server round trip on tunnel setup. When no QUIC connection is open yet, the SOCKS5 reply waits for the connection attempt so an unreachable server surfaces as a normal SOCKS5 failure, whereas a server-side HTTP refusal (such as 407 or 502) resets the already-answered local TCP socket.

UDP associations are answered immediately on loopback. Payloads sent before the server's CONNECT-UDP 200 response travel as DATAGRAM capsules on the request stream so none are dropped while the session opens; once the 200 arrives, payloads travel in QUIC DATAGRAM frames when they fit and as capsules otherwise.

## Getting it

### The release archive

`bauta` releases are published on the [releases page](https://github.com/vcarus/volto/releases) under `bauta-v<version>` tags as `bauta-<version>-universal-apple-darwin.tar.gz` (universal Apple silicon and Intel binaries for macOS 11 or newer). Note that GitHub's "latest" badge always points to a server `v<version>` release, so select the newest `bauta-v*` tag explicitly.

Each release includes `SHA256SUMS` and an `ssh-keygen` signature `SHA256SUMS.sig` signed under the `bauta-release` namespace by the `RELEASE_SIGNER` key in `script/deploy.sh` at that tag:

```sh
version=0.7.6                  # whatever the releases page shows
name="bauta-${version}-universal-apple-darwin"
base="https://github.com/vcarus/volto/releases/download/bauta-v${version}"

curl -fsSLO "$base/$name.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
curl -fsSLO "$base/SHA256SUMS.sig"
curl -fsSL "https://raw.githubusercontent.com/vcarus/volto/bauta-v${version}/script/deploy.sh" |
  sed -n "s/^RELEASE_SIGNER='\(.*\)'\$/release namespaces=\"bauta-release\" \1/p" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I release -n bauta-release -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c SHA256SUMS

tar xzf "$name.tar.gz"
```

The binary is ad-hoc signed and not notarized. If you downloaded the archive with a browser rather than `curl`, clear the quarantine attribute before Surge launches it:

```sh
xattr -d com.apple.quarantine bauta
```

### From source

With the build prerequisites under [Building](deployment.md#building), compile `bauta` for the current machine:

```sh
cargo build --release --locked --bin bauta   # target/release/bauta
```

Universal macOS release binaries compile both `aarch64-apple-darwin` and `x86_64-apple-darwin` with `MACOSX_DEPLOYMENT_TARGET=11.0` and join them via `lipo` (`.github/actions/bauta-universal/action.yml`).

## Setting it up

Create a TOML configuration file using the values printed by the server installer (see [Surge](deployment.md#surge)):

```toml
[server]
address = "203.0.113.10:443"
sni = "volto.internal"
certificate_sha256 = "AA:BB:…:FF"
# ech_config = "AEX+DQBB…"

[auth]
username = "yourname"
password = "…"

[socks5]
listen = "127.0.0.1:1080"

[log]
level = "info"
```

`address` is the server or [UDP relay](deployment.md#running-behind-a-udp-relay) endpoint, or a host name and port ([A host name as the address](#a-host-name-as-the-address)). A server installed with `--obfuscation-key` (and optionally `--fec`) prints a complete `bauta` TOML block directly; see [Installing](deployment.md#installing).

Restrict file permissions with `chmod 600` because the file stores clear-text credentials and any `obfuscation_key`. `bauta` warns at startup and in `--check-config` if the file is world-readable.

### Surge

Add an `external` policy in Surge's `[Proxy]` section matching `[socks5].listen`:

```
bauta = external, exec = "/path/to/bauta", args = "--config", args = "/path/to/bauta.toml", local-port = 1080, udp-relay = true
```

Surge starts `bauta` on first use and dials `local-port` immediately, so the very first connection before the listener binds can fail once and succeed on the next retry. `bauta` begins connecting to the server as soon as it binds its listener so the QUIC session is ready when traffic arrives.

If no request arrives after startup and `server.fec` is off, the unauthenticated connection closes after twice the server's [`max_idle_timeout`](configuration.md#limits) (120 s by default) and reconnects on demand. When `server.fec` is on, opening the FEC control stream authenticates the connection at startup so keep-alives hold it open.

### A host name as the address

When `server.address` is a DNS name such as `"proxy.example.com:443"` and `server.socks5_proxy` is unset, `bauta` queries Surge via `[surge].cli` on every connection attempt instead of calling the system resolver. It runs `surge-cli dns lookup NAME` and `surge-cli dump summary` concurrently, picks the first IPv4 address (or IPv6 when none is returned), and keeps the last verified `(address, interface)` pair only as a fallback when a later lookup fails, prints `N/A`, or exceeds 2 s while that physical interface still exists on the host (clearing the cached route immediately if an attempt using it fails).

To bypass Surge's virtual TUN interface, the `socket` datapath binds directly to the primary physical interface, while `network-framework` restricts flows to that primary interface's media type (Wi-Fi, wired, cellular or loopback). Do not add `addresses=` to Surge's `external` policy line when using a host name.

If DNS moves to a new IP while an older connection is draining after `GOAWAY`, active tunnels on `network-framework` (or across an IP-family change on `socket`) stop receiving traffic and expire at idle timeout, while same-family address changes on `socket` continue draining normally. Host-name resolution via `surge-cli` requires macOS with Surge running.

### An upstream SOCKS5 proxy

Surge's `underlying-proxy` option does not apply to `external` policies because `bauta` manages its own outbound UDP transport. Set `server.socks5_proxy` to relay all QUIC datagrams through an unauthenticated upstream SOCKS5 `UDP ASSOCIATE` endpoint, such as a dedicated Surge `socks5-listen` port routed to another UDP-capable policy.

With `server.socks5_proxy` set, `bauta` wraps every datagram in a SOCKS5 UDP header targeting `server.address`, running ECH, ML-DSA, obfuscation, FEC and early tunnel data end to end unchanged. Host names in `server.address` are placed directly into the SOCKS5 UDP header (`ATYP = 0x03`) on any OS without invoking `surge-cli`. `bauta` reduces its path MTU ceiling and advertised `max_udp_payload_size` by at least 80 bytes (plus 14 bytes when `server.fec` is on, floored at 1200) so outer proxy overhead fits without fragmentation.

To chain `bauta` over a Surge policy such as `RelayHK` without a routing loop, expose a second loopback port in `socks5-listen` and pin it with an `IN-PORT` rule:

```ini
[General]
socks5-listen = 127.0.0.1:1080, 127.0.0.1:1089

[Proxy]
bauta = external, exec = "/path/to/bauta", args = "--config", args = "/path/to/bauta.toml", local-port = 19323, udp-relay = true

[Rule]
IN-PORT,1089,RelayHK
```

Pair that with `bauta.toml`:

```toml
[server]
address = "proxy.example.com:443"
socks5_proxy = "127.0.0.1:1089"
sni = "volto.internal"
certificate_sha256 = "AA:BB:…:FF"

[socks5]
listen = "127.0.0.1:19323"
```

`bauta` rejects configurations where `server.socks5_proxy` equals `socks5.listen`. When the upstream SOCKS5 TCP control socket closes (for example on a Surge profile reload), `bauta` establishes a fresh `UDP ASSOCIATE` and migrates the live QUIC connection onto the new relay port without dropping tunnels.

### The datapath

`server.datapath` selects the outbound UDP transport: `"network-framework"` (default on macOS when `server.socks5_proxy` is unset) or `"socket"` (the only mode on other platforms or with `server.socks5_proxy`).

- **`"network-framework"`**: uses Apple Network.framework flows and performs seamless QUIC connection migration onto a replacement flow whenever a path becomes unviable or a better interface appears. After five consecutive flow failures with zero received datagrams, `bauta` falls back permanently to a plain UDP socket for the rest of the process lifetime and logs a warning. Non-loopback server addresses never bind to loopback; use `127.0.0.1` or `"socket"` to test against a local server on the same Mac.
- **`"socket"`**: uses a single standard UDP socket, recreated only when a host-name lookup switches address family or primary interface.

### Obfuscation

Set `server.obfuscation_key` to the exact 32-byte base64 key configured in the server's [`[server].obfuscation_key`](configuration.md#obfuscation). Every datagram is then masked so path middleboxes cannot fingerprint QUIC headers. Masked connections also randomize per-attempt handshake Initial datagram sizes (`1200..1360` bytes, clamped to the path ceiling) and ClientHello padding so first flights do not emit fixed `N x 1200`-byte runs, while leaving 1-RTT data packets unpadded. Each server should use a distinct key.

The Mac and server system clocks must agree within two minutes. If clock skew exceeds two minutes, the server silently ignores the masked initial packet and connection attempts time out in `step=answer` (logged on the server at `debug` with `reason="time"`). Open connections are unaffected by subsequent clock drift.

### Forward error correction

Setting `server.fec = true` (which requires `server.obfuscation_key` and `fec = true` on the server; see [Forward error correction](configuration.md#forward-error-correction)) negotiates sliding-window packet repair in both directions. Both peers append a 14-byte trailer to protected datagrams, reduce their QUIC packet sizes by 14 bytes so wire datagrams never exceed the path MTU, and dynamically adapt repair counts from 0 to 32 per burst based on measured packet loss. Clean paths send zero repair packets, and when both ends support dormant unframed mode they also omit the 14-byte trailer while settled at zero repairs.

`server.fec_burst_mb` (default `4`, max `16`) and `server.fec_rate_mbps` (default `8`, max `32`) cap the token bucket governing protected bursts and repair upload in each direction. `bauta` carries the last connection's repair ratios forward onto a new connection until roughly 600 datagrams provide a fresh measurement.

### Checking the file

Validate configuration syntax, TLS material and ECH decoding without opening sockets:

```sh
/path/to/bauta --check-config --config /path/to/bauta.toml
```

Preflight validation and `SIGHUP` reloads refuse unspecified `0.0.0.0` or `[::]` `server.address` targets and empty `[auth]` username or password values, and warn when `server.sni` matches the decoded ECH `public_name`, when `[surge]` is present alongside an IP `server.address` or `server.socks5_proxy` (where `[surge]` is ignored), or when `surge.cli` is missing or lacks execute permission for a host-name `server.address`.

Print a redacted support bundle (effective settings, `rust_log` status, `[derived budgets]` with MTU bounds and operational budgets, decoded ECH entries, warnings, soft `RLIMIT_NOFILE` compared against `max_udp_flows + 64`, and kernel version) without opening sockets or calling `surge-cli`:

```sh
/path/to/bauta --diagnostics --config /path/to/bauta.toml
```

`--check-config` and `--diagnostics` cannot be combined.

## The connection to the server

`bauta` connects at startup and sends keep-alives on a jittered `8..12` s interval against a 30 s idle timeout, skipping keep-alive frames during intervals that already sent outbound stream or datagram traffic. Concurrent requests arriving while no connection is open share one 10 s connection attempt; if that attempt fails, waiting requests fail immediately and subsequent requests trigger a fresh attempt after jittered exponential backoff (`60%..100%` of a 0.5 s ladder doubling to 10 s, cleared immediately by a network path event or system sleep).

When the server sends `GOAWAY` during a reload or shutdown, new requests open a replacement connection while existing tunnels finish on the draining connection. Any request sent just before `GOAWAY` that the server rejects with `H3_REQUEST_REJECTED` is retried once on the new connection (waiting up to 2 s), replaying up to 16 KiB of buffered early TCP upload in order.

To recover quickly when a path comes back mid-outage, a 10 s connection attempt launches up to four independent QUIC first flights from the same socket (at 0 s, and at jittered windows of `1.5..2.1` s and `4.5..6.5` s if no server datagram has arrived, plus up to two immediate flights on Network.framework path-ready events spaced at least 0.5 s apart). The first flight to complete its handshake wins and closes the rest. On an already-open connection whose uplink congestion window fills with no ACKs for `max(1 s, 2 * srtt)`, `bauta`'s BBR controller also sends one queued data packet past cwnd every `1.0..1.5` s (up to 20 packets) so uploads resume quickly after brief outages instead of waiting for RFC 9002 exponential PTO backoff.

Because macOS suspends `tokio` timers during system sleep while the server's idle clock keeps running, `bauta` compares awake time against a sleep-aware monotonic clock before reusing a connection and on each `8..12` s keep-alive tick while awake. If no server packet arrived for 30 s or more on that clock and the machine slept for at least 10 s during that silence, `bauta` closes the stale connection (`reason=slept`) so the next request dials cleanly; sleeping 20 s or more during an in-progress connection attempt aborts that attempt immediately. See [The client](architecture.md#the-client) for the multi-flight retransmission schedule and sleep-clock mechanics.

## Stopping

- **`SIGTERM` and `SIGINT`**: close the SOCKS5 listener, the QUIC connection, and all active tunnels immediately.
- **`SIGHUP`**: hot-reload `log.level`, `server.sni`, certificate pins (`server.certificate_sha256`, `server.ml_dsa_certificate_sha256`, `server.ml_dsa_algorithm`), `server.ech_config`, `server.fec_burst_mb`, `server.fec_rate_mbps`, `server.initial_rtt_ms`, `[auth]`, and `surge.cli` from the configuration file without dropping open connections or tunnels (`reloaded=`). Startup-only settings (`server.address`, `server.socks5_proxy`, `server.datapath`, `server.obfuscation_key`, `server.fec`, and `socks5.listen`) log a warning (`changed=`) and require `SIGUSR1` or a restart; an invalid file leaves the running configuration unchanged, and configuration warnings hidden under `log.level = "error"` are mirrored to stderr on reload.
- **`SIGUSR1`**: drain gracefully at a quiet moment (`quiet_secs=30`, `limit_secs=3600`). `bauta` keeps serving normally until either zero SOCKS5 connections remain or 30 s pass with zero bytes or datagrams relayed across all tunnels, stopping unconditionally after one hour at the latest.

Use `SIGUSR1` for zero-disruption binary upgrades. Write the new binary next to the existing path on the same filesystem and atomically rename it with `mv` (never `cp` over a running Mach-O binary in place on Apple silicon, or macOS code-signing enforcement will `SIGKILL` the next launch), then signal running instances:

```sh
pkill -USR1 -x bauta
```

Surge automatically respawns the updated binary on the first request after `bauta` exits. (`bauta` 0.5.0 and older had no `SIGUSR1` handler and exited immediately on the signal.)

## What it does not do

- Certificate verification checks only the pinned SHA-256 leaf fingerprint (`certificate_sha256` or `ml_dsa_certificate_sha256`), never CA chains, SAN host names or validity dates.
- `bauta` runs no DNS resolver of its own: it delegates server host names either to `surge-cli` on macOS or to `server.socks5_proxy`, and passes target host names straight to the server.
- `[socks5].listen` binds loopback addresses only and implements no SOCKS5 client authentication.
- When `server.ml_dsa_certificate_sha256` is configured, `bauta` offers ML-DSA signature schemes exclusively and never falls back to classical certificates.
- When `server.ech_config` is configured, `bauta` requires ECH acceptance and never retries in cleartext or with server `retry_configs`.

## Version

`bauta` maintains its own version string independent of the `volto` server crate (`bauta --version`), published on `bauta-v<version>` tags and enforced by `bauta-release.yml`. While `bauta` is below `1.0`, configuration keys may change on minor version bumps.

## Logs

`bauta` writes structured log lines to stdout, which Surge captures at `/tmp/Surge-External-NAME.log` for policy `NAME`. Consecutive failed connection attempts with an identical error message are deduplicated until a connection succeeds.

| Level | Message | Key fields |
|---|---|---|
| `info` | `bauta is listening for SOCKS5 clients` | `version=`, `listen=`, `server=`, `datapath=`, `obfuscation=`, `fec=` |
| `info` | `connected to the server` | `server=`, `datapath=`, `handshake_ms=`, `ech=`, `group=`, `signature=`, `flights=`, `address=`, `interface=`, plus `failed_attempts=`, `refused_requests=`, `failing_for_s=` after prior failures |
| `info` | `the connection to the server ended` | `server=`, `reason=`, `code=` (decimal HTTP/3 or QUIC close code when peer-closed), `age_s=`, `goaway=`, `slept_s=` (on `reason=slept`), and QUIC transport counters (`tx_datagrams=`, `tx_bytes=`, `rx_datagrams=`, `rx_bytes=`, `lost_packets=`, `rtt_ms=`, `acks_sent=`, `acks_received=`, excluding 14-byte FEC trailers and repair packets) |
| `error` | `cannot connect to the server` | `server=`, `flights=`, `step=`, error `reason`, plus `rx_datagrams=` and `rx_bytes=` when `step=h3` |
| `info` | `fec flow ended` | `flow=`, `ended=`, and the same per-flow `fec_*` counters logged by the server ([Forward error correction](configuration.md#forward-error-correction)) |
| `info` | `bauta stopped` | includes `failed_attempts=`, `refused_requests=`, `failing_for_s=` if stopped during an outage |
| `error` | congestion, TLS callback, or client socket panic; endpoint loss | `the congestion controller stopped on a panic; ...` closes only that QUIC connection with `H3_INTERNAL_ERROR`; a TLS callback panic fails only that handshake (`TLS: an internal error`); client socket send panics (`log_id=v8k3n6p2`, sampled on powers of two) drop the offending datagram up to 16 times, while any receive panic or the 17th send panic (`log_id=t4r9w2m7`) or a fatal OS receive error stops the endpoint, logs `log_id=c4m9x2p7`, closes the SOCKS5 listener, and exits with status `1` so Surge respawns `bauta` (every panic also writes its raw `panicked at` line to stderr) |
| `debug` | `controller record at close` (`volto::congestion::record=debug`) | emitted right before `the connection to the server ended` with the same per-connection BBR telemetry fields as the server ([`volto::congestion::record`](configuration.md#voltocongestionrecord)) |
| `debug` | `tunnel ended` / `udp association ended` | per-tunnel byte counts and per-association datagram and drop counters |

Values of `reason=` on `the connection to the server ended` and `step=` on `cannot connect to the server`:

- **`reason=`**: `idle` (no server packets for the 30 s idle timeout), `slept` (>= 30 s silence including >= 10 s system sleep), `peer_close` (clean server close), `peer_error` (error close from server), `local_close` (shutdown, post-GOAWAY drain, or controller panic recovery), `reset` (stateless reset), `transport_error` (QUIC protocol violation).
- **`step=`**: `lookup` (`surge-cli` host lookup), `retarget` (rebinding socket/flow or opening upstream SOCKS5 `UDP ASSOCIATE`), `answer` (awaiting first decryptable server TLS reply; timeouts here indicate a down path, blocked port, or > 2 min obfuscation clock skew), `handshake` (completing QUIC handshake and fingerprint check), `h3` (opening HTTP/3 control streams).

## The configuration file

`bauta` loads one TOML file via `--config` (`-c`) with `deny_unknown_fields` across five tables (`[server]`, `[auth]` and `[socks5]` required; `[surge]` and `[log]` optional).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `server.address` | string | required | Server or relay `"ip:port"` or `"hostname:port"`. Host names require macOS (`surge-cli`) unless `server.socks5_proxy` is set; see [A host name as the address](#a-host-name-as-the-address) and [An upstream SOCKS5 proxy](#an-upstream-socks5-proxy) |
| `server.socks5_proxy` | string | none | Upstream SOCKS5 `"ip:port"` whose unauthenticated `UDP ASSOCIATE` relays all QUIC datagrams. Rejects port `0`, unspecified addresses, `socks5.listen`, and `datapath = "network-framework"`; see [An upstream SOCKS5 proxy](#an-upstream-socks5-proxy) |
| `server.sni` | string | required | DNS host name sent as TLS SNI (IP literals refused). Must match [`[security].expected_sni`](configuration.md#security) when non-empty |
| `server.certificate_sha256` | string | none | Expected 64-hex-digit SHA-256 leaf fingerprint (colons optional). Mutually exclusive with `server.ml_dsa_certificate_sha256`; exactly one of the two must be set |
| `server.ml_dsa_certificate_sha256` | string | none | Expected SHA-256 leaf fingerprint of the server's [`ml_dsa_cert`](configuration.md#server), printed by `volto ml-dsa-keygen`, mutually exclusive with `server.certificate_sha256`. `bauta` offers only ML-DSA signature algorithms and pads its ClientHello to four 1200-byte datagrams (three with `"ml-dsa-44"`) so a single-SAN self-signed ML-DSA leaf fits inside QUIC's 3x anti-amplification budget without an extra round trip. Because signature algorithms and transport parameters travel outside ECH, combine this with `server.obfuscation_key` if wire-size fingerprinting matters; see [The client](architecture.md#the-client) |
| `server.ml_dsa_algorithm` | string | none | Restricts offered ML-DSA signature schemes to `"ml-dsa-44"`, `"ml-dsa-65"` or `"ml-dsa-87"` (requires `server.ml_dsa_certificate_sha256`). `"ml-dsa-44"` shrinks ClientHello padding from four datagrams to three |
| `server.datapath` | string | `"network-framework"` on macOS without `server.socks5_proxy`, `"socket"` otherwise | Outbound UDP transport (`"network-framework"` on macOS only, or `"socket"`); see [The datapath](#the-datapath) |
| `server.ech_config` | string | none | Base64 ECHConfigList printed by `volto ech-config`. Every handshake offers ECH and aborts if ECH is not accepted |
| `server.obfuscation_key` | string | none | Shared 32-byte base64 key matching the server's [`obfuscation_key`](configuration.md#server); requires clocks within two minutes ([Obfuscation](#obfuscation)) |
| `server.fec` | bool | `false` | Negotiates bidirectional forward error correction; requires `server.obfuscation_key` and server `fec = true` ([Forward error correction](#forward-error-correction)) |
| `server.fec_burst_mb` | integer | `4` | Per-connection token-bucket burst depth in MB (`1..16`, drained by all flow datagrams plus excess repair bytes; requires `server.fec = true`) |
| `server.fec_rate_mbps` | integer | `8` | Per-connection token-bucket refill rate in Mbit/s (`1..32`; requires `server.fec = true`) |
| `server.initial_rtt_ms` | milliseconds | `333` | Initial RTT estimate (`10..10000`) seeding pre-ACK handshake retransmission timers (`3 * initial_rtt_ms`). Set to `1.5` to `2` times the minimum observed `handshake_ms` on lossy paths |
| `auth.username` | string | required | HTTP Basic username matching one [`[auth].users`](configuration.md#auth) entry (no colons). With server `session_auth = true`, `bauta` authenticates once per QUIC connection and receives `502`/`503`/`504` HTTP statuses on failed TCP target connects |
| `auth.password` | string | required | Password for `auth.username` |
| `socks5.listen` | string | required | Loopback `"ip:port"` for the local unauthenticated SOCKS5 listener (for example `"127.0.0.1:1080"`) |
| `surge.cli` | path | `"/Applications/Surge.app/Contents/Applications/surge-cli"` | Path to `surge-cli`, invoked only when `server.address` is a host name and `server.socks5_proxy` is unset |
| `log.level` | string | `"info"` | Tracing filter following the same rules as server [`[log].level`](configuration.md#log); overridden by `RUST_LOG` when set |

Internal client modules and state machines are covered under [The client](architecture.md#the-client).
