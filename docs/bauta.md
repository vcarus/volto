# bauta

`bauta` is the client this repository builds beside the server, for Surge on a Mac. Surge starts it through an `external` policy and sends traffic to its SOCKS5 listener on a loopback port. `bauta` carries each SOCKS5 `CONNECT` as a CONNECT request and each SOCKS5 UDP association as CONNECT-UDP requests, all over one QUIC connection to a volto server.

## What it changes

What it changes is when the first bytes of a new tunnel leave. `bauta` answers its SOCKS5 client before the server has answered the CONNECT. The first bytes of a new TCP connection then travel right behind the request, and the wait for the server's answer, one round trip to the server, is not spent. UDP payloads also go out before the CONNECT-UDP response, as DATAGRAM capsules on the request stream, so the server reads each of them once the request's session starts; after the response they go as QUIC datagrams when they fit, and as capsules when they do not. For a `CONNECT`, when no connection to the server is open, the SOCKS5 answer waits until one is, so a server that cannot be reached is a SOCKS5 failure. A `UDP ASSOCIATE` is answered at once. When the server cannot be reached, the association's datagrams are dropped. A CONNECT the server refuses, such as a 407 or a 502, reaches the SOCKS5 client as a reset connection, because the SOCKS5 success answer has already gone out.

## Getting it

### The release archive

A release of `bauta` is on the [releases page](https://github.com/vcarus/volto/releases) under a tag `bauta-v<version>`. The server's releases are on the same page under tags `v<version>`, and the page's "latest" link names a server release, so look for `bauta` in the list. The archive is `bauta-<version>-universal-apple-darwin.tar.gz`, and it unpacks to a directory of that name with the binary `bauta`, `LICENSE` and `docs/`. The binary is universal: it runs on macOS 11 or later, on Apple silicon and on Intel Macs.

Each release carries `SHA256SUMS`, which lists the archive's digest, and `SHA256SUMS.sig`, a signature over it made with the release key that also signs the server's releases. The signature uses the namespace `bauta-release`, where the server's releases use `volto-release`, so a signature of one cannot pass as a signature of the other. The public half of the key is the `RELEASE_SIGNER` line of `script/deploy.sh`. To download and check a release:

```sh
version=0.7.0                  # whatever the releases page shows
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

The `sed` line turns the `RELEASE_SIGNER` line into the one line of an allowed-signers file, and `ssh-keygen` prints `Good "bauta-release" signature` and exits 0 when the signature is the release key's. The copy of `deploy.sh` is the one at the release's own tag, because a release of `bauta` is signed with the key that line holds at the tagged commit, and the key can change between releases as [The release signature](deployment.md#the-release-signature) describes. The copy comes from the repository, so this check trusts the repository for the key. `shasum -a 256 -c` then checks the archive against the signed list.

The binary is signed ad hoc and not notarized. An archive downloaded with a browser carries the quarantine attribute, `tar` passes it on to the files it unpacks, and macOS refuses to start a binary that carries it. Remove it in the directory the archive unpacked to:

```sh
xattr -d com.apple.quarantine bauta
```

An archive fetched with `curl`, as above, carries no quarantine attribute, so nothing needs to be removed. Put the binary where the `exec` of the [Surge](#surge) policy line points.

### From source

The build needs the requirements under [Building](deployment.md#building):

```sh
cargo build --release --locked --bin bauta   # target/release/bauta
```

This builds for the Mac it runs on. The release archive's universal binary is built for both architectures with `MACOSX_DEPLOYMENT_TARGET=11.0` and joined with `lipo`, as `.github/actions/bauta-universal/action.yml` shows.

## Setting it up

`bauta` reads one TOML file. With the values of the Surge policy line under [Surge](deployment.md#surge):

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

`address` is the server's IP address and port, or the relay's behind a [UDP relay](deployment.md#running-behind-a-udp-relay). It may also be a host name and a port, as under [A host name as the address](#a-host-name-as-the-address). `sni`, `certificate_sha256`, `ech_config`, `username` and `password` take the values of the policy line's `sni=`, `server-cert-fingerprint-sha256=`, `ech-config=`, `username=` and `password=`. [The configuration file](#the-configuration-file) gives the rule for each key. A server installed with `--obfuscation-key` prints this file with its values filled in, the obfuscation key included, as [Installing](deployment.md#installing) describes. With `--fec` as well, the file also has `server.fec = true`, and the two keys of the repair ceiling are left at their defaults.

The file holds the password in clear text, and the obfuscation key when it is set, so make it readable by its owner alone with `chmod 600`. `bauta` warns at start and in `--check-config` when every user on the host can read the file, and the warning names the secrets the file holds.

### Surge

In Surge, the policy goes into the `[Proxy]` section:

```
bauta = external, exec = "/path/to/bauta", args = "--config", args = "/path/to/bauta.toml", local-port = 1080, udp-relay = true
```

`local-port` is the port of `[socks5].listen`. Surge starts the process the first time the policy is used. Surge connects to the port as soon as it has started the process, so the first request after a start can be refused. The next one works.

`bauta` starts its connection to the server as soon as it listens, since Surge starts it when a request is coming. The first request then finds the connection open, or waits for that attempt as it waits for any attempt in progress, and a failure of that attempt is written as any failure is. A request that waited for that attempt takes its failure: it is refused and makes no attempt of its own. The failure does not hold back a request that arrives after it, which makes an attempt of its own at once, as it would if `bauta` had not connected at start. When no request comes, the connection ends as a connection with no tunnel does. Without `server.fec`, no request has authenticated on it, so the server closes it twice the server's [`max_idle_timeout`](configuration.md#limits) after the handshake, 120 s with the server's defaults, and `bauta` writes `the connection to the server ended` with `reason=peer_close`. The next request opens a new connection. With `server.fec`, the request for forward error correction authenticates the connection, so it stays open on its keep-alive until `bauta` stops, the server closes it, or the path fails.

### A host name as the address

`server.address` may be a host name and a port, such as `"proxy.example.com:443"`, for a server or relay whose address changes. `bauta` does not resolve the name itself. At every connection attempt it runs Surge's command line program, the one `[surge].cli` names, twice: `surge-cli dns lookup NAME` for the name's addresses and `surge-cli dump summary` for the primary interface of the address's family, at once. It takes the first IPv4 address, or the first IPv6 address when there is no IPv4 one, and keeps neither answer for the next attempt.

The datagrams to the server are then kept off Surge's virtual interface. On the `socket` [datapath](#the-datapath) the UDP socket is bound to the primary interface. On `network-framework` the flow is held to the primary interface's type: Wi-Fi, wired, cellular or loopback. That excludes Surge's virtual interface and every interface of another type, and it lets through any interface of the same type, so on a Mac with two wired interfaces the system may choose either. A primary interface of any other type fails the attempt. The policy line therefore carries no `addresses` parameter, which takes IP addresses only.

When the answer names a new address while a connection that received GOAWAY still carries tunnels, what happens to those tunnels depends on the datapath. On `network-framework` they stop and end at the connection's idle timeout, because a flow carries datagrams to its own address only. On `socket` they go on while the new address has the old one's family, because the socket is not connected to an address. A new address of the other family puts a socket of that family in place, and the old address cannot be reached from it, so those tunnels stop and end at the idle timeout too. After the fallback from `network-framework` to a plain socket, the rule of `socket` applies.

This needs macOS and Surge running. Without [`server.socks5_proxy`](#an-upstream-socks5-proxy), a name is refused when the file is loaded on another system. When the program cannot be run, fails, or gives no address or interface, the attempt fails, and the `cannot connect to the server` line gives the reason.

### An upstream SOCKS5 proxy

`server.socks5_proxy` sends `bauta`'s QUIC datagrams through an upstream SOCKS5 server's `UDP ASSOCIATE`, such as a second `socks5-listen` port in Surge bound to a Shadowsocks or other UDP-capable proxy policy by an `IN-PORT` rule. Surge's `underlying-proxy` parameter does not apply to an `external` policy, because `bauta` opens its own UDP socket to the server rather than asking Surge to dial the transport; `server.socks5_proxy` provides that upstream hop inside `bauta`.

With `server.socks5_proxy` set, `bauta` connects to that address over TCP without authentication, issues `UDP ASSOCIATE`, and sends every QUIC datagram to the UDP relay port in the proxy's answer behind a SOCKS5 UDP header naming `server.address`. Obfuscation, forward error correction, ECH, ML-DSA and early request data run end to end over the relayed datagrams unchanged. When `server.address` is a host name, `bauta` puts the host name directly into the SOCKS5 UDP header (`ATYP = 0x03`) on every platform instead of calling `surge-cli`, so the upstream proxy resolves the name and `bauta` resolves nothing locally. `bauta` also lowers its path MTU ceiling and its advertised `max_udp_payload_size` by at least 80 bytes (and by more for a long domain name, plus 14 bytes when `server.fec` is on, never below 1200) so the outer proxy's encryption header and tag fit inside the outer path's unfragmented MTU in both directions.

To chain `bauta` over a Surge proxy policy such as `RelayHK` without a routing loop, add a dedicated loopback port to `socks5-listen` in Surge's `[General]` section, route that inbound port to the upstream policy at the top of `[Rule]`, and keep `[socks5].listen` on `bauta`'s own port:

```ini
[General]
socks5-listen = 127.0.0.1:1080, 127.0.0.1:1089

[Proxy]
bauta = external, exec = "/path/to/bauta", args = "--config", args = "/path/to/bauta.toml", local-port = 19323, udp-relay = true

[Rule]
IN-PORT,1089,RelayHK
```

And in `bauta.toml`:

```toml
[server]
address = "proxy.example.com:443"
socks5_proxy = "127.0.0.1:1089"
sni = "volto.internal"
certificate_sha256 = "AA:BB:…:FF"

[socks5]
listen = "127.0.0.1:19323"
```

Surge evaluates `[Rule]` for connections arriving on an explicit `socks5-listen` port even when the sender is a child process of an `external` policy, so datagrams arriving on `127.0.0.1:1089` match `IN-PORT,1089,RelayHK` and never re-enter `bauta`. `bauta` refuses a file where `server.socks5_proxy` equals `socks5.listen`. The upstream policy must support UDP relay (`udp-relay = true` on a Surge policy that needs the flag). When the SOCKS5 proxy closes its TCP control connection, as Surge does across a profile reload, `bauta` opens a replacement `UDP ASSOCIATE` and moves its open QUIC connection onto the new relay port without dropping active tunnels; if the proxy stays unreachable, the next request closes the stranded connection and logs the proxy error in `step=retarget`.

### The datapath

`server.datapath` chooses what carries the datagrams to the server. Without `server.socks5_proxy`, the default on macOS is `"network-framework"`, and `"socket"` is the other value; on every other system `"socket"` is the default and the only value, and `"network-framework"` is refused when the file is loaded. With `server.socks5_proxy`, datagrams go over a plain UDP socket to the proxy, so the default is `"socket"` on macOS as well, and setting `"network-framework"` is refused.

- `"network-framework"` sends through Network.framework flows to the server's address. When the flow in use fails, waits for a network, stops being viable, or the system offers a better path, `bauta` opens a second flow to the same address and moves the connection to it once it is ready, by QUIC connection migration, without closing the connection or its tunnels. A second flow opened for a better path is closed instead when it is ready on the same interface and address as the first. After five flows in a row fail with no datagram received between them, `bauta` moves to a plain UDP socket until it is restarted, and writes the `warn` line `Network.framework flows kept failing, so the client sends over a plain UDP socket from now on`. When that socket cannot be opened, it writes `the plain UDP socket could not take over from the failed Network.framework flows, so the client carries nothing until a connection attempt opens it` instead, and each later connection attempt tries to open the socket again.
- `"socket"` sends through one plain UDP socket. It is replaced only when a host name's answer names another family or interface.

On `network-framework` a flow to a server given as an address that is not a loopback address never runs over the loopback interface. A Mac with no network would otherwise get a flow over the loopback interface that the system reports as ready, and `bauta` would keep sending on it after the network returns. A server on the same Mac is therefore given by a loopback address such as `127.0.0.1`, or reached with `"socket"`.

Set `"socket"` to compare the two, to go back to the plain socket, or when the fallback line appears. Each connection's `connected to the server` line says which one carried it.

### Obfuscation

When the server has an [`obfuscation_key`](configuration.md#obfuscation), put the same value in `server.obfuscation_key`. Each server has a key of its own, so a configuration file for another server carries that server's key. Every datagram to and from the server is then masked, so that a pattern matcher on the path cannot recognise the datagrams as QUIC. With a key the server does not share, `bauta` gets no connection.

The clock of the Mac and the server's clock must agree within two minutes. The server checks the time `bauta` writes into the first packet of each connection, and when the two clocks differ by more it treats that packet as bytes it cannot identify, which never draw the handshake. Each attempt then fails as if the server were down, and the `cannot connect to the server` line is written. The server's `debug` log names the reason, as [Obfuscation](configuration.md#obfuscation) describes. Connections already open are not affected.

### Forward error correction

With `server.fec = true`, `bauta` asks the server to protect each connection with forward error correction. Both ends then add a 14-byte trailer to every datagram, and after each burst of up to 32 datagrams send repair datagrams from which the other end rebuilds what the path lost. A repair covers the recent datagrams of the connection, up to 64 and up to an age that follows the round trip time, so a loss can also be repaired by the repairs of a later burst. A burst whose repairs cover only its own datagrams, such as a lone request, gets more repairs for its size, up to 4 for one lone datagram at the highest count. When nothing is sent for that age after a burst whose repairs reached back, up to 2 more repairs follow for that burst. No burst gets more repairs than the count the other end asked for, and both stay within the bounds below. Each end measures its loss and tells the other how many repairs to send, so a path without loss gets none. A new connection starts with the numbers the last one ended with, in both directions, until its own first measurement, which takes about 600 datagrams: `bauta` remembers them while it runs, and the server remembers nothing. On a line that turned clean, each end of a new connection still sends the last connection's repairs until that measurement, within the bounds below. A connection that carries too little to measure sends them for its whole life. It needs `server.obfuscation_key`, and both ends need `fec` and the same key: the server's [`fec`](configuration.md#forward-error-correction) must be on, or `bauta` works unprotected and sends no request for it.

`server.fec_burst_mb` and `server.fec_rate_mbps` set the ceiling of the server's repairs on each connection: a bucket of that many megabytes, refilled at that many megabits a second. Every datagram of the protected flow drains the bucket, and so do the bytes a burst's repairs take beyond the burst's own datagrams, so the ceiling is not a bound on repair bytes alone. A burst opens only while the bucket has not run short, so the depth is the size of a burst that stays protected whole when the flow starts from rest, and the rate is the sustained rate under which a flow stays protected. They default to 4 and 8, and the server sets no more than 16 and 32. `bauta` puts the same ceiling on the repairs it sends. A flow of short datagrams whose repairs are as long as an older, longer one, or a flow of lone datagrams at a high count, reaches the ceiling sooner. The cost is upload, up to the ceiling in each direction with the slack of one burst, and 14 bytes on every datagram: `bauta` makes its own packets 14 bytes smaller and asks the server for packets 14 bytes smaller in the handshake, so that no datagram is longer on the wire than without the trailer, in either direction.

The `bauta is listening for SOCKS5 clients` line carries `fec=`. When a protected connection's flow ends, `bauta` writes `fec flow ended` with `flow=`, `ended=` and the same counts as the server's [closing line](configuration.md#forward-error-correction), seen from `bauta`.

### Checking the file

`--check-config` reads and checks the file, and exits without opening a socket:

```sh
/path/to/bauta --check-config --config /path/to/bauta.toml
```

A good file prints one line on stdout and exits 0. A bad one prints the reason on stderr and exits non-zero.

`--diagnostics` loads the file and prints a redacted support bundle to stdout, then exits without opening a socket or running `surge-cli`:

```sh
/path/to/bauta --diagnostics --config /path/to/bauta.toml
```

The bundle shows the effective server settings, certificate pin, decoded ECH entries, derived QUIC MTU bounds, `RUST_LOG` status, configuration warnings, `RLIMIT_NOFILE`, and kernel version. Secrets are never printed: `auth.password` appears as `"<redacted>"` and `server.obfuscation_key` as `set` or `none`. `--diagnostics` cannot be combined with `--check-config`.

## The connection to the server

`bauta` opens its connection to the server when it starts, and a keep-alive every 10 s keeps it open. A request that finds no open connection starts an attempt, and requests that arrive during an attempt wait for it. When the attempt fails, the requests that waited for it take its failure: they are refused and make no attempt of their own. An attempt has 10 s.

When the server sends GOAWAY, as it does when it stops or restarts, new requests go to a new connection, and the old connection closes once its last tunnel ends. A request that `bauta` sent before the GOAWAY arrived, at or past the point the GOAWAY names, is reset by the server with `H3_REQUEST_REJECTED`, which says the server did nothing with it. `bauta` sends such a request once more, on a new connection, once the GOAWAY has arrived, and waits up to 2 s for it. For a `CONNECT` the SOCKS5 client has already been told it succeeded, so the bytes it sent behind its request go again with the new request, in order. `bauta` keeps a copy of them until the server answers, up to 16 KiB, and a tunnel that sent more than that before the answer ends with a reset, as a refused one does. For a UDP flow, the payloads that went with the rejected request are lost, as a path may lose any UDP datagram, and the ones that come after go on the new request. A request rejected a second time is not sent again.

An attempt sends a QUIC first flight, the packets that carry the TLS ClientHello. With the default `initial_rtt_ms` of 333, quinn sends it again at about 1, 3 and 7 s after it while nothing answers. When no datagram has come back from the server 1.8 s after the first flight, `bauta` sends a second first flight, and at 5.5 s one more if still nothing has come back. These times are counted from the first flight, which for a server given as a host name goes out after Surge has answered the lookup. On `network-framework`, a path event during the attempt has `bauta` send one more first flight at once, at most twice an attempt and at least 0.5 s after the flight before it. A path event is a report from Network.framework that a flow is ready or viable, other than the first such reports of the flow opened when `bauta` started or by the attempt itself. An attempt sends at most four first flights. Each is a new QUIC connection attempt, with a ClientHello of its own and the same ECH, certificate check and obfuscation as the first, from the same socket, and the server sees each as a separate connection. The first whose handshake completes ends the attempt, and `bauta` closes the others. A flight whose handshake fails while another is in progress is dropped, and the attempt fails when its last flight in progress fails. So a path that was down when the attempt began, and comes back during it, carries a connection soon after its return. At a server at its connection limit a later flight can evict the attempt's own first connection, and the next request opens a new one.

The flights cost datagrams on a path that stays dead. quinn sends each flight again on its own schedule, so an attempt of 10 s sends a first flight about 11 times where one flight made 4 sends: at 0, 1, 3 and 7 s, at 1.8, 2.8, 4.8 and 8.8 s, and at 5.5, 6.5 and 8.5 s. Each send is at least two datagrams of 1200 bytes, and each flight closed at the end of an attempt sends one more datagram. What they buy was measured on the loopback with the plain socket, every datagram lost for the first seconds of an attempt and none after: from the return of the path to the connection took 0.92 s where one flight took 1.12 s after an outage of 2 s, 0.12 s where it took 4.11 s after 3 s, 0.62 s where it took 2.11 s after 5 s, and 0.62 s after 8 s, where one flight ran out of its 10 s and connected only on the next attempt, 2.12 s after the return. After an outage of 12 s the attempt fails either way.

While the Mac sleeps, `bauta`'s clock stops, and so do the idle timer, the keep-alive and the retransmissions of its connection. The server's clock runs on. The server ends a connection once it has received nothing for 30 s, the idle timeout `bauta` asks for, and its own keep-alive, every 20 s by default, restarts that timer once, so it ends the connection 30 to about 50 s after it last heard from `bauta`, without telling `bauta`. So `bauta` also reads a clock that runs during a sleep, `CLOCK_MONOTONIC` on macOS and `CLOCK_BOOTTIME` on Linux, and closes the connection when nothing came from the server for 30 s or more on that clock and the Mac slept for 10 s or more of that time in all, the keep-alive interval. quinn's idle timer runs from the first send after the last receive, so while the Mac is awake it is already up to 10 s late, and a shorter sleep makes it late by less than that. `bauta` looks at the silence since the connection's last receive, and at the last such silence between two datagrams in the short header form, the form of an established connection's datagrams, read from its socket. It records that silence as each such datagram is read. The second catches the datagrams the system held through the sleep: quinn reads them at the wake, and they do not keep a connection the server has most likely ended. `bauta` checks each time a request asks for the connection, so that request goes to a new connection and not into the one the server has ended, and on a timer every 10 s of awake time, whether requests come or not. That check only closes: a wake with no request opens nothing, and the next request opens the next connection. A close cuts every tunnel open on the connection. So a close after a silence of 30 to 50 s, which the server may still have held, costs those tunnels and one handshake. A silence with less than 10 s of sleep in it closes nothing: quinn's idle timer ends that connection, 30 s of awake time after its first send after the last receive, as before, and a path that comes back before then keeps it. A forward step of `CLOCK_MONOTONIC` reads as a sleep. A step of 1 s or more ends the wait after a failed attempt. A step of 10 s or more closes the connection once the silence it falls in, step included, reaches 30 s, at once when the step and the time since the last receive add up to 30 s. A step of 20 s or more fails an attempt in progress.

An attempt sends at most four first flights and lasts at most 10 s of awake time. When the Mac has slept for 20 s or longer in all since the attempt began, the attempt fails at its next look at the clocks after the wake, with the reason `the machine slept during the attempt`, and closes its flights. It looks when its flights begin, at each event of a flight, a handshake that completes on datagrams held through the sleep included, and at least every second of awake time. The server may have dropped every handshake the attempt began, and the programs whose requests waited behind the attempt have most likely given up, so those requests are refused. No sleep gives an attempt more time or more flights. A sleep also ends the wait after a failed attempt that began before the sleep, so the first request after a wake makes an attempt at once.

## Stopping

SIGTERM and SIGINT stop `bauta` at once. It closes its connection to the server and cuts every tunnel and UDP association that is open, with whatever transfer is in it.

SIGUSR1 stops `bauta` at a quiet moment instead. It writes the `info` line `bauta stops when its tunnels have been quiet, or when the limit has passed` with `quiet_secs=30` and `limit_secs=3600`, and goes on serving: it accepts SOCKS5 connections and relays as before. It stops, as on SIGTERM, at the first moment when no SOCKS5 connection is open, or when no tunnel and no UDP association has relayed a byte or a datagram in either direction for 30 s. At the latest it stops one hour after the signal, whatever its tunnels carry. When the hour ends the wait, it first writes the `info` line `the limit of the quiet stop has passed, so bauta stops with tunnels open`, with the number of open SOCKS5 connections in `connections=`. With no connection open when the signal arrives, it stops at once. A SOCKS5 connection counts as traffic when it is accepted, so a request that is still opening is not cut in its first 30 s. A second SIGUSR1 changes nothing, and SIGTERM or SIGINT still stops `bauta` at once.

Quiet means silence, and not the end of every connection, because programs hold idle connections open for hours, so a moment with no connection open may never come. The silence is 30 s long because a request that waits for a slow answer is silent too. A request that waits longer than 30 s for its first byte, with nothing else moving, is cut at the quiet moment. A connection cut at the quiet moment carried nothing for 30 s, and the program that opened it connects again.

The hour is there because a steady flow may never leave 30 s of silence: a keep-alive every 25 s, such as WireGuard's `PersistentKeepalive = 25`, or a stream. Without the limit the old binary would serve on for days, and nothing would show it. A transfer that runs past the hour is cut once, and its program connects again.

When `bauta` stops, after either signal, it closes its SOCKS5 listener before it closes its connection to the server. A SOCKS5 client that connects from then on is refused at once, and the program that starts `bauta` starts it again.

SIGUSR1 is for replacing the binary under a running `bauta`. Write the new binary beside the old one, on the same file system, and rename it over the old path with `mv`. Never copy it onto the path of the running binary: that rewrites the file in place, and on Apple silicon the kernel keeps the signature it read for the file, so the rewritten file is killed at its next start. Then send the signal to every running `bauta`:

```sh
pkill -USR1 -x bauta
```

The program that starts `bauta` starts it again from the new binary at the first request after it has stopped. The old binary and the new one speak to the same server, so nothing else changes.

A `bauta` of version 0.5.0 or older has no handler for SIGUSR1, so the signal ends it at once and cuts every tunnel it carries.

SIGHUP reloads `log.level` from the configuration file without closing the connection to the server or any open tunnel. When the file cannot be read or validated, `bauta` logs the error and keeps the running filter and connections unchanged. If settings outside `[log]` changed, `bauta` logs a warning: other settings take effect on a restart or after `SIGUSR1`.

## What it does not do

- It checks the server's certificate by its SHA-256 fingerprint and by nothing else: not the chain, the names or the validity dates.
- It resolves no name. Without `server.socks5_proxy`, it asks Surge for a host name as the server's address, and only on macOS; with `server.socks5_proxy`, it passes the host name in the SOCKS5 UDP header for the proxy to resolve.
- Its SOCKS5 listener accepts a loopback address only, and has no authentication.
- For the server's ML-DSA certificate, `ml_dsa_certificate_sha256` takes its fingerprint in place of `certificate_sha256`; the table under [The configuration file](#the-configuration-file) gives the rule.
- With `ech_config` set, a server that does not accept ECH ends the handshake, and `bauta` makes no retry, neither without ECH nor with the server's retry configurations.

## Version

`bauta` has a version number of its own, separate from the server's. `bauta --version` prints it, and the `bauta is listening for SOCKS5 clients` line written at start carries it as `version=`. A release of `bauta` is the tag `bauta-v<version>`, and the release workflow refuses a tag whose version is not the one the binary prints. While the version is below 1.0, a configuration key may change between minor versions.

## Logs

`bauta` writes its log to stdout. Some of what this section and [The connection to the server](#the-connection-to-the-server) describe came after `bauta` 0.6.0: the connection at start, the second and later first flights of an attempt with `flights=`, `step=`, quinn's counts on the failure and end lines, `failed_attempts=` with `refused_requests=` and `failing_for_s=`, and the sleep rule with `reason=slept` and `slept_s=`. A log of 0.6.0 has none of these fields. Surge sends the process's stdout and stderr to `/tmp/Surge-External-NAME.log`, where `NAME` is the policy's name. The `bauta is listening for SOCKS5 clients` line written at start carries `obfuscation=`, which is `true` when `server.obfuscation_key` is set, and `fec=`, which is `true` when `server.fec` is. Each new connection to the server writes `connected to the server` with `server=`, the address as configured (an IPv4-mapped address in its IPv4 form), `datapath=`, which is `network-framework` or `socket`, and `handshake_ms=`, `ech=`, `group=`, `signature=` and `flights=`, the first flights its attempt sent. `signature=` is the algorithm the server signed the handshake with, as AWS-LC names it, such as `ecdsa_secp384r1_sha384`, or `mldsa87` with `server.ml_dsa_certificate_sha256`. After the fallback `datapath=` is `socket`. For a host name without `server.socks5_proxy` it also gives the address and the interface in use, in `address=` and `interface=`; otherwise both are `-`. When attempts failed before it, the line ends with `failed_attempts=`, the attempts that failed since the last connection that succeeded, `refused_requests=`, the requests that got no connection meanwhile, and `failing_for_s=`, the seconds since the first of those failures. When that connection ends, `bauta` writes `the connection to the server ended` with `server=`, `reason=`, `code=`, `age_s=` and `goaway=`. `reason=` is `idle` when nothing came from the server for the idle timeout, 30 s at most, `slept` when `bauta` closed it because nothing came from the server for 30 s or more and the machine slept during that time, with the whole seconds slept in `slept_s=`, `peer_close` when the server closed the connection without an error, `peer_error` when it closed it with one, `local_close` when `bauta` closed it, at its stop, after GOAWAY once no tunnel held it, or after a panic in the connection's congestion controller, `reset` for a stateless reset, and `transport_error` when `bauta` found the server's QUIC at fault. `code=` is the code of the server's close in decimal, so `256` is `H3_NO_ERROR`, and the field is absent when the server sent no close. `age_s=` is the connection's age in seconds from the end of its handshake, and `goaway=` says whether the server had sent GOAWAY. The line ends with quinn's counts for the connection: `tx_datagrams=` and `tx_bytes=` sent, `rx_datagrams=` and `rx_bytes=` received, `lost_packets=`, the packets quinn declared lost, `rtt_ms=`, the smoothed round trip time when the connection ended, and `acks_sent=` and `acks_received=`, the ACK frames sent and received. They count the QUIC datagrams as quinn sends and receives them, so the 14-byte trailers and the repair datagrams of [forward error correction](#forward-error-correction) are not in them. A failed attempt writes `cannot connect to the server` with the reason, and a failure with the same reason is not written again until a connection succeeds. That line also gives `flights=`, the first flights the attempt sent, and `step=`, the step the attempt stopped in: `lookup` while it asks Surge about a host name, `retarget` while it moves the endpoint to the address or opens the SOCKS5 `UDP ASSOCIATE` for `server.socks5_proxy`, `answer` until the server's answer to the TLS ClientHello has been read, `handshake` for the rest of the QUIC handshake, which checks the server's certificate, and `h3` while it opens its HTTP/3 streams. The step is the furthest that any first flight of the attempt reached, so `handshake` says that the server answered at least one of them. The reason is the error of the last flight to fail when every flight failed. It begins with `the attempt did not finish in time` when the attempt ran out of its 10 s, and it is `the machine slept during the attempt` when the Mac slept for 20 s or more in all since the attempt began. An attempt stopped in `answer` whose reason names no close from the server read nothing from the server that it could decrypt: the server or the relay is down, the path drops the datagrams, or with obfuscation the clocks differ by more than two minutes. Only in `h3` does the line also give `rx_datagrams=` and `rx_bytes=`, the datagrams and bytes the connection had received from the server, because quinn counts nothing for a QUIC handshake in progress. When `bauta` stops during a run of failures, the `bauta stopped` line gives the same `failed_attempts=`, `refused_requests=` and `failing_for_s=`. A panic in a connection's congestion controller writes `the congestion controller stopped on a panic; closing the connection, and the next request opens a new one` with `server=` at `error`, and `bauta` closes that connection with `H3_INTERNAL_ERROR` and does not stop: the tunnels on it end, and the next request opens a new connection. The panic's own message goes to stderr, on a line that contains `panicked at`. A panic in the TLS code that AWS-LC calls during a handshake fails that one attempt, whose reason contains `TLS: an internal error`, and `bauta` does not stop; its message goes to stderr the same way. At `debug`, each tunnel writes `tunnel ended` and each UDP association writes `udp association ended`, with what it carried.

## The configuration file

`bauta` reads one TOML file, named with `--config` or `-c`. It has five tables. `[server]`, `[auth]` and `[socks5]` are required, and `[surge]` and `[log]` may be left out. Every table refuses a key it does not know, as the server's file does. Loading the file also builds the TLS configuration, so an ECHConfigList that cannot be used is refused at load time and by `--check-config`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `server.address` | string | required | The server's IP address and port, e.g. `"203.0.113.10:443"`, or a host name and port, e.g. `"proxy.example.com:443"`. A name must be a DNS host name; without `server.socks5_proxy` it is accepted on macOS only, while with `server.socks5_proxy` it is accepted on every system and sent in the SOCKS5 UDP header; see [A host name as the address](#a-host-name-as-the-address) and [An upstream SOCKS5 proxy](#an-upstream-socks5-proxy) |
| `server.socks5_proxy` | string | none | An upstream SOCKS5 proxy's IP address and port, e.g. `"127.0.0.1:1089"`, whose unauthenticated `UDP ASSOCIATE` carries every QUIC datagram to and from `server.address`. Port 0, an unspecified address, `socks5.listen`, and `server.datapath = "network-framework"` are refused; see [An upstream SOCKS5 proxy](#an-upstream-socks5-proxy) |
| `server.sni` | string | required | The name sent as SNI. It must be a DNS host name, so an IP address is refused. When the server's [`expected_sni`](configuration.md#security) is not empty, the name must be on that list |
| `server.certificate_sha256` | string | none | The SHA-256 fingerprint of the server's certificate, as `openssl x509 -noout -fingerprint -sha256` prints it: 64 hexadecimal digits in either case, with or without a colon between each pair. It is the only check made on the certificate. Exactly one of this key and `server.ml_dsa_certificate_sha256` is set: both, or neither, is refused |
| `server.ml_dsa_certificate_sha256` | string | none | In place of `server.certificate_sha256`: the fingerprint, in the same form, of the server's ML-DSA certificate, its [`ml_dsa_cert`](configuration.md#server). `volto ml-dsa-keygen` prints it in that form when it writes the certificate. Without `server.ml_dsa_algorithm`, the client offers ML-DSA-87, ML-DSA-65 and ML-DSA-44 and no other signature algorithm, so the server sends that chain. A server without a matching chain fails the handshake, and `bauta` does not try again without ML-DSA. Before the server has validated the client's address it may send three times what it has received, and the ML-DSA chain is larger than three times an ordinary first flight. So with this key `bauta` lengthens its ClientHello with a transport parameter of a kind QUIC reserves for a receiver to ignore, and sends it in four datagrams of 1200 bytes instead of two (or three datagrams with `server.ml_dsa_algorithm = "ml-dsa-44"`). That lets the server send the whole flight of a self-signed ML-DSA leaf for one name at once, and a new connection takes no more round trips than with the classical certificate. The cost is one or two more datagrams at the start of every new connection, each of which must arrive: a lost one delays the handshake by a probe timeout. A chain with an intermediate certificate, or a leaf with many names, is still larger than the server may send at once, and then a new connection takes one round trip more. The list of signature algorithms and the added transport parameter travel in the ClientHello outside ECH, so without `server.obfuscation_key` an observer that opens the first packets sees a client that offers ML-DSA alone and sends a ClientHello of about 3600 bytes (or about 2400 bytes with `"ml-dsa-44"`) |
| `server.ml_dsa_algorithm` | string | none | One of `"ml-dsa-44"`, `"ml-dsa-65"` or `"ml-dsa-87"`. Needs `server.ml_dsa_certificate_sha256`. When set, `bauta` offers only that ML-DSA signature algorithm, so a server holding an ML-DSA leaf of another level fails in handshake negotiation. `"ml-dsa-44"` also shortens the padded ClientHello from four 1200-byte datagrams to three (10800 bytes of pre-validation budget), which still fits a self-signed ML-DSA-44 leaf for any DNS name up to 64 characters. `"ml-dsa-65"` and `"ml-dsa-87"` stay at four datagrams (14400 bytes of budget) so a 64-character name fits in one flight |
| `server.datapath` | string | `"network-framework"` on macOS without `server.socks5_proxy`, `"socket"` otherwise | What carries the datagrams to the server: Network.framework flows or a plain UDP socket. `"network-framework"` is accepted on macOS only and cannot be combined with `server.socks5_proxy`; see [The datapath](#the-datapath) |
| `server.ech_config` | string | none | The ECHConfigList in base64, as `volto ech-config` prints it. With it, every handshake offers ECH and fails when the server does not accept ECH. A value that is not base64, or that holds no ECHConfig the client can use, is refused |
| `server.obfuscation_key` | string | none | The key of the server's [`obfuscation_key`](configuration.md#server), base64 of exactly 32 bytes. With it, every datagram to and from the server is masked so that a pattern matcher on the path cannot recognise it as QUIC. Both ends must have the same key, or no connection is made, and the clocks of both hosts must agree within two minutes; see [Obfuscation](#obfuscation). A value that is not base64 of 32 bytes is refused, and the error does not quote it |
| `server.fec` | bool | `false` | Asks the server to protect each connection with forward error correction. Needs `server.obfuscation_key`, and the server's `fec`; see [Forward error correction](#forward-error-correction) |
| `server.fec_burst_mb` | integer | `4` | The depth of the ceiling of the server's repairs, in megabytes: the size of a burst that stays protected whole. Every datagram of the flow drains it, not the repairs alone. Range 1..16. Needs `server.fec = true` |
| `server.fec_rate_mbps` | integer | `8` | The rate at which that ceiling refills, in megabits a second: the sustained rate under which a flow stays protected. Range 1..32. Needs `server.fec = true` |
| `server.initial_rtt_ms` | milliseconds | `333` | The round-trip time `bauta` assumes before it has measured one. Range 10..10000. Until the server's first packet arrives, a first flight that draws no answer is sent again after three times this value, and each later wait is twice the one before. The server's [`initial_rtt_ms`](configuration.md#limits) is the same setting for the packets the server sends, and neither end's value reaches the other. On a path that loses packets, take the smallest `handshake_ms` of the `connected to the server` lines, which is about one round trip, and set 1.5 to 2 times that. A value below the real round-trip time sends the first flight again when nothing was lost |
| `auth.username` | string | required | The username of one [`[auth].users`](configuration.md#auth) entry on the server. A colon is refused (RFC 7617). When the server enables `server.session_auth = true`, `bauta` authenticates once per QUIC connection and receives `502`, `503` and `504` responses on failed TCP target connects instead of an early `200` followed by a stream reset |
| `auth.password` | string | required | That entry's password |
| `socks5.listen` | string | required | The address and port of the SOCKS5 listener, e.g. `"127.0.0.1:1080"`. It must be a loopback address, IPv4 or IPv6, because the listener has no authentication |
| `surge.cli` | path | `"/Applications/Surge.app/Contents/Applications/surge-cli"` | Surge's command line program, which `bauta` runs to ask about a host name. Read only when `server.address` is a name and `server.socks5_proxy` is not set |
| `log.level` | string | `"info"` | The log filter, held to the rule of the server's [`level`](configuration.md#log). `RUST_LOG`, if set, overrides it, as on the server |

How a connection passes through the code is under [The client](architecture.md#the-client).
