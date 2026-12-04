# bauta

`bauta` is the client this repository builds beside the server, for Surge on a Mac. Surge starts it through an `external` policy and sends traffic to its SOCKS5 listener on a loopback port. `bauta` carries each SOCKS5 `CONNECT` as a CONNECT request and each SOCKS5 UDP association as CONNECT-UDP requests, all over one QUIC connection to a volto server.

## What it changes

What it changes is when the first bytes of a new tunnel leave. `bauta` answers its SOCKS5 client before the server has answered the CONNECT. The first bytes of a new TCP connection then travel right behind the request, and the wait for the server's answer, one round trip to the server, is not spent. UDP payloads also go out before the CONNECT-UDP response. For a `CONNECT`, when no connection to the server is open, the SOCKS5 answer waits until one is, so a server that cannot be reached is a SOCKS5 failure. A `UDP ASSOCIATE` is answered at once. When the server cannot be reached, the association's datagrams are dropped. A CONNECT the server refuses, such as a 407 or a 502, reaches the SOCKS5 client as a reset connection, because the SOCKS5 success answer has already gone out.

## Building

There is no release asset for `bauta`, so it is built from source, with the requirements under [Building](deployment.md#building):

```sh
cargo build --release --locked --bin bauta   # target/release/bauta
```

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

`address` is the server's IP address and port, or the relay's behind a [UDP relay](deployment.md#running-behind-a-udp-relay). It may also be a host name and a port, as under [A host name as the address](#a-host-name-as-the-address). `sni`, `certificate_sha256`, `ech_config`, `username` and `password` take the values of the policy line's `sni=`, `server-cert-fingerprint-sha256=`, `ech-config=`, `username=` and `password=`. [The configuration file](#the-configuration-file) gives the rule for each key.

The file holds the password in clear text, so make it readable by its owner alone with `chmod 600`. `bauta` warns at start and in `--check-config` when every user on the host can read the file.

### Surge

In Surge, the policy goes into the `[Proxy]` section:

```
bauta = external, exec = "/path/to/bauta", args = "--config", args = "/path/to/bauta.toml", local-port = 1080, udp-relay = true
```

`local-port` is the port of `[socks5].listen`. Surge starts the process the first time the policy is used. Surge connects to the port as soon as it has started the process, so the first request after a start can be refused. The next one works.

### A host name as the address

`server.address` may be a host name and a port, such as `"proxy.example.com:443"`, for a server or relay whose address changes. `bauta` does not resolve the name itself. At every connection attempt it runs Surge's command line program, the one `[surge].cli` names, twice: `surge-cli dns lookup NAME` for the name's addresses, then `surge-cli dump summary` for the primary interface of the address's family. It takes the first IPv4 address, or the first IPv6 address when there is no IPv4 one, and keeps neither answer for the next attempt.

The UDP socket is then bound to that interface, so its datagrams leave through it and not through Surge's virtual interface. The policy line therefore carries no `addresses` parameter, which takes IP addresses only.

This needs macOS and Surge running. On another system a name is refused when the file is loaded. When the program cannot be run, fails, or gives no address or interface, the attempt fails, and the `cannot connect to the server` line gives the reason.

### Checking the file

`--check-config` reads and checks the file, and exits without opening a socket:

```sh
/path/to/bauta --check-config --config /path/to/bauta.toml
```

A good file prints one line on stdout and exits 0. A bad one prints the reason on stderr and exits non-zero.

## What it does not do

- It checks the server's certificate by its SHA-256 fingerprint and by nothing else: not the chain, the names or the validity dates.
- It resolves no name. For a host name as the server's address it asks Surge, and only on macOS.
- Its SOCKS5 listener accepts a loopback address only, and has no authentication.
- With `ech_config` set, a server that does not accept ECH ends the handshake, and `bauta` makes no retry, neither without ECH nor with the server's retry configurations.

## Logs

`bauta` writes its log to stdout. Surge sends the process's stdout and stderr to `/tmp/Surge-External-NAME.log`, where `NAME` is the policy's name. Each new connection to the server writes `connected to the server` with `server=`, the address as configured, and `handshake_ms=`, `ech=` and `group=`. For a host name it also gives the address and the interface in use, in `address=` and `interface=`; for an IP address both are `-`. A failed attempt writes `cannot connect to the server` with the reason, and a failure with the same reason is not written again until a connection succeeds. At `debug`, each tunnel writes `tunnel ended` and each UDP association writes `udp association ended`, with what it carried.

## The configuration file

`bauta` reads one TOML file, named with `--config` or `-c`. It has five tables. `[server]`, `[auth]` and `[socks5]` are required, and `[surge]` and `[log]` may be left out. Every table refuses a key it does not know, as the server's file does. Loading the file also builds the TLS configuration, so an ECHConfigList that cannot be used is refused at load time and by `--check-config`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `server.address` | string | required | The server's IP address and port, e.g. `"203.0.113.10:443"`, or a host name and port, e.g. `"proxy.example.com:443"`. A name must be a DNS host name, and is accepted on macOS only; see [A host name as the address](#a-host-name-as-the-address) |
| `server.sni` | string | required | The name sent as SNI. It must be a DNS host name, so an IP address is refused. When the server's [`expected_sni`](configuration.md#security) is not empty, the name must be on that list |
| `server.certificate_sha256` | string | required | The SHA-256 fingerprint of the server's certificate, as `openssl x509 -noout -fingerprint -sha256` prints it: 64 hexadecimal digits in either case, with or without a colon between each pair. It is the only check made on the certificate |
| `server.ech_config` | string | none | The ECHConfigList in base64, as `volto ech-config` prints it. With it, every handshake offers ECH and fails when the server does not accept ECH. A value that is not base64, or that holds no ECHConfig the client can use, is refused |
| `auth.username` | string | required | The username of one [`[auth].users`](configuration.md#auth) entry on the server. A colon is refused (RFC 7617) |
| `auth.password` | string | required | That entry's password |
| `socks5.listen` | string | required | The address and port of the SOCKS5 listener, e.g. `"127.0.0.1:1080"`. It must be a loopback address, IPv4 or IPv6, because the listener has no authentication |
| `surge.cli` | path | `"/Applications/Surge.app/Contents/Applications/surge-cli"` | Surge's command line program, which `bauta` runs to ask about a host name. Read only when `server.address` is a name |
| `log.level` | string | `"info"` | The log filter, held to the rule of the server's [`level`](configuration.md#log). `RUST_LOG`, if set, overrides it, as on the server |

How a connection passes through the code is under [The client](architecture.md#the-client).
