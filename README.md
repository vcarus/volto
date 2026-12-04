<div align="center">

<img src="docs/assets/logo.png" width="120" alt="">

# volto

**A MASQUE proxy server in Rust: TCP and UDP tunnels over one HTTP/3 connection, for [Surge](https://nssurge.com)'s `masque` policy and [sing-box](https://sing-box.sagernet.org)'s HTTP/3 `http` outbound.**

[![CI](https://github.com/vcarus/volto/actions/workflows/ci.yml/badge.svg)](https://github.com/vcarus/volto/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vcarus/volto?display_name=tag)](https://github.com/vcarus/volto/releases/latest)
[![MSRV](https://img.shields.io/badge/rust-1.100%2B-blue)](docs/deployment.md#building)
[![Docs](https://img.shields.io/badge/docs-manual-8da0cb)](https://vcarus.github.io/volto/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[How it works](#how-it-works) · [Clients](#clients) · [Deploy](#deploy) · [Documentation](#documentation)

</div>

---

volto terminates TLS, speaks HTTP/3 to the client, and carries TCP through classic CONNECT (RFC 9114 §4.4) and UDP through CONNECT-UDP (RFC 9298). Both matter: a server that only speaks CONNECT-UDP carries almost none of an ordinary client's traffic. It runs unattended on a small Linux host, ships as a static binary, and installs, updates and rolls back with the scripts in `script/`.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/topology-dark.svg">
    <img src="docs/assets/topology-light.svg" alt="Surge opens one QUIC connection carrying CONNECT and CONNECT-UDP tunnels to volto, optionally through an L4 UDP relay; volto reaches TCP targets over plain TCP and UDP targets over plain UDP" width="880">
  </picture>
</p>

## How it works

A client opens one QUIC connection to volto and sends an HTTP/3 request for each tunnel. The `:protocol` pseudo-header picks the tunnel kind:

- **TCP**: a classic CONNECT request names `host:port`. volto connects to the target and relays the request stream's bytes both ways, with the RFC 9114 §4.4 half-close.
- **UDP**: an extended CONNECT with `:protocol: connect-udp` names the target in its path. volto relays each payload as an HTTP Datagram (RFC 9297), in a QUIC DATAGRAM frame, or in a DATAGRAM capsule on the request stream when the client sends it that way.

Every request carries HTTP Basic credentials, which are checked in constant time before anything is dialled. `Proxy-Authorization` and `Authorization` are both accepted, and a failure is answered with 407.

| Layer | What volto uses |
|---|---|
| TLS 1.3 | AWS-LC's libssl. Post-quantum key exchange only: X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768 or ML-KEM-1024. No session tickets and no 0-RTT. Optional Encrypted Client Hello. |
| QUIC | [quinn](https://github.com/quinn-rs/quinn), with volto's own BBR congestion controller. |
| HTTP/3 and QPACK | In-tree (`src/h3/`), limited to what a CONNECT proxy needs. |
| Before the handshake | A packet filter under QUIC drops, with no reply, a handshake that names none of the configured hosts, that carries an ECH extension no key opens, or that carries no ECH when ECH is required. It is off until one of those is configured. |
| Policy | Private and loopback addresses and port 25 are refused by default, and this host's own addresses always. Tunnels, name lookups and unanswered UDP packets are capped per connection. |
| Operations | `SIGHUP` reloads the configuration as a whole or not at all. `SIGTERM` drains with GOAWAY. systemd `Type=notify` and a watchdog. |

volto does not implement CONNECT-IP (RFC 9484) or a web admin panel. Its one form of traffic obfuscation is a mask on the datagrams between `bauta` and the server, under [Obfuscation](docs/configuration.md#obfuscation). [docs/architecture.md](docs/architecture.md) follows a request through the code.

## Clients

| Client | How it connects |
|---|---|
| **Surge** (iOS, macOS) | A `masque` policy. The installer prints the line. Tested with Surge for Mac 6.13.0. |
| **sing-box** 1.15.0 or newer | An `http` outbound with `"version": 3`. The installer prints the outbound. |
| [**bauta**](docs/bauta.md) (macOS) | This repository's own client: a SOCKS5 listener that Surge's `external` policy starts. It sends a new tunnel's first bytes without waiting for the server's answer. Built from source. |

Do not connect: sing-box's `masque-client` and Xray's `masque` (both speak CONNECT-IP), and any client whose TLS has no ML-KEM group (volto accepts post-quantum key exchange only).

[Clients](docs/deployment.md#clients) explains each field.

### Recommended setup

| Choice | Recommended |
|---|---|
| Key exchange | X25519MLKEM768. All the clients above offer it first, so there is nothing to set. |
| Certificate | EC P-384, signed with SHA-384. The installer makes one. |
| Trust | The certificate's SHA-256 fingerprint, pinned in each client. A public CA when you own a domain. |
| Encrypted Client Hello | On, and `require_ech = true` once every client holds the list. |

[Recommended setup](docs/deployment.md#recommended-setup) gives the reason for each row.

## Deploy

The server needs a Linux host (`x86_64` or `aarch64`) with systemd and one open UDP port. It has no TCP listener.

### Install

On a fresh Ubuntu host:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --enable-timer --username yourname
```

The script downloads the newest release for the host's architecture and verifies its signature and checksum. It then creates the `volto` system user, generates a self-signed certificate and a 144-bit password, writes `/etc/volto/config.toml`, and installs and starts the systemd unit. It ends by printing a Surge policy line and a sing-box outbound:

```
volto = masque, 203.0.113.10, 443, sni=volto.internal, server-cert-fingerprint-sha256=AA:BB:…:FF, username=yourname, password=…
```

`--sni`, `--port` and `--password` change the defaults; [Installing](docs/deployment.md#installing) lists every flag, and the routes from a release tarball and from source.

- **Carry the fingerprint to each client over a channel you trust.** It is the only trust anchor. Never replace it with `skip-cert-verify`. For a certificate from a public CA, see [Certificates](docs/deployment.md#certificates).
- **Open the UDP port** in any firewall or cloud security group in front of the host.
- **`--enable-timer`** installs `volto-deploy` and a daily timer. Each run installs a newer release if there is one, and restores the previous binary when the new one does not start. To pin or roll back, run `sudo volto-deploy --tag vX.Y.Z` and disable the timer; see [Updating](docs/deployment.md#updating).

### Enable Encrypted Client Hello

With ECH, the client encrypts the name it connects to, and only a public name of your choice is sent in the clear. On a first install, add one flag to the command above:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --enable-timer --username yourname --ech-public-name public.example
```

The policy line then carries `ech-config=`, and the sing-box outbound an `ech` object.

On a host that is already installed, generate the key on the host:

```sh
sudo volto ech-keygen --public-name public.example --out /etc/volto/ech.pem
```

Then set `ech_key = "/etc/volto/ech.pem"` under `[server]` in `/etc/volto/config.toml`, and run `sudo systemctl reload volto`.

`ech-keygen` prints the ECHConfigList, and `volto ech-config /etc/volto/ech.pem` prints it again. Add it to the Surge policy as `ech-config=<list>`. Choose a public name that says nothing about this server, and keep the list as private as the password: volto never publishes it.

Once every client connects with ECH, `require_ech = true` under `[security]` makes the port silent to everyone else. [Encrypted Client Hello](docs/deployment.md#encrypted-client-hello) gives the order of steps, key rotation, and the sing-box form.

### Configure

Only `[server]` is required. [script/config.example.toml](script/config.example.toml) is the commented example the installer starts from, and [docs/configuration.md](docs/configuration.md) is the reference for every key. Configuration keys and command-line arguments are stable within a major version, and a file written for 1.x loads on 2.x ([the rules](docs/configuration.md#what-is-stable)).

## Documentation

| Page | What is in it |
|---|---|
| [The manual](https://vcarus.github.io/volto/) | The four pages below as one searchable book, rebuilt from `main` on every push. |
| [docs/deployment.md](docs/deployment.md) | Installing, clients, certificates, ECH, relays, updating and rollback, systemd, firewall, reloads, resource limits, fail2ban, building from source. |
| [docs/configuration.md](docs/configuration.md) | Every key, its default, and what it costs to change. Log lines, `--check-config` and `--diagnostics`. |
| [docs/bauta.md](docs/bauta.md) | The client `bauta`: building it, setting it up under Surge, its configuration file and its log. |
| [docs/architecture.md](docs/architecture.md) | How a request becomes a tunnel, the in-tree HTTP/3 layer, and how the code is tested. |
| [API docs](https://vcarus.github.io/volto/api/) | The crate's rustdoc, rebuilt from `main` on every push. |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability privately. |

## License

MIT. See [LICENSE](LICENSE).
