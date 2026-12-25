<p align="center"><img src="assets/logo.png" width="96" alt=""></p>

# volto

volto is a MASQUE proxy server in Rust that multiplexes TCP via classic CONNECT (RFC 9114 §4.4) and UDP via CONNECT-UDP (RFC 9298, HTTP Datagrams per RFC 9297) over one HTTP/3 connection. It terminates TLS 1.3 directly, reloads certificates and credentials on `SIGHUP`, and ships as a static Linux binary. It interoperates with Surge's `masque` policy, sing-box 1.15.0 or newer (`http` outbound at `"version": 3`), and its companion macOS client [`bauta`](bauta.md).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/topology-dark.svg">
    <img src="assets/topology-light.svg" alt="Surge opens one QUIC connection carrying CONNECT and CONNECT-UDP tunnels to volto, optionally through an L4 UDP relay; volto reaches TCP targets over plain TCP and UDP targets over plain UDP" width="880">
  </picture>
</p>

## Install

A single command on Debian or Ubuntu downloads, verifies, installs and starts the latest release, then prints ready-to-paste Surge and sing-box configurations. See [Installing](deployment.md#installing) for all installation paths and [Encrypted Client Hello](deployment.md#encrypted-client-hello) for ECH setup.

## This manual

- [Configuration](configuration.md): every TOML key, its default, practical tuning rules, log events, `--check-config` and `--diagnostics`.
- [Deployment](deployment.md): installation, clients, certificates, ECH, UDP relays, updates and rollback, systemd, reloads, OS limits, fail2ban and building.
- [bauta](bauta.md): getting, configuring and operating the companion client under Surge.
- [Architecture](architecture.md): internal request flow, protocol layers, congestion control, memory bounds and verification suites.

## Reference

- [API documentation](https://vcarus.github.io/volto/api/): crate rustdoc rebuilt from `main`.
- [Source repository](https://github.com/vcarus/volto): source code, issue tracker and tracked documentation.
- [Releases](https://github.com/vcarus/volto/releases): static musl archives for `x86_64` and `aarch64` with signed `SHA256SUMS`.
- [Security policy](https://github.com/vcarus/volto/blob/main/SECURITY.md): private vulnerability reporting instructions.
