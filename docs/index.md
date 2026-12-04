<p align="center"><img src="assets/logo.png" width="96" alt=""></p>

# volto

This manual covers volto, a MASQUE proxy server written in Rust. One QUIC connection from the client carries TCP through classic CONNECT (RFC 9114 §4.4) and UDP through CONNECT-UDP (RFC 9298, HTTP Datagrams per RFC 9297), both dispatched by the `:protocol` pseudo-header. It terminates TLS itself, runs unattended on a small Linux host, reloads certificates and credentials on `SIGHUP`, and ships as a static binary. It is built to interoperate with Surge's `masque` policy, and sing-box 1.15.0 or newer reaches it through its `http` outbound over HTTP/3 (see [sing-box](deployment.md#sing-box)).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/topology-dark.svg">
    <img src="assets/topology-light.svg" alt="Surge opens one QUIC connection carrying CONNECT and CONNECT-UDP tunnels to volto, optionally through an L4 UDP relay; volto reaches TCP targets over plain TCP and UDP targets over plain UDP" width="880">
  </picture>
</p>

## Install

One command on a fresh Ubuntu host downloads, verifies, installs and starts the newest release, and prints a ready-to-paste Surge policy line and sing-box outbound. The command, every flag and the other routes are under [Installing](deployment.md#installing), and Encrypted Client Hello under [Encrypted Client Hello](deployment.md#encrypted-client-hello).

## This manual

- [Configuration](configuration.md): every key, its default, and what it costs to change.
- [Deployment](deployment.md): installing, clients, certificates, ECH, relays, updating and rollback, systemd, firewall, reloads, resource limits, fail2ban, building from source.
- [bauta](bauta.md): the client this repository builds, its setup under Surge, its configuration file and its log.
- [Architecture](architecture.md): how a request becomes a tunnel, the in-tree HTTP/3 layer, and how the code is tested.

## Reference

- [API documentation](https://vcarus.github.io/volto/api/): the crate's rustdoc, rebuilt from `main` on every push.
- [Source repository](https://github.com/vcarus/volto): the code, the issue tracker, and the tracked copy of these pages.
- [Releases](https://github.com/vcarus/volto/releases): static musl binaries for `x86_64` and `aarch64`, with a signed `SHA256SUMS`.
- [Security policy](https://github.com/vcarus/volto/blob/main/SECURITY.md): how to report a vulnerability privately.
