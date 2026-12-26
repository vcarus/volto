//! Volto, a MASQUE proxy server.
//!
//! Volto terminates HTTP/3 over QUIC and proxies client traffic:
//!
//! * **TCP** via classic CONNECT tunnels (RFC 9114 §4.4).
//! * **UDP** via CONNECT-UDP (RFC 9298) + HTTP Datagrams (RFC 9297).
//!
//! # Module layout
//!
//! * [`alloc`]: the global allocator the binary installs, mimalloc on musl.
//! * [`auth`]: HTTP Basic authentication of CONNECT requests.
//! * `base64`: standard base64, both directions (a private module).
//! * [`config`]: TOML configuration and its validation.
//! * [`policy`]: the destination ACL: which targets may be reached.
//! * [`tls`]: certificate/key loading and the server's TLS, volto's own quinn provider on AWS-LC's
//!   libssl with optional ECH.
//! * [`gate`]: the SNI gate: which handshakes reach quinn at all.
//! * `names`: the host-name list both SNI gates accept, and the host-name rule (a private module).
//! * [`hello`]: the ClientHello parser the gate, the TLS provider and the tests share.
//! * `jitter`: bounded uniform random sampling for timer jitter and handshake size randomization
//!   (a private module).
//! * [`quic`]: the QUIC endpoint, transport parameters and the accept loop.
//! * [`quicapi`]: the facade over quinn, and the only file that names it.
//! * `congestion`: the default `bbr` controller, volto's own (a private module).
//! * `fec`: forward error correction for the datagrams of a protected flow: the sliding window
//!   code of RFC 8681, the sender's and the receiver's state, and the rule for how many repairs to
//!   send (a private module). The socket layer that uses it, and the extension that turns it on for
//!   one connection, are in [`quic`].
//! * [`shutdown`]: the graceful-shutdown signal shared by endpoint and connections.
//! * [`subscriber`]: the log subscriber both binaries install.
//! * [`systemd`]: the service manager's notification protocol: readiness and the watchdog's
//!   keep-alive.
//! * [`h3`]: HTTP/3 (RFC 9114) for a proxy: framing, QPACK, the control stream, request streams,
//!   and the routing of inbound HTTP Datagrams to the stream each one names.
//! * [`h3api`]: the facade over that layer, and the only HTTP/3 vocabulary the rest of the crate
//!   uses.
//! * `conn`: per-connection driving and request dispatch (a private module).
//! * [`capsule`]: the Capsule Protocol (RFC 9297 §3) incremental decoder.
//! * [`datagram`]: HTTP Datagram payload coding (RFC 9297).
//! * [`varint`]: QUIC varints, and the type-and-length header of frames and capsules.
//! * [`net`]: explicit name resolution and UDP socket setup.
//! * `percent`: percent-encoding and decoding for the CONNECT-UDP URI template (a private module).
//! * [`logfmt`]: how a log field spells a value, and the bounds, escaping and sampling applied to
//!   what a peer can put in a log line.
//! * [`tunnel`]: request routing, the per-connection context and the tunnels.
//! * [`client`]: `bauta`, the client: a SOCKS5 listener whose connections are carried as CONNECT
//!   tunnels to a server.
//!
//! # Security status
//!
//! Requests are authenticated ([`auth`]) and destinations are filtered ([`policy`]), but both are
//! **configuration-dependent**: an empty `[auth].users` is an open proxy, and the `[security]`
//! defaults leave the SNI [`gate`] off, because turning it on without knowing the name is a server
//! nobody can reach. The [`config`] module doc lists the defaults.

// No `unsafe` in the server outside one module. The raw socket and resource calls it needs go
// through the safe wrappers of rustix and socket2: rustix carries `getrlimit` for the startup fd
// check and `IP_MTU_DISCOVER` for the DF bit, and socket2 carries `SO_RCVBUF` and `SO_SNDBUF` on
// the endpoint socket and the vectored read of a target socket in `tunnel::udp`. nix carries
// `IP_BIND_ADDRESS_NO_PORT` for the own-address probe on Linux.
//
// The exception is `tls::awslc`, the binding to AWS-LC's libssl that runs the server's TLS (D115).
// rustls has no server-side ECH, and no safe Rust crate wraps libssl's QUIC and ECH interfaces, so
// the provider calls them through `aws-lc-sys` and carries `#[allow(unsafe_code)]`, which `tls.rs`
// declares on that one module. That is why this is `deny` and not `forbid`: `forbid` cannot be
// lifted for one module. Any other `allow(unsafe_code)` in `src/` is a change to this paragraph,
// and `tests/it_release_assets/` holds the crate to it. `bin/volto/main.rs` keeps `forbid`, since
// the binary calls the library only.
#![deny(unsafe_code)]
// `warn`, not `deny`: CI runs clippy and rustdoc with `-D warnings`. Not `[lints]` in `Cargo.toml`,
// which would reach `tests/` and `fuzz/`.
#![warn(missing_docs)]
#![doc(html_logo_url = "https://vcarus.github.io/volto/assets/logo.png")]
#![doc(html_favicon_url = "https://vcarus.github.io/volto/theme/favicon.png")]

pub mod alloc;
pub mod auth;
mod base64;
pub mod capsule;
pub mod client;
pub mod config;
mod congestion;
mod conn;
pub mod datagram;
pub(crate) mod fec;
pub mod gate;
pub mod h3;
pub mod h3api;
#[doc(hidden)]
pub mod hello;
mod jitter;
pub mod logfmt;
mod names;
pub mod net;
mod percent;
pub mod policy;
pub mod quic;
pub mod quicapi;
pub mod shutdown;
pub mod subscriber;
pub mod systemd;
pub mod tls;
pub mod tunnel;
pub mod varint;

#[cfg(test)]
mod formal;
#[cfg(kani)]
mod kani;

/// The receiver of `fec`, for the fuzz target `fec`.
#[doc(hidden)]
pub use fec::Decoder as FecDecoder;

/// The sender of `fec`, for the fuzz target `fec`.
#[doc(hidden)]
pub use fec::FecEncoder;

/// The `bbr` congestion controller without quinn, for the fuzz target `controller`.
#[doc(hidden)]
pub use congestion::Driven as DrivenController;
