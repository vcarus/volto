//! HTTP/3 (RFC 9114) for a proxy, implemented in the tree.
//!
//! There are two halves. The server half accepts request streams, decodes a request, sends a
//! response, moves body bytes, and hands each inbound HTTP Datagram to the request stream it names.
//! The client half (`client`) performs the handshake as a client, sends classic and extended
//! CONNECT requests, reads their responses, and moves the tunnel's bytes and HTTP Datagrams. Both
//! halves share the connection's state and tasks (`handle` and `control`), and each applies the
//! rules of its own role. There is no server push, no WebTransport, and no QPACK dynamic table.
//! Each of them is either unreachable for a CONNECT proxy or refused as a protocol violation, so
//! leaving them out costs no conformance. The reasons for an in-tree layer are in D75.
//!
//! # Layout
//!
//! * [`error`]: the RFC 9114 §8.1 codes, and the two error types the rest of the crate sees.
//! * [`huffman`]: RFC 7541 Appendix B, decoding only.
//! * [`qpack`]: RFC 9204 field sections against the static table.
//! * [`frame`]: RFC 9114 §7 framing, incremental and copy-free for DATA, with one bounded
//!   read-ahead on a tunnel ([`frame::READ_AHEAD_CHUNKS`]).
//! * [`settings`]: the SETTINGS payload each half sends and the parser of the peer's (RFC 9114
//!   §7.2.4).
//! * [`message`]: what a request and a response are made of: a status, a method, field lines.
//! * `handle`: what both halves share: the connection's state, the handle every stream and task
//!   holds, the view of the peer's SETTINGS, and the handshake.
//! * [`connection`]: the server half: its handshake, accepting request streams, and GOAWAY.
//! * `control`: the two tasks that serve what the peer sends outside its request streams: one for
//!   its unidirectional streams, with the control stream's rules and the QPACK stream checks, and
//!   one for its HTTP Datagrams.
//! * `router`: inbound HTTP Datagram routing (RFC 9297), and the hold for datagrams that arrive
//!   before their session.
//! * [`request`]: a decoded field section checked and turned into a request.
//! * [`response`]: a decoded field section checked and turned into a response, for the client half.
//! * `client`: the client half: the handshake as a client, a classic or extended CONNECT, and the
//!   reading of its response.
//! * `stream`: one request stream, from its HEADERS to its last byte.
//! * `answers`: the count of answers being written on a connection, the room in the send window it
//!   opens, and the hold it puts on relays (D136).
//!
//! The integration suite's client is built on these same modules (`tests/common/h3client.rs`), and
//! so is the client half. Only the `interop` CI job, which drives the server with independent
//! clients, checks that this server reads the wire the way a peer does. The `bauta` binary is built
//! on the client half. The same job runs that binary against independent servers
//! (`tests/interop/bauta/`): quic-go's HTTP/3 server for classic CONNECT, and masque-go's proxy for
//! CONNECT-UDP.
//!
//! # Design rules
//!
//! * **Nothing is generic over the QUIC layer.** The types are `quinn`'s. `quinn::SendStream` and
//!   `quinn::RecvStream` are held directly, so their `Drop` behaviour (a finish on the send side,
//!   `STOP_SENDING` on the receive side) is what `tunnel::tcp` reasons about.
//! * **The peer's state is shared, not polled.** One background task per connection accepts every
//!   unidirectional stream, each then read by a task of its own, and another reads every datagram,
//!   so the peer's SETTINGS take effect when they arrive rather than the next time a request is
//!   accepted.
//! * **A connection error is a `quinn::Connection::close`.** RFC 9114 §8 makes an HTTP/3 connection
//!   error a QUIC CONNECTION_CLOSE carrying the HTTP/3 code, which is what that call sends. Every
//!   operation still in flight then fails on its own.

pub(crate) mod answers;
pub(crate) mod client;
pub mod connection;
mod control;
pub mod error;
pub mod frame;
mod handle;
pub mod huffman;
pub mod message;
pub mod qpack;
pub mod request;
pub mod response;
mod router;
pub mod settings;
pub(crate) mod stream;

/// The control stream's and the QPACK streams' rules without a connection, for the fuzz target
/// `control`.
#[doc(hidden)]
pub use control::Rules as ControlRules;

use error::Code;

use crate::quicapi;

// This rule has no single owner, so it is quoted here once. `frame` skips a frame type it does not
// know and ignores a SETTINGS identifier it has never seen. `stream` and `control` pass over the
// resulting `Item::Skipped`.
//
//= https://www.rfc-editor.org/rfc/rfc9114#section-9
//# Implementations MUST ignore unknown or unsupported values in all
//# extensible protocol elements.

/// Largest field section this server will decode, in bytes.
///
/// Advertised as `SETTINGS_MAX_FIELD_SECTION_SIZE`, so a client that respects SETTINGS never sends
/// more, and enforced on receipt so one that does not gets no further than this. A CONNECT
/// request's fields are a couple of hundred bytes, so this leaves three hundred times the room a
/// legitimate request needs.
///
/// The unit is the size formula of RFC 9114 §4.2.2: name plus value plus 32 bytes for each field.
///
/// What a decoded section costs is in D99. The request task drops the section before the request's
/// answer is written, and a tunnel keeps only its target
/// (`tests/it_bounds.rs::a_tunnel_holds_none_of_its_requests_field_section` weighs it).
pub const MAX_FIELD_SECTION_SIZE: u64 = 64 * 1024;

/// Most encoded frame payload one connection may hold buffered at once, in bytes (D77).
///
/// [`MAX_FIELD_SECTION_SIZE`] bounds one frame. This bounds their sum, and the two are reached by
/// different peers. A client held to the per-frame bound may still open every request stream its
/// transport parameters allow, announce a 64 KiB HEADERS frame on each and stop one byte short of
/// finishing any of them. That breaks no rule on any single stream, and the frames must be held
/// because they cannot be acted on piecewise. D76 bounds how long one stream may wait; this bounds
/// how much waiting costs.
///
/// What is counted is the announced length of the frames being buffered *at one moment*: sixteen
/// concurrent field sections of the largest advertised size fill it and the seventeenth does not
/// fit. A peer that reaches it loses that one request, which is answered with 431 and stopped
/// (`frame::BufferBudget::charge`). The connection and every tunnel on it carry on. The value
/// bounds memory at a moment, not a rate, so it is a constant here and not a setting in `[limits]`.
///
/// The peer's control stream is not counted here; `frame::BufferBudget::unshared` says why.
///
/// The unit is encoded octets as they arrived, the same count `frame::MAX_BUFFERED_FRAME` applies
/// per frame. It is not RFC 9114 §4.2.2's field-section size, which is what
/// [`MAX_FIELD_SECTION_SIZE`] measures.
pub const HEADERS_BUFFER_BUDGET: usize = 1024 * 1024;

/// An HTTP/3 error code as the QUIC application error code that carries it.
///
/// RFC 9114 §8 defines the two to be the same number; every registered code is far below the varint
/// maximum, so the conversion cannot fail for anything this server sends.
///
/// Public because the suite's client resets streams with the same codes.
pub fn varint(code: Code) -> quicapi::VarInt {
    quicapi::VarInt::from_u64(code.value()).unwrap_or(quicapi::VarInt::MAX)
}
