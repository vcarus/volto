//! CONNECT-UDP tunnels (RFC 9298) over HTTP Datagrams (RFC 9297).
//!
//! # Shape of a session
//!
//! A CONNECT-UDP request opens a *session*: one request stream plus one
//! connected UDP socket. Unlike a TCP tunnel, the payload does not travel on the
//! request stream. It travels in QUIC DATAGRAM frames shared by every session
//! on the connection, each tagged with the Quarter Stream ID of its request
//! stream. So a session needs three things pumped at once:
//!
//! * inbound datagrams, delivered by the HTTP/3 connection's router through the
//!   channel this session claimed for its Quarter Stream ID;
//! * outbound packets read from the UDP socket;
//! * the request stream itself, which carries capsules and the close signal.
//!
//! # Deliberate asymmetries
//!
//! * The 2xx is sent **immediately** after the socket is ready (RFC 9298 §3.1):
//!   UDP has no handshake, so waiting for the target to answer would hang.
//! * Name resolution happens **before** the 2xx, so an unresolvable target is
//!   refused rather than becoming a silent black hole.
//! * The session is registered for datagram delivery **before** that resolution,
//!   so the packets a client is allowed to send optimistically (RFC 9298 §5) are
//!   buffered instead of dropped, and discarded with the session if the request
//!   is refused.
//! * An oversized outbound packet is **dropped**, never downgraded to a capsule
//!   (RFC 9298 §6.1).
//! * On the capsule fallback, a write to the client that does not complete
//!   within one idle timeout ends the session by **resetting** the request
//!   stream rather than finishing it. `Session::forward_to_client` says why,
//!   and that is also why the idle timeout covers only the wait for work and
//!   not the work.
//! * Closing the socket also closes the request stream, and vice versa
//!   (RFC 9298 §3.1). A half-open UDP session has no meaning.

use crate::h3api::{Request, Stream};
use crate::tunnel::Context;

mod block;
mod path;
mod session;
mod setup;

pub use block::RECV_BLOCK_SIZE;
use session::Session;
use setup::establish;
pub use setup::{WELL_KNOWN_PREFIX, parse_target, validate};

/// Establishes a UDP tunnel for a `connect-udp` request and runs it.
pub async fn run(req: &Request, mut stream: Stream, ctx: &Context) {
    let Some((socket, inbound)) = establish(req, &mut stream, ctx).await else {
        return;
    };

    let mut session = Session::new(stream, socket, inbound, ctx);
    session.run().await;

    // The drop of `session` writes the close line.
    debug_assert!(
        session.record.ended.is_some(),
        "every way out of `Session::run` names its ending"
    );
}
