//! TCP CONNECT tunnels (RFC 9114 §4.4).
//!
//! This file sets a tunnel up: it parses and admits the target, walks the target's addresses,
//! writes the 200 before or after the connect (`establish` says when), and writes the established
//! line or the line of a setup that failed. The `relay` module carries the bytes once the tunnel is
//! set up, and its doc holds the close semantics of both directions and what bounds their waits.

use std::io;

use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::h3api::{Code, Fields, Status, Stream};
use crate::tunnel;
use crate::tunnel::Context;

mod relay;

pub(crate) use relay::ready_for_read;
pub use relay::{RELAY_BLOCK_SIZE, RELAY_BUF_SIZE};
use relay::{Teardown, abort_target, relay};

/// Establishes a TCP tunnel to `authority` and relays until both directions end.
///
/// Boxing [`establish`] frees the DNS lookup and staggered address-walk state machine as soon as
/// the target connects instead of keeping its variant inline inside the long-lived tunnel task for
/// the entire relay lifetime.
pub(crate) async fn run(authority: &str, mut stream: Stream, ctx: &Context) {
    let Some(tcp) = Box::pin(establish(authority, &mut stream, ctx, TcpStream::connect)).await
    else {
        return;
    };
    relay(authority, stream, tcp, ctx).await;
}

/// Parses and admits the target, answers the 200 and connects to it, or answers the refusal and
/// returns `None`.
///
/// A step of its own so that what the setup holds (the host, the address lists, the other family's
/// lookup) is dropped before the relay starts. `dial` opens one connection to one address:
/// `TcpStream::connect`, or a test's stand-in that decides when the target answers.
///
/// # When the 200 goes out
///
/// With `[limits] answer_before_connect` on, the default, the 200 is sent as soon as the target is
/// admitted, and the walk over its addresses runs after it (D135). A client that sends its first
/// bytes only after the 200 then sends them while the target connects, which saves each new tunnel
/// the shorter of the connect and the client's round trip. That order is ours. RFC 9114 §4.4 puts
/// the answer after the connect: "Once this connection is successfully established, the proxy sends
/// a HEADERS frame containing a 2xx series status code to the client". With the key off, or once
/// peer SETTINGS have negotiated `[server] session_auth` (where `bauta` sends its first bytes
/// without waiting for the 200, D139, D167), this function keeps that order without waiting on
/// unread SETTINGS.
///
/// Every refusal [`tunnel::admit_target`] makes comes before the 200 in both orders, so a denied
/// port, a prohibited address and a name that does not resolve are answered with their status and
/// `Proxy-Status` either way. What changes is the answer to a connect that fails. Once a 200 has
/// gone out no other status can follow it, so the stream is ended the way the relay ends it for a
/// target that fails, which is §4.4's own signal for an error on the TCP connection: "A TCP
/// connection error is signaled by abruptly terminating the stream. A proxy treats any error in the
/// TCP connection, which includes receiving a TCP segment with the RST bit set, as a stream error
/// of type H3_CONNECT_ERROR." A failure of this host's own gets `H3_INTERNAL_ERROR` instead; see
/// [`end_after_the_200`].
///
/// # The established line
///
/// The three times are what the client waited for on this side, beyond its own round trip.
/// `resolve_ms` is the wait for a lookup slot plus the lookup, zero for an IP literal, and any
/// later wait for the other family's lookup. `connect_ms` is the walk over the target's addresses
/// up to the one that accepted, failed attempts included, less that later wait. `attempts` is how
/// many of the target's addresses the walk started, the one that accepted included. A value above
/// one says that an earlier address failed, or had not answered within
/// `tunnel::CONNECT_ATTEMPT_DELAY` of its start (D128), or within
/// `tunnel::REMEMBERED_ATTEMPT_DELAY` for an address that recently did not answer (D134).
/// `setup_ms` runs from the start of this function to the later of two moments, the 200 having been
/// written and the target having answered, so it holds both times. In RFC 9114 §4.4's order the
/// later is the 200, and the rest is its write. With the 200 sent early (D135) the later is the
/// target's answer, and the rest is the early write of the 200. Either way the line is written once
/// the target has answered. With the 200 sent early, the client's first bytes travel during the
/// connect, so only the part of `connect_ms` longer than the client's round trip delays them.
async fn establish<D, F>(
    authority: &str,
    stream: &mut Stream,
    ctx: &Context,
    dial: D,
) -> Option<TcpStream>
where
    D: Fn(std::net::SocketAddr) -> F,
    F: Future<Output = io::Result<TcpStream>>,
{
    let stream_id = stream.id();
    // The start of what the established line reports as `setup_ms`.
    let started = tokio::time::Instant::now();

    let (host, port) = match split_authority(authority) {
        Ok(target) => target,
        Err(reason) => {
            debug!(
                stream_id,
                authority = crate::logfmt::bounded(authority).as_ref(),
                reason,
                "malformed CONNECT authority"
            );
            tunnel::refuse(stream, Status::BAD_REQUEST).await;
            return None;
        }
    };

    // Port policy, resolution and destination policy, in that order and with every refusal already
    // answered by the time this returns; see [`tunnel::admit_target`]. An accepted TCP tunnel
    // carries no response fields of its own, so the 200-then-close path is handed an empty list.
    let tunnel::Admitted {
        addresses: first,
        later,
        resolve,
        ..
    } = tunnel::admit_target(host, port, started, ctx, stream, Fields::new).await?;
    let later = later.map(|other| {
        tunnel::later_addresses(other, &ctx.resolver, None, |addresses| {
            tunnel::usable_addresses(ctx, stream_id, host, port, addresses).addresses
        })
    });

    // D135: the 200 before the connect. Once peer SETTINGS have negotiated `session_auth` (already
    // read on every credential-less stream and after startup SETTINGS, D167), keep RFC 9114 §4.4's
    // order even when `answer_before_connect` is on, without waiting on unread SETTINGS so a peer
    // that asked for no extension is never delayed (D139). Nothing reads the request stream from
    // here until `relay` splits it, so bytes the client sends behind the 200 while the target
    // connects stay in the QUIC stream's receive window, under its flow control, where bytes sent
    // behind the request HEADERS can already wait. Nothing is buffered here for them.
    let early = ctx.answer_before_connect && !ctx.session_active();
    if early && !answer_ok(stream).await {
        // No address has been dialled, so the fields are the ones that exist here. `setup_ms` ends
        // when the write of the 200 failed or was given up.
        debug!(
            remote = %ctx.remote,
            stream_id,
            authority,
            resolve_ms = resolve.as_millis(),
            setup_ms = started.elapsed().as_millis(),
            "tcp tunnel not established: the 200 was not sent"
        );
        return None;
    }

    // Bounded because the slot and the descriptor are held for the walk, and a target that drops
    // SYNs would hold them for the kernel's two minutes of retries. A client reset mid-connect is
    // not noticed; the bound makes that acceptable. An attempt started beside another holds a slot
    // of this connection's quota for its descriptor, and gives it back when it is no longer in
    // flight (D128). An address that recently did not answer is tried after the target's others,
    // and what this walk learns about its addresses goes back into the server's table (D134).
    let (walk, walked) = tunnel::timed(ctx.slow_addresses.walk(
        first,
        later,
        ctx.connect_timeout,
        dial,
        || ctx.quota.acquire(),
        CONNECT_FAILED,
    ))
    .await;
    // A wait for the other family's lookup with no attempt in flight is lookup time, so it moves
    // from `connect_ms` to `resolve_ms`.
    let resolve = resolve.saturating_add(walk.waited);
    let connect = walked.saturating_sub(walk.waited);
    let allowed = walk.addresses;
    let attempts = walk.attempts;
    // `Walk::reached` is always `Some` on `Ok`; reusing it avoids a per-tunnel `getpeername(2)`.
    let target = walk.reached;
    let tcp = match walk.result {
        Ok(tcp) => Reached(Some(tcp)),
        Err(failure) => {
            // Counted and logged the same in both orders: the failed setup and the time the client
            // waited for its answer.
            ctx.failed_setups.connect(resolve.saturating_add(connect));
            debug!(
                remote = %ctx.remote,
                stream_id,
                authority,
                allowed = %crate::logfmt::addresses(&allowed),
                error = %failure.error,
                // The times of the established line, for a setup that ended here: what the client
                // waited before its refusal, or before its stream was reset after an early 200.
                resolve_ms = resolve.as_millis(),
                connect_ms = connect.as_millis(),
                attempts,
                "failed to connect to target"
            );
            if early {
                // The 200 is out, so no status can follow it.
                end_after_the_200(stream, &failure);
            } else {
                // RFC 9114 §4.4's order: the connection was not established, so no 2xx was sent,
                // and the answer is a non-2xx status. Which non-2xx follows from the RFC 9209 type,
                // so a timeout is a 504 and an unreachable target a 503 rather than all of them
                // 502, and the answer names the address that failed.
                tunnel::refuse_unreachable(stream, &failure).await;
            }
            return None;
        }
    };

    // A proxy should not add Nagle delay on top of whatever the endpoints do.
    if let Err(error) = tcp.stream().set_nodelay(true) {
        debug!(stream_id, %error, "failed to set TCP_NODELAY on the target socket");
    }

    // In RFC 9114 §4.4's order, a 200 that did not land, by failure, by lapse or by the task being
    // ended during the write, leaves a target connection that will carry nothing. Every one of
    // those returns or is dropped here without `established`, so [`Reached`]'s drop resets the
    // target.
    if !early && !answer_ok(stream).await {
        // The established line's fields at debug, for a target that was reached for a client that
        // did not take the answer. `setup_ms` ends when the write of the 200 failed or was given
        // up, so a client that had stopped waiting shows here with the time it had waited.
        debug!(
            remote = %ctx.remote,
            stream_id,
            authority,
            target = %crate::logfmt::or_dash(target),
            resolve_ms = resolve.as_millis(),
            connect_ms = connect.as_millis(),
            attempts,
            setup_ms = started.elapsed().as_millis(),
            "tcp tunnel not established: the 200 was not sent"
        );
        return None;
    }

    // Written once the target has answered. "The established line" above defines its fields.
    info!(
        log_id = "rr3u3t70",
        remote = %ctx.remote,
        stream_id,
        authority,
        target = %crate::logfmt::or_dash(target),
        resolve_ms = resolve.as_millis(),
        connect_ms = connect.as_millis(),
        attempts,
        setup_ms = started.elapsed().as_millis(),
        "tcp tunnel established"
    );
    Some(tcp.established())
}

/// The target the walk reached, for as long as [`establish`] holds it.
///
/// Dropping it resets the target, and [`Self::established`] is the one way to let it go without a
/// reset. In RFC 9114 §4.4's order the 200 is written while this is held, and a 200 that does not
/// land leaves a connection that will carry nothing: §4.4 asks for it to be closed with a reset
/// (quoted at [`abort_target`]). That covers the write that fails, the write that lapses, and the
/// task ended from outside during the write, which is the reason the reset is in a drop, as it is
/// for `UploadHalf` in [`mod@relay`]. With the 200 sent before the connect (D135), nothing awaits
/// while this is held.
struct Reached(Option<TcpStream>);

impl Reached {
    /// The target connection.
    fn stream(&self) -> &TcpStream {
        self.0
            .as_ref()
            .expect("the stream is taken out only by `established`, which consumes the wrapper")
    }

    /// The tunnel is established: the target goes to the relay.
    fn established(mut self) -> TcpStream {
        self.0
            .take()
            .expect("the stream is taken out only here, and this consumes the wrapper")
    }
}

impl Drop for Reached {
    fn drop(&mut self) {
        if let Some(tcp) = self.0.take() {
            abort_target(&tcp);
        }
    }
}

/// Writes a CONNECT's 200 and answers whether it reached the stream.
///
/// Bounded as every refusal is, for the reason [`tunnel::respond`] gives: the pumps do not exist
/// until this write returns. One call site for each order in [`establish`], with the same two debug
/// lines.
async fn answer_ok(stream: &mut Stream) -> bool {
    tunnel::respond(
        stream,
        Status::OK,
        Fields::new(),
        "failed to send 200 for CONNECT",
        "gave up on a 200 for CONNECT the peer would not take",
    )
    .await
}

/// Ends a request stream whose 200 has gone out and whose target could not be reached: the sending
/// side is reset and the receiving side stopped, both with one code (D135).
///
/// A failure of the target's gets the code [`Teardown::code`] gives a target error, the one the
/// relay puts on both halves when a target fails after the tunnel has started. RFC 9114 §8.1
/// defines that code for the target's connection: "H3_CONNECT_ERROR (0x010f): The TCP connection
/// established in response to a CONNECT request was reset or abnormally closed." A failure of this
/// host's own (no descriptor, source port or memory to dial with) says nothing about the target.
/// It is the class that RFC 9114 §4.4's order answers with 500 `proxy_internal_error` (D89), and
/// here it gets §8.1's "H3_INTERNAL_ERROR (0x0102): An internal error has occurred in the HTTP
/// stack."
///
/// The stream is whole here rather than split, so its two ends are closed through
/// [`Stream::reset`] and [`Stream::stop_receiving`]. No second HEADERS frame and no DATA are sent.
/// The reset leaves at once whatever flow-control credit the client grants, and a 200 still in
/// quinn's send buffer at that moment is discarded with the rest of the stream's data.
fn end_after_the_200(stream: &mut Stream, failure: &tunnel::Unreachable) {
    let code = match tunnel::ProxyError::from_connect_error(&failure.error) {
        tunnel::ProxyError::ProxyInternalError => Code::H3_INTERNAL_ERROR,
        _ => Teardown::TargetError.code(),
    };
    stream.reset(code);
    stream.stop_receiving(code);
}

/// The debug line for one address that failed to accept, or that was still in flight when the
/// connect budget ended. Other addresses may be in flight beside it, or start after it (D128).
const CONNECT_FAILED: &str = "target address unreachable";

/// The longest `:authority` that can name a target, in bytes: a host of [`tunnel::MAX_HOST_LEN`]
/// bytes in brackets, the colon, and a port of five digits, the most `tunnel::parse_port` takes.
///
/// A longer authority is refused before its request takes a tunnel slot ([`too_long`]), so a
/// tunnel never keeps more of its request than this.
pub(crate) const MAX_AUTHORITY_LEN: usize = tunnel::MAX_HOST_LEN + "[]".len() + ":".len() + 5;

/// Whether `authority` is longer than [`MAX_AUTHORITY_LEN`], once the line of a malformed authority
/// is logged for it. The caller answers 400, as [`establish`] answers every other malformed
/// authority.
pub(crate) fn too_long(authority: &str, stream_id: u64) -> bool {
    if authority.len() <= MAX_AUTHORITY_LEN {
        return false;
    }
    debug!(
        stream_id,
        authority = crate::logfmt::bounded(authority).as_ref(),
        reason = "authority is longer than any target",
        "malformed CONNECT authority"
    );
    true
}

/// Splits a CONNECT `:authority` into host and port.
///
/// RFC 9114 §4.4 requires authority-form (`host:port`), with IPv6 literals in brackets as per
/// RFC 3986.
///
/// Public for the reason [`super::udp::parse_target`] is: the two are the same decision reached
/// along the two routes a client can name a target by, what comes out of either is what gets
/// dialled, and reaching one through a live tunnel costs a QUIC connection per input.
/// `fuzz/fuzz_targets/authority.rs` holds both to the same invariants.
///
/// The host is judged by `tunnel::parse_host`, which the template route calls too, so the two give
/// one host one answer. What is left here is the authority's own syntax: no userinfo, and a port
/// after the last colon unless the host is an IP literal, whose brackets keep its colons apart from
/// the port's.
pub fn split_authority(authority: &str) -> Result<(&str, u16), &'static str> {
    let bytes = authority.as_bytes();
    if bytes.first() == Some(&b'[') {
        if bytes.contains(&b'@') {
            return Err("userinfo is not allowed in a CONNECT authority");
        }
        let end = bytes
            .iter()
            .position(|&b| b == b']')
            .ok_or("unterminated IPv6 literal")?;
        if bytes.get(end + 1) != Some(&b':') {
            return Err("missing port after IPv6 literal");
        }
        let host = tunnel::parse_host(&authority[..=end])?;
        // RFC 3986 §3.2.3's `port = *DIGIT`: see [`tunnel::parse_port`].
        let port = tunnel::parse_port(&authority[end + 2..])?;
        return Ok((host, port));
    }

    split_authority_unbracketed(authority)
}

/// Splits an unbracketed `host:port` authority without making `Ipv6Addr::from_str` reachable.
pub(crate) fn split_authority_unbracketed(authority: &str) -> Result<(&str, u16), &'static str> {
    let bytes = authority.as_bytes();
    if bytes.contains(&b'@') {
        return Err("userinfo is not allowed in a CONNECT authority");
    }
    let colon = bytes
        .iter()
        .rposition(|&b| b == b':')
        .ok_or("missing port")?;
    let host = &authority[..colon];
    if host.as_bytes().contains(&b':') {
        // Ambiguous with host:port; brackets are mandatory.
        return Err("unbracketed IPv6 literal");
    }
    let host = tunnel::parse_reg_name_host(host)?;
    let port = tunnel::parse_port(&authority[colon + 1..])?;
    Ok((host, port))
}

#[cfg(test)]
mod tests;
