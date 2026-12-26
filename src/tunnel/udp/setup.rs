//! The setup of a CONNECT-UDP session: from the request to a connected target socket and a 200, or
//! to a refusal.
//!
//! [`target`] checks the message ([`validate`]) and the URI template ([`parse_target`]), so that
//! the request can be dropped before any answer is written. [`establish`] claims the stream's
//! datagrams, admits the target, opens a socket on the first address with a route and answers the
//! 200. It hands the socket and the claim to [`super::session::Session`]. What the setup held, the
//! host, the address lists and the other family's lookup, is dropped before the session starts.

use tokio::net::UdpSocket;
use tracing::{debug, info};

use crate::datagram;
use crate::h3api::{DatagramReceiver, FieldValue, Fields, Request, Status, Stream};
use crate::tunnel;
use crate::tunnel::Context;

/// Path prefix of the RFC 9298 §2 default URI template.
pub const WELL_KNOWN_PREFIX: &str = "/.well-known/masque/udp/";

/// The host and port of a CONNECT-UDP request, or `None` once the reason it is malformed is
/// logged. The caller answers that with 400.
///
/// Synchronous, and it keeps nothing of the request but the two values, so the caller can drop the
/// request before any answer is written.
pub(crate) fn target(req: &Request, stream_id: u64) -> Option<(String, u16)> {
    let path = req.path.as_deref().unwrap_or_default();
    match validate(req).and_then(|()| parse_target(path, req.query.as_deref())) {
        Ok(target) => Some(target),
        Err(reason) => {
            debug!(
                stream_id,
                path = crate::logfmt::bounded(path).as_ref(),
                reason,
                "malformed connect-udp request"
            );
            None
        }
    }
}

/// Claims the stream's datagrams, admits the target [`target`] read, opens the socket and answers
/// the 200, or answers the refusal and returns `None`.
///
/// A step of its own so that what the setup holds (the host, the address lists, the other family's
/// lookup) is dropped before the session starts. `dial` opens the socket to one address:
/// `net::connected_udp_socket`, or a test's stand-in.
///
/// # The walk
///
/// Connecting a UDP socket only asks the kernel for a route, so the first address with one wins and
/// nothing later can correct the choice: the family order of resolution (D58) is the whole
/// decision. The walk has no budget, and `connected_udp_socket` never waits, so the other family's
/// lookup is never polled beside an attempt and is read only once every first address has failed
/// (D123). For the same reason no attempt is ever in flight beside another, and `no_spare_slot`
/// makes that a rule: the walk never starts an address beside another here (D128). No attempt is
/// ever overtaken either, so there is nothing to remember, and `nothing_remembered` keeps
/// resolution order (D134). The address of the last attempt travels with the error, for the
/// RFC 9209 `next-hop` parameter.
pub(super) async fn establish<D, F>(
    host: String,
    port: u16,
    stream: &mut Stream,
    ctx: &Context,
    dial: D,
) -> Option<(UdpSocket, DatagramReceiver)>
where
    D: Fn(std::net::SocketAddr) -> F,
    F: Future<Output = std::io::Result<UdpSocket>>,
{
    let stream_id = stream.id();
    // The start of what the established line reports as `setup_ms`.
    let started = tokio::time::Instant::now();

    // Claimed before resolution, so the packets a client may send at once (RFC 9298 §5: "A client
    // MAY optimistically start sending UDP packets in HTTP Datagrams before receiving the response
    // to its UDP proxying request.") wait in this session's queue instead of being lost to the
    // lookup. Keeping them is our choice. §5: "Receivers that buffer datagrams SHOULD apply
    // buffering limits", and the limit is the queue depth (D99). Packets that arrived before the
    // claim go ahead of later ones (D114). A refusal below drops the receiver, and with it the
    // queue and the claim.
    let quarter_stream_id = datagram::quarter_stream_id(stream_id);
    let Some(inbound) = stream.datagrams() else {
        // Unreachable: this is the only call for this stream's datagrams. A 500, because a panic
        // would take the connection down.
        debug!(
            stream_id,
            "the datagrams of this stream are already claimed"
        );
        tunnel::refuse(stream, Status::INTERNAL_SERVER_ERROR).await;
        return None;
    };

    // Every refusal is answered inside (see `tunnel::admit_target`); RFC 9298 §3.1 puts resolution
    // before the 2xx. `capsule_fields` is for the 200 that closes a DNS-blackholed target at once
    // (D49).
    let tunnel::Admitted {
        addresses: first,
        later,
        deadline,
        resolve,
    } = tunnel::admit_target(&host, port, started, ctx, stream, capsule_fields).await?;
    // The other family is read only once every address of the first one has failed to connect, and
    // inside what is left of the resolution budget.
    let later = later.map(|other| {
        tunnel::later_addresses(other, &ctx.resolver, deadline, |addresses| {
            tunnel::usable_addresses(ctx, stream_id, &host, port, addresses).addresses
        })
    });

    // The first address with a route wins, in the family order of resolution (D58); "The walk"
    // above says why the walk has no budget, no spare slot and nothing remembered.
    let walk = tunnel::first_reachable_then(
        first,
        later,
        None,
        dial,
        tunnel::no_spare_slot,
        tunnel::nothing_remembered,
        OPEN_FAILED,
    )
    .await;
    // The wait for the other family is lookup time, as on the TCP path.
    let resolve = resolve.saturating_add(walk.waited);
    let allowed = walk.addresses;
    // `Walk::reached` is always `Some` on `Ok`; reusing it avoids a per-tunnel `getpeername(2)`.
    let target = walk.reached;
    let socket = match walk.result {
        Ok(socket) => socket,
        Err(failure) => {
            // The socket's `connect` sends nothing, so the wait is the lookup.
            ctx.failed_setups.connect(resolve);
            debug!(
                remote = %ctx.remote,
                stream_id,
                allowed = %crate::logfmt::addresses(&allowed),
                error = %failure.error,
                resolve_ms = resolve.as_millis(),
                "failed to open target UDP socket"
            );
            tunnel::refuse_unreachable(stream, &failure).await;
            return None;
        }
    };

    // Wait for the peer's SETTINGS, within the bound `PeerSettings::read` gives (D119). The control
    // stream has its own reader, so this request can arrive first, and a session set up then would
    // answer in capsules a peer that asked for datagrams. A peer without `max_datagram_frame_size`
    // is not waited for: capsules are its only path whatever SETTINGS say.
    if !ctx.datagrams_allowed() && ctx.quic.max_datagram_size().is_some() {
        ctx.peer_settings.read().await;
    }

    // Bounded as a refusal is (see `tunnel::respond`). On expiry the stream is already reset, and
    // returning drops the socket and the claim.
    let sent = tunnel::respond(
        stream,
        Status::OK,
        capsule_fields(),
        "failed to send 200 for connect-udp",
        "gave up on a 200 for connect-udp the peer would not take",
    )
    .await;
    if !sent {
        // As on the TCP side: the established line's times at debug, for a session whose 200 the
        // client did not take.
        debug!(
            remote = %ctx.remote,
            stream_id,
            host,
            port,
            target = %crate::logfmt::or_dash(target),
            resolve_ms = resolve.as_millis(),
            setup_ms = started.elapsed().as_millis(),
            "udp session not established: the 200 was not sent"
        );
        return None;
    }

    info!(
        log_id = "uemzs420",
        remote = %ctx.remote,
        stream_id,
        quarter_stream_id,
        host,
        port,
        target = %crate::logfmt::or_dash(target),
        // A snapshot. The send path reads the flag again for every packet.
        datagrams_at_setup = ctx.datagrams_allowed(),
        // As on the TCP line, without a connect time: the socket's `connect` sends nothing. What
        // `setup_ms` holds beyond `resolve_ms` is the wait for the peer's SETTINGS above and the
        // write of the 200.
        resolve_ms = resolve.as_millis(),
        setup_ms = started.elapsed().as_millis(),
        "udp session established"
    );
    Some((socket, inbound))
}

/// Pre-built `Capsule-Protocol: ?1` field list for CONNECT-UDP 2xx responses (zero heap
/// allocation).
static CAPSULE_FIELDS: [(&str, FieldValue); 1] =
    [("capsule-protocol", FieldValue::from_static("?1"))];

/// The response fields of a CONNECT-UDP 2xx.
///
/// RFC 9297 §3.4 says a response that uses the Capsule Protocol SHOULD carry
/// `Capsule-Protocol: ?1`, and §3.2 forbids Content-Length, Content-Type and Transfer-Encoding on
/// it, since the body is a capsule sequence rather than a representation. Sending only the one
/// field satisfies both.
fn capsule_fields() -> Fields {
    Fields::from_static(&CAPSULE_FIELDS)
}

/// The debug line for one address a socket could not be opened to.
const OPEN_FAILED: &str = "could not open a socket to the target";

/// Checks a CONNECT-UDP request against the rules that are about the message rather than the
/// target.
///
/// Two of them, both stated as requirements on the receiver:
///
/// * RFC 9298 §3.4: "The :path and :scheme pseudo-header fields SHALL NOT be empty", and "a UDP
///   proxying request that does not conform to these restrictions is malformed". RFC 9220 says the
///   same in the other direction: an extended CONNECT request must carry both. `:path` needs no
///   check here because [`parse_target`] already refuses anything that is not the template.
/// * RFC 9297 §3.2: "The Capsule Protocol MUST NOT be used with messages that contain
///   Content-Length, Content-Type, or Transfer-Encoding header fields [...] A receiver that
///   observes a violation of these requirements MUST treat the HTTP message as malformed." The body
///   of this request stream is a capsule sequence, so all three describe a framing that cannot
///   exist here.
///
/// Two rules deliberately *not* enforced, both of which some proxies do enforce:
///
/// * the `:scheme` value is not required to be `https`. RFC 9298 derives it from whatever URI
///   template the client was configured with rather than fixing it, and this server only ever
///   listens under TLS, so the value decides nothing. Rejecting `http` would be stricter than the
///   specification for no gain.
/// * `Capsule-Protocol: ?0`, or a value that is not a Boolean, is not rejected. RFC 9297 §3.4 says
///   a non-Boolean value "MUST be handled as if the field were not present" and that a false value
///   "has the same semantics as when the header is not present". So the conformant reaction to both
///   is to ignore the field, which is what this server does by never reading it. The field tells an
///   *intermediary* that capsules are in flight; an endpoint that knows the `connect-udp` upgrade
///   token knows it already (RFC 9297 §3).
///
/// A violation is answered with 400 and a clean stream close rather than a RESET_STREAM. RFC 9114
/// §4.1.2 allows a server to send a response before closing the stream, and resetting instead would
/// discard the buffered response, leaving the client to guess why its tunnel was refused.
///
/// Hidden, and public for the reason `gate::judgement` is (D83): the `request` fuzz target is
/// outside this crate and has to be able to hand every request `build_request` accepts to the
/// judgement a real CONNECT-UDP gets. It is not an entry point of its own; the socket path calls
/// this same function.
#[doc(hidden)]
pub fn validate(req: &Request) -> Result<(), &'static str> {
    if req.scheme.as_deref().is_none_or(str::is_empty) {
        return Err("connect-udp requires a non-empty :scheme");
    }

    // Named one at a time so the log says which field was the problem.
    if req.fields.contains("content-length") {
        return Err("content-length is forbidden on a capsule stream");
    }
    if req.fields.contains("content-type") {
        return Err("content-type is forbidden on a capsule stream");
    }
    // Transfer-Encoding is the third field RFC 9297 §3.2 forbids here; it is connection-specific
    // under RFC 9114 §4.2 as well, and is refused for every request before routing, so it never
    // reaches this point.

    Ok(())
}

/// Parses the RFC 9298 §2 default URI template.
///
/// ```text
/// /.well-known/masque/udp/{target_host}/{target_port}/
/// ```
///
/// Parsing is deliberately lenient about the things clients disagree on, and strict about anything
/// ambiguous. The trailing slash is optional, and an IPv6 literal is accepted both in the RFC 9298
/// §3 form (bare, only the colons escaped) and bracketed. The host is judged by
/// `tunnel::parse_host`, the rule `tcp::split_authority` uses too, so the two routes give one host
/// one answer. What comes out is a host, with the brackets of the second form already off:
/// `crate::net::ConnectionResolver::lookup` resolves names and literals, not URI components.
pub fn parse_target(path: &str, query: Option<&str>) -> Result<(String, u16), &'static str> {
    // A query string would make the URI something other than the template.
    if query.is_some_and(|query| !query.is_empty()) {
        return Err("the connect-udp template accepts no query");
    }

    let rest = path
        .strip_prefix(WELL_KNOWN_PREFIX)
        .ok_or("path is not the connect-udp template")?;
    let rest = rest.trim_suffix('/');

    // Split before decoding: a percent-encoded slash inside a segment must not create a segment
    // boundary.
    let (host, port) = rest.split_once('/').ok_or("missing target_port")?;
    if port.contains('/') {
        return Err("too many path segments for the connect-udp template");
    }

    // RFC 9298 §3.1: the proxy "decodes their percent-encoding". Reuse the owned decoded `String`
    // directly when `parse_host` accepts the whole buffer (no surrounding IPv6 brackets stripped).
    let decoded_host =
        crate::percent::decode_utf8(host).map_err(|_| "target_host is not valid UTF-8")?;
    let host = match decoded_host {
        std::borrow::Cow::Owned(s) => {
            let parsed = tunnel::parse_host(&s)?;
            if parsed.len() == s.len() {
                s
            } else {
                parsed.to_owned()
            }
        }
        std::borrow::Cow::Borrowed(s) => tunnel::parse_host(s)?.to_owned(),
    };

    let port = crate::percent::decode_utf8(port).map_err(|_| "target_port is not valid UTF-8")?;
    // RFC 9298 §3 writes `target_port = port`, which is RFC 3986 §3.2.3's `*DIGIT`; the template is
    // decoded first, so `%2B443` meets the same rule as `+443` does. See [`tunnel::parse_port`].
    let port = tunnel::parse_port(&port)?;

    Ok((host, port))
}

#[cfg(test)]
mod tests;
