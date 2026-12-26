//! One flow: the datagrams of one target, carried as one CONNECT-UDP request.
//!
//! Until the response has come, every payload goes out as a DATAGRAM capsule on the request stream,
//! behind the request. After a 2xx a payload goes out in a QUIC datagram when it fits in one, and
//! otherwise as a capsule, which is how the server sends a payload when it has no datagram path.
//! What the server sends comes back as datagrams and, after a 2xx, as capsules on the stream, which
//! are read as the server reads a client's.
//!
//! # Before the response
//!
//! A payload sent before the response is an HTTP Datagram, which RFC 9298 §5 allows, and a DATAGRAM
//! capsule carries one under the same rules as a QUIC datagram (RFC 9297 §3.5). Both sentences are
//! quoted at [`Flow::send_before_response`].
//!
//! The capsule rather than the QUIC datagram is our choice. A QUIC datagram that reaches the server
//! before the request has claimed its stream is held only briefly and only a few at a time, and is
//! dropped when a later request has claimed first: 5 to 8 percent of first payloads were lost on
//! loopback with flows opening together. A capsule travels on the stream behind the request, so the
//! server reads it once the request's session starts, and a lost packet is sent again.
//!
//! The capsules of one flow reach the target in the order they were sent. Only the change of path
//! at the 2xx can reorder: a payload sent as a datagram right after the 2xx may reach the target
//! before a capsule sent just before it, when the capsule's packet was lost and sent again, or when
//! both reach the server's session at the same moment. A capsule that is late in this way is one a
//! QUIC datagram could have lost.
//!
//! While a capsule waits for the stream's flow-control credit, the response is still read
//! ([`Flow::send_before_response`]), so a refusal that comes meanwhile is recorded as a refusal.
//!
//! A request refused after its connection's GOAWAY, here with nothing sent or by the server with
//! H3_REQUEST_REJECTED before its response, is sent once more on a new connection
//! (`Link::after_rejection`). The payloads its capsules carried are not sent again: each is a UDP
//! datagram, which the path may lose. The payloads still in the queue go on the new request.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc;
use tracing::debug;

use super::FLOW_TIMEOUT;
use crate::capsule::{self, CapsuleDecoder, UdpCapsule};
use crate::client::as_client::AsClient;
use crate::client::link::{Link, rejected};
use crate::client::socks5::{Address, Host};
use crate::datagram::UdpPayloadBuf;
use crate::h3api::{
    ClientConnection, Code, ConnectResponse, ExtendedConnect, FieldValue, Fields, Reader, Status,
    StreamError, Writer, refused_after_goaway,
};
use crate::tunnel::udp::WELL_KNOWN_PREFIX;

/// Maximum ready datagrams drained per `select!` wake in either direction, keeping uplink,
/// downlink, and control arms interleaved without per-packet `select!` overhead.
const BURST: usize = 32;

/// The fields of every CONNECT-UDP request: the credentials, then `capsule-protocol: ?1`. The link
/// builds them once.
///
//= https://www.rfc-editor.org/rfc/rfc9297#section-3.4
//# When using the Capsule Protocol, HTTP endpoints SHOULD send the
//# Capsule-Protocol header field to simplify intermediary processing.
pub(in crate::client) fn request_fields(credentials: &Fields) -> Fields {
    let mut fields = credentials.clone();
    fields.append("capsule-protocol", FieldValue::from_static("?1"));
    fields
}

/// Formats `ip` into a 40-byte stack ASCII buffer (covering the 39-byte maximum IPv6 literal)
/// without allocating.
fn format_ip_stack(ip: IpAddr, buf: &mut [u8; 40]) -> Option<&str> {
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    std::io::Write::write_fmt(&mut cursor, format_args!("{ip}")).ok()?;
    let len = usize::try_from(cursor.position()).ok()?;
    std::str::from_utf8(&buf[..len]).ok()
}

/// Exact byte length of `crate::percent::encode_template_host(host)`, matching RFC 3986 §2.3
/// unreserved characters so [`template_path`] sizes its output buffer once.
fn encoded_template_host_len(host: &str) -> usize {
    let escaped = host
        .bytes()
        .filter(|&b| {
            !matches!(
                b,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
            )
        })
        .count();
    host.len() + escaped * 2
}

/// Decimal digit count of a nonzero `u16` port (`1..=65535`).
fn port_digits(port: u16) -> usize {
    match port {
        1..=9 => 1,
        10..=99 => 2,
        100..=999 => 3,
        1000..=9999 => 4,
        _ => 5,
    }
}

/// The path of the default template filled in for `target`, or `None` for a target the template
/// cannot name.
///
//= https://www.rfc-editor.org/rfc/rfc9298#section-2
//# Client implementations of this specification that are constrained by
//# such limitations MAY attempt to access UDP proxying capabilities
//# using the default template, which is defined as
//# "https://$PROXY_HOST:$PROXY_PORT/.well-known/masque/
//# udp/{target_host}/{target_port}/", where $PROXY_HOST and $PROXY_PORT
//# are the configured host and port of the UDP proxy, respectively.
///
/// `$PROXY_HOST:$PROXY_PORT` is the request's `:authority`, so the path is the rest.
fn template_path(target: &Address) -> Option<String> {
    //= https://www.rfc-editor.org/rfc/rfc9298#section-3
    //# *  both the "target_host" and "target_port" variables MUST NOT be
    //#    empty.
    //
    //= https://www.rfc-editor.org/rfc/rfc9298#section-3
    //# *  "target_port" MUST represent an integer between 1 and 65535
    //#    inclusive.
    if target.port == 0 {
        return None;
    }
    let mut ip_buf = [0u8; 40];
    let host = match &target.host {
        Host::Name(name) => {
            if name.is_empty() {
                return None;
            }
            name.as_ref()
        }
        Host::Ip(ip) => format_ip_stack(*ip, &mut ip_buf)?,
    };
    let cap = WELL_KNOWN_PREFIX.len()
        + encoded_template_host_len(host)
        + 1
        + port_digits(target.port)
        + 1;
    let mut out = String::with_capacity(cap);
    out.push_str(WELL_KNOWN_PREFIX);
    let _ = write!(
        out,
        "{}/{}/",
        crate::percent::encode_template_host(host),
        target.port
    );
    Some(out)
}

/// Whether a response with `status` and `fields` opens the tunnel.
///
//= https://www.rfc-editor.org/rfc/rfc9298#section-3.5
//# *  the HTTP status code on the response SHALL be in the 2xx
//#    (Successful) range.
//#
//# *  the response SHALL meet the requirements of HTTP responses that
//#    start the Capsule Protocol; see Section 3.2 of [HTTP-DGRAM].
//#
//# If any of these requirements are not met, the client MUST treat this
//# proxying attempt as failed and abort the request.
///
/// The requirements of RFC 9297 §3.2:
///
//= https://www.rfc-editor.org/rfc/rfc9297#section-3.2
//# The Capsule Protocol MUST NOT be used with messages that contain
//# Content-Length, Content-Type, or Transfer-Encoding header fields.
//# Additionally, HTTP status codes 204 (No Content), 205 (Reset
//# Content), and 206 (Partial Content) MUST NOT be sent on responses
//# that use the Capsule Protocol.
///
/// `transfer-encoding` is not looked for here. The HTTP/3 layer refuses a response that has it as
/// malformed, because it is a connection-specific field, so no such response reaches this check.
fn opens_tunnel(status: &Status, fields: &Fields) -> bool {
    status.is_successful()
        && !matches!(status.as_str(), "204" | "205" | "206")
        && !fields.contains("content-length")
        && !fields.contains("content-type")
}

/// A payload from the server, for the association to pass on.
pub(super) struct Reply {
    /// The target the flow is for, which the reply's header names.
    pub(super) target: Arc<Address>,
    pub(super) payload: Bytes,
}

/// How a flow ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The target cannot be named in a request, or the server answered 4xx. Asking again would get
    /// the same answer.
    Refused,
    /// No tunnel opened, for a reason that may pass: a response other than 2xx or 4xx, a 2xx that
    /// cannot start the Capsule Protocol, or no response at all, as when no connection could be
    /// opened or the request could not be sent.
    Failed,
    /// Anything else: the association ended the flow, or the tunnel was open and then ended.
    Ended,
}

/// How a single CONNECT-UDP request attempt ended.
enum RequestEnd {
    Done(Outcome),
    /// Refused after a GOAWAY: locally before sending or by the server with H3_REQUEST_REJECTED
    /// before its response.
    Rejected,
}

/// The outcome of a response that opens no tunnel: [`Outcome::Refused`] for a 4xx, and
/// [`Outcome::Failed`] for any other status.
fn refusal(status: &Status) -> Outcome {
    if status.as_str().starts_with('4') {
        Outcome::Refused
    } else {
        Outcome::Failed
    }
}

/// Carries the payloads `queue` gives for `target`, and sends what the server sends back to
/// `replies`, until the flow ends.
///
/// A request refused after a GOAWAY is sent once more, on the connection `Link::after_rejection`
/// gives, as the module documentation says. Once, not in a loop.
pub(super) async fn run(
    link: Arc<Link>,
    target: Arc<Address>,
    mut queue: mpsc::Receiver<UdpPayloadBuf>,
    replies: mpsc::Sender<Reply>,
) -> Outcome {
    let Some(path) = template_path(&target) else {
        return Outcome::Refused;
    };
    // Held to the end: the last flow or tunnel on a connection that received GOAWAY closes it.
    let Some(mut connection) = link.connection().await else {
        return Outcome::Failed;
    };
    match request(&link, &connection, &target, &path, &mut queue, &replies).await {
        RequestEnd::Done(outcome) => return outcome,
        RequestEnd::Rejected => {}
    }
    let Some(next) = link.after_rejection(&connection).await else {
        return Outcome::Failed;
    };
    // The rejecting connection is let go here, so that it can close once its last tunnel ends.
    connection = next;
    match request(&link, &connection, &target, &path, &mut queue, &replies).await {
        RequestEnd::Done(outcome) => outcome,
        RequestEnd::Rejected => Outcome::Failed,
    }
}

/// Sends the CONNECT-UDP request for `target`, whose path is `path`, on `connection`, and carries
/// the payloads `queue` gives on it until it ends.
///
//= https://www.rfc-editor.org/rfc/rfc9298#section-3.4
//# *  The :method pseudo-header field SHALL be "CONNECT".
//#
//# *  The :protocol pseudo-header field SHALL be "connect-udp".
//#
//# *  The :authority pseudo-header field SHALL contain the authority of
//#    the UDP proxy.
//#
//# *  The :path and :scheme pseudo-header fields SHALL NOT be empty.
//#    Their values SHALL contain the scheme and path from the URI
//#    Template after the URI Template expansion process has been
//#    completed.
async fn request(
    link: &Link,
    connection: &ClientConnection,
    target: &Arc<Address>,
    path: &str,
    queue: &mut mpsc::Receiver<UdpPayloadBuf>,
    replies: &mpsc::Sender<Reply>,
) -> RequestEnd {
    let request = connection
        .extended_connect(
            "connect-udp",
            link.proxy(),
            path,
            link.udp_fields_for(connection),
        )
        .await;
    let ExtendedConnect {
        writer,
        response,
        mut inbound,
        outbound,
    } = match request {
        Ok(request) => request,
        Err(error) => {
            debug!(%target, error = %AsClient(&error), "a CONNECT-UDP request could not be sent");
            return if refused_after_goaway(&error) {
                RequestEnd::Rejected
            } else {
                RequestEnd::Done(Outcome::Failed)
            };
        }
    };
    let mut flow = Flow {
        target: target.clone(),
        writer,
        decoder: CapsuleDecoder::new(),
        replies: replies.clone(),
    };

    let response = response.response();
    tokio::pin!(response);
    // One pinned timer reused across every capsule write on this flow, avoiding per-packet
    // timer-wheel registration and drop.
    let mut capsule_sleep = std::pin::pin!(tokio::time::sleep(FLOW_TIMEOUT));
    let mut tunnel: Option<Reader> = None;
    'outer: loop {
        tokio::select! {
            payload = queue.recv() => {
                let Some(payload) = payload else {
                    // The association ended this flow.
                    let _ = flow.writer.finish();
                    break RequestEnd::Done(Outcome::Ended);
                };
                // "Before the response" in the module documentation says why a capsule.
                if tunnel.is_none() {
                    if let Some(ended) = flow
                        .send_before_response(
                            payload.payload(),
                            response.as_mut(),
                            &mut tunnel,
                            capsule_sleep.as_mut(),
                        )
                        .await
                    {
                        break ended;
                    }
                } else {
                    match outbound.send(payload) {
                        Ok(()) => {
                            // Drain up to `BURST - 1` more ready packets while synchronous
                            // datagram sends succeed; on the first capsule fallback, await that
                            // one write and return to `select!` so downlink reads never stall.
                            for _ in 1..BURST {
                                match queue.try_recv() {
                                    Ok(next) => {
                                        if let Err(next) = outbound.send(next) {
                                            if !flow
                                                .send_capsule(
                                                    next.payload(),
                                                    capsule_sleep.as_mut(),
                                                )
                                                .await
                                            {
                                                break 'outer RequestEnd::Done(Outcome::Ended);
                                            }
                                            break;
                                        }
                                    }
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        let _ = flow.writer.finish();
                                        break 'outer RequestEnd::Done(Outcome::Ended);
                                    }
                                }
                            }
                        }
                        Err(payload) => {
                            if !flow
                                .send_capsule(payload.payload(), capsule_sleep.as_mut())
                                .await
                            {
                                break RequestEnd::Done(Outcome::Ended);
                            }
                        }
                    }
                }
            }
            answered = &mut response, if tunnel.is_none() => match answer(answered) {
                Answer::Opens(reader) => tunnel = Some(reader),
                Answer::Refused(reader, outcome) => break flow.abort(reader, outcome),
                Answer::Rejected => break flow.reject(),
            },
            Some(payload) = inbound.recv() => {
                if !flow.reply_burst(payload, || inbound.try_recv()).await {
                    break RequestEnd::Done(Outcome::Ended);
                }
            }
            chunk = next_chunk(&mut tunnel) => {
                // `next_chunk` waits for ever without a tunnel.
                let Some(reader) = tunnel.as_mut() else { continue };
                if !flow.read_capsules(reader, chunk).await {
                    break RequestEnd::Done(Outcome::Ended);
                }
            }
        }
    }
}

/// What a response means for the flow.
enum Answer {
    /// A 2xx that starts the Capsule Protocol: the tunnel's receiving half.
    Opens(Reader),
    /// Anything else, with the receiving half when the response left one, and how the flow ends.
    Refused(Option<Reader>, Outcome),
    /// No response: the server rejected the request with H3_REQUEST_REJECTED ([`rejected`]).
    Rejected,
}

/// Reads `answered`, the response or the failure to get one, without writing anything.
fn answer(answered: Result<ConnectResponse, StreamError>) -> Answer {
    match answered {
        Ok(answered) => {
            let opens = opens_tunnel(&answered.status, &answered.fields);
            match answered.tunnel {
                Some(reader) if opens => Answer::Opens(reader),
                // A response that fails the check aborts the request as a refusal does.
                refused => Answer::Refused(refused, refusal(&answered.status)),
            }
        }
        Err(error) if rejected(&error) => Answer::Rejected,
        Err(_) => Answer::Refused(None, Outcome::Failed),
    }
}

/// How a capsule write before the response ended.
enum Before {
    /// The capsule is written.
    Written,
    /// The write failed, or did not finish within [`FLOW_TIMEOUT`].
    Failed { timed_out: bool },
    /// The response came while the capsule waited, and it opens no tunnel. Its receiving half, if
    /// it left one, is already stopped.
    Refused(Outcome),
    /// The server rejected the request while the capsule waited.
    Rejected,
}

/// The parts of a flow its loop writes to.
struct Flow {
    target: Arc<Address>,
    writer: Writer,
    /// The request stream's body after a 2xx is a capsule sequence (RFC 9297 §3.2).
    decoder: CapsuleDecoder,
    replies: mpsc::Sender<Reply>,
}

impl Flow {
    /// Ends the request after a response that opens no tunnel, and returns `outcome`.
    fn abort(&mut self, refused: Option<Reader>, outcome: Outcome) -> RequestEnd {
        if let Some(mut reader) = refused {
            reader.stop_receiving(Code::H3_REQUEST_CANCELLED);
        }
        self.writer.reset(Code::H3_REQUEST_CANCELLED);
        RequestEnd::Done(outcome)
    }

    /// Ends the request the server rejected so `run` may send it once more. The server has reset
    /// the stream and stopped reading it already.
    fn reject(&mut self) -> RequestEnd {
        self.writer.reset(Code::H3_REQUEST_CANCELLED);
        RequestEnd::Rejected
    }

    /// Sends `payload` as a DATAGRAM capsule on the request stream before the response has come,
    /// and reads the response while the write waits. `None` means the flow goes on; `tunnel` is
    /// then set if a 2xx came during the write.
    ///
    /// The write waits on the server's flow control, bounded by [`FLOW_TIMEOUT`] as
    /// [`Self::send_capsule`] bounds it. A response that refuses the request ends the wait: the
    /// write is abandoned, and the reset that follows makes a truncated frame legal (see
    /// `Writer::send_data_in_place`). A 2xx during the wait is kept and the write goes on.
    ///
    /// A write that fails before the response, as when the server refuses and stops reading the
    /// stream, is judged by the response: it is read, within the bound
    /// `PendingResponse::response` keeps, so a refusal is recorded as a refusal and not as a
    /// failure of the stream.
    //= https://www.rfc-editor.org/rfc/rfc9298#section-5
    //# A client MAY optimistically start sending UDP packets in HTTP
    //# Datagrams before receiving the response to its UDP proxying request.
    //
    //= https://www.rfc-editor.org/rfc/rfc9297#section-3.5
    //# HTTP Datagrams sent using the DATAGRAM Capsule have the same
    //# semantics as those sent in QUIC DATAGRAM frames.  In particular, the
    //# restrictions on when it is allowed to send an HTTP Datagram and how
    //# to process them (from Section 2.1) also apply to HTTP Datagrams sent
    //# and received using the DATAGRAM Capsule.
    async fn send_before_response<R>(
        &mut self,
        payload: &[u8],
        mut response: Pin<&mut R>,
        tunnel: &mut Option<Reader>,
        mut sleep: Pin<&mut tokio::time::Sleep>,
    ) -> Option<RequestEnd>
    where
        R: Future<Output = Result<ConnectResponse, StreamError>>,
    {
        let block = capsule::udp_payload_block(payload);
        sleep
            .as_mut()
            .reset(deadline_after(tokio::time::Instant::now(), FLOW_TIMEOUT));
        let before = {
            let write = self.writer.send_data_in_place(block);
            tokio::pin!(write);
            loop {
                tokio::select! {
                    // The response first, so one that came with the write's failure is read.
                    biased;
                    answered = response.as_mut(), if tunnel.is_none() => match answer(answered) {
                        Answer::Opens(reader) => *tunnel = Some(reader),
                        Answer::Refused(reader, outcome) => {
                            if let Some(mut reader) = reader {
                                reader.stop_receiving(Code::H3_REQUEST_CANCELLED);
                            }
                            break Before::Refused(outcome);
                        }
                        Answer::Rejected => break Before::Rejected,
                    },
                    written = &mut write => break match written {
                        Ok(()) => Before::Written,
                        Err(_) => Before::Failed { timed_out: false },
                    },
                    () = &mut sleep => break Before::Failed { timed_out: true },
                }
            }
        };
        match before {
            Before::Written => None,
            Before::Refused(outcome) => Some(self.abort(None, outcome)),
            Before::Rejected => Some(self.reject()),
            Before::Failed { timed_out } => {
                if timed_out {
                    self.writer.reset(Code::H3_REQUEST_CANCELLED);
                }
                if tunnel.is_some() {
                    return Some(RequestEnd::Done(Outcome::Ended));
                }
                Some(match answer(response.await) {
                    Answer::Opens(_) => RequestEnd::Done(Outcome::Ended),
                    Answer::Refused(reader, outcome) => self.abort(reader, outcome),
                    Answer::Rejected => self.reject(),
                })
            }
        }
    }

    /// Sends `payload` as a DATAGRAM capsule on the request stream, and says whether the flow goes
    /// on.
    ///
    /// The write waits on the server's flow control, so it is bounded by [`FLOW_TIMEOUT`] via the
    /// flow's reusable pinned `sleep`. A write that does not finish in that time resets the
    /// stream, because a half-written frame may not be followed by a FIN.
    async fn send_capsule(&mut self, payload: &[u8], sleep: Pin<&mut tokio::time::Sleep>) -> bool {
        let block = capsule::udp_payload_block(payload);
        match with_flow_timeout(sleep, self.writer.send_data_in_place(block)).await {
            Ok(sent) => sent.is_ok(),
            Err(()) => {
                self.writer.reset(Code::H3_REQUEST_CANCELLED);
                false
            }
        }
    }

    /// Passes `payload` to the association, and says whether the flow goes on. The association
    /// waits on nothing but a loopback socket, so this waits only for its loop to come round.
    async fn reply(&self, payload: Bytes) -> bool {
        let reply = Reply {
            target: self.target.clone(),
            payload,
        };
        self.replies.send(reply).await.is_ok()
    }

    /// Passes `first` and up to `BURST - 1` additional ready payloads from `try_next` to the
    /// association, returning `false` once the association drops its reply receiver.
    async fn reply_burst(&self, first: Bytes, try_next: impl FnMut() -> Option<Bytes>) -> bool {
        forward_reply_burst(&self.target, &self.replies, first, try_next).await
    }

    /// Reads the capsules in `chunk`, a read of the tunnel, and says whether the flow goes on.
    ///
    /// The rules are the server's for the same stream (`tunnel::udp`), from the same reader,
    /// [`CapsuleDecoder::next_udp_capsule`]: a DATAGRAM capsule with Context ID 0 is a payload, one
    /// with another Context ID is dropped, a payload longer than a UDP datagram and a capsule that
    /// cannot be decoded reset the stream with the code [`capsule::Error::code`] gives, and a
    /// stream that ends inside a capsule resets it with H3_MESSAGE_ERROR.
    async fn read_capsules(
        &mut self,
        reader: &mut Reader,
        chunk: Result<Option<Bytes>, StreamError>,
    ) -> bool {
        let code = match chunk {
            Ok(Some(data)) => {
                self.decoder.push(data);
                loop {
                    match self.decoder.next_udp_capsule() {
                        Ok(Some(UdpCapsule::Payload(payload))) => {
                            if !self.reply(payload).await {
                                return false;
                            }
                        }
                        Ok(Some(UdpCapsule::OtherContext(_))) => {}
                        Ok(None) => return true,
                        Err(error) => break error.code(),
                    }
                }
            }
            Ok(None) if self.decoder.at_capsule_boundary() => return false,
            Ok(None) => Code::H3_MESSAGE_ERROR,
            Err(_) => return false,
        };
        self.writer.reset(code);
        reader.stop_receiving(code);
        false
    }
}

/// Forwards `first` and up to `BURST - 1` additional ready payloads from `try_next` to `replies`.
/// Stops the burst on the first channel-full fallback after awaiting that send so uplink and
/// control arms are never starved, and returns `false` once `replies` is closed.
async fn forward_reply_burst(
    target: &Arc<Address>,
    replies: &mpsc::Sender<Reply>,
    first: Bytes,
    mut try_next: impl FnMut() -> Option<Bytes>,
) -> bool {
    let reply = Reply {
        target: target.clone(),
        payload: first,
    };
    if replies.send(reply).await.is_err() {
        return false;
    }
    for _ in 1..BURST {
        let Some(payload) = try_next() else {
            break;
        };
        let reply = Reply {
            target: target.clone(),
            payload,
        };
        match replies.try_send(reply) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(reply)) => {
                return replies.send(reply).await.is_ok();
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        }
    }
    true
}

/// Returns `now + duration` clamped to a representable future `Instant` via halving fallback so
/// timer resets neither panic on overflow nor collapse to an already-elapsed `now`.
fn deadline_after(
    now: tokio::time::Instant,
    duration: std::time::Duration,
) -> tokio::time::Instant {
    let mut step = duration;
    while !step.is_zero() {
        if let Some(deadline) = now.checked_add(step) {
            return deadline;
        }
        step /= 2;
    }
    now
}

/// Awaits `future` bounded by a reusable pinned `sleep` reset to [`FLOW_TIMEOUT`] from now.
async fn with_flow_timeout<F: Future>(
    mut sleep: Pin<&mut tokio::time::Sleep>,
    future: F,
) -> Result<F::Output, ()> {
    sleep
        .as_mut()
        .reset(deadline_after(tokio::time::Instant::now(), FLOW_TIMEOUT));
    tokio::select! {
        biased;
        output = future => Ok(output),
        () = &mut sleep => Err(()),
    }
}

/// The next read of `tunnel`, or a wait for ever while there is none.
async fn next_chunk(tunnel: &mut Option<Reader>) -> Result<Option<Bytes>, StreamError> {
    match tunnel {
        Some(reader) => reader.recv_data().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    /// The server's template parser reads back the target the client names, for each kind of host.
    #[test]
    fn the_server_reads_back_the_target_in_the_path() {
        for (host, path) in [
            (
                Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
                "/.well-known/masque/udp/192.0.2.1/53/",
            ),
            (
                Host::Ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()),
                "/.well-known/masque/udp/2001%3Adb8%3A%3A1/53/",
            ),
            (
                Host::Name("dns.example.test".into()),
                "/.well-known/masque/udp/dns.example.test/53/",
            ),
        ] {
            let target = Address { host, port: 53 };
            assert_eq!(template_path(&target).as_deref(), Some(path), "{target}");
            assert_eq!(
                crate::tunnel::udp::parse_target(path, None),
                Ok((target.host.to_string(), 53))
            );
        }
    }

    #[test]
    fn a_target_with_port_0_has_no_path() {
        let target = Address {
            host: Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
            port: 0,
        };
        assert_eq!(template_path(&target), None);
    }

    #[test]
    fn a_target_with_empty_host_has_no_path() {
        let target = Address {
            host: Host::Name("".into()),
            port: 53,
        };
        assert_eq!(template_path(&target), None);
    }

    /// Single-allocation `template_path` matches the reference percent-encoded formatting
    /// byte-for-byte and pre-sizes capacity exactly across names, IPv4, and IPv6 literals.
    #[test]
    fn template_path_matches_reference_and_pre_sizes_capacity() {
        let cases = [
            (Host::Name("dns.example.test".into()), 1),
            (Host::Name("AZaz09-._~".into()), 53),
            (Host::Name("a/b c%d:e".into()), 443),
            (Host::Name("café.example".into()), 8443),
            (Host::Ip(Ipv4Addr::LOCALHOST.into()), 53),
            (Host::Ip(Ipv4Addr::BROADCAST.into()), 65535),
            (Host::Ip(Ipv6Addr::LOCALHOST.into()), 53),
            (
                Host::Ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()),
                443,
            ),
            (
                Host::Ip(
                    Ipv6Addr::new(
                        0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                    )
                    .into(),
                ),
                65535,
            ),
            (Host::Ip(Ipv4Addr::BROADCAST.to_ipv6_mapped().into()), 12345),
        ];
        for (host, port) in cases {
            let target = Address { host, port };
            let expected = format!(
                "{WELL_KNOWN_PREFIX}{}/{}/",
                crate::percent::encode_template_host(&target.host.to_string()),
                target.port
            );
            let actual = template_path(&target).expect("valid target");
            assert_eq!(actual, expected, "{target}");
            assert_eq!(
                actual.capacity(),
                actual.len(),
                "exact pre-sizing avoids reallocation for {target}"
            );
        }
    }

    #[test]
    fn the_request_fields_carry_the_credentials_and_the_capsule_protocol() {
        let mut credentials = Fields::new();
        credentials.append("proxy-authorization", FieldValue::from_static("Basic eDp5"));
        let fields = request_fields(&credentials);
        let lines: Vec<_> = fields
            .iter()
            .map(|(name, value)| (name, value.as_bytes()))
            .collect();
        assert_eq!(
            lines,
            [
                ("proxy-authorization", &b"Basic eDp5"[..]),
                ("capsule-protocol", b"?1"),
            ]
        );
    }

    /// A status and fields, as a response gives them.
    fn response(status: &str, fields: &[(&'static str, &'static str)]) -> (Status, Fields) {
        let status = Status::parse(status.as_bytes()).expect("a status");
        let fields = fields
            .iter()
            .map(|&(name, value)| (name, FieldValue::from_static(value)))
            .collect();
        (status, fields)
    }

    /// A 2xx opens the tunnel, with or without `capsule-protocol`: RFC 9297 §3.4 makes sending it a
    /// SHOULD, not a MUST.
    #[test]
    fn a_2xx_that_can_start_the_capsule_protocol_opens_the_tunnel() {
        for (status, fields) in [
            response("200", &[("capsule-protocol", "?1")]),
            response("200", &[]),
            response("201", &[("proxy-status", "volto")]),
        ] {
            assert!(opens_tunnel(&status, &fields), "{status} {fields:?}");
        }
    }

    /// A 4xx will not change, so it is a refusal. Every other status that opens no tunnel may pass,
    /// so it is a failure.
    #[test]
    fn only_a_4xx_is_a_refusal() {
        for status in ["400", "403", "407"] {
            let (status, _) = response(status, &[]);
            assert_eq!(refusal(&status), Outcome::Refused, "{status}");
        }
        for status in ["200", "204", "302", "500", "502", "503", "504"] {
            let (status, _) = response(status, &[]);
            assert_eq!(refusal(&status), Outcome::Failed, "{status}");
        }
    }

    #[test]
    fn a_response_that_cannot_start_the_capsule_protocol_opens_no_tunnel() {
        for (status, fields) in [
            response("204", &[]),
            response("205", &[]),
            response("206", &[]),
            response("200", &[("content-length", "0")]),
            response("200", &[("content-type", "text/plain")]),
            response("403", &[]),
            response("302", &[]),
        ] {
            assert!(!opens_tunnel(&status, &fields), "{status} {fields:?}");
        }
    }

    /// Reusing one pinned `Sleep` across repeated capsule writes resets its deadline each time,
    /// and a stalled write times out at `FLOW_TIMEOUT`.
    #[tokio::test(start_paused = true)]
    async fn pinned_capsule_sleep_resets_deadline_and_times_out_stalled_writes() {
        use std::time::Duration;

        let mut sleep = std::pin::pin!(tokio::time::sleep(FLOW_TIMEOUT));

        // First write completes near the deadline; total elapsed stays under one FLOW_TIMEOUT.
        let near = FLOW_TIMEOUT - Duration::from_secs(1);
        let first = with_flow_timeout(sleep.as_mut(), async {
            tokio::time::sleep(near).await;
            1usize
        })
        .await;
        assert_eq!(first, Ok(1));

        // Second write also takes `near` seconds, crossing the original deadline and proving
        // `reset` pushed the pinned timer forward cleanly.
        let second = with_flow_timeout(sleep.as_mut(), async {
            tokio::time::sleep(near).await;
            2usize
        })
        .await;
        assert_eq!(second, Ok(2));

        // A stalled write times out at exact `FLOW_TIMEOUT`.
        let started = tokio::time::Instant::now();
        let stalled = with_flow_timeout(sleep.as_mut(), std::future::pending::<()>()).await;
        assert_eq!(stalled, Err(()));
        assert_eq!(started.elapsed(), FLOW_TIMEOUT);
    }

    #[test]
    fn deadline_after_clamps_overflow_to_far_future_without_panicking() {
        use std::time::Duration;

        let now = tokio::time::Instant::now();
        assert_eq!(deadline_after(now, Duration::ZERO), now);
        assert_eq!(
            deadline_after(now, FLOW_TIMEOUT),
            now.checked_add(FLOW_TIMEOUT)
                .expect("FLOW_TIMEOUT fits in Instant")
        );
        assert!(deadline_after(now, Duration::MAX) > now);
    }

    #[tokio::test]
    async fn reply_burst_drains_up_to_burst_in_order_and_leaves_excess_queued() {
        let target = Arc::new(Address {
            host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
            port: 53,
        });
        let (tx, mut rx) = mpsc::channel(BURST + 8);
        let mut queued: std::collections::VecDeque<Bytes> =
            (1u8..=40).map(|n| Bytes::copy_from_slice(&[n])).collect();
        let first = queued.pop_front().expect("first");
        assert!(forward_reply_burst(&target, &tx, first, || queued.pop_front()).await);

        let mut received = Vec::new();
        while let Ok(reply) = rx.try_recv() {
            assert_eq!(reply.target, target);
            received.push(reply.payload[0]);
        }
        let expected: Vec<u8> = (1u8..=u8::try_from(BURST).expect("BURST fits in u8")).collect();
        assert_eq!(received, expected);
        assert_eq!(queued.len(), 40 - BURST);
        assert_eq!(queued.front().map(|b| b[0]), Some(33));
    }

    #[tokio::test]
    async fn reply_burst_awaits_full_fallback_then_yields_without_dropping() {
        let target = Arc::new(Address {
            host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
            port: 53,
        });
        let (tx, mut rx) = mpsc::channel::<Reply>(2);
        let mut queued: std::collections::VecDeque<Bytes> =
            (1u8..=10).map(|n| Bytes::copy_from_slice(&[n])).collect();
        let first = queued.pop_front().expect("first");

        // Receiver drains asynchronously so the 3rd packet hits `TrySendError::Full`, awaits
        // space, delivers packet 3, and stops the burst instead of draining packets 4..=10.
        let consumer = tokio::spawn(async move {
            let mut got = Vec::new();
            for _ in 0..3 {
                let reply = rx.recv().await.expect("reply");
                got.push(reply.payload[0]);
            }
            got
        });

        assert!(forward_reply_burst(&target, &tx, first, || queued.pop_front()).await);
        let got = consumer.await.expect("consumer task");
        assert_eq!(got, vec![1, 2, 3]);
        assert_eq!(queued.front().map(|b| b[0]), Some(4));
        assert_eq!(queued.len(), 7);
    }

    #[tokio::test]
    async fn reply_burst_returns_false_when_replies_channel_is_closed() {
        let target = Arc::new(Address {
            host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
            port: 53,
        });
        let (tx, rx) = mpsc::channel(4);
        drop(rx);
        let mut called = false;
        assert!(
            !forward_reply_burst(&target, &tx, Bytes::from_static(b"a"), || {
                called = true;
                Some(Bytes::from_static(b"b"))
            })
            .await
        );
        assert!(!called);
    }
}
