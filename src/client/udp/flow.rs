//! One flow: the datagrams of one target, carried as one CONNECT-UDP request.
//!
//! A payload goes out in a QUIC datagram when it fits in one, and otherwise
//! as a DATAGRAM capsule on the request stream, which is how the server sends
//! a payload when it has no datagram path. Both may go before the response.
//! What the server sends comes back as datagrams and, after a 2xx, as
//! capsules on the stream, which are read as the server reads a client's.

use std::sync::Arc;

use bytes::Bytes;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use tokio::sync::mpsc;
use tracing::debug;

use super::FLOW_TIMEOUT;
use crate::capsule::{self, Capsule, CapsuleDecoder};
use crate::client::link::Link;
use crate::client::socks5::Address;
use crate::datagram::CONTEXT_ID_UDP_PAYLOAD;
use crate::h3api::{
    Code, ExtendedConnect, FieldValue, Fields, Reader, Status, StreamError, Writer,
};
use crate::tunnel::udp::WELL_KNOWN_PREFIX;

/// The bytes a `target_host` keeps as they are when the template is filled
/// in: RFC 3986's unreserved characters. Every other byte is percent-encoded.
///
/// That is our rule, and it covers the one RFC 9298 §3 states:
///
//= https://www.rfc-editor.org/rfc/rfc9298#section-3
//# if "target_host" contains an IPv6 literal, the colons (":") MUST
//# be percent-encoded.
const TEMPLATE_KEEPS: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// The fields of every request an association sends: the credentials, then
/// `capsule-protocol: ?1`. The association builds them once.
///
//= https://www.rfc-editor.org/rfc/rfc9297#section-3.4
//# When using the Capsule Protocol, HTTP endpoints SHOULD send the
//# Capsule-Protocol header field to simplify intermediary processing.
pub(super) fn request_fields(credentials: &Fields) -> Fields {
    let mut fields = credentials.clone();
    fields.append("capsule-protocol", FieldValue::from_static("?1"));
    fields
}

/// The path of the default template filled in for `target`, or `None` for a
/// target the template cannot name.
///
//= https://www.rfc-editor.org/rfc/rfc9298#section-2
//# Client implementations of this specification that are constrained by
//# such limitations MAY attempt to access UDP proxying capabilities
//# using the default template, which is defined as
//# "https://$PROXY_HOST:$PROXY_PORT/.well-known/masque/
//# udp/{target_host}/{target_port}/", where $PROXY_HOST and $PROXY_PORT
//# are the configured host and port of the UDP proxy, respectively.
///
/// `$PROXY_HOST:$PROXY_PORT` is the request's `:authority`, so the path is
/// the rest.
fn template_path(target: &Address) -> Option<String> {
    let host = target.host.to_string();
    //= https://www.rfc-editor.org/rfc/rfc9298#section-3
    //# *  both the "target_host" and "target_port" variables MUST NOT be
    //#    empty.
    //
    //= https://www.rfc-editor.org/rfc/rfc9298#section-3
    //# *  "target_port" MUST represent an integer between 1 and 65535
    //#    inclusive.
    if host.is_empty() || target.port == 0 {
        return None;
    }
    let host = utf8_percent_encode(&host, TEMPLATE_KEEPS);
    Some(format!("{WELL_KNOWN_PREFIX}{host}/{}/", target.port))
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
/// `transfer-encoding` is not looked for here. The HTTP/3 layer refuses a
/// response that has it as malformed, because it is a connection-specific
/// field, so no such response reaches this check.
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
pub(super) enum Outcome {
    /// The target cannot be named in a request, or the server answered 4xx.
    /// Asking again would get the same answer.
    Refused,
    /// No tunnel opened, for a reason that may pass: a response other than
    /// 2xx or 4xx, a 2xx that cannot start the Capsule Protocol, or no
    /// response at all, as when no connection could be opened or the request
    /// could not be sent.
    Failed,
    /// Anything else: the association ended the flow, or the tunnel was open
    /// and then ended.
    Ended,
}

/// The outcome of a request that ended without a response: [`Outcome::Failed`]
/// while no tunnel has opened, and [`Outcome::Ended`] after.
fn cut_off(tunnel: &Option<Reader>) -> Outcome {
    if tunnel.is_some() {
        Outcome::Ended
    } else {
        Outcome::Failed
    }
}

/// The outcome of a response that opens no tunnel: [`Outcome::Refused`] for a
/// 4xx, and [`Outcome::Failed`] for any other status.
fn refusal(status: &Status) -> Outcome {
    if status.as_str().starts_with('4') {
        Outcome::Refused
    } else {
        Outcome::Failed
    }
}

/// Carries the payloads `queue` gives for `target`, and sends what the
/// server sends back to `replies`, until the flow ends.
///
/// `fields` are the request's fields after the pseudo-header fields, from
/// [`request_fields`].
pub(super) async fn run(
    link: Arc<Link>,
    fields: Arc<Fields>,
    target: Arc<Address>,
    mut queue: mpsc::Receiver<Bytes>,
    replies: mpsc::Sender<Reply>,
) -> Outcome {
    let Some(path) = template_path(&target) else {
        return Outcome::Refused;
    };
    // Held to the end: the last flow or tunnel on a connection that received
    // GOAWAY closes it.
    let Some(connection) = link.connection().await else {
        return Outcome::Failed;
    };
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
    let request = connection
        .extended_connect("connect-udp", link.proxy(), &path, &fields)
        .await;
    let ExtendedConnect {
        writer,
        response,
        mut inbound,
        outbound,
    } = match request {
        Ok(request) => request,
        Err(error) => {
            debug!(%target, %error, "a CONNECT-UDP request could not be sent");
            return Outcome::Failed;
        }
    };
    let mut flow = Flow {
        target,
        writer,
        decoder: CapsuleDecoder::new(),
        replies,
    };

    let response = response.response();
    tokio::pin!(response);
    let mut tunnel: Option<Reader> = None;
    loop {
        tokio::select! {
            payload = queue.recv() => {
                let Some(payload) = payload else {
                    // The association ended this flow.
                    let _ = flow.writer.finish();
                    return Outcome::Ended;
                };
                //= https://www.rfc-editor.org/rfc/rfc9298#section-5
                //# A client MAY optimistically start sending UDP packets in HTTP
                //# Datagrams before receiving the response to its UDP proxying request.
                if !outbound.send(&payload) && !flow.send_capsule(&payload).await {
                    return cut_off(&tunnel);
                }
            }
            answered = &mut response, if tunnel.is_none() => match answered {
                Ok(answered) => {
                    let opens = opens_tunnel(&answered.status, &answered.fields);
                    match answered.tunnel {
                        Some(reader) if opens => tunnel = Some(reader),
                        // A response that fails the check aborts the request
                        // as a refusal does.
                        refused => {
                            if let Some(mut reader) = refused {
                                reader.stop_receiving(Code::H3_REQUEST_CANCELLED);
                            }
                            flow.writer.reset(Code::H3_REQUEST_CANCELLED);
                            return refusal(&answered.status);
                        }
                    }
                }
                Err(_) => {
                    flow.writer.reset(Code::H3_REQUEST_CANCELLED);
                    return Outcome::Failed;
                }
            },
            Some(payload) = inbound.recv() => {
                if !flow.reply(payload).await {
                    return Outcome::Ended;
                }
            }
            chunk = next_chunk(&mut tunnel) => {
                // `next_chunk` waits for ever without a tunnel.
                let Some(reader) = tunnel.as_mut() else { continue };
                if !flow.read_capsules(reader, chunk).await {
                    return Outcome::Ended;
                }
            }
        }
    }
}

/// The parts of a flow its loop writes to.
struct Flow {
    target: Arc<Address>,
    writer: Writer,
    /// The request stream's body after a 2xx is a capsule sequence (RFC 9297
    /// §3.2).
    decoder: CapsuleDecoder,
    replies: mpsc::Sender<Reply>,
}

impl Flow {
    /// Sends `payload` as a DATAGRAM capsule on the request stream, and says
    /// whether the flow goes on.
    ///
    /// The write waits on the server's flow control, so it is bounded by
    /// [`FLOW_TIMEOUT`]. A write that does not finish in that time resets the
    /// stream, because a half-written frame may not be followed by a FIN.
    async fn send_capsule(&mut self, payload: &[u8]) -> bool {
        let block = capsule::udp_payload_block(payload);
        match tokio::time::timeout(FLOW_TIMEOUT, self.writer.send_data_in_place(block)).await {
            Ok(sent) => sent.is_ok(),
            Err(_elapsed) => {
                self.writer.reset(Code::H3_REQUEST_CANCELLED);
                false
            }
        }
    }

    /// Passes `payload` to the association, and says whether the flow goes
    /// on. The association waits on nothing but a loopback socket, so this
    /// waits only for its loop to come round.
    async fn reply(&self, payload: Bytes) -> bool {
        let reply = Reply {
            target: self.target.clone(),
            payload,
        };
        self.replies.send(reply).await.is_ok()
    }

    /// Reads the capsules in `chunk`, a read of the tunnel, and says whether
    /// the flow goes on.
    ///
    /// The rules are the server's for the same stream (`tunnel::udp`): a
    /// DATAGRAM capsule with Context ID 0 is a payload, one with another
    /// Context ID is dropped, a capsule that cannot be decoded resets the
    /// stream with the code [`capsule::Error::code`] gives, and a stream that
    /// ends inside a capsule resets it with H3_MESSAGE_ERROR.
    async fn read_capsules(
        &mut self,
        reader: &mut Reader,
        chunk: Result<Option<Bytes>, StreamError>,
    ) -> bool {
        let code = match chunk {
            Ok(Some(data)) => {
                self.decoder.push(data);
                loop {
                    match self.decoder.next_capsule() {
                        Ok(Some(Capsule::Datagram {
                            context_id: CONTEXT_ID_UDP_PAYLOAD,
                            payload,
                        })) => {
                            if !self.reply(payload).await {
                                return false;
                            }
                        }
                        Ok(Some(Capsule::Datagram { .. })) => {}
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
    use crate::client::socks5::Host;

    /// The server's template parser reads back the target the client names,
    /// for each kind of host.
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

    /// A 2xx opens the tunnel, with or without `capsule-protocol`: RFC 9297
    /// §3.4 makes sending it a SHOULD, not a MUST.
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

    /// A 4xx will not change, so it is a refusal. Every other status that
    /// opens no tunnel may pass, so it is a failure.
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
}
