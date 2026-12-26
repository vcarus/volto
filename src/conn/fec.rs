//! Per-connection forward error correction flow lifecycle (D150).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tracing::debug;

use super::request::unsupported_protocol;
use crate::h3api::{self, FieldValue, Request, Status};
use crate::quic::fec::{self, Flows, Tally};
use crate::tunnel::{self, Context, Pending};

/// A connection's forward error correction, when `[server] fec` is on (D150).
///
/// The request stream of a flow is not a tunnel: it opens no socket and takes no tunnel slot, and
/// it does not hold the drain after GOAWAY, which ends it with the connection. One flow per
/// connection bounds it, after the credentials check every request passes.
pub(super) struct Fec {
    pub(super) flows: Flows,
    /// Set while the connection's flow is open.
    pub(super) open: AtomicBool,
    /// Where the closing line reads the counts of the connection's last flow.
    pub(super) tally: Arc<Mutex<Option<Tally>>>,
}

impl Fec {
    /// Whether `req` is a request for forward error correction: a CONNECT with its `:protocol`.
    pub(super) fn asks(req: &Request) -> bool {
        req.method == h3api::Method::Connect && req.protocol.as_deref() == Some(fec::PROTOCOL)
    }

    /// Whether a connection with `fec` on takes a request that [`Fec::asks`]: whether the peer's
    /// SETTINGS offer it. Every other request takes the route it took before the key existed, so a
    /// request for the protocol from any other peer is refused as an unknown protocol (D139).
    ///
    /// The peer's SETTINGS are waited for within their bound, as a UDP session waits (D119): `bauta`
    /// sends this request only after reading the server's, which follow its own.
    async fn takes(context: &Context) -> bool {
        context.peer_settings.read().await;
        context.peer_settings.fec()
    }

    /// Serves an authenticated request for a flow until its stream or the connection ends.
    ///
    /// A connection has one flow at a time: a second request while it is open is refused with 409,
    /// the status for a request that conflicts with the state of its target, here the connection's
    /// flow. With every flow number taken the answer is 503, as for any other limit of this server.
    async fn serve(&self, mut stream: h3api::Stream, context: &Context) {
        let stream_id = stream.id();
        if self.open.swap(true, Ordering::AcqRel) {
            debug!(
                stream_id,
                "a second fec request while the connection's flow is open"
            );
            tunnel::refuse(&mut stream, Status::CONFLICT).await;
            return;
        }
        let _open = Open(&self.open);
        let Some(flow) = self.flows.assign() else {
            debug!(stream_id, "every fec flow number is taken");
            tunnel::refuse(&mut stream, Status::SERVICE_UNAVAILABLE).await;
            return;
        };
        static CAPSULE_FIELDS: [(&str, FieldValue); 1] =
            [("capsule-protocol", FieldValue::from_static("?1"))];
        if !tunnel::respond(
            &mut stream,
            Status::OK,
            h3api::Fields::from_static(&CAPSULE_FIELDS),
            "failed to send 200 for a fec flow",
            "gave up on a 200 the peer would not take for a fec flow",
        )
        .await
        {
            return;
        }
        *self.tally.lock().unwrap_or_else(PoisonError::into_inner) = Some(flow.tally());
        let (writer, reader) = stream.split();
        fec::serve(flow, writer, reader, &context.quic).await;
    }
}

/// Clears the flag of an open flow when the flow's request ends, however it ends.
struct Open<'a>(&'a AtomicBool);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Serves a request for forward error correction until its flow ends, or refuses it with 501 as a
/// request for any other unknown protocol when the connection does not take it (D139).
pub(super) async fn flow(
    context: Arc<Context>,
    fec: Option<Arc<Fec>>,
    pending: Pending,
    mut stream: h3api::Stream,
) {
    if let Some(fec) = fec
        && Fec::takes(&context).await
    {
        drop(pending);
        fec.serve(stream, &context).await;
        return;
    }

    // The 501 `route` gives a `:protocol` this server does not implement, which this one is when
    // the connection does not take it.
    unsupported_protocol(stream.id(), fec::PROTOCOL);
    tunnel::refuse(&mut stream, Status::NOT_IMPLEMENTED).await;
}
