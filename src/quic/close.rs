//! The line each connection writes when it ends: how its ending is graded, and the fields the line
//! carries.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use tracing::{info, warn};

use super::fec;
use super::unauthenticated::Received;
use crate::quicapi;
use crate::{conn, h3api};

#[cfg(doc)]
use crate::tunnel;

/// Why a connection ended without an error, as the closing line reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CloseReason {
    /// A newcomer took this connection's slot on a full roster.
    Evicted,
    /// The accept loop ended on its own terms: the GOAWAY drain completed.
    Drained,
    /// The peer went silent and the idle timeout expired.
    Idle,
    /// The connection's receive count passed [`super::UNAUTHENTICATED_RECEIVE_BUDGET`] before a
    /// request on it authenticated, or passed [`super::UNAUTHENTICATED_RECEIVE_FLOOR`] while the
    /// counts of the endpoint's connections that had not authenticated passed
    /// [`super::UNAUTHENTICATED_RECEIVE_TOTAL`] together, and this endpoint closed it. The count is
    /// bytes received, a charge for each datagram and a charge for each frame of data
    /// (`super::unauthenticated`).
    ReceiveBudget,
    /// The peer closed the connection cleanly: an application close with code 0 or `H3_NO_ERROR`,
    /// or a transport close with `NO_ERROR`.
    PeerClosed,
    /// The shutdown grace period ended with the connection still open, and the endpoint closed it
    /// ([`cut_by_the_grace`]).
    GraceExpired,
}

/// How a connection that `conn::handle` ended with `error` is reported: an ordinary goodbye as the
/// [`CloseReason`] the INFO line names, anything else as the error the WARN line carries.
///
/// The judgement is made on the error *value* on purpose. Asking
/// `quinn::Connection::close_reason()` afterwards cannot work: returning from `conn::handle` drops
/// the HTTP/3 connection, whose `Drop` closes the QUIC connection with H3_NO_ERROR, and quinn's
/// close path unconditionally overwrites whatever reason was stored with `LocallyClosed`. An idle
/// timeout would then be logged as an error. An error value is immutable and independent of drop
/// order.
pub(super) fn graded(error: h3api::ConnectionError) -> Result<CloseReason, h3api::ConnectionError> {
    use h3api::{Code, ConnectionError};
    match error {
        // The QUIC idle timeout, and nothing else. Clients that abandon a connection without a
        // CONNECTION_CLOSE, as Surge does on a network switch or app exit, all end up here.
        ConnectionError::Timeout => Ok(CloseReason::Idle),

        // 0x0 is the application error code Surge actually sends when it closes a connection
        // cleanly; H3_NO_ERROR (0x100) is what RFC 9114 §8.1 defines for the same intent. Both mean
        // the peer simply left. Any other code is the peer reporting a problem and stays a warning.
        ConnectionError::ApplicationClose { code }
            if code.value() == 0 || code == Code::H3_NO_ERROR =>
        {
            Ok(CloseReason::PeerClosed)
        }

        // The same goodbye said at the transport level: a CONNECTION_CLOSE of the QUIC layer's own
        // type with the code RFC 9000 §20.1 defines for it, "NO_ERROR (0x00): An endpoint uses this
        // with CONNECTION_CLOSE to signal that the connection is being closed abruptly in the
        // absence of any error." curl on ngtcp2 ends every connection this way. Any other transport
        // code is the peer's QUIC stack reporting a problem and stays a warning.
        ConnectionError::Transport(ref err)
            if matches!(
                &**err,
                quicapi::ConnectionError::ConnectionClosed(close)
                    if close.error_code == quicapi::TransportErrorCode::NO_ERROR
            ) =>
        {
            Ok(CloseReason::PeerClosed)
        }

        // This endpoint closed the connection with nothing to report, which is what
        // `Connection::close_quietly` does when a peer that never authenticated has gone silent for
        // too long (D76). The peer was idle; that an application timer rather than the transport's
        // own noticed it does not make it a fault.
        ConnectionError::Local(ref violation) if violation.code() == Code::H3_NO_ERROR => {
            Ok(CloseReason::Idle)
        }

        error => Err(error),
    }
}

/// The `reason` and `code` fields of the line `bauta` writes when its connection to the server
/// ended with `error`.
///
/// The endings [`graded`] calls routine keep the names line `8ro19wv6` gives them. The others are
/// named by who ended the connection, since `bauta` has no WARN line for them. `code` is the code
/// of the server's close, of either kind, and `None` for any other ending.
pub(crate) fn client_ending(error: quicapi::ConnectionError) -> (&'static str, Option<u64>) {
    use h3api::ConnectionError::{ApplicationClose, Transport};
    use quicapi::ConnectionError::{ApplicationClosed, ConnectionClosed, LocallyClosed, Reset};
    let code = match &error {
        ApplicationClosed(close) => Some(close.error_code.into_inner()),
        ConnectionClosed(close) => Some(u64::from(close.error_code)),
        _ => None,
    };
    let reason = match graded(error.into()) {
        Ok(reason) => reason.as_str(),
        Err(ApplicationClose { .. }) => "peer_error",
        Err(Transport(err)) => match &*err {
            ConnectionClosed(_) => "peer_error",
            LocallyClosed => "local_close",
            Reset => "reset",
            // A violation of QUIC that this end found, a version mismatch or no connection ID left.
            _ => "transport_error",
        },
        Err(_) => "transport_error",
    };
    (reason, code)
}

/// How a connection that ended after the shutdown grace period ran out is reported, given how it
/// would be reported otherwise.
///
/// `Server::drain` closes the endpoint when the grace period ends, and that close reaches a
/// connection's accept loop in one of two ways, both this server's own doing. The accept fails with
/// a local close that carries no recorded reason, which [`graded`] would report as an error, or the
/// last tunnel ends in the same moment and the loop reports a completed drain before it sees the
/// close. Both are the cut. A connection whose last tunnel ended by itself a moment before the
/// grace ran out, and whose task reads the flag only after `drain` set it, reports the same
/// completed drain and is graded as cut too: the two cannot be told apart without more state. A
/// violation, a close by the peer or an idle timeout that ended the connection first keeps its own
/// grading.
pub(super) fn cut_by_the_grace(
    closed: Result<CloseReason, h3api::ConnectionError>,
) -> Result<CloseReason, h3api::ConnectionError> {
    match closed {
        Ok(CloseReason::Drained) => Ok(CloseReason::GraceExpired),
        Err(h3api::ConnectionError::Transport(ref err))
            if matches!(&**err, quicapi::ConnectionError::LocallyClosed) =>
        {
            Ok(CloseReason::GraceExpired)
        }
        other => other,
    }
}

impl CloseReason {
    /// The value of the `reason` field on log line `8ro19wv6`.
    ///
    /// Tests and operations scripts match these strings, so each one stays exactly as it is.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Evicted => "evicted",
            Self::Drained => "drained",
            Self::Idle => "idle",
            Self::ReceiveBudget => "receive_budget",
            Self::PeerClosed => "peer_close",
            Self::GraceExpired => "grace_expired",
        }
    }
}

/// The line one connection ends on: INFO with the reason it stopped, WARN with the error that
/// stopped it.
///
/// The two lines share 19 fields: `remote`, `remote_now`, 14 transport and count fields, and 3
/// failed-setup counts ([`tunnel::FailedSetups`]). Two groups of fields follow them only when they
/// receive count at the first authentication, and the counts of forward error correction. They
/// differ in the value of `log_id` and in `reason` against `error`, so an operator can grep one
/// journal for both. Under `bbr` the controller's readings come first, on a DEBUG line of their own
/// ([`crate::congestion::Record::log_at_close`]). Each statement spells its field list out, because
/// `it_log_lines` reads log statements out of the source text and does not see through a wrapper.
/// So a field added to one list has to be added to the other by hand. `it_close_log` fails unless
/// the WARN line carries the INFO line's fields in the same order.
///
/// `closed` is graded from the error *value* rather than from `Connection::close_reason()`, for the
/// reason [`graded`] gives.
///
/// `at_first` is what the connection had received when its first request authenticated
/// (`AuthGate::received_at_first`). Its four fields are written only for a connection on which a
/// request authenticated: tracing writes no field for `None`, so a connection that never
/// authenticated has the line it had before the fields existed. This line carries them because it
/// is the one INFO line every connection that authenticated writes: authentication needs a
/// completed handshake, and every connection with a completed handshake ends on this line or on its
/// WARN twin. The line written at the handshake comes before any request.
///
/// `authenticated` is whether a request on the connection passed the credentials check. When none
/// did, the line draws on the budget of [`crate::subscriber`]. It is read from the connection's
/// gate and not from `at_first`, which can still be empty for a connection that has authenticated
/// (`AuthGate::mark_on`).
///
/// Each field is described for operators in `docs/configuration.md`.
pub(super) fn log_connection_closed(
    remote: SocketAddr,
    quic: &quicapi::Connection,
    closed: Result<CloseReason, h3api::ConnectionError>,
    counts: &conn::Counts,
    at_first: Option<Received>,
    authenticated: bool,
) {
    let tunnels = counts.tunnels.load(Ordering::Relaxed);
    let (failed_resolves, failed_connects, failed_setup_ms) = counts.failed_setups.read();
    // The total first, where it has always been, and then its five kinds, which sum to it.
    let drops = counts.dropped_datagrams.read();
    let dropped_datagrams = drops.total();
    let dropped_early = drops.early;
    let dropped_unclaimed = drops.unclaimed;
    let dropped_ended = drops.ended;
    let dropped_queue_full = drops.queue_full;
    let dropped_other = drops.other;
    // The counts of the connection's last flow of forward error correction. Every field is `None`
    // without a flow, and tracing writes no field for `None`, so a connection without one has the
    // line it had before the layer existed.
    let fec = counts.fec();
    let fec_field = |field: fn(&fec::Counts) -> u64| fec.as_ref().map(field);
    let fec_sent = fec_field(|c| c.sources_sent);
    let fec_protected = fec_field(|c| c.sources_protected);
    let fec_over = fec_field(|c| c.sources_over);
    let fec_bursts = fec_field(|c| c.bursts_closed);
    let fec_repairs_sent = fec_field(|c| c.repairs_sent);
    let fec_repairs_extra = fec_field(|c| c.repairs_extra);
    let fec_repairs_refused = fec_field(|c| c.repairs_refused);
    let fec_covered = fec_field(|c| c.covered);
    let fec_arrived = fec_field(|c| c.sources_arrived);
    let fec_lost = fec_field(|c| c.sources_lost);
    let fec_recovered = fec_field(|c| c.recovered);
    let fec_repairs_received = fec_field(|c| c.repairs_received);
    let fec_asked = fec_field(|c| u64::from(c.asked));
    let fec_asked_most = fec_field(|c| u64::from(c.asked_most));
    let fec_peer_lost = fec_field(|c| c.peer_lost);
    let fec_peer_recovered = fec_field(|c| c.peer_recovered);
    // The receive count at the first authentication and its three readings, in the unit of the
    // receive budget, for judging `UNAUTHENTICATED_RECEIVE_FLOOR` against real clients.
    let auth_count = at_first.map(Received::count);
    let auth_rx_bytes = at_first.map(|r| r.bytes);
    let auth_rx_datagrams = at_first.map(|r| r.datagrams);
    let auth_rx_frames = at_first.map(|r| r.frames);

    // One snapshot for every transport field below, so they all describe the same instant. It is
    // also the only read of them, so the counters cost nothing while the connection runs.
    let stats = quic.stats();
    let path = stats.path;

    // The controller's record, read once as the connection ends, and written before the close line
    // at DEBUG under its own target. Only `bbr` keeps one, so under `cubic` or `newreno` there is
    // no line, and neither is there after a panic failed the controller (`congestion::guard`).
    if let Ok(controller) = quic
        .congestion_state()
        .into_any()
        .downcast::<crate::congestion::Guarded>()
        && let Some(record) = controller.record()
    {
        record.log_at_close(remote);
    }

    crate::subscriber::exempt_if_authenticated(authenticated, || match closed {
        Ok(reason) => {
            info!(
                log_id = "8ro19wv6",
                remote = %remote,
                remote_now = %quic.remote_address(),
                reason = reason.as_str(),
                rtt_ms = path.rtt.as_millis(),
                mtu = path.current_mtu,
                mtu_black_holes = path.black_holes_detected,
                tunnels,
                dropped_datagrams,
                dropped_early,
                dropped_unclaimed,
                dropped_ended,
                dropped_queue_full,
                dropped_other,
                tx_bytes = stats.udp_tx.bytes,
                rx_bytes = stats.udp_rx.bytes,
                sent_packets = path.sent_packets,
                lost_packets = path.lost_packets,
                failed_resolves,
                failed_connects,
                failed_setup_ms,
                auth_count,
                auth_rx_bytes,
                auth_rx_datagrams,
                auth_rx_frames,
                fec_sent,
                fec_protected,
                fec_over,
                fec_bursts,
                fec_repairs_sent,
                fec_repairs_extra,
                fec_repairs_refused,
                fec_covered,
                fec_arrived,
                fec_lost,
                fec_recovered,
                fec_repairs_received,
                fec_asked,
                fec_asked_most,
                fec_peer_lost,
                fec_peer_recovered,
                "connection closed"
            );
        }
        Err(error) => {
            warn!(
                log_id = "9pds6tk6",
                remote = %remote,
                remote_now = %quic.remote_address(),
                %error,
                rtt_ms = path.rtt.as_millis(),
                mtu = path.current_mtu,
                mtu_black_holes = path.black_holes_detected,
                tunnels,
                dropped_datagrams,
                dropped_early,
                dropped_unclaimed,
                dropped_ended,
                dropped_queue_full,
                dropped_other,
                tx_bytes = stats.udp_tx.bytes,
                rx_bytes = stats.udp_rx.bytes,
                sent_packets = path.sent_packets,
                lost_packets = path.lost_packets,
                failed_resolves,
                failed_connects,
                failed_setup_ms,
                auth_count,
                auth_rx_bytes,
                auth_rx_datagrams,
                auth_rx_frames,
                fec_sent,
                fec_protected,
                fec_over,
                fec_bursts,
                fec_repairs_sent,
                fec_repairs_extra,
                fec_repairs_refused,
                fec_covered,
                fec_arrived,
                fec_lost,
                fec_recovered,
                fec_repairs_received,
                fec_asked,
                fec_asked_most,
                fec_peer_lost,
                fec_peer_recovered,
                "connection closed with error"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The grading the closing line logs by: four endings are routine, the rest warn.
    #[test]
    fn routine_endings_are_graded_as_such() {
        use h3api::{Code, ConnectionError, Violation};
        assert_eq!(
            graded(ConnectionError::Timeout).ok(),
            Some(CloseReason::Idle)
        );
        for code in [Code::new(0), Code::H3_NO_ERROR] {
            assert_eq!(
                graded(ConnectionError::ApplicationClose { code }).ok(),
                Some(CloseReason::PeerClosed),
                "{code}"
            );
        }
        // The transport's own NO_ERROR is the same goodbye, whatever phrase the peer wrote beside
        // it (RFC 9000 §20.1).
        let transport =
            quicapi::transport_closed(quicapi::TransportErrorCode::NO_ERROR, "shutting down");
        assert_eq!(
            graded(ConnectionError::from(transport)).ok(),
            Some(CloseReason::PeerClosed)
        );
        // A close this endpoint makes with nothing to report is graded with the idle timeout it
        // stands in for, not with the violations (D76).
        let quiet = Violation::connection(Code::H3_NO_ERROR, "no request within the timeout");
        assert_eq!(
            graded(ConnectionError::Local(Box::new(quiet))).ok(),
            Some(CloseReason::Idle)
        );
    }

    #[test]
    fn a_reported_problem_still_warns() {
        use h3api::{Code, ConnectionError, Violation};
        assert!(
            graded(ConnectionError::ApplicationClose {
                code: Code::new(42)
            })
            .is_err()
        );
        // A violation is still a violation, whatever its code says about us.
        let violation = Violation::connection(
            Code::H3_FRAME_UNEXPECTED,
            "a frame that may not appear here",
        );
        assert!(graded(ConnectionError::Local(Box::new(violation))).is_err());
        assert!(
            graded(ConnectionError::Transport(Box::new(
                quicapi::ConnectionError::LocallyClosed
            )))
            .is_err()
        );
        // A transport close with any code but NO_ERROR is the peer's QUIC stack reporting a
        // problem.
        let transport =
            quicapi::transport_closed(quicapi::TransportErrorCode::PROTOCOL_VIOLATION, "");
        assert!(graded(ConnectionError::from(transport)).is_err());
    }

    /// `bauta`'s ending of a connection: the idle timeout and the server's goodbye by the names of
    /// the server's line, every other close by who made it, and the code of each close the server
    /// sent.
    #[test]
    fn the_client_names_each_ending_and_the_servers_code() {
        use quicapi::{ConnectionError, TransportErrorCode, application_closed, transport_closed};
        for (error, ending) in [
            (ConnectionError::TimedOut, ("idle", None)),
            (
                application_closed(0x100, "bye"),
                ("peer_close", Some(0x100)),
            ),
            (application_closed(0, "bye"), ("peer_close", Some(0))),
            (
                transport_closed(TransportErrorCode::NO_ERROR, "bye"),
                ("peer_close", Some(0)),
            ),
            (
                application_closed(0x102, "bye"),
                ("peer_error", Some(0x102)),
            ),
            (
                transport_closed(TransportErrorCode::PROTOCOL_VIOLATION, "bye"),
                ("peer_error", Some(0xa)),
            ),
            (ConnectionError::LocallyClosed, ("local_close", None)),
            (ConnectionError::Reset, ("reset", None)),
            (ConnectionError::VersionMismatch, ("transport_error", None)),
        ] {
            assert_eq!(client_ending(error.clone()), ending, "{error}");
        }
    }

    /// Once the grace period has run out, the two endings the endpoint's close draws are the cut,
    /// and an ending that came first keeps its grading.
    #[test]
    fn the_endings_the_grace_cut_draws_are_graded_as_the_cut() {
        use h3api::{Code, ConnectionError, Violation};
        let local = ConnectionError::Transport(Box::new(quicapi::ConnectionError::LocallyClosed));
        assert_eq!(
            cut_by_the_grace(graded(local)).ok(),
            Some(CloseReason::GraceExpired)
        );
        assert_eq!(
            cut_by_the_grace(Ok(CloseReason::Drained)).ok(),
            Some(CloseReason::GraceExpired)
        );
        for routine in [CloseReason::Idle, CloseReason::PeerClosed] {
            assert_eq!(cut_by_the_grace(Ok(routine)).ok(), Some(routine));
        }
        let violation = Violation::connection(
            Code::H3_FRAME_UNEXPECTED,
            "a frame that may not appear here",
        );
        assert!(cut_by_the_grace(graded(ConnectionError::Local(Box::new(violation)))).is_err());
        assert!(
            cut_by_the_grace(graded(ConnectionError::ApplicationClose {
                code: Code::new(42)
            }))
            .is_err()
        );
    }
}
