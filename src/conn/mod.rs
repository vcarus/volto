//! Per-connection driving: accept request streams, authenticate them, dispatch them.
//!
//! A connection owns the things every tunnel on it shares: the credentials and destination policy
//! each request is checked against, the QUIC connection its UDP sessions send datagrams on, and the
//! tunnel quota they all draw on. All of it lives in [`crate::tunnel::Context`], built once and
//! held in an `Arc` that every request on the connection shares rather than copies. Inbound
//! datagrams are not among them: they are routed by the HTTP/3 connection, to the request stream
//! each one names (D79).
//!
//! The accept loop is also where graceful shutdown is observed: see [`handle`] for the GOAWAY and
//! drain sequence.

use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinSet;
use tracing::{debug, error, info};

#[cfg(test)]
use crate::auth;
use crate::h3api;
#[cfg(test)]
use crate::h3api::{FieldValue, Request, Status};
#[cfg(test)]
use crate::logfmt::bounded;
use crate::quic::fec::{self as quic_fec, Flows, Tally};
use crate::quicapi;
use crate::shutdown::Shutdown;
use crate::tunnel::{self, Context};

mod fec;
mod log;
pub(crate) mod request;
use self::fec::Fec;
#[cfg(test)]
use self::log::*;
use self::request::handle_request;
#[cfg(test)]
use self::request::*;

/// What one connection counts for its closing line.
///
/// Created by [`crate::quic`] and not inside the connection, so that they are still there to read
/// once the connection is over.
#[derive(Debug, Clone, Default)]
pub(crate) struct Counts {
    /// Requests granted a tunnel slot ([`Context::tunnels`]).
    pub(crate) tunnels: Arc<AtomicU64>,
    /// Tunnel setups that failed at the lookup or at the target.
    pub(crate) failed_setups: Arc<tunnel::FailedSetups>,
    /// Inbound HTTP Datagrams the connection's router dropped, by kind.
    pub(crate) dropped_datagrams: Arc<h3api::DatagramDrops>,
    /// The counts of the connection's last flow of forward error correction, if it had one.
    fec: Arc<Mutex<Option<Tally>>>,
}

impl Counts {
    /// The counts of the connection's last flow, if it had one.
    pub(crate) fn fec(&self) -> Option<quic_fec::Counts> {
        let tally = self.fec.lock().unwrap_or_else(PoisonError::into_inner);
        tally.as_ref().map(Tally::counts)
    }
}

/// Process-wide sampler for congestion-controller panics (`pwvkbp0x`), which can fire before
/// authentication where `crate::subscriber`'s budget does not rate-limit `ERROR` lines (D97).
static CONTROLLER_PANICS: crate::logfmt::Sampler = crate::logfmt::Sampler::new();

/// Drives one QUIC connection until the peer stops sending requests.
///
/// Returns `Err` only for connection-level failures; per-request problems are logged and confined
/// to their own stream.
///
/// # Shutdown
///
/// When `shutdown` fires this sends a GOAWAY and then keeps the connection alive until its tunnels
/// finish, so an in-flight page load or call is not cut off mid-sentence. Three details make that
/// work:
///
/// * dropping the HTTP/3 connection closes the QUIC connection, so returning early would end the
///   tunnels being drained. The loop has to stay.
/// * `accept()` cannot report the end of the drain: a client GOAWAY says nothing about the requests
///   already in flight, so [`crate::h3api::Connection::accept`] never reports one. The connection
///   going idle is the signal instead: [`crate::tunnel::Quota::is_busy`], which counts accepted
///   requests as well as open tunnels. Both halves are needed, because a request stream does not
///   take a tunnel slot until its headers have arrived and its credentials have been checked. RFC
///   9114 §5.2 tells the peer such requests "might have been processed" and leaves a server the
///   choice of rejecting them individually (REQUEST_REJECTED, §4.1.1, so the client knows to
///   retry). This server's choice is to serve them, and closing the connection mid-request is
///   neither.
/// * a tunnel gives up its slot only once the client has acknowledged the end of what was sent to
///   it, because quinn sends nothing more after the close that follows the drain.
///   `tunnel::progress::until_delivered`, which both tunnel kinds share, says how that wait is
///   bounded.
///
/// The wait for the tunnels is deliberately unbounded here: the grace period belongs to the
/// endpoint ([`crate::quic`]), which closes everything when it expires. Bounding it in both places
/// would mean two timeouts to keep consistent.
///
/// Sending the GOAWAY is bounded, because it is a write and the peer decides when a write
/// completes; see `announce_goaway`.
///
/// # Request tasks
///
/// Each request runs in a task of its own, held in a `JoinSet` that this function owns. At the end
/// of the shutdown grace the endpoint closes the connection and this returns. A connection's task
/// that has not ended within [`crate::shutdown::CLOSE_FLUSH_TIMEOUT`] after the close is dropped
/// with the endpoint's set of connection tasks. When this returns, or when its future is dropped by
/// an eviction or by that bound, the set is dropped and every request task still running is
/// aborted. That drops its target socket, which is the close RFC 9114 §4.4 asks for: "if a proxy
/// detects an error with the stream or the QUIC connection, it MUST close the TCP connection." A
/// request that is still resolving its target or connecting to it watches neither the stream nor
/// the connection, so without this it would hold its socket, its tunnel slot and the connection's
/// [`Context`] until the connect budget ran out. None of those would then count against
/// `max_connections`, because the connection's slot is released when this returns, or kept only as
/// a closing slot, which ends with quinn's state of the connection and not with these tasks.
///
/// Nothing needs a request task to outlive this function. Every return drops the HTTP/3 connection,
/// which closes the QUIC connection. The drain returns `Ok` only once no request is pending. A
/// GOAWAY write that fails because the connection is gone returns the error that ended it. A lookup
/// already on the blocking pool is not cut short by the abort: its slot travels with the thread
/// (D90).
///
/// The set is declared before the connection on purpose. Locals are dropped in reverse order, so on
/// every way out the connection is closed first and the tasks are ended after it. Ended first, a
/// task would drop its half of a request stream while the connection was still open, and quinn
/// finishes a dropped send stream: the client could read a DATA frame cut short and then a clean
/// end, which RFC 9114 §7.1 makes a connection error on its side.
///
/// # The unauthenticated bound
///
/// A connection that has not authenticated has `SILENCE_FACTOR` idle timeouts from the handshake to
/// get one request past the credentials check, and is then closed with H3_NO_ERROR (D76). The
/// deadline is absolute, so opening streams without credentials does not rearm it (D92), and
/// authentication lifts it for the life of the connection.
///
/// `shares` is what the server hands the connection ([`tunnel::Shares`]). Its `authenticated` is
/// that state, and it belongs to [`crate::quic`] for the same reason `counts` does: the accept loop
/// reads it after this has been handed the connection, to decide which connection loses its slot
/// when the server is full. Of `counts`, the tunnel counter and the failed setups go to every
/// request through the context, `dropped_datagrams` is handed on to the HTTP/3 connection, whose
/// datagram router is the thing that drops, and `fec` to the request that opens a flow.
///
/// `fec` is the server's table of flows when `[server] fec` is on. Only then do the SETTINGS offer
/// forward error correction and is a request for it served ([`Fec`]); without it the connection is
/// served as it was before the key existed (D139).
///
/// # Controller failure
///
/// Under `bbr` the controller's watcher task ends only when a panic failed the controller or when
/// the task itself panicked. Either way the connection's congestion control is gone, so the loop
/// closes the connection with `H3_INTERNAL_ERROR` rather than run on a failed controller's fixed
/// window. After the close a failed controller lets everything past its window so the
/// CONNECTION_CLOSE is not held behind queued stream data
/// (`congestion::silence::Failure::release_window`), and the driver is woken to send it.
pub(crate) async fn handle(
    quic: quicapi::Connection,
    shares: tunnel::Shares,
    mut shutdown: Shutdown,
    counts: Counts,
    fec: Option<Flows>,
) -> Result<(), h3api::ConnectionError> {
    let Counts {
        tunnels,
        failed_setups,
        dropped_datagrams,
        fec: tally,
    } = counts;
    let fec = fec.map(|flows| {
        Arc::new(Fec {
            flows,
            open: AtomicBool::new(false),
            tally,
        })
    });
    // Cloned before the handshake, which takes ownership of the connection. The context needs the
    // connection itself, not only its datagram half: a UDP session sends datagrams on it and asks
    // it per packet how large one may be and how far behind the send queue is, and the first
    // authenticated request raises its stream allowance (D98).
    let for_context = quic.clone();

    // Every request task of this connection. Dropping the set aborts what is still running, so a
    // request cannot outlive the connection it arrived on; see "# Request tasks" above. Declared
    // before the connection on purpose, so the connection is closed first and the tasks are ended
    // after it.
    let mut requests = JoinSet::new();

    // One idle timeout for the whole HTTP/3 handshake, the same value `quic/transport.rs` puts in
    // this connection's transport parameters. Why a handshake needs a deadline of its own is on
    // `h3api::Connection::handshake`.
    let idle = shares.generation.config.limits.max_idle_timeout();
    // The send window `quic/transport.rs` gives every connection, which the HTTP/3 layer raises
    // while an answer is written and then restores (D136).
    let mut connection = h3api::Connection::handshake_with(
        quic,
        idle,
        crate::quic::SEND_WINDOW,
        dropped_datagrams,
        h3api::Extensions {
            fec: fec.is_some(),
            session: shares.generation.config.server.session_auth,
        },
    )
    .await?;

    // The task that watches the controller of the connection's current path, under `bbr` only. It
    // ends when a panic has failed the controller (`congestion::guard`), and the loop below then
    // closes the connection. Unless `silence_sends` is off it also wakes quinn's driver while the
    // window has been full with no ACK, so that the controller can let a packet past it
    // (`congestion::silence`). Declared after the connection, so it is ended first; dropping the
    // set ends it.
    let mut watcher = JoinSet::new();
    let limits = &shares.generation.config.limits;
    if limits.congestion_control == crate::config::CongestionControl::Bbr {
        let waker = connection.driver_waker();
        watcher.spawn(crate::congestion::watch_controller(
            for_context.clone(),
            limits.silence_sends,
            move || waker.wake(),
        ));
    }

    // The view of the peer's SETTINGS handed to the context is the connection's own state rather
    // than a copy of it; `h3api::Connection::peer_settings` says why.
    let context = Arc::new(Context::new(
        for_context,
        connection.peer_settings(),
        shares,
        tunnels,
        failed_setups,
    ));

    let mut going_away = false;
    // The one idle timeout every peer-dependent write in this server gets; see the GOAWAY arm
    // below.
    let goaway_within = idle;
    let silence = idle.saturating_mul(SILENCE_FACTOR);
    // Armed here and never again: the clock the peer is racing runs from the moment it could first
    // have sent a request. Pinned once per connection so unauthenticated stream accepts reuse a
    // single timer registration instead of allocating a fresh `Timeout` on every loop pass.
    let deadline = saturating_add_instant(tokio::time::Instant::now(), silence);
    let silence_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(silence_sleep);

    loop {
        // Reaped at the top of every pass, the way `quic::Server::run` reaps connections, so the
        // set holds the live requests rather than every request the connection has served. A task's
        // output is `()`, and a panic has already been reported by the panic hook.
        while requests.try_join_next().is_some() {}

        tokio::select! {
            biased;

            // Guarded so the branch stops competing once the latch has fired: it is sticky, and
            // would otherwise win every iteration forever.
            () = shutdown.fired(), if !going_away => {
                going_away = true;

                // While nothing has authenticated, the write ends by the silence deadline as well:
                // `next_request` is not polled during it, and the deadline is what bounds such a
                // connection at four idle timeouts in all (D76). A write cut so is a GOAWAY not
                // taken, and the next pass meets the deadline.
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                let within = if context.is_authenticated() {
                    goaway_within
                } else {
                    goaway_within.min(left)
                };
                match announce_goaway(&mut connection, &context, within).await {
                    Ok(Drain::Pending) => {}
                    Ok(Drain::Finished) => break Ok(()),
                    Err(error) => break Err(error),
                }
            }

            // See "# Controller failure" above.
            Some(ended) = watcher.join_next(), if !watcher.is_empty() => {
                let failure = match ended {
                    Ok(crate::congestion::Ended::Other) => continue,
                    Ok(crate::congestion::Ended::Failed(failure)) => Some(failure),
                    Err(_) => None,
                };
                if let Some(panics) = CONTROLLER_PANICS.record() {
                    error!(
                        log_id = "pwvkbp0x",
                        remote = %context.remote,
                        panics,
                        "the congestion controller stopped on a panic; closing the connection"
                    );
                }
                let error = connection.close_internal("an internal error");
                if let Some(failure) = failure {
                    failure.release_window();
                    connection.driver_waker().wake();
                }
                break Err(error);
            }

            accepted = next_request(
                &mut connection,
                &context,
                deadline,
                silence_sleep.as_mut(),
            ) => match accepted {
                NextRequest::Stream(resolver) => {
                    // Taken before the spawn and held for the task's life, so the drain counts a
                    // request whose headers are still arriving (see
                    // [`crate::tunnel::quota::Pending`]).
                    let pending = context.quota.enter();
                    let context = Arc::clone(&context);
                    let fec = fec.clone();
                    // `the_request_task_stays_small` measures this future; a wrapper added here
                    // would escape it.
                    requests.spawn(handle_request(resolver, context, fec, pending));
                }
                NextRequest::Failed(error) => break Err(error),

                // Nothing wrong happened here: a peer that has not authenticated is simply not owed
                // a connection slot it is not using. So this is a close with no error to signal
                // rather than a violation, and `quic/close.rs` logs it as the idle ending it is
                // (D76).
                NextRequest::Silent => {
                    debug!(
                        remote = %context.remote,
                        timeout_secs = silence.as_secs(),
                        "no request within the bound on an unauthenticated connection"
                    );
                    break Err(connection.close_quietly(
                        "no request within the idle timeout",
                    ));
                }
            },

            // Only meaningful after GOAWAY: before it, an idle connection is simply idle, not
            // finished. After the accept arm: a close that ends the last tunnel makes both ready in
            // one pass, and then the close is what ended the connection, not the drain.
            () = context.quota.wait_until_idle(), if going_away => {
                info!(
                    log_id = "2l3q6ors",
                    remote = %context.remote,
                    "every tunnel finished after GOAWAY"
                );
                break Ok(());
            }

            // Cancel-safe, so losing this race costs nothing; the reaping at the top of the loop is
            // what keeps the set trimmed while requests keep arriving.
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
        }
    }
}

/// How many idle timeouts an unauthenticated connection may spend saying nothing before it is
/// closed (D76).
///
/// The factor is not padding. The transport's own idle timeout is the primary mechanism and has to
/// keep its primacy: it needs no application involvement, it reports a peer that vanished exactly
/// as that, and every existing test and log line about an idle connection is about it. It fires one
/// idle timeout after the last packet *received*, while the deadline here is armed at the handshake
/// and so is always the earlier of the two to start counting; at one idle timeout they would race,
/// and the application timer would win even on a peer that is merely gone.
///
/// Two therefore separates them: a peer that stops sending is closed by the transport, and this
/// bound acts only on the peers the transport cannot see as idle at all: one whose stack is
/// answering our keep-alive PINGs, or one sending packets of its own. The cost of the factor is
/// that such a peer holds its slot for two idle timeouts rather than one, which is bounded either
/// way.
///
/// `pub(crate)` because `config`'s D86 test multiplies by it: the ceiling on `max_idle_timeout`
/// keeps `Instant::now() + idle * SILENCE_FACTOR` in range.
pub(crate) const SILENCE_FACTOR: u32 = 2;

/// Whether a connection still has work to do once its GOAWAY is out.
#[derive(Debug)]
enum Drain {
    /// Requests are still in flight; keep serving them.
    Pending,
    /// Nothing is left to serve, or nothing can be: close now.
    Finished,
}

/// Tells the peer this connection is going away, and reports whether anything is left to drain, or,
/// when the write fails, what ended the connection.
///
/// The GOAWAY write is bounded like every other write that depends on the peer taking it
/// ([`h3api::Stream::respond_within`]). The control stream applies the peer's flow control, and
/// this runs inside the loop that drains the connection, so a peer granting no window would park
/// the drain with it. The accept arm would never be polled again, the connection would never report
/// finished, and the whole process would wait out `server.shutdown_grace` for one peer that is
/// under no obligation to read anything.
async fn announce_goaway(
    connection: &mut h3api::Connection,
    context: &Context,
    within: Duration,
) -> Result<Drain, h3api::ConnectionError> {
    let sent = match tokio::time::timeout(within, connection.shutdown()).await {
        Ok(Ok(())) => true,
        // The connection is gone, and the error is what ended it: a violation recorded before the
        // write, the peer's close, or the idle timeout. Returned rather than read as a finished
        // drain, so the closing line grades that ending.
        Ok(Err(error)) => {
            debug!(%error, "failed to send GOAWAY");
            return Err(error);
        }
        // Not a `Finished`: the GOAWAY is a courtesy, and this connection's tunnels are somebody's
        // live traffic. Giving up on the frame and draining anyway is what keeps the promise the
        // grace period makes to them; returning here would drop the HTTP/3 connection and cut every
        // one.
        Err(_elapsed) => false,
    };

    let live = context.quota.live();
    if sent {
        info!(
            log_id = "2rquy1sk",
            remote = %context.remote,
            live_tunnels = live,
            "sent GOAWAY, draining tunnels"
        );
    } else {
        debug!(
            remote = %context.remote,
            live_tunnels = live,
            timeout_secs = within.as_secs(),
            "the peer would not take a GOAWAY; draining without one"
        );
    }

    // Not `live == 0`: a request accepted before the signal whose headers are still arriving holds
    // no tunnel slot yet, and it is below the identifier this GOAWAY just published. See
    // [`crate::tunnel::Quota::is_busy`].
    if context.quota.is_busy() {
        Ok(Drain::Pending)
    } else {
        Ok(Drain::Finished)
    }
}

/// What waiting for the next request stream produced.
// `Stream` is the hot variant returned on every accepted request and immediately moved into the
// spawned task, so boxing it to narrow the gap with the 16-byte `Failed` variant would add a heap
// allocation per request for no steady-state savings.
#[allow(clippy::large_enum_variant)]
enum NextRequest {
    /// A request stream, ready to be resolved.
    Stream(h3api::Resolver),
    /// Nothing arrived within the bound, on a connection that has never authenticated (D76).
    Silent,
    /// The connection failed or was closed.
    Failed(h3api::ConnectionError),
}

impl From<Result<h3api::Resolver, h3api::ConnectionError>> for NextRequest {
    fn from(accepted: Result<h3api::Resolver, h3api::ConnectionError>) -> Self {
        match accepted {
            Ok(resolver) => Self::Stream(resolver),
            Err(error) => Self::Failed(error),
        }
    }
}

/// Waits for the next request stream, until `deadline` while nothing has authenticated.
///
/// Cancel-safe, because [`h3api::Connection::accept`] is: `silence_sleep` is pinned once at the
/// connection's `deadline`, so a caller may poll this inside a `select!` and lose nothing at all by
/// doing so.
///
/// The flag is read on every pass, because a request task may authenticate while this waits, and
/// that re-read is the only place the verdict is reached. The clock is read before each wait as
/// well as awaited: polling a ready `accept()` before the deadline check would let a peer with
/// back-to-back queued streams keep opening streams past `deadline` (D92).
async fn next_request(
    connection: &mut h3api::Connection,
    context: &Context,
    deadline: tokio::time::Instant,
    mut silence_sleep: std::pin::Pin<&mut tokio::time::Sleep>,
) -> NextRequest {
    loop {
        if context.is_authenticated() {
            return connection.accept().await.into();
        }

        if tokio::time::Instant::now() >= deadline {
            return NextRequest::Silent;
        }

        tokio::select! {
            biased;
            // Back round the loop: the next pass re-reads the flag, then the clock.
            () = &mut silence_sleep => {}
            accepted = connection.accept() => return accepted.into(),
        }
    }
}

/// Adds `delta` to `now`, clamping by halving `delta` on overflow so `overflow-checks = true`
/// never panics and a saturated deadline stays far in the future instead of firing at `now`.
fn saturating_add_instant(now: tokio::time::Instant, mut delta: Duration) -> tokio::time::Instant {
    if let Some(target) = now.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = now.checked_add(delta) {
            return target;
        }
    }
    now
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod deadline_tests {
    use std::time::Duration;

    use super::{SILENCE_FACTOR, saturating_add_instant};

    #[test]
    fn silence_deadline_saturates_extreme_durations_without_panicking() {
        let now = tokio::time::Instant::now();
        let silence = Duration::MAX.saturating_mul(SILENCE_FACTOR);
        assert_eq!(silence, Duration::MAX);
        assert!(saturating_add_instant(now, silence) > now);
    }
}
