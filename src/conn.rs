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

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use crate::auth;
use crate::h3api::{self, FieldValue, Request, Status};
use crate::logfmt::bounded;
use crate::quic::fec::{self, Flows, Tally};
use crate::quicapi;
use crate::shutdown::Shutdown;
use crate::tunnel::{self, Context, Pending, ProxyError, Route, udp};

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
    pub(crate) fec: Arc<Mutex<Option<Tally>>>,
}

impl Counts {
    /// The counts of the connection's last flow, if it had one.
    pub(crate) fn fec(&self) -> Option<fec::Counts> {
        let tally = self.fec.lock().unwrap_or_else(PoisonError::into_inner);
        tally.as_ref().map(Tally::counts)
    }
}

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
    let mut connection = h3api::Connection::handshake(
        quic,
        idle,
        crate::quic::SEND_WINDOW,
        dropped_datagrams,
        fec.is_some(),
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
    let silence = idle * SILENCE_FACTOR;
    // Armed here and never again: the clock the peer is racing runs from the moment it could first
    // have sent a request.
    let deadline = tokio::time::Instant::now() + silence;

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

            // Under `bbr` the controller's task ends only when a panic failed the controller, or
            // when the task itself panicked. Either way the connection's congestion control is
            // gone, so the connection ends here rather than run on the fixed window of a failed
            // controller. One line per connection, since the loop ends with it.
            //
            // After the close a failed controller lets everything past its window, so that the
            // CONNECTION_CLOSE is not held behind stream data still queued
            // (`congestion::silence::Failure::release_window`), and the driver is woken to send
            // it.
            Some(ended) = watcher.join_next(), if !watcher.is_empty() => {
                let failure = match ended {
                    Ok(crate::congestion::Ended::Other) => continue,
                    Ok(crate::congestion::Ended::Failed(failure)) => Some(failure),
                    Err(_) => None,
                };
                error!(
                    log_id = "pwvkbp0x",
                    remote = %context.remote,
                    "the congestion controller stopped on a panic; closing the connection"
                );
                let error = connection.close_internal("an internal error");
                if let Some(failure) = failure {
                    failure.release_window();
                    connection.driver_waker().wake();
                }
                break Err(error);
            }

            accepted = next_request(&mut connection, &context, deadline) => match accepted {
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
/// Cancel-safe, because [`h3api::Connection::accept`] is: the deadline is a point in time rather
/// than a duration to count down, so a caller may poll this inside a `select!` and lose nothing at
/// all by doing so.
///
/// The flag is read on every pass, because a request task may authenticate while this waits, and
/// that re-read is the only place the verdict is reached. The clock is read before each wait as
/// well as awaited: `timeout_at` returns a ready inner future without consulting the clock, so a
/// peer that always has another stream queued would never meet the deadline (D92).
async fn next_request(
    connection: &mut h3api::Connection,
    context: &Context,
    deadline: tokio::time::Instant,
) -> NextRequest {
    loop {
        if context.is_authenticated() {
            return connection.accept().await.into();
        }

        if tokio::time::Instant::now() >= deadline {
            return NextRequest::Silent;
        }

        match tokio::time::timeout_at(deadline, connection.accept()).await {
            Ok(accepted) => return accepted.into(),
            // Back round the loop: the next pass re-reads the flag, then the clock.
            Err(_elapsed) => {}
        }
    }
}

/// Resolves one request, authenticates it, and routes it to a tunnel.
///
/// Four phases, in this order, and each may answer the request and end it: the checks on the
/// message, the credentials, the route, and the connection's tunnel quota. The tunnel the route
/// names runs once the slot is taken. A request for forward error correction leaves before the
/// route, and [`flow`] serves it if `fec` takes it.
///
/// `pending` is held for the task's life, so the drain counts a request whose headers are still
/// arriving (see [`Pending`]); a flow lets go of it.
///
/// # The size of the task
///
/// A peer that has not authenticated may hold [`crate::quic::INITIAL_BIDI_STREAMS`] of these tasks
/// on each connection, each one waiting for its headers or for its refusal to be taken, for up to
/// one idle timeout. So the task's future holds inline only what the wait for the headers needs,
/// and the rest is boxed. A tunnel is in [`serve`] and a flow in [`flow`], allocated only for a
/// request that passed [`authenticate`] and that the route and the tunnel quota accepted. A
/// refusal's write is in [`refuse`], allocated only while a refusal is written, whether it came
/// before the credentials check or after it. With all of it inline the future was 6,064 bytes in
/// a release build. `the_request_task_stays_small` holds the size now.
///
/// Not an `async fn`, so the arguments are kept once, in the future
/// [`h3api::Resolver::resolve_then`] returns, which says why that matters. The checks between the
/// two stages run in [`judge`], which is synchronous, so the request and the stream are kept in no
/// state of the future.
///
/// # The request is dropped before any answer
///
/// [`judge`] decides every answer that needs the request before the first write, and drops the
/// request. The answers decided later need none of it: a flow's, after the peer's SETTINGS, and
/// those of a tunnel's setup, from the target in [`Tunnel`]. No stage holds the request: a refusal
/// keeps its status and fields, a tunnel keeps its [`Tunnel`], and a flow keeps nothing of it. Each
/// answer's write waits up to one idle timeout on a peer that grants no stream credit. A decoded
/// request of one-byte fields at the field-section limit is about 125 KB allocated on macOS (about
/// 70 KB of requested bytes in `tests/it_bounds.rs`), so requests held across their writes cost
/// about 137 MB on a connection that used its 1024 streams for parked 200s and 503s. D153 says the
/// same for the 400 and the 407.
fn handle_request(
    resolver: h3api::Resolver,
    context: Arc<Context>,
    fec: Option<Arc<Fec>>,
    pending: Pending,
) -> impl Future<Output = ()> {
    resolver.resolve_then(move |resolved| {
        // A request that needs nothing more gets `None`, so it allocates nothing.
        let next: Option<Stage> = match judge(resolved, &context) {
            // In the order an `async fn` with these arguments drops them.
            Next::Done => {
                drop(pending);
                drop(fec);
                drop(context);
                None
            }
            Next::Refuse(slot, stream, status, fields) => Some(Box::pin(refuse(
                context, fec, pending, slot, stream, status, fields,
            ))),
            Next::Flow(stream) => Some(Box::pin(flow(context, fec, pending, stream))),
            Next::Tunnel(slot, target, stream) => {
                Some(Box::pin(serve(context, fec, pending, slot, target, stream)))
            }
        };
        async move {
            if let Some(next) = next {
                next.await;
            }
        }
    })
}

/// A boxed stage of a request task: its tunnel or flow, or its refusal's write.
type Stage = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What becomes of a request once its headers have been read. None of them holds the request.
enum Next {
    /// Nothing more: the stream has already been dealt with, or must not be answered.
    Done,
    /// The stream is answered with this status and these fields. The slot is held until the
    /// answer's write ends, for a refusal that comes after the slot was taken.
    Refuse(Option<tunnel::Slot>, h3api::Stream, Status, h3api::Fields),
    /// The request asked for forward error correction; [`flow`] decides what it gets.
    Flow(h3api::Stream),
    /// The request has a tunnel slot, and its tunnel runs.
    Tunnel(tunnel::Slot, Tunnel, h3api::Stream),
}

/// Reads the outcome of a request's headers: the checks on the message, the credentials, and for
/// a request that passed them, [`admit`]. It drops the request before it returns.
///
/// Synchronous, so the request and the stream it borrows are not kept in [`handle_request`]'s
/// future.
fn judge(
    resolved: Result<(Request, h3api::Stream), h3api::StreamError>,
    context: &Context,
) -> Next {
    // `Resolver::resolve` bounds this wait at one idle timeout and resets the stream with
    // H3_REQUEST_INCOMPLETE on expiry (D76).
    let (req, stream) = match resolved {
        Ok(resolved) => resolved,
        Err(error) => {
            // Malformed headers, a client reset mid-headers, and similar. The resolver has already
            // reset the stream for us.
            debug!(%error, "failed to resolve request");
            return Next::Done;
        }
    };
    let stream_id = stream.id();
    log_request(&req, stream_id);

    // A refusal is decided, the request dropped, and only then the answer written. The write waits
    // up to one idle timeout on a peer that grants no stream credit. A decoded request of one-byte
    // indexed fields, each field a vector entry and two allocations, is the 125 KB that
    // `handle_request` gives, so 16 held across their writes kept about 2 MB on a connection that
    // had proved nothing (D153).
    if let Some(refusal) = refused_as_a_message(&req) {
        refusal.log(stream_id);
        drop(req);
        return Next::Refuse(None, stream, Status::BAD_REQUEST, h3api::Fields::new());
    }

    match authenticate(&req, context, &stream) {
        Verdict::Pass => admit(req, stream, context),
        Verdict::Refuse => {
            drop(req);
            Next::Refuse(
                None,
                stream,
                Status::PROXY_AUTHENTICATION_REQUIRED,
                auth::challenge_fields(),
            )
        }
        Verdict::Closed => {
            reject(stream);
            Next::Done
        }
    }
}

/// Abandons a request that must not be answered, in both directions, with H3_REQUEST_REJECTED.
///
/// Dropped as it is, the stream would be finished: quinn ends a send stream that is dropped with a
/// FIN, an empty and clean end of a response, while the connection is still open. RFC 9114 §4.1.1:
/// "Implementations SHOULD cancel requests by abruptly terminating any directions of a stream that
/// are still open." and "When the server cancels a request without performing any application
/// processing, the request is considered "rejected". The server SHOULD abort its response stream
/// with the error code H3_REQUEST_REJECTED." Nothing of the request was routed, so the client may
/// send it again on another connection. On a connection the failure limit has closed already, the
/// reset has nothing left to reach.
fn reject(mut stream: h3api::Stream) {
    stream.reset(h3api::Code::H3_REQUEST_REJECTED);
    stream.stop_receiving(h3api::Code::H3_REQUEST_REJECTED);
}

/// Decides what a request that passed [`authenticate`] gets: a flow, a refusal from the route or
/// the tunnel quota, or a tunnel. It writes nothing, and the request is dropped when it returns.
///
/// Each check logs its line here, in the order the checks run, and the stage it chooses writes the
/// answer. So the lines and the answers come in the order they came when each check wrote its own
/// answer.
fn admit(mut req: Request, stream: h3api::Stream, context: &Context) -> Next {
    // Whether the peer's SETTINGS offer forward error correction is read after they arrive, which
    // may take a while. The request itself is not needed for that.
    if Fec::asks(&req) {
        return Next::Flow(stream);
    }

    let stream_id = stream.id();

    // Before the slot: a request that names no tunnel this server serves is answered without one,
    // so it is not counted in `tunnels` (D72) and the tunnel limit does not decide its answer.
    let wanted = match route(&mut req, stream_id) {
        Ok(wanted) => wanted,
        Err(status) => return Next::Refuse(None, stream, status, h3api::Fields::new()),
    };

    // One slot per request, held until this task ends however it ends.
    let Some(slot) = take_slot(context, stream_id) else {
        let error = ProxyError::ConnectionLimitReached;
        return Next::Refuse(None, stream, error.recommended_status(), error.fields());
    };

    let target = match wanted {
        Wanted::Tcp(authority) => Tunnel::Tcp(authority),
        // After the slot, as when the session's setup judged it: a malformed CONNECT-UDP request
        // at the tunnel limit is answered 503, and its 400 holds the slot until it is written.
        Wanted::Udp => match udp::target(&req, stream_id) {
            Some((host, port)) => Tunnel::Udp(host, port),
            None => {
                return Next::Refuse(
                    Some(slot),
                    stream,
                    Status::BAD_REQUEST,
                    h3api::Fields::new(),
                );
            }
        },
    };
    Next::Tunnel(slot, target, stream)
}

/// Writes a refusal [`judge`] decided, with [`tunnel::refuse_with`].
///
/// It holds the task's `pending` until the write ends, as the task did when the write was inline,
/// so the drain still counts the request. The arguments are in the order of [`serve`]'s, for the
/// same reason.
async fn refuse(
    _context: Arc<Context>,
    _fec: Option<Arc<Fec>>,
    _pending: Pending,
    _slot: Option<tunnel::Slot>,
    mut stream: h3api::Stream,
    status: Status,
    fields: h3api::Fields,
) {
    tunnel::refuse_with(&mut stream, status, fields).await;
}

/// Serves a request for forward error correction until its flow ends, or refuses it with 501 as a
/// request for any other unknown protocol when the connection does not take it (D139).
async fn flow(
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

/// Runs a tunnel until it ends.
///
/// The arguments are in the order in which [`handle_request`] declared them before this was split
/// from it, so an abort drops them in the same order: the stream, the slot, `pending`, `fec`, then
/// the context.
async fn serve(
    context: Arc<Context>,
    _fec: Option<Arc<Fec>>,
    _pending: Pending,
    _slot: tunnel::Slot,
    target: Tunnel,
    stream: h3api::Stream,
) {
    match target {
        Tunnel::Tcp(authority) => tunnel::tcp::run(&authority, stream, &context).await,
        Tunnel::Udp(host, port) => udp::run(host, port, stream, &context).await,
    }
}

/// Why a request is refused with 400 for what its message carries, before anything has looked at
/// who sent it.
#[derive(Debug, PartialEq, Eq)]
enum MessageRefusal {
    /// A connection-specific field, named.
    ConnectionSpecificField(&'static str),
    /// More credential values than [`auth::MAX_CREDENTIAL_VALUES`], counted.
    TooManyCredentials(usize),
}

impl MessageRefusal {
    fn log(&self, stream_id: u64) {
        match *self {
            Self::ConnectionSpecificField(field) => debug!(
                stream_id,
                field, "request carries a connection-specific field"
            ),
            Self::TooManyCredentials(offered) => debug!(
                stream_id,
                offered,
                allowed = auth::MAX_CREDENTIAL_VALUES,
                "request carries more credential values than it may"
            ),
        }
    }
}

/// The 400 verdicts on the message itself, in the order they are judged.
///
/// Both come before authentication, before the quota and before routing, because each is a
/// judgement about the message rather than about who sent it or what it asks for.
fn refused_as_a_message(req: &Request) -> Option<MessageRefusal> {
    // RFC 9114 §4.2 makes a message carrying a connection-specific field malformed. The other half
    // of the same sentence, the `Connection` field itself, is refused in the codec, which is
    // earlier still. Judging this half after the credentials check would answer one MUST with 407
    // to an unauthenticated peer and 400 to an authenticated one.
    if let Some(field) = tunnel::connection_specific_field(req) {
        return Some(MessageRefusal::ConnectionSpecificField(field));
    }

    // Before any credential is tried, so none is charged: without this check a request could carry
    // a batch of guesses and draw a single 407.
    let offered = auth::credential_values(&req.fields);
    if offered > auth::MAX_CREDENTIAL_VALUES {
        return Some(MessageRefusal::TooManyCredentials(offered));
    }

    None
}

/// What [`authenticate`] decided about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// The credentials passed; the request goes on to the route and the quota.
    Pass,
    /// The credentials failed and the connection stays: the caller answers 407, after it has
    /// dropped the request.
    Refuse,
    /// The request must not be answered: an eviction claimed the connection, or this failure spent
    /// the connection's allowance and closed it. The caller resets the stream ([`reject`]).
    Closed,
}

/// Checks the request's credentials and decides what becomes of it. It writes nothing, so the
/// caller can drop the request before it answers.
///
/// # Counting a failure
///
/// Guessing should cost a handshake every few attempts rather than being free for the life of one
/// connection. A failure is counted before the answer goes out: what is counted is a wrong guess,
/// not the peer having been told about it. With the count after the write, a peer that grants no
/// flow-control window would never reach it and would guess for free until it ran out of streams.
/// The close is decided there too, before the 407 is written, so a peer that will not take the
/// answer cannot keep the connection for another idle timeout while the write waits on it.
fn authenticate(req: &Request, context: &Context, stream: &h3api::Stream) -> Verdict {
    let stream_id = stream.id();

    // Before routing, not after: an unauthenticated client should not be able to tell from the
    // response which `:protocol` values this proxy implements, and every CONNECT, TCP or UDP, has
    // to pass through here.
    match context.generation.auth.authenticate(&req.fields) {
        // `None` is an open proxy (no users configured, as warned about at startup): there is no
        // check to pass, so the first request past this point counts as having passed it. Otherwise
        // every connection to an unauthenticated proxy would live under D76's bound, tunnels and
        // all.
        Ok(user) => {
            // Lifts D76's bound for the rest of this connection's life: the peer has proved who it
            // is, and may now hold the connection idle for as long as the transport allows. On the
            // first request to get here it also raises the connection's request-stream allowance
            // from the handshake's clamp to the configured one. Both follow from the same check, so
            // both are done in one place. `false` means an eviction claimed the connection first:
            // the accept loop is already closing it, and the request must not be routed or
            // answered.
            if !context.mark_authenticated(user) {
                return Verdict::Closed;
            }
            if let Some(username) = user {
                debug!(stream_id, username, "request authenticated");
            }
            Verdict::Pass
        }
        Err(denials) => {
            // One line per refused request, not one per refused value: the first refusal comes from
            // the highest-priority header and is the one most likely to be the client's real
            // attempt, and D97 prices log volume per line.
            let denied = denials.reported();

            // The attempted user-id is logged, never anything derived from the password. `remote`
            // is here so a fail2ban rule has something to act on; behind a relay it is the relay's
            // address. On a connection that has not authenticated the line draws on the budget of
            // `crate::subscriber`, and so does the one below.
            let authenticated = context.is_authenticated();
            crate::subscriber::exempt_if_authenticated(authenticated, || {
                warn!(
                    log_id = "3gmzhaq7",
                    stream_id,
                    remote = %context.remote,
                    // Recorded as a `str`, so tracing quotes and escapes the peer's bytes
                    // (`logfmt`'s third rule); `auth` has already cut the length.
                    username = denied.username().unwrap_or(crate::logfmt::ABSENT),
                    reason = denied.reason(),
                    "authentication failed"
                );
            });

            // Counted, and the close decided, before the 407 is written; "Counting a failure" above
            // says why. One charge per refused value, each to the user-id that value claimed
            // (`auth::MAX_CREDENTIAL_VALUES`). Every value is charged before the answer is decided,
            // so `|` rather than `||`.
            let mut spent = false;
            for claim in denials.claims() {
                spent |= context.record_auth_failure(claim);
            }

            if spent {
                crate::subscriber::exempt_if_authenticated(authenticated, || {
                    warn!(
                        log_id = "4fmkbtxl",
                        remote = %context.remote,
                        failures = context.max_auth_failures,
                        "closing the connection after repeated authentication failures"
                    );
                });
                // Through the stream rather than `context.quic`, so the close is recorded as the
                // connection's reason. A task that finds a violation afterwards in buffered data
                // cannot rename it in the closing line.
                stream.close_connection(
                    h3api::AUTH_FAILURE_LIMIT_CODE,
                    "too many authentication failures",
                );
                // The caller's `reject` then puts nothing on the wire: the connection closed on the
                // line above, and a closed connection sends no more stream frames. That matters,
                // because this request was processed, and RFC 9114 §4.1.1 says "Servers MUST NOT
                // use the H3_REQUEST_REJECTED error code for requests that were partially or fully
                // processed." So `close_connection` must stay before this return.
                return Verdict::Closed;
            }

            Verdict::Refuse
        }
    }
}

/// A connection's forward error correction, when `[server] fec` is on (D150).
///
/// The request stream of a flow is not a tunnel: it opens no socket and takes no tunnel slot, and
/// it does not hold the drain after GOAWAY, which ends it with the connection. One flow per
/// connection bounds it, after the credentials check every request passes.
struct Fec {
    flows: Flows,
    /// Set while the connection's flow is open.
    open: AtomicBool,
    /// Where the closing line reads the counts of the connection's last flow.
    tally: Arc<Mutex<Option<Tally>>>,
}

impl Fec {
    /// Whether `req` is a request for forward error correction: a CONNECT with its `:protocol`.
    fn asks(req: &Request) -> bool {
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
        let mut fields = h3api::Fields::new();
        fields.append("capsule-protocol", FieldValue::from_static("?1"));
        if !tunnel::respond(
            &mut stream,
            Status::OK,
            fields,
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

/// Takes one of the connection's tunnel slots, or logs the refusal and returns `None` when it has
/// none left. The caller answers 503 with `ProxyError::ConnectionLimitReached`.
///
/// Taken before any socket is opened, so the limit bounds file descriptors rather than trailing
/// them.
fn take_slot(context: &Context, stream_id: u64) -> Option<tunnel::Slot> {
    let Some(slot) = context.quota.acquire() else {
        // Sampled (`crate::logfmt::Sampler`): a connection at its limit answers every further
        // request this way, one HEADERS frame apiece.
        let live = context.quota.live();
        match context.limit_refusals.record() {
            Some(refusals) => warn!(
                log_id = "6qq80h9t",
                stream_id,
                remote = %context.remote,
                live,
                refusals,
                "connection is at its tunnel limit; further refusals on this connection are \
                 logged at debug level until the count doubles"
            ),
            None => debug!(
                stream_id,
                remote = %context.remote,
                live,
                "connection is at its tunnel limit"
            ),
        }
        return None;
    };

    // Counted where the slot is taken rather than where the request arrived, so the connection's
    // closing line reports tunnels this connection actually got, not requests it made (D72).
    context.tunnels.fetch_add(1, Ordering::Relaxed);
    Some(slot)
}

/// A tunnel this server serves, as a request's method and `:protocol` name it.
enum Wanted {
    /// A TCP tunnel to this `:authority` (RFC 9114 §4.4).
    Tcp(Box<str>),
    /// A CONNECT-UDP tunnel (RFC 9298), whose target is read from the request after the slot.
    Udp,
}

/// What a tunnel keeps of its request, which is dropped before the tunnel's first write.
enum Tunnel {
    /// A TCP tunnel to this `:authority`, which its setup parses and its log lines name. It is kept
    /// for the tunnel's life, and it is at most `tcp::MAX_AUTHORITY_LEN` = 263 bytes, because
    /// [`route`] refuses a longer one. Its setup holds a copy of the host beside it until the setup
    /// ends.
    Tcp(Box<str>),
    /// A CONNECT-UDP tunnel to this host and port, as `udp::parse_target` read them from the
    /// request's `:path`. The host is at most `tunnel::MAX_HOST_LEN` = 255 bytes, which
    /// `udp::target` holds it to, and the setup consumes it: the session keeps none of it.
    Udp(String, u16),
}

/// The tunnel an authenticated request's method and `:protocol` name, or the status it is refused
/// with, once the line of that refusal is logged: they name none this server serves, or a TCP
/// tunnel's `:authority` is longer than any target's. A TCP tunnel takes the request's
/// `:authority`.
fn route(req: &mut Request, stream_id: u64) -> Result<Wanted, Status> {
    match tunnel::route(req) {
        Route::Tcp => match req.authority.take() {
            // Before the slot, so that an authority no target can have is kept nowhere: its 400
            // is written with the request already dropped.
            Some(authority) if tunnel::tcp::too_long(&authority, stream_id) => {
                Err(Status::BAD_REQUEST)
            }
            Some(authority) => Ok(Wanted::Tcp(authority)),
            None => {
                // Unreachable: RFC 9114 §4.4 makes a CONNECT request whose `:authority` is missing
                // malformed, the codec rejects it before `handle_request` is reached, and
                // `Route::Tcp` is the same predicate the codec takes that branch on. Answered
                // rather than asserted, for the reason `udp::run` gives its own unreachable arm: a
                // panic would take the connection down over a request nobody can send.
                debug!(stream_id, "CONNECT request without :authority");
                Err(Status::BAD_REQUEST)
            }
        },
        Route::ConnectUdp => Ok(Wanted::Udp),
        Route::UnsupportedProtocol(protocol) => {
            unsupported_protocol(stream_id, protocol);
            Err(Status::NOT_IMPLEMENTED)
        }
        Route::NotConnect => {
            debug!(
                stream_id,
                method = %req.method,
                "not a CONNECT request; this server only proxies"
            );
            Err(Status::NOT_IMPLEMENTED)
        }
    }
}

/// Logs a request whose `:protocol` this server does not implement, before its 501.
fn unsupported_protocol(stream_id: u64, protocol: &str) {
    debug!(
        stream_id,
        // A token, cut by `bounded` and still escaped as a `str`, so neither the token check nor
        // the escaping is relied on alone.
        protocol = bounded(protocol).as_ref(),
        "unsupported :protocol"
    );
}

/// Logs every inbound request at DEBUG, with credentials redacted.
///
/// The header name and the auth scheme are kept and only the secret is redacted, so a client
/// sending the wrong scheme or field is visible in the log.
fn log_request(req: &Request, stream_id: u64) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }

    let headers: Vec<String> = req
        .fields
        .iter()
        .map(|(name, value)| {
            let name = bounded(name);
            if auth::is_credential_field(&name) {
                return format!("{name}: {}", redact_credentials(value));
            }
            match value.to_str() {
                Some(value) => format!("{name}: {}", bounded(value)),
                None => format!("{name}: <{} non-utf8 bytes>", value.len()),
            }
        })
        .collect();

    // Every value below is the peer's, chosen before it has authenticated, so `bounded` cuts each
    // one. Those printed with `?` are escaped as well, as the 501 line in `route` does.
    let protocol = req.protocol.as_deref().map(bounded);
    let authority = req.authority.as_deref().map(bounded);
    let scheme = req.scheme.as_deref().map(bounded);

    // `:method` is a token and `:path` is pchar, `/` and `?` only, so `%` cannot forge a line with
    // either.
    debug!(
        stream_id,
        method = %bounded(req.method.as_str()),
        path = %bounded(req.path.as_deref().unwrap_or_default()),
        authority = ?authority,
        scheme = ?scheme,
        protocol = ?protocol,
        headers = ?headers,
        "inbound request"
    );
}

/// Renders a credential header value as its scheme plus the size of the secret.
///
/// The length is kept because it is diagnostic ("Basic <redacted 0 bytes>" is a client sending an
/// empty credential, which looks nothing like a wrong password), and because it reveals nothing a
/// network observer could not count for itself.
///
/// The scheme is echoed only when it is short and alphanumeric. It is attacker-controlled, so this
/// bounds what an unauthenticated peer can write into the log: without the check, a huge or
/// newline-laden "scheme" could bloat the log or forge log lines through it.
fn redact_credentials(value: &FieldValue) -> String {
    /// Longest scheme name echoed into the log. "Negotiate" is 9.
    const MAX_SCHEME: usize = 16;

    let Some(text) = value.to_str() else {
        return format!("<redacted {} bytes>", value.len());
    };

    match text.split_once(' ') {
        Some((scheme, secret))
            if !scheme.is_empty()
                && scheme.len() <= MAX_SCHEME
                && scheme.chars().all(|c| c.is_ascii_alphanumeric()) =>
        {
            // Extra spaces between scheme and token are legal, and are not secret.
            let secret = secret.trim_start_matches(' ');
            format!("{scheme} <redacted {} bytes>", secret.len())
        }
        // No scheme, or one not worth trusting: redact the whole value.
        _ => format!("<redacted {} bytes>", text.len()),
    }
}

#[cfg(test)]
mod tests;
