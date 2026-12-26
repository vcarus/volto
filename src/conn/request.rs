//! Per-request pipeline: message checks, authentication, and routing.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tracing::{debug, warn};

use super::fec::{Fec, flow};
use super::log::log_request;
use crate::auth;
use crate::h3api::{self, Request, Status};
use crate::logfmt::bounded;
use crate::tunnel::{self, Context, Pending, ProxyError, Route, udp};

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
/// and the rest is boxed. A tunnel is in [`serve_tcp`] or [`serve_udp`] and a flow in [`flow`],
/// allocated only for a request that passed [`authenticate`] and that the route and the tunnel
/// quota accepted. A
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
/// those of a tunnel's setup, from the target in [`Tunnel`]. No stage holds regular headers across
/// a wait: [`Next::DeferredSession`] strips `req.fields` synchronously in [`judge`] before awaiting
/// peer SETTINGS (keeping only static markers for the two RFC 9297 §3.2 fields `udp::target`
/// checks) and drops the rest of `req` in [`deferred_session`] before any write (D153, D167). A
/// refusal keeps its status and fields, a tunnel keeps its [`Tunnel`], and a flow keeps nothing of
/// it. Each answer's write waits up to one idle timeout on a peer that grants no stream credit. A
/// decoded request of one-byte fields at the field-section limit is about 125 KB allocated on macOS
/// (about 70 KB of requested bytes in `tests/it_bounds.rs`), so requests held across their writes
/// cost about 137 MB on a connection that used its 1024 streams for parked 200s and 503s. D153 says
/// the same for the 400 and the 407.
pub(super) fn handle_request(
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
            Next::Refuse(slot, stream, status, fields) => {
                drop(fec);
                drop(context);
                Some(Box::pin(refuse(pending, slot, stream, status, fields)))
            }
            Next::Flow(stream) => Some(Box::pin(flow(context, fec, pending, stream))),
            Next::Tunnel(slot, Tunnel::Tcp(authority), stream) => {
                drop(fec);
                Some(Box::pin(serve_tcp(
                    context, pending, slot, authority, stream,
                )))
            }
            Next::Tunnel(slot, Tunnel::Udp(host, port), stream) => {
                drop(fec);
                Some(Box::pin(serve_udp(
                    context, pending, slot, host, port, stream,
                )))
            }
            Next::DeferredSession(req, stream) => Some(Box::pin(deferred_session(
                context, fec, pending, req, stream,
            ))),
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

/// What becomes of a request once its headers have been read. Only `DeferredSession` keeps the
/// request, and only on an already-authenticated connection while waiting for peer SETTINGS, with
/// `req.fields` already stripped synchronously in [`judge`] (D153, D167).
pub(super) enum Next {
    /// Nothing more: the stream has already been dealt with, or must not be answered.
    Done,
    /// The stream is answered with this status and these fields. The slot is held until the
    /// answer's write ends, for a refusal that comes after the slot was taken.
    Refuse(Option<tunnel::Slot>, h3api::Stream, Status, h3api::Fields),
    /// The request asked for forward error correction; [`flow`] decides what it gets.
    Flow(h3api::Stream),
    /// The request has a tunnel slot, and its tunnel runs.
    Tunnel(tunnel::Slot, Tunnel, h3api::Stream),
    /// A credential-less request on an already-authenticated `session_auth` connection whose peer
    /// SETTINGS had not yet been read; [`judge`] strips `req.fields` synchronously before awaiting
    /// SETTINGS, and [`deferred_session`] drops the remaining request before any write.
    DeferredSession(Request, h3api::Stream),
}

/// Pure decision outcome for the pre-auth / `session_auth` / `DeferredSession` branch in
/// [`judge`], shared with exhaustive state-space verification in `crate::formal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionBranch {
    /// Run full `authenticate` (credentials present, auth disabled, session auth off, or
    /// connection not yet authenticated).
    Authenticate,
    /// Admit without re-verifying credentials (`SETTING_VOLTO_SESSION = 1` already read).
    AdmitSession,
    /// Refuse with missing credentials (peer SETTINGS read without `SETTING_VOLTO_SESSION`).
    DenyMissing,
    /// Defer until peer SETTINGS arrive (only reachable on an already-authenticated
    /// `session_auth` connection).
    Defer,
}

/// Pure predicate driving [`judge`]'s session-auth branching across all 64 boolean inputs.
pub(crate) const fn session_branch(
    has_credentials: bool,
    auth_disabled: bool,
    session_auth_config: bool,
    is_authenticated: bool,
    peer_settings_read: bool,
    peer_session_auth: bool,
) -> SessionBranch {
    if !has_credentials && !auth_disabled && session_auth_config && is_authenticated {
        if peer_settings_read {
            if peer_session_auth {
                SessionBranch::AdmitSession
            } else {
                SessionBranch::DenyMissing
            }
        } else {
            SessionBranch::Defer
        }
    } else {
        SessionBranch::Authenticate
    }
}

/// Decides a credential-less request once peer SETTINGS have been read on an authenticated
/// `session_auth` connection: admits it if the peer advertised `SETTING_VOLTO_SESSION = 1`,
/// otherwise charges a missing-credentials denial and drops `req` before answering 407.
pub(super) fn decide_session(req: Request, stream: h3api::Stream, context: &Context) -> Next {
    if context.peer_settings.session_auth() {
        log_authenticated(stream.id(), context.session_user());
        return admit(req, stream, context);
    }
    match deny(&auth::Denied::Missing.into(), context, &stream) {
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
        Verdict::Pass => unreachable!("a missing-credentials denial never passes"),
    }
}

/// Strips regular headers from a deferred request before awaiting peer SETTINGS (D153, D167).
///
/// Retains only zero-length static markers for the two RFC 9297 §3.2 forbidden fields that
/// `udp::target` checks after SETTINGS arrive, and leaves `req.query` intact so CONNECT-UDP query
/// rejection still applies.
fn trim_deferred_fields(req: &mut Request) {
    let has_content_length = req.fields.contains("content-length");
    let has_content_type = req.fields.contains("content-type");
    req.fields = h3api::Fields::new();
    if has_content_length {
        req.fields
            .append("content-length", h3api::FieldValue::from_static(""));
    }
    if has_content_type {
        req.fields
            .append("content-type", h3api::FieldValue::from_static(""));
    }
}

/// Reads the outcome of a request's headers: the checks on the message, the credentials, and for
/// a request that passed them, [`admit`]. It drops the request before it returns, or strips
/// `req.fields` synchronously when returning [`Next::DeferredSession`].
///
/// Synchronous, so the request and the stream it borrows are not kept in [`handle_request`]'s
/// future.
pub(super) fn judge(
    resolved: Result<(Request, h3api::Stream), h3api::StreamError>,
    context: &Context,
) -> Next {
    // `Resolver::resolve` bounds this wait at one idle timeout and resets the stream with
    // H3_REQUEST_INCOMPLETE on expiry (D76).
    let (mut req, stream) = match resolved {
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
    let offered = match check_message(&req) {
        Ok(offered) => offered,
        Err(refusal) => {
            refusal.log(stream_id);
            drop(req);
            return Next::Refuse(None, stream, Status::BAD_REQUEST, h3api::Fields::new());
        }
    };

    // Connection-level session auth (D139): once a connection has authenticated and `[server]
    // session_auth` is on, a stream with no credential header skips Base64 decoding and user
    // scanning if the peer advertised `SETTING_VOLTO_SESSION = 1`. Any stream that does carry a
    // credential header still runs `authenticate` in full so wrong guesses are verified and
    // charged.
    match session_branch(
        offered > 0,
        context.generation.auth.is_disabled(),
        context.session_auth,
        context.is_authenticated(),
        context.peer_settings.is_read(),
        context.peer_settings.session_auth(),
    ) {
        SessionBranch::AdmitSession => {
            log_authenticated(stream_id, context.session_user());
            return admit(req, stream, context);
        }
        SessionBranch::DenyMissing => return decide_session(req, stream, context),
        SessionBranch::Defer => {
            trim_deferred_fields(&mut req);
            return Next::DeferredSession(req, stream);
        }
        SessionBranch::Authenticate => {}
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
/// It holds the task's `pending` (and `slot`, for a refusal after the slot was taken) until the
/// write ends, so the drain still counts the request.
async fn refuse(
    _pending: Pending,
    _slot: Option<tunnel::Slot>,
    mut stream: h3api::Stream,
    status: Status,
    fields: h3api::Fields,
) {
    tunnel::refuse_with(&mut stream, status, fields).await;
}

/// Runs a TCP CONNECT tunnel until it ends.
///
/// Separated from [`serve_udp`] so a live TCP tunnel's boxed future does not reserve stack space
/// for `tunnel::udp::Session`. The arguments are ordered so an abort drops the stream, the slot,
/// `pending`, and then the context.
pub(super) async fn serve_tcp(
    context: Arc<Context>,
    _pending: Pending,
    _slot: tunnel::Slot,
    authority: Box<str>,
    stream: h3api::Stream,
) {
    tunnel::tcp::run(&authority, stream, &context).await;
}

/// Runs a CONNECT-UDP session until it ends.
///
/// Separated from [`serve_tcp`] so a live UDP session's boxed future does not reserve stack space
/// for `tunnel::tcp`. The arguments are ordered so an abort drops the stream, the slot, `pending`,
/// and then the context.
pub(super) async fn serve_udp(
    context: Arc<Context>,
    _pending: Pending,
    _slot: tunnel::Slot,
    host: String,
    port: u16,
    stream: h3api::Stream,
) {
    udp::run(host, port, stream, &context).await;
}

/// Completes session-auth judgement after awaiting peer SETTINGS on an already-authenticated
/// connection whose SETTINGS had not arrived when `judge` ran. `judge` has already stripped
/// `req.fields` synchronously before awaiting SETTINGS, and this function drops the remaining
/// request before any answer write (D153, D167).
async fn deferred_session(
    context: Arc<Context>,
    fec: Option<Arc<Fec>>,
    pending: Pending,
    req: Request,
    stream: h3api::Stream,
) {
    context.peer_settings.read().await;
    match decide_session(req, stream, &context) {
        Next::Done => {}
        Next::Refuse(slot, stream, status, fields) => {
            refuse(pending, slot, stream, status, fields).await;
        }
        Next::Flow(stream) => {
            flow(context, fec, pending, stream).await;
        }
        Next::Tunnel(slot, Tunnel::Tcp(authority), stream) => {
            Box::pin(serve_tcp(context, pending, slot, authority, stream)).await;
        }
        Next::Tunnel(slot, Tunnel::Udp(host, port), stream) => {
            Box::pin(serve_udp(context, pending, slot, host, port, stream)).await;
        }
        Next::DeferredSession(..) => {
            unreachable!("decide_session never returns DeferredSession")
        }
    }
}

/// Why a request is refused with 400 for what its message carries, before anything has looked at
/// who sent it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum MessageRefusal {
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

/// Checks the 400 verdicts on the message itself, in the order they are judged, returning the
/// count of credential field values when the message is well-formed.
///
/// Both checks come before authentication, before the quota and before routing, because each is a
/// judgement about the message rather than about who sent it or what it asks for. Returning the
/// credential count lets [`judge`] reuse it for [`session_branch`] without scanning `req.fields`
/// twice.
pub(super) fn check_message(req: &Request) -> Result<usize, MessageRefusal> {
    // RFC 9114 §4.2 makes a message carrying a connection-specific field malformed. Judging it
    // before credentials ensures one MUST answers 400 regardless of auth state, and capping
    // credential values before trying any stops one request from batching guesses. Walk
    // `req.fields` once, using a bitmask to preserve `CONNECTION_SPECIFIC_FIELDS` precedence.
    let mut forbidden_mask = 0u8;
    let mut offered = 0usize;
    for (name, _) in req.fields.iter() {
        if let Some(index) = tunnel::connection_specific_index(name) {
            forbidden_mask |= 1u8 << index;
        } else if auth::is_credential_field(name) {
            offered += 1;
        }
    }

    if let Some(field) = tunnel::first_connection_specific(forbidden_mask) {
        return Err(MessageRefusal::ConnectionSpecificField(field));
    }

    if offered > auth::MAX_CREDENTIAL_VALUES {
        return Err(MessageRefusal::TooManyCredentials(offered));
    }

    Ok(offered)
}

/// The 400 verdicts on the message itself, in the order they are judged.
#[cfg(test)]
pub(super) fn refused_as_a_message(req: &Request) -> Option<MessageRefusal> {
    check_message(req).err()
}

/// What [`authenticate`] decided about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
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
pub(super) fn authenticate(req: &Request, context: &Context, stream: &h3api::Stream) -> Verdict {
    let stream_id = stream.id();

    // Before routing, not after: an unauthenticated client should not be able to tell from the
    // response which `:protocol` values this proxy implements, and every CONNECT, TCP or UDP, has
    // to pass through here.
    match context.generation.auth.authenticate_detailed(&req.fields) {
        // `None` is an open proxy (no users configured, as warned about at startup): there is no
        // check to pass, so the first request past this point counts as having passed it. Otherwise
        // every connection to an unauthenticated proxy would live under D76's bound, tunnels and
        // all.
        Ok((user, earlier)) => {
            if let Some(username) = user {
                // Charge any earlier failed header that named a different user, so a valid second
                // header cannot hide a batch password oracle against another configured user.
                // Malformed or anonymous headers and same-user retries are not charged so a
                // dual-header client retrying as itself still succeeds.
                if !earlier.is_empty()
                    && let Some(first) = earlier
                        .iter()
                        .find(|denied| denied.username().is_some_and(|u| u != username))
                {
                    let authenticated = context.is_authenticated();
                    let claims = earlier
                        .iter()
                        .filter(|denied| denied.username().is_some_and(|u| u != username))
                        .map(auth::Denied::username);
                    match context.record_auth_failures(claims) {
                        tunnel::AuthCap::Within => {}
                        tunnel::AuthCap::JustSpent => {
                            warn_auth_failed(stream_id, context, authenticated, first);
                            close_on_auth_limit(context, authenticated, stream);
                            return Verdict::Closed;
                        }
                        tunnel::AuthCap::AlreadySpent => {
                            stream.close_connection(
                                h3api::AUTH_FAILURE_LIMIT_CODE,
                                "too many authentication failures",
                            );
                            return Verdict::Closed;
                        }
                    }
                }
            }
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
            context.remember_session_user(user);
            log_authenticated(stream_id, user);
            Verdict::Pass
        }
        Err(denials) => deny(&denials, context, stream),
    }
}

/// Logs an authenticated request at DEBUG when a configured user matched.
fn log_authenticated(stream_id: u64, username: Option<&str>) {
    if let Some(username) = username {
        debug!(stream_id, username, "request authenticated");
    }
}

/// Charges and logs one refused authentication attempt, returning whether to answer 407 or close.
fn deny(denials: &auth::Denials, context: &Context, stream: &h3api::Stream) -> Verdict {
    let stream_id = stream.id();
    // One line per refused request, not one per refused value: the first refusal comes from the
    // highest-priority header and is the one most likely to be the client's real attempt, and D97
    // prices log volume per line.
    let denied = denials.reported();
    let authenticated = context.is_authenticated();

    // Counted, and the close decided, before the warning and before the 407 is written;
    // "Counting a failure" above says why. Recording the batch under one lock latches the cap so
    // concurrent failing streams past `max_auth_failures` emit neither `3gmzhaq7` nor a second
    // `4fmkbtxl`.
    match context.record_auth_failures(denials.claims()) {
        tunnel::AuthCap::Within => {
            warn_auth_failed(stream_id, context, authenticated, denied);
            Verdict::Refuse
        }
        tunnel::AuthCap::JustSpent => {
            warn_auth_failed(stream_id, context, authenticated, denied);
            close_on_auth_limit(context, authenticated, stream);
            Verdict::Closed
        }
        tunnel::AuthCap::AlreadySpent => {
            // Close without logging again: an earlier stream already emitted `4fmkbtxl`.
            stream.close_connection(
                h3api::AUTH_FAILURE_LIMIT_CODE,
                "too many authentication failures",
            );
            Verdict::Closed
        }
    }
}

/// Logs one failed authentication attempt (`3gmzhaq7`), exempting authenticated connections from
/// the pre-auth log budget.
fn warn_auth_failed(stream_id: u64, context: &Context, authenticated: bool, denied: &auth::Denied) {
    // The attempted user-id is logged, never anything derived from the password. `remote` is here
    // so a fail2ban rule has something to act on; behind a relay it is the relay's address. On a
    // connection that has not authenticated the line draws on the budget of `crate::subscriber`,
    // and so does `4fmkbtxl`.
    crate::subscriber::exempt_if_authenticated(authenticated, || {
        warn!(
            log_id = "3gmzhaq7",
            stream_id,
            remote = %context.remote,
            // Recorded as a `str`, so tracing quotes and escapes the peer's bytes (`logfmt`'s
            // third rule); `auth` has already cut the length.
            username = denied.username().unwrap_or(crate::logfmt::ABSENT),
            reason = denied.reason(),
            "authentication failed"
        );
    });
}

/// Logs `4fmkbtxl` once and closes the connection with `AUTH_FAILURE_LIMIT_CODE`.
fn close_on_auth_limit(context: &Context, authenticated: bool, stream: &h3api::Stream) {
    crate::subscriber::exempt_if_authenticated(authenticated, || {
        warn!(
            log_id = "4fmkbtxl",
            remote = %context.remote,
            failures = context.max_auth_failures,
            "closing the connection after repeated authentication failures"
        );
    });
    // Through the stream rather than `context.quic`, so the close is recorded as the connection's
    // reason. A task that finds a violation afterwards in buffered data cannot rename it in the
    // closing line. `close_connection` stays before returning `Verdict::Closed` so the caller's
    // `reject` puts nothing on the wire (RFC 9114 §4.1.1).
    stream.close_connection(
        h3api::AUTH_FAILURE_LIMIT_CODE,
        "too many authentication failures",
    );
}

/// Takes one of the connection's tunnel slots, or logs the refusal and returns `None` when it has
/// none left. The caller answers 503 with `ProxyError::ConnectionLimitReached`.
///
/// Taken before any socket is opened, so the limit bounds file descriptors rather than trailing
/// them.
pub(super) fn take_slot(context: &Context, stream_id: u64) -> Option<tunnel::Slot> {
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
    let _ = context
        .tunnels
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
    Some(slot)
}

/// A tunnel this server serves, as a request's method and `:protocol` name it.
pub(super) enum Wanted {
    /// A TCP tunnel to this `:authority` (RFC 9114 §4.4).
    Tcp(Box<str>),
    /// A CONNECT-UDP tunnel (RFC 9298), whose target is read from the request after the slot.
    Udp,
}

/// What a tunnel keeps of its request, which is dropped before the tunnel's first write.
pub(super) enum Tunnel {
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
pub(super) fn route(req: &mut Request, stream_id: u64) -> Result<Wanted, Status> {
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
                method = bounded(req.method.as_str()).as_ref(),
                "not a CONNECT request; this server only proxies"
            );
            Err(Status::NOT_IMPLEMENTED)
        }
    }
}

/// Logs a request whose `:protocol` this server does not implement, before its 501.
pub(super) fn unsupported_protocol(stream_id: u64, protocol: &str) {
    debug!(
        stream_id,
        // A token, cut by `bounded` and still escaped as a `str`, so neither the token check nor
        // the escaping is relied on alone.
        protocol = bounded(protocol).as_ref(),
        "unsupported :protocol"
    );
}
