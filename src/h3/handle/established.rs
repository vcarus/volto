//! Peer SETTINGS state, established HTTP/3 connection lifecycle, and panic-guarded task runner.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::error;

use crate::quicapi;

use super::super::client::refuse_server_streams;
#[cfg(doc)]
use super::super::connection::PEER_SETTINGS_WAIT;
use super::super::control::{route_datagrams, serve_peer, stop_requested};
use super::super::error::{Code, ConnectionError};
use super::super::router::DatagramDrops;
use super::super::settings::Extensions;
use super::super::varint;
#[cfg(doc)]
use super::Shared;
use super::{Handle, Role};

/// Bit flags in [`Shared::peer_flags`] / [`PeerSettings::flags`].
pub(in crate::h3) const PEER_DATAGRAMS: u8 = 1 << 0;
pub(in crate::h3) const PEER_CONNECT_PROTOCOL: u8 = 1 << 1;
pub(in crate::h3) const PEER_FEC: u8 = 1 << 2;
pub(in crate::h3) const PEER_SESSION: u8 = 1 << 3;
pub(in crate::h3) const PEER_SETTINGS_READ: u8 = 1 << 4;

/// What the peer's SETTINGS say about HTTP Datagrams and extended CONNECT, and whether the frame
/// has been read.
///
/// A live view, not a copy: the reader of the peer's control stream writes every part of it, and
/// every holder sees them change. The sessions in `tunnel::udp` hold one through their connection's
/// context.
#[derive(Clone, Debug)]
pub struct PeerSettings {
    /// Bitmask of the peer's advertised SETTINGS (`PEER_DATAGRAMS`, `PEER_CONNECT_PROTOCOL`,
    /// `PEER_FEC`, `PEER_SESSION`, `PEER_SETTINGS_READ`), shared with [`Shared::peer_flags`].
    pub(super) flags: Arc<AtomicU8>,
    /// True once the peer's SETTINGS frame has been read, whatever it said.
    pub(super) read: watch::Receiver<bool>,
    /// When [`Self::read`] stops waiting: [`PEER_SETTINGS_WAIT`] after the handshake.
    pub(super) wait_until: tokio::time::Instant,
}

impl PeerSettings {
    /// Whether the peer advertised `SETTINGS_H3_DATAGRAM = 1`.
    ///
    /// RFC 9297 §2.1.1 forbids sending HTTP Datagrams before this is true:
    ///
    //= https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1
    //# QUIC DATAGRAM frames MUST NOT be sent until the SETTINGS_H3_DATAGRAM
    //# setting has been both sent and received with a value of 1.
    ///
    /// Until the peer's SETTINGS have been read it is `false`, which is the safe direction to be
    /// wrong in. One atomic load, because a session asks for every packet.
    pub(crate) fn datagrams(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_DATAGRAMS != 0
    }

    /// Whether the peer advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
    ///
    /// Only a server sends this setting, so only the client half reads it. A client may send an
    /// extended CONNECT only once it is true:
    ///
    //= https://www.rfc-editor.org/rfc/rfc8441#section-3
    //# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
    //# client MAY use the Extended CONNECT as defined in this document when
    //# creating new streams.
    ///
    /// RFC 9220 §3 applies that rule to HTTP/3: "The semantics of the pseudo-header fields and
    /// setting are identical to those in HTTP/2 as defined in \[RFC8441\]."
    ///
    /// Until the peer's SETTINGS have been read it is `false`, as [`Self::datagrams`] is.
    pub(crate) fn connect_protocol(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_CONNECT_PROTOCOL != 0
    }

    /// Whether the peer advertised our own `SETTING_VOLTO_FEC = 1` (`super::settings`): it takes
    /// forward error correction (D150). Until the peer's SETTINGS have been read it is `false`.
    pub(crate) fn fec(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_FEC != 0
    }

    /// Whether the peer advertised our own `SETTING_VOLTO_SESSION = 1` (`super::settings`): it
    /// negotiates connection-level session authentication and RFC 9114 §4.4 response order (D139).
    /// Until the peer's SETTINGS have been read it is `false`.
    pub(crate) fn session_auth(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_SESSION != 0
    }

    /// Whether the peer's SETTINGS frame has already been read, without waiting.
    ///
    /// Reads `PEER_SETTINGS_READ` from the shared atomic bitmask instead of locking the `watch`
    /// receiver, so per-request capability checks and [`Self::read`]'s fast path stay lock-free.
    pub(crate) fn is_read(&self) -> bool {
        self.flags.load(Ordering::Acquire) & PEER_SETTINGS_READ != 0
    }

    /// Waits until the peer's SETTINGS frame has been read, or until the connection's bound on that
    /// wait has passed, whichever comes first.
    ///
    /// The server's bound is [`PEER_SETTINGS_WAIT`] after the handshake. The client's is one idle
    /// timeout after its handshake.
    ///
    /// The client waits longer because it has no way around a missing frame. A server without the
    /// client's SETTINGS can still serve a session, with capsules on the request stream. A client
    /// without the server's SETTINGS cannot send an extended CONNECT at all
    /// ([`super::client::ClientConnection::extended_connect`]). So the client waits as long as this
    /// layer waits for anything the peer must send (`Handle::idle`). That is also enough time for a
    /// lost packet that carried the frame to be sent again.
    ///
    /// Returns at once when either has already happened. It reports nothing: the caller reads
    /// [`Self::datagrams`] afterwards, which says `false` for SETTINGS that did not come in time
    /// just as it does for SETTINGS that do not allow datagrams, and the caller acts the same on
    /// both.
    pub(crate) async fn read(&self) {
        if self.is_read() {
            return;
        }
        let mut read = self.read.clone();
        // An error means the sender was dropped. At a server that means the connection is gone, and
        // the caller finds that out from the stream it is about to write to. At a client the sender
        // lives as long as the `ClientConnection`, so `extended_connect` waits on the connection's
        // end beside this.
        let _ = tokio::time::timeout_at(self.wait_until, read.wait_for(|read| *read)).await;
    }

    /// A view for tests that build a context without an HTTP/3 connection: the SETTINGS count as
    /// read, with `datagrams` as what they said.
    #[cfg(test)]
    pub(crate) fn for_tests(datagrams: bool) -> Self {
        Self::for_tests_with(datagrams, false)
    }

    /// [`Self::for_tests`] with an explicit `session_auth` bit for tests of connection-level
    /// session authentication and RFC 9114 §4.4 response order.
    #[cfg(test)]
    pub(crate) fn for_tests_with(datagrams: bool, session: bool) -> Self {
        let (_, read) = watch::channel(true);
        let mut flags = PEER_SETTINGS_READ;
        if datagrams {
            flags |= PEER_DATAGRAMS;
        }
        if session {
            flags |= PEER_SESSION;
        }
        Self {
            flags: Arc::new(AtomicU8::new(flags)),
            read,
            wait_until: tokio::time::Instant::now(),
        }
    }

    /// A view for tests of a connection whose peer SETTINGS frame has not arrived yet and whose
    /// [`Self::read`] wait stays pending for `wait` while the returned sender is held.
    #[cfg(test)]
    pub(crate) fn unread_for_tests(wait: Duration) -> (Self, watch::Sender<bool>) {
        let (tx, read) = watch::channel(false);
        let now = tokio::time::Instant::now();
        let mut clamped = wait;
        // Clamp oversized test durations by halving until `Instant::checked_add` succeeds.
        let wait_until = loop {
            if let Some(deadline) = now.checked_add(clamped) {
                break deadline;
            }
            clamped /= 2;
        };
        (
            Self {
                flags: Arc::new(AtomicU8::new(0)),
                read,
                wait_until,
            },
            tx,
        )
    }
}

/// What both halves of an HTTP/3 connection hold once the handshake is done.
///
/// [`super::connection::Connection`] and [`super::client::ClientConnection`] are each this, with
/// what only their half needs beside it. Its `Drop` is the one close of either.
pub(in crate::h3) struct Established {
    pub(in crate::h3) handle: Handle,
    /// This endpoint's control stream. The server half writes GOAWAY on it; the client half writes
    /// RFC 9114 §7.2.8 zero-length reserved keep-alive frames on it during idle intervals.
    pub(in crate::h3) control: tokio::sync::Mutex<quicapi::SendStream>,
    /// The QPACK encoder and decoder streams.
    ///
    /// Never written to again, and never dropped before the connection is: dropping a
    /// [`quinn::SendStream`] finishes it, and RFC 9204 §4.2 makes the closure of either stream a
    /// connection error at the peer. A STOP_SENDING on either is seen by [`stop_requested`].
    _qpack: [quicapi::SendStream; 2],
    /// The task reading the peer's unidirectional streams, and on the client half also refusing the
    /// server's bidirectional streams ([`Established::start`]).
    peer: JoinHandle<()>,
    /// The task routing the peer's HTTP Datagrams ([`route_datagrams`]).
    datagrams: JoinHandle<()>,
    /// When a wait for the peer's SETTINGS ends ([`PeerSettings::read`]).
    settings_wait_until: tokio::time::Instant,
}

impl Established {
    /// The handshake as `role` ([`Handle::start`]), then the two tasks that serve the peer for the
    /// life of the connection.
    ///
    /// One is [`route_datagrams`], the same for both halves. The other, for the server half, is
    /// [`serve_peer`] over this endpoint's three critical streams, and nothing else. For the client
    /// half it runs [`refuse_server_streams`] beside `serve_peer`, and ends when either of the two
    /// ends. Each of the two tasks ends on its own when the connection ends, and `Drop` aborts
    /// both.
    ///
    /// `settings_wait_until` is when a wait for the peer's SETTINGS ends, which each half chooses
    /// for itself. `extensions` selects the private volto settings advertised in SETTINGS.
    pub(in crate::h3) async fn start(
        quic: quicapi::Connection,
        within: Duration,
        send_window: u64,
        dropped_datagrams: Arc<DatagramDrops>,
        role: Role,
        extensions: Extensions,
        settings_wait_until: tokio::time::Instant,
    ) -> Result<Self, ConnectionError> {
        let (handle, [control, encoder, decoder]) = Handle::start(
            quic,
            within,
            send_window,
            dropped_datagrams,
            role,
            extensions,
        )
        .await?;

        let stopped = stop_requested(control.stopped(), encoder.stopped(), decoder.stopped());
        let peer = match role {
            Role::Server => {
                tokio::spawn(guarded(handle.clone(), "serve_peer", async move |handle| {
                    serve_peer(handle, stopped).await
                }))
            }
            Role::Client => {
                tokio::spawn(guarded(handle.clone(), "serve_peer", async move |handle| {
                    // Both end only with the connection, so whichever ends first ends the task.
                    tokio::select! {
                        () = serve_peer(handle, stopped) => {}
                        () = refuse_server_streams(handle) => {}
                    }
                }))
            }
        };

        let datagrams = tokio::spawn(guarded(
            handle.clone(),
            "route_datagrams",
            async move |handle| route_datagrams(handle).await,
        ));

        Ok(Self {
            handle,
            control: tokio::sync::Mutex::new(control),
            _qpack: [encoder, decoder],
            peer,
            datagrams,
            settings_wait_until,
        })
    }

    /// A live view of the peer's SETTINGS, whose [`PeerSettings::read`] waits until
    /// `settings_wait_until` at the latest.
    pub(in crate::h3) fn peer_settings(&self) -> PeerSettings {
        self.handle.shared.peer_settings(self.settings_wait_until)
    }
}

/// What the CONNECTION_CLOSE of a connection a panic ended says to the peer: no detail of the
/// fault.
const PANIC_REASON: &str = "an internal error";

/// Process-wide sampler for HTTP/3 connection-task panics (`7dbwuq34`), which can fire before
/// authentication where `crate::subscriber`'s budget does not rate-limit `ERROR` lines (D97).
static H3_PANICS: crate::logfmt::Sampler = crate::logfmt::Sampler::new();

/// Runs `work` with a borrow of `handle`, one of the tasks that serve the connection for its life,
/// and closes the connection with H3_INTERNAL_ERROR if it panics, logging `7dbwuq34` through
/// [`H3_PANICS`].
///
/// Without this a panic would end the task alone, and nothing joins these tasks: `Established`
/// only aborts them. The connection would stay open without the reader of the peer's control and
/// QPACK streams, or of its HTTP Datagrams. So the panic ends the connection, with one error line
/// that names `task`. The panic hook has already printed the panic's message and place. The line
/// is written only when this call stored the connection's record of why it closed
/// (`Shared::record`), so a connection gets at most one, however many of its tasks panic, and none
/// when it had already been closed for another reason, an equal one among them.
///
/// `AssertUnwindSafe`: after a panic the future is dropped and never polled again. No allocation:
/// the future is pinned in this one, and borrows `handle` instead of holding a second clone.
pub(in crate::h3) async fn guarded<F>(handle: Handle, task: &'static str, work: F)
where
    F: AsyncFnOnce(&Handle),
{
    guarded_with(handle, task, &H3_PANICS, work).await;
}

/// [`guarded`] parameterized over its [`crate::logfmt::Sampler`] so unit tests do not collide on
/// the process-wide counter.
async fn guarded_with<F>(
    handle: Handle,
    task: &'static str,
    sampler: &crate::logfmt::Sampler,
    work: F,
) where
    F: AsyncFnOnce(&Handle),
{
    let finished = {
        let mut future = std::pin::pin!(work(&handle));
        std::future::poll_fn(|cx| {
            match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
                Ok(Poll::Pending) => Poll::Pending,
                Ok(Poll::Ready(())) => Poll::Ready(true),
                Err(_) => Poll::Ready(false),
            }
        })
        .await
    };
    if finished {
        return;
    }
    let (_, first) = handle.close_recording(Code::H3_INTERNAL_ERROR, PANIC_REASON);
    if first && let Some(panics) = sampler.record() {
        error!(
            log_id = "7dbwuq34",
            remote = %handle.quic.remote_address(),
            task,
            panics,
            "a task serving the HTTP/3 connection stopped on a panic; closing the connection"
        );
    }
}

#[cfg(test)]
impl Established {
    /// A connection on `handle` with `streams` as this endpoint's control and QPACK streams, no
    /// tasks serving the peer, and no wait for its SETTINGS, for the tests that need no handshake.
    pub(in crate::h3) fn for_tests(handle: Handle, streams: [quicapi::SendStream; 3]) -> Self {
        let [control, encoder, decoder] = streams;
        Self {
            handle,
            control: tokio::sync::Mutex::new(control),
            _qpack: [encoder, decoder],
            peer: tokio::spawn(async {}),
            datagrams: tokio::spawn(async {}),
            settings_wait_until: tokio::time::Instant::now(),
        }
    }
}

impl Drop for Established {
    /// Closes the QUIC connection and stops reading the peer's streams and datagrams.
    ///
    /// H3_NO_ERROR is RFC 9114 §8.1's code for when "the connection or stream needs to be closed,
    /// but there is no error to signal". The reason phrase names the end that closed.
    /// `quic/close.rs` depends on this happening: it is why `quinn::Connection::close_reason()`
    /// cannot be used to grade a connection's closing log line, and why the error *value* returned
    /// by `conn::handle` is graded instead.
    ///
    /// It also lets go of the datagrams held for sessions that never claimed them, and counts them,
    /// here rather than when the last handle goes: `quic/close.rs` writes the closing line, with
    /// the drop count, right after this, while aborted request tasks may still hold a handle.
    fn drop(&mut self) {
        let reason: &[u8] = match self.handle.shared.role {
            Role::Server => b"connection closed by the server",
            Role::Client => b"connection closed by the client",
        };
        self.handle.quic.close(varint(Code::H3_NO_ERROR), reason);
        self.peer.abort();
        self.datagrams.abort();
        self.handle.shared.router.close_routes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A panic in a task that serves the connection closes the connection with H3_INTERNAL_ERROR,
    /// which the peer reads and the connection's own error reports; a task that ends without a
    /// panic closes nothing.
    #[tokio::test]
    async fn a_panic_in_a_task_serving_the_connection_closes_it() {
        let (client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);
        static TEST_SAMPLER: crate::logfmt::Sampler = crate::logfmt::Sampler::new();

        tokio::spawn(guarded_with(
            handle.clone(),
            "a task that ends",
            &TEST_SAMPLER,
            async |_| {},
        ))
        .await
        .expect("the task ends");
        assert!(handle.quic.close_reason().is_none());

        let task = tokio::spawn(guarded_with(
            handle.clone(),
            "a task that panics",
            &TEST_SAMPLER,
            async |_| {
                panic!("the test's panic in a connection task");
            },
        ));
        assert!(task.await.is_ok(), "the panic is caught inside the task");

        let ConnectionError::Local(reported) =
            handle.interpret(quicapi::ConnectionError::LocallyClosed)
        else {
            panic!("the connection was closed by this endpoint");
        };
        assert_eq!(reported.code(), Code::H3_INTERNAL_ERROR, "{reported}");

        let closed = tokio::time::timeout(Duration::from_secs(5), client.closed())
            .await
            .expect("the client must see the close");
        let quicapi::ConnectionError::ApplicationClosed(close) = closed else {
            panic!("expected an application close, got {closed}");
        };
        assert_eq!(close.error_code.into_inner(), 0x102);
        assert_eq!(&close.reason[..], PANIC_REASON.as_bytes());
    }

    /// The panic line is written once a connection: by the first of two panicking tasks, and by
    /// neither task when the connection was already closed with the same code and text, as the
    /// server's close after a controller panic closes it. Equal records are told apart by which
    /// call stored one, not by their value.
    #[tokio::test]
    async fn a_connection_gets_one_panic_line_however_many_of_its_tasks_panic() {
        fn panics_once(handle: &Handle, sampler: &crate::logfmt::Sampler) {
            let mut task = std::pin::pin!(guarded_with(
                handle.clone(),
                "a task that panics",
                sampler,
                async |_| {
                    panic!("the test's panic in a connection task");
                },
            ));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(
                task.as_mut().poll(&mut cx).is_ready(),
                "the panic is caught"
            );
        }

        let (_client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);
        let sampler = crate::logfmt::Sampler::new();
        let logged = crate::logfmt::captured("volto=error", || {
            panics_once(&handle, &sampler);
            panics_once(&handle, &sampler);
        });
        assert_eq!(logged.matches("7dbwuq34").count(), 1, "{logged}");

        let (_client, server) = crate::quic::tests::default_loopback_pair().await;
        let handle = Handle::for_tests(server);
        let sampler = crate::logfmt::Sampler::new();
        handle.close_for(Code::H3_INTERNAL_ERROR, PANIC_REASON);
        let logged = crate::logfmt::captured("volto=error", || panics_once(&handle, &sampler));
        assert!(!logged.contains("7dbwuq34"), "{logged}");
    }

    /// Across connections, `7dbwuq34` is sampled on powers of two (`panics=1`, `panics=2`, with
    /// count 3 suppressed).
    #[tokio::test]
    async fn panic_lines_across_connections_are_sampled_by_powers_of_two() {
        let sampler = crate::logfmt::Sampler::new();
        let mut handles = Vec::new();
        for _ in 0..3 {
            let (_client, server) = crate::quic::tests::default_loopback_pair().await;
            handles.push(Handle::for_tests(server));
        }

        let logged = crate::logfmt::captured("volto=error", || {
            for handle in &handles {
                let mut task = std::pin::pin!(guarded_with(
                    handle.clone(),
                    "a task that panics",
                    &sampler,
                    async |_| {
                        panic!("the test's panic in a connection task");
                    },
                ));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(task.as_mut().poll(&mut cx).is_ready());
            }
        });
        assert_eq!(logged.matches("7dbwuq34").count(), 2, "{logged}");
        assert!(logged.contains("panics=1"), "{logged}");
        assert!(logged.contains("panics=2"), "{logged}");
        assert!(!logged.contains("panics=3"), "{logged}");
    }

    /// Once `is_read()` is true, `PeerSettings::read()` returns synchronously on the first poll
    /// without registering a Tokio timer, even when `wait_until` has already elapsed.
    #[test]
    fn peer_settings_read_fast_path_returns_immediately_when_already_read() {
        let (_, read) = watch::channel(true);
        let past = tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap_or_else(tokio::time::Instant::now);
        let settings = PeerSettings {
            flags: Arc::new(AtomicU8::new(PEER_DATAGRAMS | PEER_SETTINGS_READ)),
            read,
            wait_until: past,
        };
        assert!(settings.is_read());

        let mut fut = std::pin::pin!(settings.read());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            fut.as_mut().poll(&mut cx).is_ready(),
            "already-read SETTINGS must return synchronously without entering Tokio's timer wheel"
        );
        assert!(settings.datagrams());

        // `unread_for_tests` clamps extreme durations instead of panicking on `Instant` overflow.
        let (unread, _tx) = PeerSettings::unread_for_tests(Duration::MAX);
        assert!(!unread.is_read());
    }
}
