//! The runtime the server's endpoint runs on: quinn's own, which also keeps a way to end the task
//! that drives a connection the server accepts, so that quinn's state of a connection that never
//! authenticated is dropped [`UNAUTHENTICATED_CLOSING_PERIOD`] after the connection's task ended.
//!
//! # Why
//!
//! quinn keeps a closed connection, with every reassembly buffer and every datagram it holds, until
//! the connection has drained, three probe timeouts after the close (quinn-proto 0.11.19
//! `Connection::close_inner` and `set_close_timer`). The probe timeout follows the RTT estimate
//! without a cap, and adds the peer's `max_ack_delay`: a peer lengthens it by acknowledging late
//! and by the transport parameter it sends. The connection's share of the total is given up when
//! its task ends, so the total does not see what quinn still holds. Measured on the real server: a
//! filled connection whose peer had made the estimate 30 s kept 9.7 MB for 225 s after the close
//! (D153). The connection's slot under `max_connections` is kept as a closing slot until this task
//! ends (`super::roster`), so the slots count what quinn holds of such connections.
//!
//! quinn drops a connection's state when the last reference to it goes, and the task that drives
//! the connection holds one until it has drained (`ConnectionDriver`). Ending that task early drops
//! the state, and quinn then tells its endpoint so itself: `Drop for State` sends the endpoint the
//! `Drained` event when the connection had not drained (quinn 0.11.12 `src/connection.rs`). The
//! endpoint removes the connection and its connection IDs on that event, so a packet that arrives
//! for it afterwards is one for a connection the endpoint does not hold. A short-header, Handshake
//! or 0-RTT packet is then dropped without an answer, because this server sends no Stateless Reset
//! (`super::cid`, D106). An Initial of 1200 bytes or more is a new connection attempt, admitted,
//! held by the gate, retried or refused as any other is, as it is once quinn's own period ends.
//!
//! RFC 9000 §10.2 says "Servers that retain an open socket for accepting new connections SHOULD NOT
//! end the closing or draining state early." This server departs from that for connections that
//! never authenticated, by a rule of its own that [`UNAUTHENTICATED_CLOSING_PERIOD`] states with
//! its reason.
//!
//! # How the task is found
//!
//! quinn spawns a connection's driver through the endpoint's [`quicapi::Runtime`], inside the call
//! that accepts the connection: `Incoming::accept_with` locks the endpoint, and `Connecting::new`
//! spawns the driver before the call returns (quinn 0.11.12 `src/endpoint.rs`,
//! `src/connection.rs`). So [`accepting`] marks the thread for the length of that call, and the
//! `spawn` of [`Runtime`] keeps the task of a spawn made on a marked thread. Nothing else of quinn
//! spawns in that call, and nothing else runs on the thread meanwhile, because the call does not
//! yield. The mark counts the spawns, and a call that made any number but one yields no task at
//! all, so a quinn that spawned the driver later, elsewhere, or beside another task is not given a
//! wrong task to end. The test `the_accept_spawns_exactly_the_driver` holds the assumption against
//! an upgrade.
//!
//! # What else holds the connection
//!
//! Ending the driver drops the state only once nothing else holds the connection. Every other
//! holder is the connection's own task and what it spawned: the `quicapi::Connection` that
//! `Server::serve` holds, the HTTP/3 connection of `conn::handle` with its two tasks (aborted by
//! its `Drop`), `conn::handle`'s controller watcher task (aborted when its `JoinSet` drops), and
//! the request tasks with their streams (a `JoinSet` that `conn::handle` drops). All are gone or
//! aborted when the connection's task has ended, and an aborted task lets go of what it holds at
//! its next poll, well within the period. A holder that outlived the period would keep the state,
//! without a driver, until it let go, and the endpoint would then be told. Until then nobody would
//! read the connection's event channel, and the endpoint would keep queueing on that channel, which
//! has no bound, every datagram it routes to the connection.

use std::cell::RefCell;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::{AbortHandle, JoinHandle};

use crate::quicapi;

#[cfg(doc)]
use super::UNAUTHENTICATED_CLOSING_PERIOD;

/// quinn's runtime, which keeps the task of a connection's driver spawned in [`accepting`].
pub(super) struct Runtime(Arc<dyn quicapi::Runtime>);

impl Runtime {
    /// The runtime over quinn's `inner`, which does everything but keep the driver's task.
    pub(super) fn new(inner: Arc<dyn quicapi::Runtime>) -> Self {
        Self(inner)
    }
}

impl fmt::Debug for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Runtime").field(&self.0).finish()
    }
}

/// State of the thread-local [`accepting`] call on this thread.
#[derive(Default)]
enum Accepting {
    /// Not inside an [`accepting`] call.
    #[default]
    Idle,
    /// Inside [`accepting`]; no task has been spawned yet.
    None,
    /// Inside [`accepting`]; exactly one task has been spawned.
    One(JoinHandle<()>),
    /// Inside [`accepting`]; two or more tasks were spawned, so none is kept.
    Many,
}

thread_local! {
    static ACCEPTING: RefCell<Accepting> = const { RefCell::new(Accepting::Idle) };
}

impl quicapi::Runtime for Runtime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quicapi::AsyncTimer>> {
        self.0.new_timer(at)
    }

    /// quinn's spawn, except that a spawn inside [`accepting`] is made here with `tokio::spawn`,
    /// which is what quinn's Tokio runtime does, so that its task can be ended. The server's
    /// endpoint runs only on that runtime (`quicapi::default_runtime` inside Tokio).
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        if ACCEPTING.with_borrow(|state| matches!(state, Accepting::Idle)) {
            return self.0.spawn(future);
        }
        let task = tokio::spawn(future);
        ACCEPTING.with_borrow_mut(|state| {
            *state = match std::mem::take(state) {
                Accepting::Idle => Accepting::Idle,
                Accepting::None => Accepting::One(task),
                Accepting::One(_) | Accepting::Many => Accepting::Many,
            };
        });
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> std::io::Result<Arc<dyn quicapi::AsyncUdpSocket>> {
        self.0.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        self.0.now()
    }
}

/// The task that drives one accepted connection.
#[derive(Debug)]
pub(crate) struct Driver(JoinHandle<()>);

impl Driver {
    /// Wraps a spawned task handle as a connection driver for roster state-machine tests.
    #[cfg(test)]
    pub(crate) fn from_task(task: JoinHandle<()>) -> Self {
        Self(task)
    }

    /// Whether the task has ended.
    pub(super) fn is_finished(&self) -> bool {
        self.0.is_finished()
    }

    /// A handle that ends the task, for the roster's closing slot.
    pub(crate) fn abort_handle(&self) -> AbortHandle {
        self.0.abort_handle()
    }

    /// Ends the task `period` from now, unless it has ended by then, and calls `ended` once it has
    /// ended either way or been ended. Needs a Tokio runtime; without one, as in a runtime that is
    /// shutting down, the task is left to end on its own and `ended` is called at once.
    pub(super) fn end_after(self, period: Duration, ended: impl FnOnce() + Send + 'static) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            ended();
            return;
        };
        let mut task = self.0;
        runtime.spawn(async move {
            if tokio::time::timeout(period, &mut task).await.is_err() {
                task.abort();
            }
            ended();
        });
    }
}

/// Runs `accept`, quinn's call that accepts a connection, and returns what it returned with the
/// task of the connection's driver, when the call spawned exactly one task through a [`Runtime`].
pub(super) fn accepting<T>(accept: impl FnOnce() -> T) -> (T, Option<Driver>) {
    /// Unmarks the thread however `accept` returns, and hands over what the mark saw.
    struct Mark;
    impl Mark {
        fn take(self) -> Accepting {
            ACCEPTING.with_borrow_mut(std::mem::take)
        }
    }
    impl Drop for Mark {
        fn drop(&mut self) {
            ACCEPTING.with_borrow_mut(|state| *state = Accepting::Idle);
        }
    }

    ACCEPTING.with_borrow_mut(|state| *state = Accepting::None);
    let mark = Mark;
    let accepted = accept();
    let driver = match mark.take() {
        Accepting::One(task) => Some(Driver(task)),
        Accepting::Idle | Accepting::None | Accepting::Many => None,
    };
    (accepted, driver)
}

#[cfg(test)]
mod tests;
