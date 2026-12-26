//! The boundary between quinn's connection driver and [`Bbr`]: a panic in the controller ends its
//! connection, not the process, at the server and in `bauta`.
//!
//! # Why
//!
//! quinn 0.11.12 holds the connection's `std::sync::Mutex` for the whole of
//! `ConnectionDriver::poll` and calls the controller inside it. A panic there poisons that mutex.
//! quinn takes it with `lock().unwrap()` (`src/mutex.rs`), so the next call into quinn from any
//! task of the connection panics too. tokio drops that task's future while the second panic
//! unwinds, the quinn handles in the future lock the mutex again in their `Drop` (`SendStream`,
//! `RecvStream`, `ConnectionRef`), and a panic during an unwind aborts the process. The
//! controller's arithmetic runs on the peer's acknowledgements, before authentication, with
//! overflow checks on in release builds (`Cargo.toml`). The test
//! `a_panic_in_the_controller_ends_one_connection_and_not_the_process` in
//! `src/quic/server/tests.rs` showed the abort before this boundary existed.
//!
//! # The rule
//!
//! [`Guarded`] is the controller quinn holds. Each method quinn calls runs the method of [`Bbr`]
//! inside `std::panic::catch_unwind`. On a panic the controller is failed, for good: no method of
//! [`Bbr`] runs on it again, and quinn gets the fixed answers below. The [`Watch`] the controller
//! shares with its connection's task is told, and that task closes the connection with
//! H3_INTERNAL_ERROR and one error line: the server's connection task (`src/conn.rs`), and in
//! `bauta` the task of the link that writes the connection's end (`src/client/link.rs`), after
//! which the next request opens a new connection. The panic hook has already printed the panic's
//! own message and place by then.
//!
//! The answers of a failed controller:
//!
//! - The events (`on_sent`, `on_ack`, `on_end_acks`, `on_congestion_event`, `on_mtu_update`) do
//!   nothing.
//! - The window is [`FAILED_WINDOW`], two packets of 1200 bytes, the `minimum_window` of quinn's
//!   own NewReno and Cubic. quinn sends an ack-eliciting packet only while in-flight data plus the
//!   packet stays under it, so about one packet at a time. It is never zero: quinn's pacer divides
//!   by the window (quinn-proto 0.11.19 `Pacer::delay`). The pacer reads the same window, so its
//!   rate is 1.25 such windows per smoothed RTT, small and never zero.
//! - Once the connection's task has closed the connection, the window is `u64::MAX`
//!   ([`Failure::release_window`](super::silence::Failure::release_window)). quinn checks the
//!   window before it writes the CONNECTION_CLOSE whenever stream data is still queued, and a
//!   closed connection reads no more ACKs, so the window of two packets could hold the close for
//!   good. `the_close_after_a_controller_panic_is_not_held_by_data_in_flight` in
//!   `src/quic/server/tests.rs` showed that hold before the window was released.
//! - `metrics` is quinn's default, which reads the window above.
//! - A copy (`clone_box`, for a rebinding) is failed too and shares the same [`Watch`].
//! - `initial_window` and `into_any` run no code of [`Bbr`]: a constant and a cast.
//!
//! # Cost
//!
//! Without a panic: relaxed flag loads (`failed` on every call and `watch.closing` on `window`)
//! plus `catch_unwind`, which compiles to a call with an unwind landing pad and runs nothing more
//! until a panic. No allocation, lock or `Box` is added per call. `on_sent` and `window` run per
//! packet.
//!
//! # What is not covered
//!
//! A controller that quinn builds anew for a new path (`PathData::new`, `reset`) has a new
//! [`Watch`]. If the failed controller's path is replaced before the connection's task has looked,
//! the task watches the new controller and the connection goes on under it, with no close and no
//! line. The failed state is never read in that case either.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::silence::Watch;
use super::{Bbr, INITIAL_WINDOW, Record};
use crate::quicapi::congestion::{Controller, RttEstimator};

/// What a failed controller answers quinn's readings of the window: two packets of 1200 bytes, the
/// `minimum_window` quinn-proto 0.11.19 gives its own NewReno and Cubic (`2 * BASE_DATAGRAM_SIZE`).
pub(crate) const FAILED_WINDOW: u64 = 2 * 1200;

const _: () = assert!(FAILED_WINDOW > 0, "quinn's pacer divides by the window");

/// Pure window override for [`Guarded::window`]: `Some(u64::MAX)` once the connection is closing
/// (taking precedence over `failed` so `CONNECTION_CLOSE` never stalls behind in-flight stream
/// data), `Some(FAILED_WINDOW)` after a controller panic, and `None` while healthy (D169).
pub(crate) const fn guarded_window(closing: bool, failed: bool) -> Option<u64> {
    if closing {
        Some(u64::MAX)
    } else if failed {
        Some(FAILED_WINDOW)
    } else {
        None
    }
}

/// The controller quinn holds under `bbr`: [`Bbr`] behind the boundary of the
/// [module documentation](self).
#[derive(Debug)]
pub(crate) struct Guarded {
    bbr: Bbr,
    /// Set by the first panic. An atomic because `window` takes `&self` and can panic too.
    failed: AtomicBool,
    /// The same `Arc` as `bbr`'s own, kept outside it so that a failed controller reaches it
    /// without reading `bbr`.
    watch: Arc<Watch>,
}

impl Guarded {
    /// `bbr` behind the boundary.
    pub(super) fn new(bbr: Bbr) -> Self {
        let watch = bbr.watch();
        Self {
            bbr,
            failed: AtomicBool::new(false),
            watch,
        }
    }

    /// Whether a panic has failed this controller.
    fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    /// The state the connection's task shares with this controller.
    pub(crate) fn watch(&self) -> Arc<Watch> {
        Arc::clone(&self.watch)
    }

    /// What the controller has counted for the record line its connection ends with, or `None`
    /// once it has failed, since the counts are part of the state a panic left.
    pub(crate) fn record(&self) -> Option<Record> {
        (!self.failed()).then(|| self.bbr.record())
    }

    /// Marks the controller failed and tells the connection's task.
    fn fail(&self) {
        self.failed.store(true, Ordering::Relaxed);
        self.watch.fail();
    }

    /// Runs `event` on the controller unless it has failed, and fails it on a panic.
    ///
    /// `AssertUnwindSafe`: after a panic the state `event` was changing is never read again,
    /// because every later call finds the controller failed first.
    fn event(&mut self, event: impl FnOnce(&mut Bbr)) {
        if self.failed() {
            return;
        }
        let bbr = &mut self.bbr;
        if catch_unwind(AssertUnwindSafe(|| event(bbr))).is_err() {
            self.fail();
        }
    }

    /// A failed copy that shares this controller's [`Watch`]. The copy's own [`Bbr`] is a new one
    /// that never runs, so nothing of the state a panic left is read to build it.
    fn failed_copy(&self) -> Self {
        let bbr = super::Bbr::built(self.watch.base(), 1200);
        Self {
            bbr,
            failed: AtomicBool::new(true),
            watch: self.watch(),
        }
    }
}

impl Controller for Guarded {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.event(|bbr| bbr.on_sent(now, bytes, last_packet_number));
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.event(|bbr| bbr.on_ack(now, sent, bytes, app_limited, rtt));
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.event(|bbr| bbr.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked));
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.event(|bbr| {
            bbr.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        });
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.event(|bbr| bbr.on_mtu_update(new_mtu));
    }

    /// `AssertUnwindSafe`: a panic here fails the controller, so the state is never read again.
    fn window(&self) -> u64 {
        if let Some(override_window) = guarded_window(self.watch.closing(), self.failed()) {
            return override_window;
        }
        catch_unwind(AssertUnwindSafe(|| self.bbr.window())).unwrap_or_else(|_| {
            self.fail();
            FAILED_WINDOW
        })
    }

    /// `AssertUnwindSafe`: a panic here fails this controller, and the copy returned is failed.
    fn clone_box(&self) -> Box<dyn Controller> {
        if self.failed() {
            return Box::new(self.failed_copy());
        }
        match catch_unwind(AssertUnwindSafe(|| self.bbr.clone())) {
            Ok(bbr) => Box::new(Self {
                bbr,
                failed: AtomicBool::new(false),
                watch: self.watch(),
            }),
            Err(_) => {
                self.fail();
                Box::new(self.failed_copy())
            }
        }
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests;
