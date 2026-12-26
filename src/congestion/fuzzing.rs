//! The `bbr` controller without quinn, for the fuzz target `controller`.
//!
//! [`Driven`] runs the real [`Bbr`], not [`Guarded`](super::Guarded), so that a panic in it reaches
//! the fuzzer instead of being caught. It takes the events quinn gives a controller and the look of
//! the connection's task with tickets on, as under `silence_sends = true`. [`Driven::check`]
//! asserts the bounds on the window that the module documentation of `super` states.

use std::time::{Duration, Instant};

use super::gain::CWND_GAIN_PERMILLE;
use super::{Bbr, INITIAL_WINDOW, MIN_WINDOW_PACKETS};
use crate::quicapi::congestion::Controller;

/// A `Bbr` driven by the fuzz target, with what [`Driven::check`] needs to judge it.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct Driven {
    bbr: Bbr,
    /// The smallest MTU the controller has had, which the floors of a probe and of a recovery
    /// were computed from at the latest.
    min_mtu: u64,
    /// Whether the controller has had an ACK since its last ACK batch ended. During the first
    /// startup the stored window then lags the slow-start limit until the batch ends.
    between_batches: bool,
    /// Whether a check has found a delivery-rate estimate and a minimum RTT. The estimate can lapse
    /// later, when intervals of no delivery fill its window, and the initial window is then a
    /// floor outside a recovery only, as elsewhere.
    estimated: bool,
}

impl Driven {
    /// A controller built at `now` for a path of `mtu`, as quinn builds one for a new connection.
    pub fn new(now: Instant, mtu: u16) -> Self {
        Self {
            bbr: Bbr::built(now, mtu),
            min_mtu: mtu.into(),
            between_batches: false,
            estimated: false,
        }
    }

    /// `Controller::on_sent`.
    pub fn sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.bbr.on_sent(now, bytes, last_packet_number);
    }

    /// `Controller::on_ack`, with quinn's smoothed RTT as `srtt`.
    pub fn acked(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        srtt: Duration,
    ) {
        self.bbr.record_ack(now, sent, bytes, app_limited, srtt);
        self.between_batches = true;
    }

    /// `Controller::on_end_acks`.
    pub fn end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool) {
        self.bbr.on_end_acks(now, in_flight, app_limited, None);
        self.between_batches = false;
    }

    /// `Controller::on_congestion_event`.
    pub fn lost(&mut self, now: Instant, sent: Instant, persistent: bool, bytes: u64) {
        self.bbr.on_congestion_event(now, sent, persistent, bytes);
    }

    /// `Controller::on_mtu_update`.
    pub fn mtu(&mut self, mtu: u16) {
        self.min_mtu = self.min_mtu.min(mtu.into());
        self.bbr.on_mtu_update(mtu);
    }

    /// `Controller::window`, as quinn reads it before a send and for the pacer. It takes a ticket
    /// when one is open.
    ///
    /// # Panics
    ///
    /// When the reading is neither the stored window nor the `u64::MAX` of a ticket.
    pub fn window(&self) -> u64 {
        let read = self.bbr.window();
        assert!(
            read == self.bbr.window || read == u64::MAX,
            "the window read {read} is neither the stored {} nor a ticket",
            self.bbr.window
        );
        read
    }

    /// The window currently stored in `Bbr`, read without consuming any open silence ticket.
    pub fn stored_window(&self) -> u64 {
        self.bbr.window
    }

    /// Asserts close-line [`Record`](super::Record) telemetry invariants without panicking.
    ///
    /// # Panics
    ///
    /// On inconsistent duration nesting, out-of-range base-loss or gain means, or unexpected
    /// `Some`/`None` presence on zero-count fields.
    pub fn check_record(&self) {
        let record = self.bbr.record();
        assert!(
            record.floor <= record.window_limited,
            "floor duration {:?} exceeded window_limited {:?}",
            record.floor,
            record.window_limited
        );
        assert!(
            record.floor_lossless <= record.floor,
            "floor_lossless {:?} exceeded floor {:?}",
            record.floor_lossless,
            record.floor
        );
        assert!(
            record.base_loss_peak <= 1_000_000,
            "base_loss_peak {} exceeded 1_000_000 ppm",
            record.base_loss_peak
        );

        let highest = record.base_loss_highest();
        assert_eq!(highest.is_some(), !record.window_limited.is_zero());
        if let Some(peak) = highest {
            assert_eq!(peak, record.base_loss_peak);
            assert!(peak <= 1_000_000);
        }
        if let Some(mean) = record.base_loss_mean() {
            assert!(
                mean <= record.base_loss_peak && mean <= 1_000_000,
                "base_loss_mean {mean} exceeded peak {}",
                record.base_loss_peak
            );
        }
        if let Some(gain_mean) = record.gain_mean() {
            assert!(
                gain_mean <= CWND_GAIN_PERMILLE,
                "gain_mean {gain_mean} exceeded CWND_GAIN_PERMILLE ({CWND_GAIN_PERMILLE})"
            );
        }

        let flight = record.flight_permille();
        let turnover = record.turnover_permille();
        if record.flight.0 == 0 {
            assert_eq!(flight, None);
            assert_eq!(turnover, None);
        }
    }

    /// `Controller::metrics`, which reads the window too.
    pub fn metrics(&self) -> u64 {
        self.bbr.metrics().congestion_window
    }

    /// A copy, as `Controller::clone_box` gives quinn for a rebinding to another port.
    pub fn copy(&self) -> Self {
        let bbr = self
            .bbr
            .clone_box()
            .into_any()
            .downcast::<Bbr>()
            .unwrap_or_else(|_| unreachable!("a Bbr copies to a Bbr"));
        Self { bbr: *bbr, ..*self }
    }

    /// The look of the connection's task at `now`, with tickets on; whether it issued one.
    pub fn look(&self, now: Instant) -> bool {
        self.bbr.watch().tick(now)
    }

    /// Signals an active-to-unprotected FEC ceiling transition
    /// (`Watch::note_unprotected_transition`).
    pub fn note_unprotected_transition(&self) {
        self.bbr.watch().note_unprotected_transition();
    }

    /// Asserts the bounds on the stored window that the module documentation of `super` states.
    ///
    /// # Panics
    ///
    /// On a window outside them, which is the finding the fuzz target looks for.
    pub fn check(&mut self) {
        let bbr = &self.bbr;
        let window = bbr.window;
        // Four packets in a probe and a recovery, and the initial window elsewhere, which is the
        // lower of the two only on a path whose MTU is above 60,000 bytes.
        let floor = (MIN_WINDOW_PACKETS * self.min_mtu).min(INITIAL_WINDOW);
        assert!(window >= floor, "the window {window} is under {floor}");

        let mut fresh = bbr.clone();
        fresh.refresh();
        if !(self.between_batches && bbr.slow_start.is_some()) {
            assert_eq!(
                (fresh.cap, fresh.window),
                (bbr.cap, bbr.window),
                "the stored cap and window differ from a fresh computation"
            );
        }

        self.estimated |= bbr.rate.max().is_some() && bbr.min_rtt.is_some();
        if !self.estimated {
            assert_eq!(window, INITIAL_WINDOW, "a window before the first estimate");
        }

        let recovering = bbr.recovery.is_some() && bbr.startup.ended;
        if bbr.probe.is_none() && !recovering {
            assert!(
                window >= INITIAL_WINDOW,
                "the window {window} is under the initial window outside a probe and a recovery"
            );
        }
    }
}
