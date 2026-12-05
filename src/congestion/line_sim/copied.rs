//! Copies of quinn-proto 0.11.19 internals that the simulated sender runs:
//! the pacer, the RTT estimator, the loss rule and their constants. They are
//! copies and not imports, so an upgrade of quinn must compare each of them
//! with the new version's code again. Two more copies are methods of `Sim` in
//! `sim.rs`, because they read the simulated sender's state: `detect_lost`,
//! quinn's loss detection pass, and `pto_at`, its probe timeout. An upgrade
//! compares those two as well.

use std::time::{Duration, Instant};

use crate::congestion::LOSS_TIME_THRESHOLD;

/// quinn's `TIMER_GRANULARITY` in quinn-proto `src/lib.rs`: the shortest loss
/// delay.
pub(super) const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

/// quinn's pacer, copied from quinn-proto `src/connection/pacing.rs`
/// (`Pacer::new`, `Pacer::on_transmit`, `Pacer::delay` and
/// `optimal_capacity`). It adds 1.25 windows of tokens per smoothed RTT, only
/// when it is asked for more tokens than it holds.
pub(super) struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    pub(super) tokens: u64,
    prev: Instant,
}

/// quinn's `BURST_INTERVAL_NANOS` in `src/connection/pacing.rs`.
const BURST_INTERVAL_NANOS: u128 = 2_000_000;
/// quinn's `MIN_BURST_SIZE` in `src/connection/pacing.rs`.
const MIN_BURST_SIZE: u64 = 10;
/// quinn's `MAX_BURST_SIZE` in `src/connection/pacing.rs`.
const MAX_BURST_SIZE: u64 = 256;

/// quinn's `optimal_capacity`, with its `as` conversion.
#[allow(clippy::as_conversions, clippy::cast_possible_truncation)]
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);
    let capacity = ((u128::from(window) * BURST_INTERVAL_NANOS) / rtt) as u64;
    capacity.clamp(
        MIN_BURST_SIZE * u64::from(mtu),
        MAX_BURST_SIZE * u64::from(mtu),
    )
}

impl Pacer {
    pub(super) fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            tokens: capacity,
            prev: now,
        }
    }

    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into());
    }

    /// quinn's `Pacer::delay`, with its `as` conversions, so that it
    /// truncates as quinn does.
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub(super) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        now: Instant,
    ) -> Option<Instant> {
        if window != self.last_window || mtu != self.last_mtu {
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
        }
        if self.tokens >= bytes_to_send {
            return None;
        }
        if window > u64::from(u32::MAX) {
            return None;
        }
        let window = window as u32;
        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_default();
        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }
        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let new_tokens = f64::from(window) * 1.25 * elapsed_rtts;
        self.tokens = self
            .tokens
            .saturating_add(new_tokens as u64)
            .min(self.capacity);
        self.prev = now;
        if self.tokens >= bytes_to_send {
            return None;
        }
        let unscaled_delay = smoothed_rtt
            .checked_mul((bytes_to_send.max(self.capacity) - self.tokens) as u32)
            .unwrap_or(Duration::MAX)
            / window;
        Some(self.prev + (unscaled_delay / 5) * 4)
    }
}

/// quinn's RTT estimator, copied from `RttEstimator::new`, `get`,
/// `conservative` and `update` in quinn-proto `src/connection/paths.rs`.
/// quinn's own type has no public constructor.
pub(super) struct Rtt {
    pub(super) latest: Duration,
    pub(super) smoothed: Option<Duration>,
    pub(super) var: Duration,
    pub(super) min: Duration,
}

impl Rtt {
    pub(super) fn get(&self) -> Duration {
        self.smoothed.unwrap_or(self.latest)
    }

    pub(super) fn conservative(&self) -> Duration {
        self.get().max(self.latest)
    }

    pub(super) fn update(&mut self, ack_delay: Duration, rtt: Duration) {
        self.latest = rtt;
        self.min = self.min.min(self.latest);
        if let Some(smoothed) = self.smoothed {
            let adjusted_rtt = if self.min + ack_delay <= self.latest {
                self.latest - ack_delay
            } else {
                self.latest
            };
            let var_sample = smoothed.abs_diff(adjusted_rtt);
            self.var = (3 * self.var + var_sample) / 4;
            self.smoothed = Some((7 * smoothed + adjusted_rtt) / 8);
        } else {
            self.smoothed = Some(self.latest);
            self.var = self.latest / 2;
            self.min = self.latest;
        }
    }
}

/// The rule by which the sender declares a packet lost, as quinn's
/// `Connection::detect_lost_packets` in `src/connection/mod.rs` applies it to
/// a packet numbered below the largest acknowledged one.
#[derive(Debug, Clone, Copy)]
pub(super) enum LossRule {
    /// This crate's settings (D116): no packet threshold, and a packet is lost
    /// once its age is `LOSS_TIME_THRESHOLD` times the larger of the smoothed
    /// and the latest RTT. See `LOSS_PACKET_THRESHOLD` in
    /// `src/quic/transport.rs` and `LOSS_TIME_THRESHOLD` in
    /// `src/congestion/mod.rs`.
    Ours,
    /// quinn's defaults: a packet is lost once a packet numbered 3 or more
    /// above it has been acknowledged, or once its age is 9/8 of the larger of
    /// the smoothed and the latest RTT.
    QuinnDefault,
}

impl LossRule {
    /// The packet threshold and the time threshold.
    pub(super) fn thresholds(self) -> (Option<u64>, f32) {
        match self {
            Self::Ours => (None, LOSS_TIME_THRESHOLD),
            Self::QuinnDefault => (Some(3), 9.0 / 8.0),
        }
    }
}

/// quinn's default `max_ack_delay` of the peer, 25 ms, which the probe
/// timeout adds (quinn-proto `src/transport_parameters.rs`).
pub(super) const PEER_MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// quinn's `MAX_BACKOFF_EXPONENT` in `src/connection/mod.rs`.
pub(super) const MAX_BACKOFF_EXPONENT: u32 = 16;
