//! What a connection's controller counted, and the debug line that reports it as the connection
//! ends.
//!
//! The line is written from this module so that its target is `volto::congestion::record`, which a
//! filter can turn on alone: `volto::congestion=debug` would also turn on the line per
//! delivery-rate sample that [`Bbr`](super::Bbr) writes (D131).

use std::net::SocketAddr;
use std::time::Duration;

/// What [`Bbr`](super::Bbr) has counted for the debug line its connection ends with; see
/// [`Record::log_at_close`].
///
/// A sender whose window is at its floor sends one floor window per round trip, whatever the path
/// carries. On a slow path that is right. It is wrong on a path that carries more, and the
/// controller can be held there: its window is the estimate times the minimum RTT, and a packet
/// stays in the window for as long as it is in flight. When that is more than 1.25 minimum RTTs,
/// because the round trip has risen or because acknowledgements arrive in clumps, the window
/// carries less than the estimate, the estimate falls, and at the floor the same condition keeps it
/// there.
///
/// The two cases look alike from the sender, so these counts do not tell them apart. They say how
/// long a connection sat at the floor without loss while it had more to send, and how fast it had
/// been at its best, which is what a reader needs to find the connections worth a closer look.
///
/// Five more readings come from the same intervals: four means over them, and the highest base loss
/// in force. The window's turnover is the quantity the fault above turns on: how many minimum RTTs
/// the window took to deliver its own size. The steady gain allows 1.25 of them on a path without
/// loss, and a window that takes more delivers less than the estimate it was sized from. The time
/// in flight of the acknowledged bytes, also in minimum RTTs, is the part of the turnover that is
/// delay; the rest is a window that was not full. The base loss in force and the steady gain say
/// how much of the time the controller's two adjustments of the window were at work.
///
/// Counted per sample interval, by its ACK interval. An interval counts when no startup was in
/// progress before it and no ACK in it found the sender app-limited, which leaves out an interval
/// with a probe in it, since a probe's ACKs count as app-limited. The interval that the ACK
/// entering a probe closes is the window's and is counted with the cap and the window in force
/// before the entry. quinn builds a new controller when the peer's address changes, and the counts
/// start again with it; after a change of IPv4 port alone it keeps a copy of this one, and the
/// counts go on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Record {
    /// The time in counted intervals: the window, and nothing before it, held the sender.
    pub(super) window_limited: Duration,
    /// The part of `window_limited` in intervals that closed with the window's limit at its floor.
    pub(super) floor: Duration,
    /// The part of `floor` in intervals that lost nothing.
    pub(super) floor_lossless: Duration,
    /// The highest delivery rate of a counted interval, in bytes per second.
    pub(super) peak: u64,
    /// The highest base loss in force when a counted interval closed, in parts per million.
    pub(super) base_loss_peak: u64,
    /// The bytes acknowledged in counted intervals, and the sum over those bytes of their time in
    /// flight in per mille of the minimum RTT in force when their interval closed.
    pub(super) flight: (u64, u128),
    /// The sum over the same intervals of the window in bytes times the interval in per mille of
    /// the minimum RTT.
    pub(super) window_time: u128,
    /// The sum over counted intervals of the base loss in force, in parts per million, times the
    /// interval in microseconds.
    pub(super) base_loss: u128,
    /// The sum over counted intervals of the steady gain in per mille times the interval in
    /// microseconds.
    pub(super) gain: u128,
    /// The RTT samples that waited out a silence and were no reading (`min_rtt.rs`). Counted for
    /// every sample, not per interval.
    pub(super) silence_samples: u64,
    /// The sends that went past the window because it had been full with no ACK for a second or
    /// more (`silence.rs`). Counted for every send, not per interval.
    pub(super) silence_sends: u64,
    /// The times the guard gave up a lowered steady gain for 1.25 because the bandwidth estimate
    /// fell under three quarters of its reference (`gain.rs`). Counted for every firing, not per
    /// interval.
    pub(super) gain_guard_firings: u64,
}

/// One sample interval that [`Record`]'s rule lets in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Counted {
    /// The ACK interval.
    pub(super) length: Duration,
    /// The delivery rate in bytes per second.
    pub(super) rate: u64,
    /// Whether the window's limit was at its floor when the interval closed.
    pub(super) at_floor: bool,
    /// Whether nothing was lost in it.
    pub(super) lossless: bool,
    /// The window in force when it closed, in bytes.
    pub(super) window: u64,
    /// The bytes acknowledged in it and the sum of their times in flight, in byte-microseconds.
    pub(super) flight: (u64, u128),
    /// The minimum RTT in force when it closed.
    pub(super) min_rtt: Duration,
    /// The base loss in force when it closed, in parts per million.
    pub(super) base_loss_ppm: u64,
    /// The steady gain when it closed, in per mille.
    pub(super) gain_permille: u64,
}

impl Record {
    /// Writes the record as one DEBUG line, `controller record at close`, at this module's target.
    ///
    /// `remote` is the `remote` of the connection's close line, which the caller writes after this
    /// one, so a reader joins the two on it. The four counts are numbers; the five readings that
    /// are means or a highest value print `-` when no interval was counted. The last three fields
    /// count the samples that were no reading after a silence, the sends past the window during
    /// one, and the times the steady gain's guard fired. The macro asks the filter before it
    /// evaluates a field, so under a filter that hides the line nothing here is computed or
    /// formatted.
    pub(crate) fn log_at_close(&self, remote: SocketAddr) {
        use crate::logfmt::or_dash;

        tracing::debug!(
            remote = %remote,
            window_limited_ms = self.window_limited.as_millis(),
            window_floor_ms = self.floor.as_millis(),
            window_floor_lossless_ms = self.floor_lossless.as_millis(),
            peak_bytes_per_sec = self.peak,
            window_turnover_permille = %or_dash(self.turnover_permille()),
            flight_over_min_rtt_permille = %or_dash(self.flight_permille()),
            base_loss_mean_ppm = %or_dash(self.base_loss_mean()),
            base_loss_peak_ppm = %or_dash(self.base_loss_highest()),
            gain_mean_permille = %or_dash(self.gain_mean()),
            silence_samples = self.silence_samples,
            silence_sends = self.silence_sends,
            gain_guard_firings = self.gain_guard_firings,
            "controller record at close"
        );
    }

    /// Counts one interval.
    pub(super) fn count(&mut self, interval: Counted) {
        self.window_limited = self.window_limited.saturating_add(interval.length);
        if interval.at_floor {
            self.floor = self.floor.saturating_add(interval.length);
            if interval.lossless {
                self.floor_lossless = self.floor_lossless.saturating_add(interval.length);
            }
        }
        self.peak = self.peak.max(interval.rate);
        self.base_loss_peak = self.base_loss_peak.max(interval.base_loss_ppm);
        let micros = interval.length.as_micros();
        self.base_loss = self
            .base_loss
            .saturating_add(u128::from(interval.base_loss_ppm).saturating_mul(micros));
        self.gain = self
            .gain
            .saturating_add(u128::from(interval.gain_permille).saturating_mul(micros));
        // Byte-microseconds over the minimum RTT's microseconds, in per mille: the bytes times
        // their mean time in flight in minimum RTTs.
        let (bytes, byte_micros) = interval.flight;
        let min_rtt = interval.min_rtt.as_micros();
        if let Some(in_min_rtts) = byte_micros.saturating_mul(1000).checked_div(min_rtt) {
            self.flight.0 = self.flight.0.saturating_add(bytes);
            self.flight.1 = self.flight.1.saturating_add(in_min_rtts);
            let win_rtts = u128::from(interval.window)
                .saturating_mul(micros)
                .saturating_mul(1000)
                / min_rtt;
            self.window_time = self.window_time.saturating_add(win_rtts);
        }
    }

    /// The mean time in flight of the bytes acknowledged in counted intervals, in per mille of the
    /// minimum RTT; `None` when none was acknowledged.
    pub(super) fn flight_permille(&self) -> Option<u64> {
        let (bytes, sum) = self.flight;
        u64::try_from(sum.checked_div(u128::from(bytes))?).ok()
    }

    /// How many minimum RTTs the window took to deliver its own size over the counted intervals, in
    /// per mille: the window times the time, over the bytes acknowledged. `None` when none was
    /// acknowledged.
    pub(super) fn turnover_permille(&self) -> Option<u64> {
        u64::try_from(self.window_time.checked_div(u128::from(self.flight.0))?).ok()
    }

    /// The mean base loss in force over the counted time, in parts per million; `None` when no
    /// interval was counted.
    pub(super) fn base_loss_mean(&self) -> Option<u64> {
        u64::try_from(
            self.base_loss
                .checked_div(self.window_limited.as_micros())?,
        )
        .ok()
    }

    /// The highest base loss in force in a counted interval, in parts per million; `None` when no
    /// interval was counted.
    pub(super) fn base_loss_highest(&self) -> Option<u64> {
        (!self.window_limited.is_zero()).then_some(self.base_loss_peak)
    }

    /// The mean steady gain over the counted time, in per mille; `None` when no interval was
    /// counted.
    pub(super) fn gain_mean(&self) -> Option<u64> {
        u64::try_from(self.gain.checked_div(self.window_limited.as_micros())?).ok()
    }
}

#[cfg(test)]
impl Counted {
    /// Builds one counted interval sample for formal verification in `src/formal/congestion.rs`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn for_test(
        length: Duration,
        rate: u64,
        at_floor: bool,
        lossless: bool,
        window: u64,
        flight: (u64, u128),
        min_rtt: Duration,
        base_loss_ppm: u64,
        gain_permille: u64,
    ) -> Self {
        Self {
            length,
            rate,
            at_floor,
            lossless,
            window,
            flight,
            min_rtt,
            base_loss_ppm,
            gain_permille,
        }
    }
}

#[cfg(test)]
impl Record {
    /// Applies one counted interval for formal verification in `src/formal/congestion.rs`.
    pub(crate) fn count_for_test(&mut self, interval: Counted) {
        self.count(interval);
    }

    /// Increments `silence_samples` with the same saturating arithmetic used by `Bbr`.
    pub(crate) fn note_silence_sample_for_test(&mut self) {
        self.silence_samples = self.silence_samples.saturating_add(1);
    }

    /// Increments `silence_sends` with the same saturating arithmetic used by `Bbr`.
    pub(crate) fn note_silence_send_for_test(&mut self) {
        self.silence_sends = self.silence_sends.saturating_add(1);
    }

    /// Increments `gain_guard_firings` with the same saturating arithmetic used by `Bbr`.
    pub(crate) fn note_gain_guard_firing_for_test(&mut self) {
        self.gain_guard_firings = self.gain_guard_firings.saturating_add(1);
    }

    pub(crate) fn window_limited_for_test(&self) -> Duration {
        self.window_limited
    }

    pub(crate) fn floor_for_test(&self) -> Duration {
        self.floor
    }

    pub(crate) fn floor_lossless_for_test(&self) -> Duration {
        self.floor_lossless
    }

    pub(crate) fn peak_for_test(&self) -> u64 {
        self.peak
    }

    pub(crate) fn flight_bytes_for_test(&self) -> u64 {
        self.flight.0
    }

    pub(crate) fn silence_samples_for_test(&self) -> u64 {
        self.silence_samples
    }

    pub(crate) fn silence_sends_for_test(&self) -> u64 {
        self.silence_sends
    }

    pub(crate) fn gain_guard_firings_for_test(&self) -> u64 {
        self.gain_guard_firings
    }

    pub(crate) fn flight_permille_for_test(&self) -> Option<u64> {
        self.flight_permille()
    }

    pub(crate) fn turnover_permille_for_test(&self) -> Option<u64> {
        self.turnover_permille()
    }

    pub(crate) fn base_loss_mean_for_test(&self) -> Option<u64> {
        self.base_loss_mean()
    }

    pub(crate) fn base_loss_highest_for_test(&self) -> Option<u64> {
        self.base_loss_highest()
    }

    pub(crate) fn gain_mean_for_test(&self) -> Option<u64> {
        self.gain_mean()
    }
}

#[cfg(test)]
mod tests;
