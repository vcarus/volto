//! What a connection's controller counted, and the debug line that reports it
//! as the connection ends.
//!
//! The line is written from this module so that its target is
//! `volto::congestion::record`, which a filter can turn on alone:
//! `volto::congestion=debug` would also turn on the line per delivery-rate
//! sample that [`Bbr`](super::Bbr) writes (D131).

use std::net::SocketAddr;
use std::time::Duration;

use super::gain::Change;

/// What [`Bbr`](super::Bbr) has counted for the debug line its connection
/// ends with; see [`Record::log_at_close`].
///
/// A sender whose window is at its floor sends one floor window per round
/// trip, whatever the path carries. On a slow path that is right. It is wrong
/// on a path that carries more, and the controller can be held there: its
/// window is the estimate times the minimum RTT, and a packet stays in the
/// window for as long as it is in flight. When that is more than 1.25 minimum
/// RTTs, because the round trip has risen or because acknowledgements arrive
/// in clumps, the window carries less than the estimate, the estimate falls,
/// and at the floor the same condition keeps it there.
///
/// The two cases look alike from the sender, so these counts do not tell them
/// apart. They say how long a connection sat at the floor without loss while
/// it had more to send, and how fast it had been at its best, which is what a
/// reader needs to find the connections worth a closer look.
///
/// Four more readings come from the same intervals, each a mean over them.
/// The window's turnover is the quantity the fault above turns on: how many
/// minimum RTTs the window took to deliver its own size. The steady gain
/// allows 1.25 of them on a path without loss, and a window that takes more
/// delivers less than the estimate it was sized from. The time in flight of
/// the acknowledged bytes, also in minimum RTTs, is the part of the turnover
/// that is delay; the rest is a window that was not full. The base loss in
/// force and the steady gain say how much of the time the controller's two
/// adjustments of the window were at work.
///
/// Five more say what the rule of the steady gain did (`gain.rs`): how many
/// trials of a lower gain started, were kept and were refused, how many times
/// the guard gave a lowered gain up, and how the connection's first trial
/// ended. A trial is right only if the loss before it and the loss in it
/// differ by the gain alone, and the guard only if the estimate fell because
/// of the gain. In the line simulator both fail after a startup and after a
/// rise of the round trip, and the gain then stays at 1.25 for the wait that
/// follows. These counts say how often that happens on a real line. They
/// count every step of the rule, whatever interval it fell in.
///
/// Counted per sample interval, by its ACK interval. An interval counts when
/// no startup was in progress before it and no ACK in it found the sender
/// app-limited, which leaves out an interval with a probe in it, since a
/// probe's ACKs count as app-limited. The interval that the ACK entering a
/// probe closes is the window's and is counted with the cap and the window in
/// force before the entry. quinn builds a new controller when the
/// peer's address changes, and the counts start again with it; after a change
/// of IPv4 port alone it keeps a copy of this one, and the counts go on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Record {
    /// The time in counted intervals: the window, and nothing before it, held
    /// the sender.
    pub window_limited: Duration,
    /// The part of `window_limited` in intervals that closed with the window's
    /// limit at its floor.
    pub floor: Duration,
    /// The part of `floor` in intervals that lost nothing.
    pub floor_lossless: Duration,
    /// The highest delivery rate of a counted interval, in bytes per second.
    pub peak: u64,
    /// The highest base loss in force when a counted interval closed, in
    /// parts per million.
    pub(super) base_loss_peak: u64,
    /// The bytes acknowledged in counted intervals, and the sum over those
    /// bytes of their time in flight in per mille of the minimum RTT in force
    /// when their interval closed.
    pub(super) flight: (u64, u128),
    /// The sum over the same intervals of the window in bytes times the
    /// interval in per mille of the minimum RTT.
    pub(super) window_time: u128,
    /// The sum over counted intervals of the base loss in force, in parts per
    /// million, times the interval in microseconds.
    pub(super) base_loss: u128,
    /// The sum over counted intervals of the steady gain in per mille times
    /// the interval in microseconds.
    pub(super) gain: u128,
    /// How many trials of a lower gain started.
    pub(super) lower_tried: u32,
    /// How many of them were kept.
    pub(super) lower_kept: u32,
    /// How many of them were refused.
    pub(super) lower_refused: u32,
    /// How many times the guard gave a lowered gain up for 1.25, in a trial
    /// or after one.
    pub(super) given_up: u32,
    /// How the first trial of a lower gain ended.
    pub(super) first_lower: FirstLower,
}

/// How a connection's first trial of a lower gain ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum FirstLower {
    /// No lower gain was tried.
    #[default]
    None,
    /// The trial was in progress when the record was read.
    Open,
    /// The lower gain stayed.
    Kept,
    /// The lower gain lost no less, and the gain before it returned.
    Refused,
    /// The guard ended the trial because the estimate fell.
    GivenUp,
    /// The trial was dropped unjudged: no loss window filled in time, or the
    /// startup gain returned.
    Dropped,
}

impl FirstLower {
    /// The field's text; `-` when no lower gain was tried.
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "-",
            Self::Open => "open",
            Self::Kept => "kept",
            Self::Refused => "refused",
            Self::GivenUp => "given_up",
            Self::Dropped => "dropped",
        }
    }
}

/// One sample interval that [`Record`]'s rule lets in.
#[derive(Debug, Clone, Copy)]
pub(super) struct Counted {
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
    /// The bytes acknowledged in it and the sum of their times in flight, in
    /// byte-microseconds.
    pub(super) flight: (u64, u128),
    /// The minimum RTT in force when it closed.
    pub(super) min_rtt: Duration,
    /// The base loss in force when it closed, in parts per million.
    pub(super) base_loss_ppm: u64,
    /// The steady gain when it closed, in per mille.
    pub(super) gain_permille: u64,
}

impl Record {
    /// Writes the record as one DEBUG line, `controller record at close`, at
    /// this module's target.
    ///
    /// `remote` is the `remote` of the connection's close line, which the
    /// caller writes after this one, so a reader joins the two on it. The four
    /// counts are numbers; the five readings that are means or a highest value
    /// print `-` when no interval was counted. The four counts of the gain's
    /// trials are numbers, and the first trial's end prints `-` when no lower
    /// gain was tried. The macro asks the filter before
    /// it evaluates a field, so under a filter that hides the line nothing here
    /// is computed or formatted.
    pub fn log_at_close(&self, remote: SocketAddr) {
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
            gain_lower_tried = self.lower_tried,
            gain_lower_kept = self.lower_kept,
            gain_lower_refused = self.lower_refused,
            gain_given_up = self.given_up,
            gain_first_lower = %self.first_lower.as_str(),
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
            .saturating_add(u128::from(interval.base_loss_ppm) * micros);
        self.gain = self
            .gain
            .saturating_add(u128::from(interval.gain_permille) * micros);
        // Byte-microseconds over the minimum RTT's microseconds, in per mille:
        // the bytes times their mean time in flight in minimum RTTs.
        let (bytes, byte_micros) = interval.flight;
        let min_rtt = interval.min_rtt.as_micros();
        if let Some(in_min_rtts) = (byte_micros * 1000).checked_div(min_rtt) {
            self.flight.0 = self.flight.0.saturating_add(bytes);
            self.flight.1 = self.flight.1.saturating_add(in_min_rtts);
            self.window_time = self
                .window_time
                .saturating_add(u128::from(interval.window) * micros * 1000 / min_rtt);
        }
    }

    /// Counts one step of the steady gain's rule.
    pub(super) fn count_gain(&mut self, change: Change) {
        let ended = match change {
            Change::LowerTried => {
                self.lower_tried = self.lower_tried.saturating_add(1);
                if self.first_lower == FirstLower::None {
                    self.first_lower = FirstLower::Open;
                }
                return;
            }
            Change::LowerKept => {
                self.lower_kept = self.lower_kept.saturating_add(1);
                FirstLower::Kept
            }
            Change::LowerRefused => {
                self.lower_refused = self.lower_refused.saturating_add(1);
                FirstLower::Refused
            }
            Change::EstimateFell => {
                self.given_up = self.given_up.saturating_add(1);
                FirstLower::GivenUp
            }
            Change::TooSlow => FirstLower::Dropped,
            Change::HigherTried | Change::HigherKept | Change::HigherRefused => return,
        };
        if self.first_lower == FirstLower::Open {
            self.first_lower = ended;
        }
    }

    /// The steady gain's rule started again because the startup gain
    /// returned: a first trial still in progress was dropped with it.
    pub(super) fn gain_restarted(&mut self) {
        if self.first_lower == FirstLower::Open {
            self.first_lower = FirstLower::Dropped;
        }
    }

    /// The mean time in flight of the bytes acknowledged in counted intervals,
    /// in per mille of the minimum RTT; `None` when none was acknowledged.
    pub fn flight_permille(&self) -> Option<u64> {
        let (bytes, sum) = self.flight;
        u64::try_from(sum.checked_div(u128::from(bytes))?).ok()
    }

    /// How many minimum RTTs the window took to deliver its own size over the
    /// counted intervals, in per mille: the window times the time, over the
    /// bytes acknowledged. `None` when none was acknowledged.
    pub fn turnover_permille(&self) -> Option<u64> {
        u64::try_from(self.window_time.checked_div(u128::from(self.flight.0))?).ok()
    }

    /// The mean base loss in force over the counted time, in parts per
    /// million; `None` when no interval was counted.
    pub fn base_loss_mean(&self) -> Option<u64> {
        u64::try_from(
            self.base_loss
                .checked_div(self.window_limited.as_micros())?,
        )
        .ok()
    }

    /// The highest base loss in force in a counted interval, in parts per
    /// million; `None` when no interval was counted.
    pub fn base_loss_highest(&self) -> Option<u64> {
        (!self.window_limited.is_zero()).then_some(self.base_loss_peak)
    }

    /// The mean steady gain over the counted time, in per mille; `None` when
    /// no interval was counted.
    pub fn gain_mean(&self) -> Option<u64> {
        u64::try_from(self.gain.checked_div(self.window_limited.as_micros())?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(changes: &[Change]) -> Record {
        let mut record = Record::default();
        for &change in changes {
            record.count_gain(change);
        }
        record
    }

    #[test]
    fn the_trials_of_a_lower_gain_are_counted_by_how_they_ended() {
        let r = after(&[
            Change::LowerTried,
            Change::LowerRefused,
            Change::LowerTried,
            Change::LowerKept,
            Change::HigherTried,
            Change::HigherRefused,
            Change::HigherTried,
            Change::HigherKept,
            Change::EstimateFell,
            Change::LowerTried,
        ]);
        assert_eq!(
            (r.lower_tried, r.lower_kept, r.lower_refused, r.given_up),
            (3, 1, 1, 1),
            "trials of a higher gain are not counted"
        );
        assert_eq!(
            r.first_lower,
            FirstLower::Refused,
            "the first trial's end, not a later one's"
        );
    }

    #[test]
    fn the_first_trial_of_a_lower_gain_ends_once() {
        assert_eq!(Record::default().first_lower, FirstLower::None);
        assert_eq!(after(&[Change::LowerTried]).first_lower, FirstLower::Open);
        for (end, first) in [
            (Change::LowerKept, FirstLower::Kept),
            (Change::LowerRefused, FirstLower::Refused),
            (Change::EstimateFell, FirstLower::GivenUp),
            (Change::TooSlow, FirstLower::Dropped),
        ] {
            assert_eq!(after(&[Change::LowerTried, end]).first_lower, first);
        }

        // The guard after a kept trial is counted and is not that trial's end.
        let r = after(&[Change::LowerTried, Change::LowerKept, Change::EstimateFell]);
        assert_eq!((r.first_lower, r.given_up), (FirstLower::Kept, 1));

        // The startup gain returns with the first trial in progress: the trial
        // is gone, and the next one is not the first.
        let mut r = after(&[Change::LowerTried]);
        r.gain_restarted();
        assert_eq!(r.first_lower, FirstLower::Dropped);
        r.count_gain(Change::LowerTried);
        r.count_gain(Change::LowerKept);
        assert_eq!((r.first_lower, r.lower_tried), (FirstLower::Dropped, 2));

        // It returns with no trial in progress: nothing changes.
        let mut r = after(&[Change::LowerTried, Change::LowerKept]);
        r.gain_restarted();
        assert_eq!(r.first_lower, FirstLower::Kept);
        let mut r = Record::default();
        r.gain_restarted();
        assert_eq!(r, Record::default());
    }

    #[test]
    fn the_first_trial_s_end_prints_a_dash_when_nothing_was_tried() {
        let texts = [
            FirstLower::None,
            FirstLower::Open,
            FirstLower::Kept,
            FirstLower::Refused,
            FirstLower::GivenUp,
            FirstLower::Dropped,
        ]
        .map(FirstLower::as_str);
        assert_eq!(
            texts,
            ["-", "open", "kept", "refused", "given_up", "dropped"]
        );
    }
}
