//! The probes a base-loss reading needs.
//!
//! [`Bbr`] brings probes forward for the readings. The first regular probe would come when the
//! minimum RTT expires, 10 s after it was last taken. So when a startup ends having lost
//! [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) or more of its bytes, and no reading is
//! kept, the minimum RTT's lifetime is treated as over, and the probe starts at the next ACK whose
//! sample is above the minimum RTT, that does not find the sender app-limited and that comes while
//! no reading is open. Nothing else about the probe changes. After a startup that lost that much,
//! the path either drops a share of everything or the startup overshot a limit, and only a reading
//! below the path's rate tells the two apart. Under that share the factor is under 1.07, and
//! waiting costs little.
//!
//! While no reading is kept after such a startup, a probe whose reading closes short makes the next
//! one due at once, provided it counted at least a quarter of [`READING_PACKETS`] and the bytes
//! carried so far, its own included, lost [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) or
//! more. Four such probes complete a reading unless the carry is cleared among them. A probe
//! dropped as an outage leaves the repeat set and counts as a probe without a reading, four of
//! which in a row clear the carry, so the early probes can be more than four. A dropped probe makes
//! no probe due, so after one the chain waits for the minimum RTT to expire. Under a quarter four
//! probes cannot complete a reading, and a short probe that lost less has shown that the startup's
//! loss was its own; either ends the repeat, and the bytes stay carried for the regular probes. An
//! unverified or a cleared reading ends it too, because arrivals that did not fall mean that the
//! startup's loss was a limit's. On a path with a clean limit the rule therefore costs one probe
//! about a second into the connection: half the window for 200 ms or one round trip.
//!
//! The first reading can be an episode's or an outage's. So a reading that brings the base loss
//! from zero to [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) or more acts at once and is
//! confirmed: a further probe is due ten sample intervals later, the estimate's window, and its
//! reading enters the lowest of four like any other, or clears the base loss. This happens each
//! time a reading takes the base loss up from zero, so again after a clearing. A reading taken in
//! an outage or an episode then acts until that probe has closed, about thirteen round trips, not
//! until the next regular probe 10 s or more later. It costs one probe and the lower of two
//! readings.

use std::time::Instant;

use super::base_loss::{Closed, READING_PACKETS};
use super::{Bbr, rate};

/// How many sample intervals after a first reading of 5 percent or more the probe that confirms it
/// is due: the estimate's window, so that the reading acts for about as long as the estimate holds
/// a sample. Our own value (D117).
pub(crate) const CONFIRM_INTERVALS: usize = rate::SAMPLES;

/// Early, repeat, and confirming probe schedule for base-loss readings (D117, D150, D169).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ProbeSchedule {
    /// Whether the minimum RTT's lifetime is treated as over, so that a probe starts at the next
    /// ACK whose sample is above the minimum RTT, that does not find the sender app-limited and
    /// that comes while no reading is open: set when a startup that lost
    /// [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) of its bytes or more ends with no
    /// reading kept, again for `repeat`, and when `confirm` runs out.
    pub(super) probe_due: bool,
    /// Whether the early probe repeats: set with `probe_due` at the end of a startup. Cleared once
    /// a reading is kept, when a probe closes short having counted under a quarter of
    /// [`READING_PACKETS`] or with its carry under
    /// [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) lost, and when a probe is unverified
    /// or clears the base loss. A probe dropped as an outage leaves it as it is. While it is set,
    /// a probe whose reading closes short makes the next one due at once.
    pub(super) repeat: bool,
    /// Sample intervals, not counting those of a probe, until the probe that confirms a first
    /// reading is due.
    pub(super) confirm: Option<usize>,
}

impl ProbeSchedule {
    /// Whether a scheduled probe is due to start on the next eligible ACK.
    pub(crate) fn probe_due(&self) -> bool {
        self.probe_due
    }

    /// Consumes a due flag when a probe starts.
    pub(crate) fn on_probe_start(&mut self) {
        self.probe_due = false;
    }

    /// Discards any pending confirming countdown and arms an immediate repeating early probe on
    /// transition from FEC-protected to unprotected sending (D150).
    pub(crate) fn on_unprotected_handoff(&mut self) {
        self.confirm = None;
        self.probe_due = true;
        self.repeat = true;
    }

    /// Arms the early probe and its repeat when a startup ends without a kept reading and with
    /// loss at or above `early_probe_ppm`.
    pub(crate) fn after_startup_interval(
        &mut self,
        startup_ended: bool,
        was_ended: bool,
        has_reading: bool,
        startup_lost_ppm: u64,
        early_probe_ppm: u64,
    ) {
        if startup_ended && !was_ended && !has_reading && startup_lost_ppm >= early_probe_ppm {
            self.probe_due = true;
            self.repeat = true;
        }
    }

    /// Counts down one sample interval outside a probe toward the confirming probe.
    pub(crate) fn count_confirm(&mut self, probing: bool) {
        if !probing && let Some(left) = self.confirm {
            if left <= 1 {
                self.confirm = None;
                self.probe_due = true;
            } else {
                self.confirm = Some(left - 1);
            }
        }
    }

    /// Updates the schedule after a base-loss reading closes (or `Closed::No` when no reading
    /// closed).
    pub(crate) fn on_reading(
        &mut self,
        closed: Closed,
        was_zero: bool,
        base_ppm: u64,
        has_reading: bool,
        least: u64,
        early_probe_ppm: u64,
    ) {
        match closed {
            Closed::Kept { .. } if was_zero && base_ppm >= early_probe_ppm => {
                // A reading that takes the base loss up from zero acts at once and is confirmed by
                // one more probe.
                self.confirm = Some(CONFIRM_INTERVALS);
            }
            Closed::Unverified { .. } | Closed::Cleared { .. } => {
                // What arrived did not fall with what was sent: the startup's loss was a limit's,
                // and probing again soon tells nothing more.
                self.repeat = false;
            }
            Closed::Short { own, lost_ppm, .. } if self.repeat => {
                // At least a quarter of a reading, so that four such probes complete one, and a
                // loss that a reading is needed for. Under either, the regular probes take the
                // carry further.
                if own.saturating_mul(4) >= least && lost_ppm >= early_probe_ppm {
                    self.probe_due = true;
                } else {
                    self.repeat = false;
                }
            }
            _ => {}
        }
        if has_reading {
            self.repeat = false;
        }
    }

    /// Whether the early probe repeat flag is armed, for Tier-1 formal model checking (D169).
    #[cfg(test)]
    pub(crate) fn repeat(&self) -> bool {
        self.repeat
    }

    /// Remaining intervals until the confirming probe, for Tier-1 formal model checking (D169).
    #[cfg(test)]
    pub(crate) fn confirm(&self) -> Option<usize> {
        self.confirm
    }
}

impl Bbr {
    /// Makes the first probe due at once when this interval ended the startup and the rule above
    /// applies. `was_ended` is whether the startup had ended before the interval.
    pub(super) fn after_startup_interval(&mut self, was_ended: bool) {
        self.probes.after_startup_interval(
            self.startup.ended,
            was_ended,
            self.base.has_reading(),
            self.startup.lost_ppm(),
            self.base.early_probe_ppm(),
        );
    }

    /// Counts down a sample interval outside a probe to the probe that confirms a first reading.
    pub(super) fn count_confirm(&mut self) {
        self.probes.count_confirm(self.probe.is_some());
    }

    /// Closes the base-loss reading when it is due, and moves the probes it makes due: the
    /// confirming probe and the repeat of the early probe. Returns whether a reading closed, which
    /// can change the window.
    pub(super) fn on_reading(&mut self, now: Instant) -> bool {
        if !self.base.open() {
            self.probes
                .on_reading(Closed::No, false, 0, self.base.has_reading(), 0, 0);
            return false;
        }
        let least = READING_PACKETS * self.mtu;
        let was_zero = self.base.ppm() == 0;
        let closed = self.base.close(now, self.srtt, least);
        if closed != Closed::No {
            #[cfg(test)]
            {
                self.last_closed = Some((now, closed));
            }
            tracing::debug!(
                outcome = ?closed,
                base_loss_ppm = self.base.ppm(),
                "bbr reading"
            );
        }
        self.probes.on_reading(
            closed,
            was_zero,
            self.base.ppm(),
            self.base.has_reading(),
            least,
            self.base.early_probe_ppm(),
        );
        closed != Closed::No
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::congestion::test_support::{
        BANDWIDTH, MIN_RTT, SRTT, ack, end_acks, estimated, interval, ms, share_interval, starting,
    };
    use crate::quicapi::congestion::Controller;

    #[test]
    fn a_startup_that_lost_five_percent_starts_the_first_probe_at_the_next_ack() {
        // A startup that loses `ppm` of its bytes and ends at its first interval without growth,
        // with `reading` kept or not.
        let ended = |ppm: u64, reading: bool| {
            let mut c = starting();
            if reading {
                c.base.push(0);
            }
            let mut t = Instant::now();
            end_acks(&mut c, t, false);
            for rate in [10_000_000, 20_000_000, 40_000_000, 40_000_000] {
                t = share_interval(&mut c, t, rate, ppm);
            }
            assert!(c.startup.ended);
            (c, t)
        };

        let (mut c, t) = ended(51_000, false);
        assert!(c.probes.probe_due);
        ack(&mut c, t + ms(1), ms(70), 0, true);
        assert!(c.probe.is_none(), "an app-limited ACK does not start it");
        ack(&mut c, t + ms(2), ms(70), 0, false);
        assert!(c.probe.is_some(), "the next ACK does, 10 s early");
        assert!(!c.probes.probe_due);

        let (c, _) = ended(49_000, false);
        assert!(
            !c.probes.probe_due,
            "4.9 percent waits for the minimum RTT to expire"
        );
        let (c, _) = ended(51_000, true);
        assert!(!c.probes.probe_due, "a reading is kept");
    }

    /// Closes one reading on `c`: a probe entered at `t` after a round trip of 100 ms in which 150
    /// kB arrived, holding its window for 200 ms from 10 ms after it, with `acked` bytes arriving
    /// and `lost` lost, a ratio under 0.75. Returns when it closed.
    fn reading(c: &mut Bbr, t: Instant, acked: u64, lost: u64) -> Instant {
        c.base.enter(t, ms(100));
        c.base.on_ack(t - ms(50), 150_000);
        c.base.begin(t + ms(10));
        c.base.span_ends(t + ms(210));
        c.base.on_ack(t + ms(10), acked);
        c.base.on_loss(t + ms(10), lost);
        let closed = t + ms(210) + SRTT * 2;
        end_acks(c, closed, false);
        closed
    }

    #[test]
    fn a_first_reading_is_confirmed_by_a_probe_ten_intervals_later() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        c.startup.ended = true;
        let mut t = reading(&mut c, t0, 150_000, 30_000);
        assert_eq!(c.base.ppm(), 166_666);
        assert_eq!(
            c.probes.confirm,
            Some(CONFIRM_INTERVALS),
            "from zero to 16.7 percent"
        );
        for _ in 0..CONFIRM_INTERVALS - 1 {
            t = interval(&mut c, t, BANDWIDTH, false);
            assert!(!c.probes.probe_due);
        }
        // The next ACK would start the probe, so the interval is closed by hand.
        let end = t + SRTT;
        c.record_ack(end, end - MIN_RTT, BANDWIDTH / 10, false, SRTT);
        end_acks(&mut c, end, false);
        assert!(c.probes.probe_due, "the tenth interval");
        assert_eq!(c.probes.confirm, None, "once");

        // A further reading while the base loss is in force is not confirmed.
        let mut c = estimated(t0);
        c.startup.ended = true;
        c.base.push(200_000);
        reading(&mut c, t0, 150_000, 30_000);
        assert_eq!(c.probes.confirm, None, "not from zero");
        // Nor is a first reading under 5 percent.
        let mut c = estimated(t0);
        c.startup.ended = true;
        reading(&mut c, t0, 150_000, 6_000);
        assert_eq!(c.base.ppm(), 38_461);
        assert_eq!(c.probes.confirm, None, "3.8 percent");
    }

    #[test]
    fn a_short_early_probe_makes_the_next_one_due_when_it_counted_a_quarter_reading_and_lost_five_percent()
     {
        // A startup that lost 5.1 percent, then its early probe, in which the packets sent while it
        // held its window had `acked` bytes acknowledged and `lost` bytes lost, and those sent in
        // the 60 ms before it was entered had `before` bytes acknowledged.
        let early = |before: u64, acked: u64, lost: u64| {
            let mut c = starting();
            let mut t = Instant::now();
            end_acks(&mut c, t, false);
            for rate in [10_000_000, 20_000_000, 40_000_000, 40_000_000] {
                t = share_interval(&mut c, t, rate, 51_000);
            }
            assert!(c.probes.repeat && c.probes.probe_due);
            let t1 = t + ms(2);
            ack(&mut c, t1, ms(70), 0, false);
            c.on_end_acks(t1, 0, false, None);
            assert!(
                c.probe.as_ref().is_some_and(|p| p.clock().is_some()),
                "drained"
            );
            assert!(!c.probes.probe_due);
            ack(&mut c, t1 + ms(50), ms(100), before, false);
            ack(&mut c, t1 + ms(100), MIN_RTT, acked, false);
            c.on_congestion_event(t1 + ms(100), t1 + ms(50), false, lost);
            end_acks(&mut c, t1 + ms(200), false);
            assert!(c.probe.is_none());
            end_acks(&mut c, t1 + ms(400), false);
            c
        };

        // As much arriving before as in the probe: a ratio of 0.3.
        let c = early(28_500, 28_500, 1_500);
        assert!(
            c.probes.probe_due && c.probes.repeat,
            "25 packets of 1200 bytes with 5 percent lost: the next is due"
        );
        let c = early(29_000, 29_000, 1_000);
        assert!(
            !c.probes.probe_due && !c.probes.repeat,
            "under 5 percent lost: the repeat ends"
        );
        let c = early(28_000, 28_000, 1_999);
        assert!(
            !c.probes.probe_due && !c.probes.repeat,
            "under 25 packets: one early probe"
        );
        let c = early(150_000, 150_000, 0);
        assert!(c.base.has_reading());
        assert!(
            !c.probes.probe_due && !c.probes.repeat,
            "a kept reading stops the repeat"
        );
        // A third as much arriving before: a ratio of 0.9.
        let c = early(9_500, 28_500, 1_500);
        assert!(matches!(
            c.last_closed,
            Some((_, Closed::Unverified { .. }))
        ));
        assert!(
            !c.probes.probe_due && !c.probes.repeat,
            "arrivals that did not fall end the repeat"
        );
    }

    #[test]
    fn unprotected_transition_clears_stale_base_loss_and_arms_probe_in_steady_state() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        c.startup.ended = true;
        for _ in 0..4 {
            c.base.push(10_000);
        }
        c.probes.confirm = Some(5);
        assert_eq!(c.base.ppm(), 10_000);

        c.watch().note_unprotected_transition();
        end_acks(&mut c, t0 + SRTT, false);

        assert!(!c.base.has_reading(), "stale FEC-masked readings cleared");
        assert_eq!(c.base.ppm(), 0);
        assert_eq!(c.probes.confirm, None);
        assert!(
            c.probes.probe_due && c.probes.repeat,
            "early unprotected probe armed"
        );

        // Consuming the epoch once does not re-trigger on subsequent ACK batches.
        c.probes.probe_due = false;
        c.probes.repeat = false;
        end_acks(&mut c, t0 + 2 * SRTT, false);
        assert!(!c.probes.probe_due && !c.probes.repeat);
    }

    #[test]
    fn unprotected_transition_mid_startup_waits_until_startup_ends() {
        let mut c = starting();
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        t = share_interval(&mut c, t, 10_000_000, 10_000);
        // FEC cuts off during Startup while cumulative loss is still below 5 percent.
        c.watch().note_unprotected_transition();
        t = share_interval(&mut c, t, 20_000_000, 10_000);
        assert!(!c.startup.ended);
        assert!(!c.probes.probe_due, "must not probe mid-Startup");

        for rate in [40_000_000, 40_000_000, 40_000_000] {
            t = share_interval(&mut c, t, rate, 10_000);
        }
        assert!(c.startup.ended);
        assert!(
            c.startup.lost_ppm() < c.base.early_probe_ppm(),
            "startup loss alone would not have armed an early probe"
        );
        assert!(
            c.probes.probe_due && c.probes.repeat,
            "deferred unprotected transition arms early probe when Startup ends"
        );
    }

    #[test]
    fn unprotected_transition_during_active_probe_waits_for_probe_to_finish() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        c.startup.ended = true;
        c.base.push(10_000);
        c.probes.probe_due = true;
        // Enter ProbeRTT on an ACK above min_rtt.
        let t1 = t0 + ms(20);
        ack(&mut c, t1, ms(70), 1200, false);
        c.on_end_acks(t1, 0, false, None);
        assert!(c.probe.is_some());
        assert!(!c.probes.probe_due);

        // Cutoff arrives mid-probe: probe continues and stale reading is not cleared yet.
        c.watch().note_unprotected_transition();
        end_acks(&mut c, t1 + ms(50), false);
        assert!(c.probe.is_some());
        assert!(c.base.has_reading());
        assert!(!c.probes.probe_due);

        // Once a packet sent during the probe is acknowledged and PROBE_TIME elapses, the probe
        // ends, the mixed reading is discarded, and a clean unprotected probe is armed immediately.
        ack(&mut c, t1 + ms(100), MIN_RTT, 1200, false);
        end_acks(&mut c, t1 + ms(250), false);
        assert!(c.probe.is_none());
        assert!(!c.base.has_reading());
        assert!(!c.base.open());
        assert!(c.probes.probe_due && c.probes.repeat);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::super::base_loss::Closed;
    use super::{CONFIRM_INTERVALS, ProbeSchedule};

    /// Proves over all symbolic [`ProbeSchedule`] states (`confirm` is `None` or
    /// `Some(1..=CONFIRM_INTERVALS)`) and all symbolic transition inputs across `on_probe_start`,
    /// `on_unprotected_handoff`, `after_startup_interval`, `count_confirm`, and `on_reading` (all
    /// 6 [`Closed`] variants with unconstrained `u64` fields) that no panic or overflow occurs,
    /// `confirm` stays within `None | Some(1..=CONFIRM_INTERVALS)`, and every D117/D150 rule holds
    /// exactly (D117, D150, D169).
    #[kani::proof]
    fn proof_probe_schedule_transitions_and_bounds() {
        let has_confirm: bool = kani::any();
        let confirm = if has_confirm {
            let left: usize = kani::any();
            kani::assume(left >= 1 && left <= CONFIRM_INTERVALS);
            Some(left)
        } else {
            None
        };
        let initial = ProbeSchedule {
            probe_due: kani::any(),
            repeat: kani::any(),
            confirm,
        };

        // 1. `on_probe_start` clears only `probe_due`.
        let mut s = initial;
        s.on_probe_start();
        assert!(!s.probe_due);
        assert!(s.repeat == initial.repeat);
        assert!(s.confirm == initial.confirm);

        // 2. `on_unprotected_handoff` establishes `(probe_due = true, repeat = true, confirm = None)`.
        let mut s = initial;
        s.on_unprotected_handoff();
        assert!(s.probe_due && s.repeat && s.confirm.is_none());

        // 3. `after_startup_interval` arms `(probe_due, repeat)` iff startup just ended with no
        // kept reading and loss at or above `early_probe_ppm`.
        let startup_ended: bool = kani::any();
        let was_ended: bool = kani::any();
        let has_reading_startup: bool = kani::any();
        let startup_lost_ppm: u64 = kani::any();
        let startup_early_ppm: u64 = kani::any();
        let mut s = initial;
        s.after_startup_interval(
            startup_ended,
            was_ended,
            has_reading_startup,
            startup_lost_ppm,
            startup_early_ppm,
        );
        let armed = startup_ended
            && !was_ended
            && !has_reading_startup
            && startup_lost_ppm >= startup_early_ppm;
        assert!(s.probe_due == (initial.probe_due || armed));
        assert!(s.repeat == (initial.repeat || armed));
        assert!(s.confirm == initial.confirm);

        // 4. `count_confirm(true)` is an exact no-op; `count_confirm(false)` decrements `Some(k > 1)`
        // and fires `(confirm = None, probe_due = true)` on `Some(1)`.
        let mut s_probing = initial;
        s_probing.count_confirm(true);
        assert!(
            s_probing.probe_due == initial.probe_due
                && s_probing.repeat == initial.repeat
                && s_probing.confirm == initial.confirm
        );

        let mut s_idle = initial;
        s_idle.count_confirm(false);
        assert!(s_idle.repeat == initial.repeat);
        match initial.confirm {
            None => {
                assert!(s_idle.confirm.is_none());
                assert!(s_idle.probe_due == initial.probe_due);
            }
            Some(left) if left <= 1 => {
                assert!(s_idle.confirm.is_none());
                assert!(s_idle.probe_due);
            }
            Some(left) => {
                assert!(s_idle.confirm == Some(left - 1));
                assert!(s_idle.probe_due == initial.probe_due);
            }
        }
        assert!(
            s_idle
                .confirm
                .is_none_or(|c| c >= 1 && c <= CONFIRM_INTERVALS)
        );

        // 5. `on_reading` across all 6 `Closed` variants with unconstrained `u64` inputs.
        let variant: u8 = kani::any();
        kani::assume(variant < 6);
        let own: u64 = kani::any();
        let lost_ppm: u64 = kani::any();
        let ratio_ppm: u64 = kani::any();
        let share_ppm: u64 = kani::any();
        let sent_ppm: u64 = kani::any();
        let cleared: bool = kani::any();
        let closed = match variant {
            0 => Closed::No,
            1 => Closed::Kept {
                ratio_ppm,
                share_ppm,
            },
            2 => Closed::Short {
                own,
                lost_ppm,
                ratio_ppm,
                cleared,
            },
            3 => Closed::Unverified {
                ratio_ppm: if kani::any() { Some(ratio_ppm) } else { None },
                sent_ppm: if kani::any() { Some(sent_ppm) } else { None },
            },
            4 => Closed::Cleared {
                ratio_ppm,
                sent_ppm,
            },
            _ => Closed::Dropped { cleared },
        };
        let was_zero: bool = kani::any();
        let base_ppm: u64 = kani::any();
        let has_reading: bool = kani::any();
        let least: u64 = kani::any();
        let early_probe_ppm: u64 = kani::any();

        let mut s = initial;
        s.on_reading(
            closed,
            was_zero,
            base_ppm,
            has_reading,
            least,
            early_probe_ppm,
        );

        assert!(s.confirm.is_none_or(|c| c >= 1 && c <= CONFIRM_INTERVALS));
        if has_reading {
            assert!(!s.repeat);
        }

        match closed {
            Closed::Kept { .. } => {
                let expected_confirm = if was_zero && base_ppm >= early_probe_ppm {
                    Some(CONFIRM_INTERVALS)
                } else {
                    initial.confirm
                };
                assert!(s.confirm == expected_confirm);
                assert!(s.probe_due == initial.probe_due);
                assert!(s.repeat == (initial.repeat && !has_reading));
            }
            Closed::Unverified { .. } | Closed::Cleared { .. } => {
                assert!(s.confirm == initial.confirm);
                assert!(s.probe_due == initial.probe_due);
                assert!(!s.repeat);
            }
            Closed::Short { own, lost_ppm, .. } => {
                assert!(s.confirm == initial.confirm);
                if initial.repeat {
                    let qualifies = own.saturating_mul(4) >= least && lost_ppm >= early_probe_ppm;
                    assert!(s.probe_due == (initial.probe_due || qualifies));
                    assert!(s.repeat == (qualifies && !has_reading));
                } else {
                    assert!(s.probe_due == initial.probe_due);
                    assert!(!s.repeat);
                }
            }
            Closed::No | Closed::Dropped { .. } => {
                assert!(s.confirm == initial.confirm);
                assert!(s.probe_due == initial.probe_due);
                assert!(s.repeat == (initial.repeat && !has_reading));
            }
        }
    }
}
