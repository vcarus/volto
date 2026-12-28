//! The probes a base-loss reading needs, and the guarded early probe on sustained steady-state
//! RTT inflation.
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
//!
//! [`InflationProbe`] also arms a single early `ProbeRTT` when steady-state intervals stay above
//! the controller's own self-queue ceiling ([`rtt_inflated`]) for [`INFLATION_INTERVALS`]
//! consecutive non-app-limited rounds (D108). Waiting strictly longer than [`rate::SAMPLES`] lets
//! stale pre-drop bandwidth slots expire before probing after a forward rate fall, and the single
//! shot latch resets only when `min_rtt` is initialized or lowered so a standing competing-flow
//! queue never triggers repeated probes.

use std::time::{Duration, Instant};

use super::base_loss::{Closed, READING_PACKETS};
use super::{Bbr, LOSS_DELAY_EXTRA_PERMILLE, rate};

/// How many sample intervals after a first reading of 5 percent or more the probe that confirms it
/// is due: the estimate's window, so that the reading acts for about as long as the estimate holds
/// a sample. Our own value (D117).
pub(crate) const CONFIRM_INTERVALS: usize = rate::SAMPLES;

/// Headroom above the controller's own steady-state surviving in-flight ceiling, in per mille of
/// `min_rtt`, required before an interval's lowest non-silent RTT counts as externally inflated:
/// half of the 250 per mille steady queue allowance (D108).
pub(crate) const INFLATION_MARGIN_PERMILLE: u128 = 125;

/// Consecutive non-app-limited steady-state intervals with inflated minimum RTT required to arm an
/// early `ProbeRTT`: strictly greater than [`rate::SAMPLES`] so all pre-drop bandwidth slots expire
/// before probing after a forward rate drop (D108).
pub(crate) const INFLATION_INTERVALS: u8 = 11;

#[allow(clippy::as_conversions)]
const _: () = assert!(
    (INFLATION_INTERVALS as usize) > rate::SAMPLES,
    "inflation probe must wait for all DeliveryRate max-filter slots to expire"
);

/// Returns whether `interval_min_rtt` exceeds the controller's steady-state self-queue ceiling
/// for `min_rtt`, `gain_permille`, and `base_ppm` plus [`INFLATION_MARGIN_PERMILLE`] and is at
/// least the Little's-Law drain time of `window`'s surviving bytes at `estimate` (D108, D117,
/// D121).
///
/// Under steady gain `g` and base loss `p`, the wire window holds `g * (1 + t * p) / (1 - p)` BDP
/// (`t = LOSS_DELAY_EXTRA_PERMILLE`), of which `(1 - p)` survives into the bottleneck queue, so
/// surviving in-flight data is at most `g * (1 + t * p)` BDP. Checking `window`'s surviving drain
/// time `window * (1 - p) / estimate` in addition prevents false positives on low-BDP paths where
/// `INITIAL_WINDOW` (240 kB) itself exceeds `1.25 * BDP`, while still catching mid-rate paths that
/// touch the floor as their estimate decays. All comparisons use `u128` saturating arithmetic.
pub(crate) fn rtt_inflated(
    interval_min_rtt: Duration,
    min_rtt: Duration,
    gain_permille: u64,
    base_ppm: u64,
    window: u64,
    estimate: u64,
) -> bool {
    if min_rtt.is_zero() || estimate == 0 || interval_min_rtt <= min_rtt {
        return false;
    }
    let base = u128::from(base_ppm.min(1_000_000));
    let surviving_gain_permille = u128::from(gain_permille)
        .saturating_mul(1_000_000_000u128 + LOSS_DELAY_EXTRA_PERMILLE * base)
        / 1_000_000_000;
    let threshold_permille = surviving_gain_permille.saturating_add(INFLATION_MARGIN_PERMILLE);
    let above_gain = interval_min_rtt.as_nanos().saturating_mul(1_000)
        > min_rtt.as_nanos().saturating_mul(threshold_permille);
    if !above_gain {
        return false;
    }
    let window_surviving = u128::from(window).saturating_mul(1_000_000u128 - base) / 1_000_000;
    let lhs = interval_min_rtt
        .as_micros()
        .saturating_mul(u128::from(estimate));
    let rhs = window_surviving.saturating_mul(1_000_000);
    lhs >= rhs
}

/// Guarded early `ProbeRTT` detector for sustained steady-state RTT inflation (D108, D169).
///
/// Counts consecutive non-app-limited steady-state intervals whose lowest non-silent RTT exceeds
/// the self-queue ceiling ([`rtt_inflated`]). After [`INFLATION_INTERVALS`] such intervals it
/// returns `true` once and latches `probed = true` until `min_rtt` is initialized or lowered.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InflationProbe {
    /// Consecutive non-app-limited steady-state inflated intervals observed since the last reset.
    streaks: u8,
    /// Single-shot latch set when an inflation probe is armed and cleared only when `min_rtt` is
    /// initialized or lowered.
    probed: bool,
}

impl InflationProbe {
    /// Resets the streak and single-shot latch when `min_rtt` is initialized or lowered.
    pub(crate) fn on_min_rtt_lowered(&mut self) {
        self.streaks = 0;
        self.probed = false;
    }

    /// Advances the detector on a closed `DeliveryRate` interval and returns whether an early
    /// `ProbeRTT` should be armed.
    ///
    /// `steady` is `true` only when the interval ran in steady state outside Startup, any active
    /// `Probe`, and any open base-loss reading. Seeing an un-inflated RTT (`Some(false)`) resets
    /// `streaks` even on an app-limited interval because it proves the path is not persistently
    /// inflated.
    pub(crate) fn on_interval(
        &mut self,
        steady: bool,
        app_limited: bool,
        inflated: Option<bool>,
    ) -> bool {
        if !steady || inflated == Some(false) {
            self.streaks = 0;
            return false;
        }
        if self.probed || app_limited || inflated != Some(true) {
            return false;
        }
        self.streaks = self.streaks.saturating_add(1);
        if self.streaks >= INFLATION_INTERVALS {
            self.streaks = 0;
            self.probed = true;
            return true;
        }
        false
    }

    /// Current consecutive inflated interval count, for unit and formal tests (D169).
    #[cfg(any(test, kani))]
    pub(crate) fn streaks(&self) -> u8 {
        self.streaks
    }

    /// Whether the single-shot latch is currently armed, for unit and formal tests (D169).
    #[cfg(any(test, kani))]
    pub(crate) fn probed(&self) -> bool {
        self.probed
    }
}

/// Early, repeat, and confirming probe schedule for base-loss readings (D117, D150, D169).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ProbeSchedule {
    /// Whether the minimum RTT's lifetime is treated as over, so that a probe starts at the next
    /// ACK whose sample is above the minimum RTT, that does not find the sender app-limited and
    /// that comes while no reading is open: set when a startup that lost
    /// [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) of its bytes or more ends with no
    /// reading kept, again for `repeat`, when `confirm` runs out, and when [`InflationProbe`]
    /// detects sustained steady-state RTT inflation.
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

    /// Arms a single early `ProbeRTT` after sustained steady-state RTT inflation (D108).
    pub(crate) fn arm_inflation_probe(&mut self) {
        self.probe_due = true;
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
mod tests;

#[cfg(kani)]
mod kani_proofs {
    use std::time::Duration;

    use super::super::base_loss::Closed;
    use super::{
        CONFIRM_INTERVALS, INFLATION_INTERVALS, InflationProbe, ProbeSchedule, rtt_inflated,
    };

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

        // 2. `on_unprotected_handoff` sets `(probe_due = true, repeat = true, confirm = None)`.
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

        // 4. `count_confirm(true)` is a no-op; `count_confirm(false)` decrements `Some(k > 1)`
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

    /// Proves over all valid symbolic [`InflationProbe`] states (`streaks < INFLATION_INTERVALS`,
    /// `probed ==> streaks == 0`), an extreme 64-bit corner matrix for [`rtt_inflated`], and a
    /// compact symbolic grid that no arithmetic panics or overflows, every state invariant holds
    /// across `on_interval` and `on_min_rtt_lowered`, and `rtt_inflated` never reports inflation
    /// when `min_rtt` is zero, `estimate` is zero, or `interval_min_rtt <= min_rtt` (D108, D169).
    #[kani::proof]
    fn proof_inflation_probe_transitions_and_rtt_inflated() {
        // 1. Extreme 64-bit corner matrix: proves panic- and overflow-freedom across
        // `Duration::MAX` and `u64::MAX` without bit-blasting full-width 128-bit multipliers.
        const DURS: [Duration; 5] = [
            Duration::ZERO,
            Duration::from_micros(1),
            Duration::from_millis(60),
            Duration::from_secs(600),
            Duration::MAX,
        ];
        const VALS: [u64; 4] = [0, 1, 1_250, u64::MAX];
        let i_rtt: usize = kani::any();
        let i_min: usize = kani::any();
        let i_gain: usize = kani::any();
        let i_base: usize = kani::any();
        let i_win: usize = kani::any();
        let i_est: usize = kani::any();
        kani::assume(i_rtt < DURS.len());
        kani::assume(i_min < DURS.len());
        kani::assume(i_gain < VALS.len());
        kani::assume(i_base < VALS.len());
        kani::assume(i_win < VALS.len());
        kani::assume(i_est < VALS.len());
        let corner_rtt = DURS[i_rtt];
        let corner_min = DURS[i_min];
        let corner_est = VALS[i_est];
        let corner_res = rtt_inflated(
            corner_rtt,
            corner_min,
            VALS[i_gain],
            VALS[i_base],
            VALS[i_win],
            corner_est,
        );
        if corner_min.is_zero() || corner_est == 0 || corner_rtt <= corner_min {
            assert!(!corner_res);
        }

        // 2. Compact symbolic grid over realistic RTT, gain, base-loss, window, and estimate ranges.
        let rtt_ms: u16 = kani::any();
        let min_ms: u16 = kani::any();
        let gain_step: u8 = kani::any();
        let base_step: u8 = kani::any();
        let win_kb: u16 = kani::any();
        let est_kbs: u16 = kani::any();
        kani::assume(rtt_ms <= 2_000);
        kani::assume(min_ms <= 2_000);
        kani::assume(gain_step <= 4);
        kani::assume(base_step <= 10);
        let interval_min_rtt = Duration::from_millis(u64::from(rtt_ms));
        let min_rtt = Duration::from_millis(u64::from(min_ms));
        let gain_permille = 1_050 + u64::from(gain_step) * 50;
        let base_ppm = u64::from(base_step) * 50_000;
        let window = u64::from(win_kb) * 1_000;
        let estimate = u64::from(est_kbs) * 1_000;

        let inflated_res = rtt_inflated(
            interval_min_rtt,
            min_rtt,
            gain_permille,
            base_ppm,
            window,
            estimate,
        );
        if min_rtt.is_zero() || estimate == 0 || interval_min_rtt <= min_rtt {
            assert!(!inflated_res);
        }

        // 3. Exhaustive symbolic state transitions for `InflationProbe`.
        let streaks: u8 = kani::any();
        let probed: bool = kani::any();
        kani::assume(streaks < INFLATION_INTERVALS);
        kani::assume(!probed || streaks == 0);
        let initial = InflationProbe { streaks, probed };

        let mut reset = initial;
        reset.on_min_rtt_lowered();
        assert!(reset.streaks() == 0 && !reset.probed());

        let steady: bool = kani::any();
        let app_limited: bool = kani::any();
        let has_sample: bool = kani::any();
        let inflated = if has_sample { Some(inflated_res) } else { None };
        let mut next = initial;
        let fired = next.on_interval(steady, app_limited, inflated);

        assert!(next.streaks() < INFLATION_INTERVALS);
        assert!(!next.probed() || next.streaks() == 0);
        if initial.probed() {
            assert!(!fired);
            assert!(next.probed());
        }
        let expected_fire = steady
            && !app_limited
            && inflated == Some(true)
            && !initial.probed()
            && streaks + 1 == INFLATION_INTERVALS;
        assert!(fired == expected_fire);
        if fired {
            assert!(next.probed() && next.streaks() == 0);
        }
    }
}
