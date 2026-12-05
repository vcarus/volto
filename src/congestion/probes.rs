//! The probes a base-loss reading needs.
//!
//! [`Bbr`] brings probes forward for the readings. The first
//! regular probe would come when the minimum RTT expires, 10 s after it was
//! last taken. So when a startup ends having lost [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) or more
//! of its bytes, and no reading is kept, the minimum RTT's lifetime is treated
//! as over, and the probe starts at the next ACK whose sample is above the
//! minimum RTT, that does not find the sender app-limited and that comes while
//! no reading is open. Nothing else about the probe changes. After a startup
//! that lost that much, the path either drops a share of everything or the
//! startup overshot a limit, and only a reading below the path's rate tells the
//! two apart. Under that share the factor is under 1.07, and waiting costs
//! little.
//!
//! While no reading is kept after such a startup, a probe whose reading closes
//! short makes the next one due at once, provided it counted at least a
//! quarter of [`READING_PACKETS`] and the bytes carried so far, its own
//! included, lost [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) or more. Four such probes complete a
//! reading, so the early probes are at most four. Under a quarter four probes
//! cannot complete a reading, and a short probe that lost less has shown that
//! the startup's loss was its own; either ends the repeat, and the bytes stay
//! carried for the regular probes. An unverified or a cleared reading ends it
//! too, because arrivals that did not fall mean that the startup's loss was a
//! limit's. On a path with a clean limit the rule therefore costs one probe
//! about a second into the connection: half the window for 200 ms or one
//! smoothed RTT.
//!
//! The first reading can be an episode's or an outage's. So a reading that
//! brings the base loss from zero to [`EARLY_PROBE_PPM`](super::base_loss::EARLY_PROBE_PPM) or more acts at once
//! and is confirmed: a further probe is due ten sample intervals later, the
//! estimate's window, and its reading enters the lowest of four like any
//! other, or clears the base loss. This happens each time a reading takes the
//! base loss up from zero, so again after a clearing. A reading taken in an
//! outage or an episode then acts until that probe has closed, about thirteen
//! round trips, not until the next regular probe 10 s or more later. It costs
//! one probe and the lower of two readings.

use std::time::Instant;

use super::base_loss::{Closed, READING_PACKETS};
use super::{Bbr, rate};

/// How many sample intervals after a first reading of 5 percent or more the
/// probe that confirms it is due: the estimate's window, so that the reading
/// acts for about as long as the estimate holds a sample. Our own value (D117).
pub(super) const CONFIRM_INTERVALS: usize = rate::SAMPLES;

impl Bbr {
    /// Makes the first probe due at once when this interval ended the
    /// startup and the rule above applies. `was_ended` is whether the startup
    /// had ended before the interval.
    pub(super) fn after_startup_interval(&mut self, was_ended: bool) {
        if self.startup.ended
            && !was_ended
            && !self.base.has_reading()
            && self.startup.lost_ppm() >= self.base.early_probe_ppm()
        {
            self.probe_due = true;
            self.repeat = true;
        }
    }

    /// Counts down a sample interval outside a probe to the probe that
    /// confirms a first reading.
    pub(super) fn count_confirm(&mut self) {
        if self.probe.is_none()
            && let Some(left) = self.confirm
        {
            if left <= 1 {
                self.confirm = None;
                self.probe_due = true;
            } else {
                self.confirm = Some(left - 1);
            }
        }
    }

    /// Closes the base-loss reading when it is due, and moves the probes it
    /// makes due: the confirming probe and the repeat of the early probe.
    /// Returns whether a reading closed, which can change the window.
    pub(super) fn on_reading(&mut self, now: Instant) -> bool {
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
        match closed {
            Closed::Kept { .. } if was_zero && self.base.ppm() >= self.base.early_probe_ppm() => {
                // A reading that takes the base loss up from zero acts at once
                // and is confirmed by one more probe.
                self.confirm = Some(CONFIRM_INTERVALS);
            }
            Closed::Unverified { .. } | Closed::Cleared { .. } => {
                // What arrived did not fall with what was sent: the startup's
                // loss was a limit's, and probing again soon tells nothing more.
                self.repeat = false;
            }
            Closed::Short { own, lost_ppm, .. } if self.repeat => {
                // At least a quarter of a reading, so that four such probes
                // complete one, and a loss that a reading is needed for. Under
                // either, the regular probes take the carry further.
                if own.saturating_mul(4) >= least && lost_ppm >= self.base.early_probe_ppm() {
                    self.probe_due = true;
                } else {
                    self.repeat = false;
                }
            }
            _ => {}
        }
        if self.base.has_reading() {
            self.repeat = false;
        }
        closed != Closed::No
    }
}
