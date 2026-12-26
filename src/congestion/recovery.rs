//! The recovery window after a loss.
//!
//! A loss holds in-flight data for one round trip, by BBR's packet conservation. The form here is
//! ours, and it has the effect of the recovery window of quinn's BBR. quinn reports a loss after
//! the ACK batch that found it, so the rule acts at the next batch. That batch sets a recovery
//! window of in-flight data plus the bytes it acknowledged, and never less than
//! [`MIN_WINDOW_PACKETS`] packets. Each later batch takes the bytes lost since the previous one off
//! the recovery window. Once a packet sent after the recovery began has been acknowledged, each
//! batch also adds the bytes it acknowledged. In-flight data plus the bytes the batch acknowledged
//! stays the recovery window's lower bound. The recovery ends at the first batch without a loss
//! that acknowledges a packet sent after the last batch with one. The recovery window limits the
//! window only after the startup has ended, as quinn's BBR applies its own only outside its
//! Startup. An ECN mark loses no bytes and starts no recovery.

use std::time::Instant;

use super::{Bbr, MIN_WINDOW_PACKETS};

/// A recovery after a loss; see the [module documentation](super).
#[derive(Debug, Clone, Copy)]
pub(super) struct Recovery {
    /// The most in-flight data the recovery allows.
    pub(super) window: u64,
    /// The end of the ACK batch that began the recovery. Once a packet sent after it has been
    /// acknowledged, the window grows by the bytes acknowledged.
    began: Instant,
    /// The end of the last ACK batch that had a loss.
    last_loss: Instant,
}

/// Pure stack-only recovery window transition used by [`Bbr::update_recovery`]: given the prior
/// recovery window (if any), batch `in_flight`/`acked`/`lost`/`mtu`, and whether any packet sent
/// after `began` or `last_loss` was acknowledged, returns `Some((next_window, refresh_last_loss))`
/// when recovery stays or becomes active, or `None` when outside or exiting recovery.
pub(crate) fn step_recovery_window(
    prev_window: Option<u64>,
    in_flight: u64,
    acked: u64,
    lost: u64,
    mtu: u64,
    acked_after_began: bool,
    acked_after_last_loss: bool,
) -> Option<(u64, bool)> {
    let held = in_flight
        .saturating_add(acked)
        .max(MIN_WINDOW_PACKETS.saturating_mul(mtu));
    match prev_window {
        None if lost == 0 => None,
        None => Some((held, true)),
        Some(_) if lost == 0 && acked_after_last_loss => None,
        Some(window) => {
            let grown = if acked_after_began { acked } else { 0 };
            let next = window.saturating_sub(lost).saturating_add(grown).max(held);
            Some((next, lost > 0))
        }
    }
}

impl Bbr {
    /// Applies the losses and acknowledgements of the ACK batch that has just ended to the recovery
    /// window. Returns whether the recovery changed.
    pub(super) fn update_recovery(&mut self, now: Instant, in_flight: u64) -> bool {
        let lost = std::mem::take(&mut self.lost);
        let acked = std::mem::take(&mut self.acked);
        let (prev_window, acked_after_began, acked_after_last_loss) = match self.recovery {
            None => (None, false, false),
            Some(r) => (
                Some(r.window),
                self.rate.acked_sent_after(r.began),
                self.rate.acked_sent_after(r.last_loss),
            ),
        };
        match step_recovery_window(
            prev_window,
            in_flight,
            acked,
            lost,
            self.mtu,
            acked_after_began,
            acked_after_last_loss,
        ) {
            None if self.recovery.is_none() => false,
            None => {
                self.recovery = None;
                true
            }
            Some((window, refresh_last_loss)) => {
                self.recovery = Some(match self.recovery {
                    None => Recovery {
                        window,
                        began: now,
                        last_loss: now,
                    },
                    Some(r) => Recovery {
                        window,
                        last_loss: if refresh_last_loss { now } else { r.last_loss },
                        ..r
                    },
                });
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::congestion::rate::SAMPLES;
    use crate::congestion::test_support::{BANDWIDTH, MIN_RTT, SRTT, ack, estimated, ms, starting};
    use crate::quicapi::congestion::Controller;

    /// The recovery rule of the module documentation, batch by batch. The recovery begins at t1 + 5
    /// ms, and the last loss is reported to the batch at t1 + 20 ms.
    #[test]
    fn a_loss_holds_in_flight_data_for_a_round_trip_and_then_lets_it_grow() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        let t1 = t0 + ms(1_000);
        // An ACK of `bytes` at t1 + `at` ms, of packets sent at t1 + `sent` ms, then the end of the
        // batch with `in_flight` bytes still in flight.
        let batch = |c: &mut Bbr, at: u64, sent: i64, bytes: u64, in_flight: u64| {
            let now = t1 + ms(at);
            let sent = if sent < 0 {
                t1 - ms(sent.unsigned_abs())
            } else {
                t1 + ms(sent.unsigned_abs())
            };
            c.record_ack(now, sent, bytes, false, SRTT);
            c.on_end_acks(now, in_flight, false, None);
        };

        c.on_congestion_event(t1, t1 - MIN_RTT, false, 100_000);
        assert_eq!(c.window(), 1_125_000, "a loss acts at the next batch");
        batch(&mut c, 5, -55, 50_000, 600_000);
        assert_eq!(c.window(), 650_000, "in-flight data plus the bytes acked");

        batch(&mut c, 10, -50, 50_000, 550_000);
        assert_eq!(
            c.window(),
            650_000,
            "acknowledged packets were sent before the recovery: no growth"
        );

        c.on_congestion_event(t1 + ms(15), t1 - ms(45), false, 30_000);
        batch(&mut c, 20, -40, 20_000, 500_000);
        assert_eq!(c.window(), 620_000, "a later loss takes its bytes off");

        batch(&mut c, 70, 10, 40_000, 500_000);
        assert_eq!(
            c.window(),
            660_000,
            "a packet sent after the recovery began: the bytes acked are added"
        );

        batch(&mut c, 80, 15, 10_000, 700_000);
        assert_eq!(
            c.window(),
            710_000,
            "the window never falls below in-flight data plus the bytes acked"
        );

        batch(&mut c, 85, 25, 10_000, 500_000);
        assert!(c.recovery.is_none(), "a packet sent after the last loss");
        assert_eq!(c.window(), 1_125_000, "back at the cap");
    }

    #[test]
    fn a_recovery_never_holds_the_window_below_four_packets() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        c.on_congestion_event(t0, t0 - MIN_RTT, false, 100_000);
        c.on_end_acks(t0 + ms(5), 0, false, None);
        assert_eq!(c.window(), 4 * 1200);
    }

    #[test]
    fn an_ecn_mark_starts_no_recovery() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        c.on_congestion_event(t0, t0 - MIN_RTT, false, 0);
        c.on_end_acks(t0 + ms(5), 100_000, false, None);
        assert!(c.recovery.is_none());
        assert_eq!(c.window(), 1_125_000);
    }

    /// A recovery that begins during the startup does not lower the window until the startup has
    /// ended, and then it does at once.
    #[test]
    fn a_recovery_limits_the_window_only_after_the_startup() {
        let t0 = Instant::now();
        let mut c = starting();
        c.rate.samples = [BANDWIDTH; SAMPLES];
        ack(&mut c, t0, MIN_RTT, 0, false);
        c.on_congestion_event(t0, t0 - MIN_RTT, false, 1200);
        let mut t = t0 + ms(5);
        ack(&mut c, t, MIN_RTT, 10_000, false);
        c.on_end_acks(t, 100_000, false, None);
        assert_eq!(c.recovery.map(|r| r.window), Some(110_000));
        assert_eq!(
            c.window(),
            250_000,
            "the slow-start limit, 240 kB plus 10 kB acknowledged, not the recovery window"
        );

        // The first interval grows the estimate from nothing; the second has a congestion event and
        // no growth, and with it the startup has counted 133.6 kB, over 100 packets, so it ends the
        // startup.
        for _ in 0..2 {
            c.on_congestion_event(t, t - MIN_RTT, false, 1200);
            t += SRTT;
            ack(&mut c, t, MIN_RTT, 60_000, false);
            c.on_end_acks(t, 100_000, false, None);
        }
        assert!(c.startup.ended);
        assert_eq!(
            c.window(),
            227_600,
            "110 kB, then twice 1200 bytes lost and 60 kB acked"
        );
    }
}
