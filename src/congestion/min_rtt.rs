//! The confirmation of a lower minimum RTT, and the probe that measures it again. [`Bbr`] applies
//! the rules below.
//!
//! The minimum RTT expires. quinn's `RttEstimator::min` never does within a path, so with it a
//! lasting RTT rise would leave the window below the new bandwidth-delay product, each
//! delivery-rate sample would come out lower than the last, and the window would fall to its floor.
//! Expiry alone would not fix that. A minimum measured again with the standing queue in it would
//! raise the window, and with it the queue, each time. So the controller empties the queue before
//! it measures, the way BBR's ProbeRTT does.
//!
//! # A lower minimum
//!
//! A sample is the `now - sent` of an acknowledged packet. The peer's ACK delay is part of it,
//! which can only make it larger. The `now` can make it smaller: quinn reads the clock once per
//! endpoint poll and hands every ACK of that poll the same value (quinn `EndpointDriver::poll`), so
//! a poll that is held up between the clock read and the socket read, by the scheduler or by the
//! host of a virtual machine, gives samples that are too short by the delay. One such sample taken
//! as the minimum holds the window under the bandwidth-delay product for the 10 s it lasts, each
//! delivery-rate sample then comes out lower than the last, and nothing raises the estimate again
//! (D108). So the samples of one `now` count once. A sample under the minimum lowers it when
//! [`MIN_RTT_CONFIRMATIONS`] values of `now` within a second have given one, and the new minimum is
//! the highest of their lowest samples. A fall in the path's RTT meets this with the third socket
//! poll that reads an ACK. A connection whose ACKs arrive less often than three polls in a second
//! keeps its minimum through such a fall; it sends too little for the window to limit it, and the
//! first bulk transfer confirms the lower minimum at once. The rule is ours; BBR takes the plain
//! minimum, under a window gain of two that a short sample does not bring under the bandwidth-delay
//! product.
//!
//! # The probe
//!
//! A sample equal to the minimum restarts its 10 s lifetime, BBR's MinRTTFilterLen. Two samples on
//! a real clock are almost never equal to the nanosecond, so on a real path the lifetime is renewed
//! by a confirmed lower minimum, and otherwise a probe comes every lifetime. The first ACK after
//! the lifetime ends whose sample is above the minimum and that does not find the sender
//! app-limited starts a probe (a sample under the minimum goes to the rule above instead): the
//! window is held at half the estimated bandwidth-delay product, the target of BBRv2's ProbeRTT,
//! and at least four packets. Once in-flight data has fallen to that window, the probe lasts 200 ms
//! or one smoothed RTT, whichever is longer. The new minimum is then taken from the samples since
//! the probe started: the highest of the lowest samples of the three values of `now` that gave the
//! lowest ones, without the limit of a second, or the lowest sample when the probe saw fewer than
//! three values of `now`. While the sender is app-limited the probe does not start, because the
//! window does not limit an app-limited sender. Nor does it start while the base-loss reading of
//! the previous probe is still open. ACKs that arrive during a probe count as app-limited for the
//! delivery rate, so the probe's own low samples do not lower the estimate. Linux BBR does the same
//! during ProbeRTT (`bbr_update_min_rtt` in `net/ipv4/tcp_bbr.c`).
//!
//! A lasting RTT rise therefore lowers throughput until the next probe, which starts 10 s after the
//! minimum was last taken, or later while the sender is app-limited. By then the estimate has
//! fallen to what the floor carries, so once the probe has taken the new minimum, the climb back to
//! the new bandwidth-delay product brings the startup gain back. A fall in RTT takes effect with
//! the third arrival that shows it. Each probe holds the window low for about a quarter of a
//! second.

use std::time::{Duration, Instant};

use super::Bbr;

/// How long a sample under the minimum waits for the others that confirm it.
const LOW_SAMPLE_LIFETIME: Duration = Duration::from_secs(1);

/// How long a minimum RTT holds without a sample equal to it or a confirmed lower one before a
/// probe measures it again: BBR's MinRTTFilterLen.
pub(super) const MIN_RTT_LIFETIME: Duration = Duration::from_secs(10);

/// The shortest time a probe holds its window once in-flight data has fallen to it: BBR's
/// ProbeRTTDuration.
const PROBE_TIME: Duration = Duration::from_millis(200);

/// How many ACK batches with different arrival times have to give an RTT sample under the minimum
/// before the minimum comes down, to the highest of their lowest samples.
const MIN_RTT_CONFIRMATIONS: usize = 3;

/// The lowest RTT samples of up to [`MIN_RTT_CONFIRMATIONS`] arrival times. One `now` counts once;
/// the module documentation says why.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct LowSamples([Option<(Instant, Duration)>; MIN_RTT_CONFIRMATIONS]);

impl LowSamples {
    /// Takes a sample that arrived at `now`. Entries older than `lifetime` are dropped first. The
    /// lowest sample per `now` is kept, for the [`MIN_RTT_CONFIRMATIONS`] values of `now` whose
    /// lowest sample is lowest.
    pub(super) fn add(&mut self, now: Instant, rtt: Duration, lifetime: Option<Duration>) {
        if let Some(lifetime) = lifetime {
            for entry in &mut self.0 {
                if entry.is_some_and(|(at, _)| now.saturating_duration_since(at) > lifetime) {
                    *entry = None;
                }
            }
        }
        if let Some((_, lowest)) = self.0.iter_mut().flatten().find(|(at, _)| *at == now) {
            *lowest = (*lowest).min(rtt);
        } else if let Some(free) = self.0.iter_mut().find(|entry| entry.is_none()) {
            *free = Some((now, rtt));
        } else if let Some(highest) = self.0.iter_mut().flatten().max_by_key(|(_, rtt)| *rtt)
            && rtt < highest.1
        {
            *highest = (now, rtt);
        }
    }

    /// The highest of the kept samples once every slot is filled: the [`MIN_RTT_CONFIRMATIONS`]-th
    /// lowest of the arrival times seen.
    pub(super) fn confirmed(&self) -> Option<Duration> {
        let mut highest = Duration::ZERO;
        for entry in &self.0 {
            highest = highest.max(entry.as_ref()?.1);
        }
        Some(highest)
    }
}

/// A probe that holds the window low to measure the minimum RTT again.
#[derive(Debug, Clone)]
pub(super) struct Probe {
    /// The lowest RTT sample since the probe started.
    pub(super) min: Duration,
    /// When the probe is due to end; `None` until in-flight data has fallen to the probe window.
    pub(super) ends: Option<Instant>,
}

impl Bbr {
    /// The rules above for the RTT sample `rtt` of a packet acknowledged at `now`, once
    /// [`Bbr::record_ack`] has counted it.
    pub(super) fn on_rtt_sample(&mut self, now: Instant, rtt: Duration, app_limited: bool) {
        if let Some(probe) = &mut self.probe {
            probe.min = probe.min.min(rtt);
            self.low.add(now, rtt, None);
            return;
        }
        match self.min_rtt {
            Some((min, at)) if rtt > min => {
                let expired =
                    self.probe_due || now.saturating_duration_since(at) > MIN_RTT_LIFETIME;
                if !app_limited && expired && !self.base.open() {
                    self.probe_due = false;
                    // The round trip before the probe, by send time.
                    self.base.enter(now, min);
                    // This ACK is already in the open sample interval, and it did not count as a
                    // probe's. The record counts that interval with the cap and the window that
                    // held the sender through it, not the probe's.
                    self.before_probe = Some((self.cap, self.window));
                    self.probe = Some(Probe {
                        min: rtt,
                        ends: None,
                    });
                    self.low = LowSamples::default();
                    self.low.add(now, rtt, None);
                    self.refresh();
                }
            }
            // An equal sample only restarts the lifetime.
            Some((min, _)) if rtt == min => self.min_rtt = Some((rtt, now)),
            // A lower sample waits for two more arrival times that confirm it.
            Some(_) => {
                self.low.add(now, rtt, Some(LOW_SAMPLE_LIFETIME));
                if let Some(confirmed) = self.low.confirmed() {
                    self.min_rtt = Some((confirmed, now));
                    self.low = LowSamples::default();
                    self.refresh();
                }
            }
            None => {
                self.min_rtt = Some((rtt, now));
                self.refresh();
            }
        }
    }

    /// Starts the probe's clock once in-flight data has fallen to the probe window, and ends the
    /// probe when that time is up. Returns whether the probe ended.
    pub(super) fn update_probe(&mut self, now: Instant, in_flight: u64) -> bool {
        let cap = self.cap;
        let Some(probe) = &mut self.probe else {
            return false;
        };
        match probe.ends {
            None if cap.is_none_or(|cap| in_flight <= cap) => {
                let ends = now + PROBE_TIME.max(self.srtt);
                probe.ends = Some(ends);
                self.base.begin(now, ends);
            }
            Some(ends) if now >= ends => {
                // A probe too short for the confirmations takes its lowest sample.
                let min = self.low.confirmed().unwrap_or(probe.min);
                self.min_rtt = Some((min, now));
                self.low = LowSamples::default();
                self.probe = None;
                self.base.probe_ended(now);
                return true;
            }
            _ => {}
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::congestion::rate::SAMPLES;

    use crate::congestion::test_support::{
        BANDWIDTH, MIN_RTT, SRTT, ack, end_acks, estimated, interval, ms,
    };
    use crate::quicapi::congestion::Controller;

    /// The equal sample here is exact. On a real clock one almost never is, and the lifetime is
    /// renewed by a confirmed lower minimum, or else a probe comes every 10 s.
    #[test]
    fn the_minimum_rtt_is_renewed_by_a_sample_at_or_below_it_and_expires_after_10_s() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        ack(&mut c, t0 + ms(1_000), ms(70), 0, false);
        assert_eq!(c.cap, Some(1_125_000), "a higher sample leaves it");
        ack(&mut c, t0 + ms(4_998), ms(55), 0, false);
        ack(&mut c, t0 + ms(4_999), ms(55), 0, false);
        assert_eq!(c.cap, Some(1_125_000), "two lower arrivals leave it");
        ack(&mut c, t0 + ms(5_000), ms(55), 0, false);
        assert_eq!(c.cap, Some(1_031_250), "the third replaces it");
        ack(&mut c, t0 + ms(9_000), ms(55), 0, false);

        // The equal sample at 9 s renewed it, so 10 s after that it still holds.
        ack(&mut c, t0 + ms(19_000), ms(70), 0, false);
        assert!(c.probe.is_none());
        assert_eq!(c.cap, Some(1_031_250));

        ack(&mut c, t0 + ms(19_001), ms(70), 0, false);
        assert!(
            c.probe.is_some(),
            "expired, so a higher sample starts a probe"
        );
        assert_eq!(
            c.min_rtt.map(|(min, _)| min),
            Some(ms(55)),
            "and is not taken"
        );
    }

    /// A probe that is due while the previous probe's reading is still open waits for it to close,
    /// so that the open reading is compared with its own round trip before the probe and is not
    /// dropped.
    #[test]
    fn a_probe_waits_for_the_previous_reading_to_close() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        let t1 = t0 + ms(10_001);
        ack(&mut c, t1, ms(120), 0, false);
        c.on_end_acks(t1, 0, false, None);
        let ended = t1 + ms(200);
        c.on_end_acks(ended, 0, false, None);
        assert!(c.probe.is_none(), "the probe ended");

        c.probe_due = true;
        ack(&mut c, ended + ms(10), ms(130), 0, false);
        assert!(
            c.probe.is_none(),
            "the reading closes two smoothed RTTs after the probe"
        );
        let closes = ended + 2 * SRTT;
        c.on_end_acks(closes, 0, false, None);
        assert_eq!(c.last_closed.map(|(at, _)| at), Some(closes));
        ack(&mut c, closes + ms(1), ms(130), 0, false);
        assert!(c.probe.is_some(), "the probe starts once it has closed");
    }

    #[test]
    fn an_app_limited_ack_does_not_start_a_probe() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        ack(&mut c, t0 + ms(11_000), ms(90), 0, true);
        assert!(c.probe.is_none());
        assert_eq!(c.cap, Some(1_125_000));

        ack(&mut c, t0 + ms(12_000), ms(90), 0, false);
        assert!(c.probe.is_some());
    }

    #[test]
    fn a_probe_holds_the_window_at_half_the_bdp_and_at_least_four_packets() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        ack(&mut c, t0 + ms(10_001), ms(120), 0, false);

        assert_eq!(c.cap, Some(450_000), "15 MB/s x 60 ms / 2");

        c.rate.samples = [10_000; SAMPLES];
        c.refresh();
        assert_eq!(c.window(), 4 * 1200, "half of 600 bytes is less");
        c.on_mtu_update(1452);
        assert_eq!(c.window(), 4 * 1452);
    }

    #[test]
    fn a_probe_ends_200_ms_or_one_srtt_after_in_flight_falls_to_its_window() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        let t1 = t0 + ms(10_001);
        ack(&mut c, t1, ms(120), 0, false);

        c.on_end_acks(t1 + ms(5_000), 450_001, false, None);
        assert!(
            c.probe.as_ref().is_some_and(|p| p.ends.is_none()),
            "not drained yet"
        );
        let drained = t1 + ms(5_001);
        c.on_end_acks(drained, 450_000, false, None);
        c.on_end_acks(drained + ms(199), 0, false, None);
        assert_eq!(c.cap, Some(450_000), "200 ms, since SRTT is 100 ms");
        c.on_end_acks(drained + ms(200), 0, false, None);
        assert!(c.probe.is_none());
        assert_eq!(c.cap, Some(2_250_000), "1.25 x 15 MB/s x 120 ms");

        // With a smoothed RTT of 300 ms the probe lasts 300 ms.
        let mut c = estimated(t0);
        c.record_ack(t1, t1 - ms(120), 0, false, ms(300));
        c.on_end_acks(drained, 0, false, None);
        c.on_end_acks(drained + ms(299), 0, false, None);
        assert!(c.probe.is_some());
        c.on_end_acks(drained + ms(300), 0, false, None);
        assert!(c.probe.is_none());
    }

    #[test]
    fn the_new_minimum_is_the_third_lowest_arrival_of_the_probe_even_above_the_old_one() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        // The path RTT has risen from 60 to 150 ms.
        let t1 = t0 + ms(10_001);
        ack(&mut c, t1, ms(160), 0, false);
        ack(&mut c, t1 + ms(10), ms(150), 0, false);
        ack(&mut c, t1 + ms(20), ms(155), 0, false);
        end_acks(&mut c, t1 + ms(20), false);
        ack(&mut c, t1 + ms(100), ms(152), 0, false);
        assert_eq!(
            c.cap,
            Some(450_000),
            "the probe window uses the old minimum"
        );
        end_acks(&mut c, t1 + ms(220), false);

        assert!(c.probe.is_none());
        assert_eq!(
            c.min_rtt,
            Some((ms(155), t1 + ms(220))),
            "of 160, 150, 155 and 152"
        );
        assert_eq!(c.cap, Some(2_906_250), "1.25 x 15 MB/s x 155 ms");
    }

    #[test]
    fn a_probe_with_under_three_arrivals_takes_its_lowest_sample() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        let t1 = t0 + ms(10_001);
        ack(&mut c, t1, ms(160), 0, false);
        ack(&mut c, t1 + ms(10), ms(150), 0, false);
        end_acks(&mut c, t1 + ms(10), false);
        end_acks(&mut c, t1 + ms(210), false);
        assert!(c.probe.is_none());
        assert_eq!(c.min_rtt, Some((ms(150), t1 + ms(210))));
    }

    /// quinn hands every ACK of one endpoint poll the same `now`. A poll that was held up gives
    /// samples that are too short, all under that `now`.
    #[test]
    fn the_samples_of_one_arrival_time_do_not_lower_the_minimum() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        let held = t0 + ms(1_000);
        for rtt in [37, 38, 37, 39] {
            ack(&mut c, held, ms(rtt), 0, false);
        }
        assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));
        assert_eq!(c.cap, Some(1_125_000));
        // A second held-up poll within the second does not confirm it either.
        ack(&mut c, held + ms(500), ms(37), 0, false);
        assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));
        // A sample at the minimum renews it and leaves the two waiting.
        ack(&mut c, held + ms(600), MIN_RTT, 0, false);
        assert_eq!(c.min_rtt, Some((MIN_RTT, held + ms(600))));
        assert_eq!(c.low.0.iter().flatten().count(), 2);
        // A third arrival exactly a second after the first confirms them.
        ack(&mut c, held + ms(1_000), ms(39), 0, false);
        assert_eq!(c.min_rtt, Some((ms(39), held + ms(1_000))));
    }

    #[test]
    fn a_lower_minimum_is_the_highest_of_three_arrivals_within_a_second() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        let t1 = t0 + ms(1_000);
        ack(&mut c, t1, ms(40), 0, false);
        ack(&mut c, t1, ms(38), 0, false);
        ack(&mut c, t1 + ms(5), ms(50), 0, false);
        assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));
        ack(&mut c, t1 + ms(9), ms(45), 0, false);
        assert_eq!(
            c.min_rtt,
            Some((ms(50), t1 + ms(9))),
            "of 38, 50 and 45, each the lowest of its arrival"
        );
        assert_eq!(c.cap, Some(937_500), "1.25 x 15 MB/s x 50 ms");
        assert_eq!(c.low, LowSamples::default(), "the next one starts again");

        // An arrival more than a second old no longer counts.
        let mut c = estimated(t0);
        ack(&mut c, t1, ms(40), 0, false);
        ack(&mut c, t1 + ms(500), ms(40), 0, false);
        ack(&mut c, t1 + ms(1_001), ms(40), 0, false);
        assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));
        ack(&mut c, t1 + ms(1_400), ms(40), 0, false);
        assert_eq!(c.min_rtt, Some((ms(40), t1 + ms(1_400))));
    }

    #[test]
    fn samples_taken_during_a_probe_do_not_lower_the_estimate() {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        let mut t = t0 + ms(10_001);
        ack(&mut c, t, ms(120), 0, false);
        assert!(c.probe.is_some());

        // In-flight data stays above the probe window, so the probe goes on, and every interval
        // delivers a tenth of the estimated rate without finding the sender app-limited.
        for _ in 0..2 * SAMPLES {
            t += SRTT;
            ack(&mut c, t, MIN_RTT, 150_000, false);
            c.on_end_acks(t, 10_000_000, false, None);
        }
        assert!(
            c.probe.as_ref().is_some_and(|p| p.ends.is_none()),
            "still probing"
        );
        assert_eq!(c.rate.max(), Some(BANDWIDTH));

        // After the probe the same samples count.
        c.on_end_acks(t, 0, false, None);
        t += ms(200);
        c.on_end_acks(t, 0, false, None);
        assert!(c.probe.is_none());
        for _ in 0..SAMPLES {
            t = interval(&mut c, t, 1_500_000, false);
        }
        assert_eq!(c.rate.max(), Some(1_500_000));
    }
}
