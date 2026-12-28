//! The delivery rate, measured once per round trip, and its max filter.
//!
//! A sample is bounded by the send interval of its packets as well as by its ACK interval, because
//! ACKs that arrive together, as they do after a fall in RTT, would otherwise give a sample far
//! above what the path carries, and quinn's app-limited report for a flow-control-blocked sender
//! would keep the lower samples that follow out of the estimate. Because quinn reports
//! `app_limited` at ACK arrival time rather than packet send time, [`DeliveryRate`] remembers the
//! latest instant when the sender was known to be app-limited or probing and also marks any
//! interval that acknowledges packets sent at or before that instant as app-limited. That keeps
//! pre-burst trickle or probe-window ACKs from expiring all [`SAMPLES`] slots on burst resume,
//! while full-window packets sent after that instant still store and expire stale samples within
//! one to two round trips.

use std::time::{Duration, Instant};

use super::min_rtt::Stamp;

/// After how many sample intervals a stored delivery-rate sample can leave the bandwidth estimate:
/// the length of BBR's own bandwidth filter in round trips. A sample interval lasts about one round
/// trip. Every closed interval counts, including one whose sample is not stored, and a sample
/// leaves at the first stored sample above zero that comes this many intervals or more after it.
/// While nothing is stored, the estimate does not change.
pub(crate) const SAMPLES: usize = 10;

/// The delivery rate, measured once per round trip, and the largest of the stored samples, each
/// kept until a newer one is stored [`SAMPLES`] intervals or more after it.
///
/// An interval starts at the end of one ACK batch and ends at the end of the first batch at least
/// one smoothed RTT later. One smoothed RTT rather than the minimum, so that with a queue standing
/// the interval still covers a whole window of acknowledgements and averages out how the peer
/// bunches them. A time in which nothing was in flight is neither part of a stored sample nor time
/// the window held the sender; see [`Self::resume`].
///
/// The sample is the bytes acknowledged in between, over the longer of two times: the interval
/// itself, and the send interval of the packets those bytes belong to. The send interval runs from
/// the earliest send time among the packets acknowledged in the interval and the latest send time
/// acknowledged before it, to the latest send time acknowledged when it ends. The latest send time
/// only moves forward, so a packet acknowledged out of order does not shorten the send interval.
/// The earliest one moves back when a packet was sent before the interval started, as it is when a
/// peer acknowledges the newest packet first and older ones later, so the send interval always
/// covers the bytes measured. ACKs that arrive bunched shorten the ACK interval but not the send
/// interval, so a sample is not higher than the rate at which its packets were sent. The rule is
/// ours, a simplified form of the one in the delivery-rate estimation draft
/// (draft-cheng-iccrg-delivery-rate-estimation), which keeps these times per packet. If nothing had
/// been acknowledged before the interval started, the send interval starts at the earliest packet
/// acknowledged in it.
#[derive(Debug, Clone)]
pub(crate) struct DeliveryRate<T = Instant> {
    /// When the current interval started; `None` until the first ACK batch.
    started: Option<T>,
    /// Bytes acknowledged since `started`.
    bytes: u64,
    /// Whether any ACK in the current interval found the sender app-limited.
    app_limited: bool,
    /// The latest ACK-arrival instant at which the sender was known to be app-limited or probing.
    /// Any packet sent at or before this instant is treated as app-limited when acknowledged so
    /// pre-burst trickle ACKs do not expire all [`SAMPLES`] slots on burst resume.
    last_app_limited: Option<T>,
    /// The latest send time of any packet acknowledged so far.
    sent: Option<T>,
    /// The earliest send time among the packets acknowledged since the current interval started, or
    /// the latest send time acknowledged before it, whichever is earlier.
    earliest: Option<T>,
    /// Whether in-flight data fell to zero while the current interval had acknowledged nothing; see
    /// [`Self::resume`].
    idle: bool,
    /// Stored samples in bytes per second, oldest overwritten first; a slot holds zero where expiry
    /// cleared it.
    pub(crate) samples: [u64; SAMPLES],
    /// The interval count when each sample was stored.
    stored_at: [usize; SAMPLES],
    next: usize,
    /// How many intervals have closed.
    intervals: usize,
}

impl<T> Default for DeliveryRate<T> {
    fn default() -> Self {
        Self {
            started: None,
            bytes: 0,
            app_limited: false,
            last_app_limited: None,
            sent: None,
            earliest: None,
            idle: false,
            samples: [0; SAMPLES],
            stored_at: [0; SAMPLES],
            next: 0,
            intervals: 0,
        }
    }
}

impl<T: Stamp + Ord> DeliveryRate<T> {
    pub(crate) fn on_ack(&mut self, now: T, sent: T, bytes: u64, app_limited: bool) {
        if std::mem::take(&mut self.idle) {
            self.started = Some(sent);
            self.earliest = None;
            self.app_limited = false;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        if app_limited {
            self.last_app_limited = Some(self.last_app_limited.map_or(now, |prev| prev.max(now)));
            self.app_limited = true;
        } else if self.last_app_limited.is_some_and(|at| sent <= at) {
            self.app_limited = true;
        }
        self.sent = self.sent.max(Some(sent));
        self.earliest = Some(self.earliest.map_or(sent, |earliest| earliest.min(sent)));
    }

    /// Ends the current interval if it has lasted `round`, and then returns its sample.
    pub(crate) fn on_end_acks(
        &mut self,
        now: T,
        app_limited: bool,
        round: Duration,
    ) -> Option<Sample> {
        if app_limited {
            self.last_app_limited = Some(self.last_app_limited.map_or(now, |prev| prev.max(now)));
        }
        // A batch that acknowledged only ACK-only packets, which are not in flight, while the
        // interval waits for its first acknowledged one.
        if self.idle {
            return None;
        }
        self.app_limited |= app_limited;
        let Some(started) = self.started else {
            self.restart(now);
            return None;
        };
        let elapsed = now.elapsed_since(started);
        if elapsed.is_zero() || elapsed < round {
            return None;
        }
        // From the earliest packet acknowledged in the interval, or the latest one acknowledged
        // before it when that is earlier, to the latest one acknowledged when the interval ends.
        // Zero when none was acknowledged.
        let send_elapsed = match (self.earliest, self.sent) {
            (Some(first), Some(last)) => last.elapsed_since(first),
            _ => Duration::ZERO,
        };
        let ack_elapsed = elapsed;
        let elapsed = elapsed.max(send_elapsed);
        let rate = u128::from(self.bytes) * 1_000_000 / elapsed.as_micros().max(1);
        let sample = u64::try_from(rate).unwrap_or(u64::MAX);
        // An app-limited interval measures the application, not the path, so it only counts when it
        // is above the estimate. The rule is the one in the BBR draft
        // (draft-cardwell-iccrg-bbr-congestion-control) and in Linux (`bbr_update_bw` in
        // `net/ipv4/tcp_bbr.c`), which also take a sample equal to the estimate. quinn's BBR never
        // takes an app-limited sample.
        let stored = !self.app_limited || sample > self.max().unwrap_or(0);
        if stored {
            // A sample at least SAMPLES intervals old leaves the filter when a newer one is stored,
            // so the estimate holds while nothing is stored. Linux's windowed max filter also
            // expires samples only when it is given a new one (`minmax_running_max` in
            // `lib/win_minmax.c`). A zero sample expires nothing, so expiry alone never empties the
            // estimate; ten stored zero samples still do, through the ring.
            if sample > 0 {
                for (slot, &at) in self.samples.iter_mut().zip(&self.stored_at) {
                    if self.intervals.wrapping_sub(at) >= SAMPLES {
                        *slot = 0;
                    }
                }
            }
            self.samples[self.next] = sample;
            self.stored_at[self.next] = self.intervals;
            self.next = (self.next + 1) % SAMPLES;
        }
        self.intervals = self.intervals.wrapping_add(1);
        let sample = Sample {
            rate: sample,
            app_limited: self.app_limited,
            stored,
            ack_elapsed,
            send_elapsed,
        };
        self.restart(now);
        Some(sample)
    }

    fn restart(&mut self, now: T) {
        self.started = Some(now);
        self.earliest = self.sent;
        self.bytes = 0;
        self.app_limited = false;
    }

    /// Marks that in-flight data has fallen to zero, if the interval in progress has acknowledged
    /// nothing yet. Such an interval began at the ACK batch that emptied the flight, and nothing
    /// until data was in flight again was the path's. The interval then starts again at the send
    /// time of the first packet it acknowledges, and an ACK batch before that closes nothing.
    /// Starting again also clears the app-limited flag, which an ACK batch between the interval's
    /// start and the gap can have set. quinn calls `on_sent` for a packet that carries only ACK
    /// frames too, but passes only ack-eliciting packets to `on_ack`, so the interval cannot start
    /// at such a packet. Every packet acknowledged before was sent before that time, so the send
    /// interval starts at the earliest packet acknowledged in the interval.
    ///
    /// An interval that has acknowledged something is left as it is. The ACK that emptied the
    /// flight is in it, and quinn reports a sender with nothing to send as app-limited, so the
    /// interval is not stored unless it is above the estimate, and the record leaves it out.
    /// Returns whether the open interval was reset to idle.
    pub(crate) fn resume(&mut self) -> bool {
        if self.started.is_some() && self.bytes == 0 {
            self.idle = true;
            return true;
        }
        false
    }

    /// Snapshot of internal interval tracking state for exhaustive formal tests (D169).
    #[cfg(test)]
    pub(crate) fn state_for_tests(&self) -> (Option<T>, u64, bool, Option<T>, bool, usize)
    where
        T: Copy,
    {
        (
            self.started,
            self.bytes,
            self.app_limited,
            self.last_app_limited,
            self.idle,
            self.intervals,
        )
    }

    /// The bandwidth estimate in bytes per second; `None` before any sample above zero.
    pub(crate) fn max(&self) -> Option<u64> {
        self.samples.iter().copied().max().filter(|&max| max > 0)
    }

    /// Whether a packet sent after `at` has been acknowledged.
    pub(super) fn acked_sent_after(&self, at: T) -> bool {
        self.sent.is_some_and(|sent| sent > at)
    }
}

/// One closed sample interval of [`DeliveryRate`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sample {
    /// The delivery rate in bytes per second.
    pub(crate) rate: u64,
    /// Whether any ACK in the interval found the sender app-limited.
    pub(crate) app_limited: bool,
    /// Whether the sample went into the filter; an app-limited one below the estimate does not.
    pub(crate) stored: bool,
    /// The ACK interval.
    pub(crate) ack_elapsed: Duration,
    /// The send span of the acknowledged packets; zero when none was acknowledged or they were all
    /// sent at one time.
    pub(crate) send_elapsed: Duration,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::congestion::test_support::{MIN_RTT, SRTT, ack, capped, end_acks, interval, ms};

    #[test]
    fn a_round_that_acknowledges_older_packets_is_measured_over_their_send_span() {
        let mut rate = DeliveryRate::default();
        let t0 = Instant::now();
        // The peer acknowledges only the newest packet, sent at t0 + 90 ms, in the first interval,
        // which closes at t0 + 100 ms.
        rate.on_end_acks(t0, false, SRTT);
        rate.on_ack(t0 + SRTT, t0 + ms(90), 1_000_000, false);
        let first = rate
            .on_end_acks(t0 + SRTT, false, SRTT)
            .expect("the first interval closes");
        assert_eq!(first.rate, 10_000_000, "1 MB over the 100 ms ACK interval");

        // A smoothed RTT later the peer acknowledges older packets, sent at t0 - 60 ms and t0 + 60
        // ms, so before the newest one. Their send span is longer than the 100 ms ACK interval.
        rate.on_ack(t0 + 2 * SRTT, t0 - ms(60), 1_000_000, false);
        rate.on_ack(t0 + 2 * SRTT, t0 + ms(60), 1_000_000, false);
        let second = rate
            .on_end_acks(t0 + 2 * SRTT, false, SRTT)
            .expect("the second interval closes");

        assert_eq!(
            second.send_elapsed,
            ms(150),
            "from the earliest older packet to the latest send time seen"
        );
        assert_eq!(
            second.rate, 13_333_333,
            "2 MB over the 150 ms send span, not the 100 ms ACK interval"
        );
    }

    #[test]
    fn a_sample_is_the_bytes_acked_over_one_round_trip_and_sets_the_cap() {
        let mut c = capped();
        let t0 = Instant::now();
        // Bytes acknowledged by the batch that opens the interval were delivered before it, so they
        // are not part of the sample.
        ack(&mut c, t0, MIN_RTT, 999_999, false);
        end_acks(&mut c, t0, false);
        ack(&mut c, t0 + ms(40), MIN_RTT, 1_000_000, false);
        end_acks(&mut c, t0 + ms(40), false);
        ack(&mut c, t0 + SRTT, MIN_RTT, 500_000, false);
        end_acks(&mut c, t0 + SRTT, false);

        assert_eq!(c.rate.max(), Some(15_000_000), "1.5 MB over 100 ms");
        assert_eq!(c.cap, Some(1_125_000), "1.25 x 15 MB/s x 60 ms");
    }

    #[test]
    fn an_app_limited_round_can_raise_the_estimate_but_not_lower_it() {
        let mut c = capped();
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        t = interval(&mut c, t, 10_000_000, true);
        assert_eq!(
            c.rate.max(),
            Some(10_000_000),
            "the first sample raises it from none"
        );
        // Fill the other nine slots, so that one more sample would push the 10 MB/s one out.
        for _ in 1..SAMPLES {
            t = interval(&mut c, t, 5_000_000, false);
        }

        // Either flag marks the round: one app-limited ACK, or the batch end.
        t += SRTT;
        ack(&mut c, t, MIN_RTT, 100_000, true);
        end_acks(&mut c, t, false);
        t += SRTT;
        ack(&mut c, t, MIN_RTT, 100_000, false);
        end_acks(&mut c, t, true);
        for _ in 0..SAMPLES {
            t = interval(&mut c, t, 1_000_000, true);
        }
        assert_eq!(
            c.rate.max(),
            Some(10_000_000),
            "lower app-limited samples are skipped, so they push nothing out"
        );

        interval(&mut c, t, 19_000_000, true);
        assert_eq!(c.rate.max(), Some(19_000_000), "a higher one counts");
    }

    #[test]
    fn an_ack_compressed_round_is_measured_over_the_time_its_packets_were_sent() {
        let mut c = capped();
        let t0 = Instant::now();
        // The path RTT has just fallen from 140 to 60 ms, so the ACKs for 1.8 MB sent over 180 ms,
        // from t0 - 140 ms to t0 + 40 ms, arrive within one 100 ms round. Each packet's send time
        // is its ACK time minus its RTT.
        ack(&mut c, t0, ms(140), 1_000_000, false);
        end_acks(&mut c, t0, false);
        ack(&mut c, t0 + ms(10), ms(110), 1_000_000, false);
        ack(&mut c, t0 + SRTT, ms(60), 700_000, false);
        // Acknowledged out of order: sent at t0 - 120 ms, before the latest packet.
        ack(&mut c, t0 + SRTT, ms(220), 100_000, false);
        end_acks(&mut c, t0 + SRTT, false);
        assert_eq!(
            c.rate.max(),
            Some(10_000_000),
            "1.8 MB over the 180 ms they were sent in, not the 100 ms of ACKs"
        );

        // The next round's send time starts at the latest packet of this one, t0 + 40 ms, and ends
        // at t0 + 140 ms.
        ack(&mut c, t0 + ms(200), ms(60), 1_200_000, false);
        end_acks(&mut c, t0 + ms(200), false);
        assert_eq!(c.rate.max(), Some(12_000_000), "1.2 MB over 100 ms");

        // Sent in 100 ms, up to t0 + 240 ms, and acknowledged over 150 ms: the ACK interval counts.
        ack(&mut c, t0 + ms(350), ms(110), 2_250_000, false);
        end_acks(&mut c, t0 + ms(350), false);
        assert_eq!(c.rate.max(), Some(15_000_000), "2.25 MB over 150 ms");
    }

    #[test]
    fn the_estimate_forgets_a_sample_after_ten_newer_ones() {
        let mut c = capped();
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        t = interval(&mut c, t, 30_000_000, false);
        // The count is written out and not taken from `SAMPLES`, so that this test fails when the
        // filter's length changes.
        for _ in 1..10 {
            t = interval(&mut c, t, 10_000_000, false);
        }
        assert_eq!(c.rate.max(), Some(30_000_000), "still within the last ten");

        interval(&mut c, t, 10_000_000, false);
        assert_eq!(c.rate.max(), Some(10_000_000));
        assert_eq!(c.cap, Some(750_000), "1.25 x 10 MB/s x 60 ms");
    }

    #[test]
    fn a_sample_expires_ten_intervals_later_even_when_they_stored_nothing() {
        let mut c = capped();
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        t = interval(&mut c, t, 30_000_000, false);
        t = interval(&mut c, t, 12_000_000, false);
        for _ in 2..SAMPLES {
            t = interval(&mut c, t, 1_000_000, true);
        }
        assert_eq!(
            c.rate.max(),
            Some(30_000_000),
            "nothing was stored, so the estimate holds"
        );

        t = interval(&mut c, t, 10_000_000, false);
        assert_eq!(
            c.rate.max(),
            Some(12_000_000),
            "the next stored sample expires the one ten intervals old"
        );
        interval(&mut c, t, 10_000_000, false);
        assert_eq!(c.rate.max(), Some(10_000_000));
    }

    #[test]
    fn a_zero_sample_expires_nothing() {
        let mut c = capped();
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        t = interval(&mut c, t, 30_000_000, false);
        for _ in 1..SAMPLES {
            t = interval(&mut c, t, 1_000_000, true);
        }
        interval(&mut c, t, 0, false);
        assert_eq!(
            c.rate.max(),
            Some(30_000_000),
            "a zero sample ten intervals later keeps the estimate"
        );
        assert!(c.cap.is_some(), "the cap stays while the estimate holds");
    }

    #[test]
    fn pre_burst_trickle_acks_after_app_limited_stretch_do_not_expire_estimate() {
        let mut rate = DeliveryRate::default();
        let mut t = Instant::now();
        // Warm 150 Mbit/s (18_750_000 B/s) estimate.
        rate.on_end_acks(t, false, SRTT);
        t += SRTT;
        rate.on_ack(t, t - MIN_RTT, 1_875_000, false);
        let warm = rate
            .on_end_acks(t, false, SRTT)
            .expect("warm interval closes");
        assert_eq!(warm.rate, 18_750_000);
        assert_eq!(rate.max(), Some(18_750_000));

        // Twelve app-limited trickle intervals (~1 Mbit/s), exceeding SAMPLES = 10.
        for _ in 0..12 {
            t += SRTT;
            rate.on_ack(t, t - MIN_RTT, 12_500, true);
            let sample = rate
                .on_end_acks(t, true, SRTT)
                .expect("app-limited interval closes");
            assert!(sample.app_limited);
            assert!(!sample.stored);
        }
        let last_app_limited = t;
        assert_eq!(rate.max(), Some(18_750_000));

        // Burst resumes so quinn flips app_limited to false, but ACKs arriving in this interval
        // belong to pre-burst trickle packets sent at or before `last_app_limited`.
        t += SRTT;
        rate.on_ack(t, last_app_limited - ms(10), 12_500, false);
        rate.on_ack(t, last_app_limited, 12_500, false);
        let trickle = rate
            .on_end_acks(t, false, SRTT)
            .expect("post-app-limited trickle interval closes");
        assert!(
            trickle.app_limited && !trickle.stored,
            "packets sent at or before last_app_limited must not expire the warm estimate"
        );
        assert_eq!(rate.max(), Some(18_750_000));

        // The next interval acknowledges full-window packets sent after `last_app_limited` at
        // 30 Mbit/s (3_750_000 B/s), expiring the stale 150 Mbit/s sample immediately.
        t += SRTT;
        rate.on_ack(t, last_app_limited + ms(40), 375_000, false);
        let dropped = rate
            .on_end_acks(t, false, SRTT)
            .expect("full-window interval closes");
        assert!(!dropped.app_limited && dropped.stored);
        assert_eq!(rate.max(), Some(3_750_000));
    }
}
