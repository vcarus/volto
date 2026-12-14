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
//!
//! # A silence
//!
//! A sample reads the path only if ACKs were arriving while its packet waited. After an outage the
//! first ACK acknowledges packets sent before it, and their samples are about the outage's length.
//! Such a sample is set aside as no reading: it starts no probe, it is not taken into a running
//! probe's samples, and it leaves the minimum, its age and `probe_due` as they are, so the next
//! sample that is a reading starts the probe if one is due. A sample set aside is longer than
//! quinn's smoothed RTT and than the lowest sample of the batch before, each by the smoothed time
//! between batches, but it can be below a minimum that is stale and high. Without the rule the
//! probe started on that ACK and cut the window to half the bandwidth-delay product while the
//! packets lost in the outage still counted as in flight, so nothing could be sent until quinn's
//! probe timeout fired, 13 s after an outage of 15 s in the lab.
//!
//! The rule: an ACK batch ends a silence when the time since the batch before it is longer than a
//! limit, the round trip plus the smoothed time between batches. The round trip is the larger of
//! quinn's smoothed RTT and the lowest sample of the batch before, both as they were before this
//! batch. The lowest sample is that of the packets sent last, and it follows a rise of the path's
//! delay at once, which the smoothed RTT does only over several batches. The silence begins one
//! limit after the batch before: a packet in flight then was sent before that batch, so its ACK
//! was due within a round trip, and the receiver may hold it for one interval between batches. A
//! sample of the batch that ends the silence is no reading when its packet was sent before the
//! silence began and waited longer than the limit. Such a packet waited out the silence with no ACK
//! arriving. A packet sent after the silence began, one limit after the batch before, is a reading
//! whatever its length, and so is the first sample after an idle span longer than the limit.
//!
//! That leaves an outage the rule does not cover. A packet sent early in the outage, such as one of
//! quinn's probe-timeout packets, and acknowledged at its end is a reading of nearly the outage's
//! length, and it starts the probe. quinn's loss delay is then 1.25 times that sample, so the
//! packets lost in the outage stay in flight until quinn's loss timer fires, which by arithmetic,
//! not measured, is about 3 s after an outage of 15 s. The code before this rule stalls the same
//! way.
//!
//! This is right only if no batch that ends such a silence carries the only reading of a change of
//! the path. That is false in two cases. The path's delay can rise by more than the limit at once:
//! the first batch after the rise is then a silence and gives no reading, and the next batch, which
//! comes one interval later, gives it. And the receiver can lengthen its interval between ACKs at
//! once to more than the limit: each batch is then a silence until the smoothed interval and the
//! lowest sample of the batch before have grown to the new gap, and the packets each such batch
//! acknowledges last are still readings. In the line simulator a step from 2 to 200 ms at 13 and
//! at 150 Mbit/s gave 2 or 3 such batches in a row, and no probe start, minimum or rate changed
//! against the rule switched off. Lost ACKs make a silence too when the batches lost in a row span
//! more than the limit; the samples that waited them out measure the loss and not the path, and
//! the later packets of the same batch are readings.
//!
//! The rule compares the gap with the round trip, not with the sample's excess over the minimum.
//! The excess is no test of a silence: on a path without a queue, every sample above the minimum
//! is above it by less than one interval between ACK batches, so such a test reads every sample as
//! a silence and no probe would start again; and behind a standing queue, the first sample after an
//! outage is above it by more than the gap, so such a test reads that sample and the probe still
//! starts on it.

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

/// When ACK batches arrived, for the rule on a sample after a silence (the module documentation).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Arrivals {
    /// The `now` of the latest ACK batch.
    latest: Option<Instant>,
    /// The lowest RTT sample of the latest batch so far.
    lowest: Option<Duration>,
    /// The time between ACK batches, smoothed by an eighth per batch as RFC 6298 smooths the RTT.
    interval: Option<Duration>,
    /// When the latest batch ended a silence: the limit, and the gap since the batch before.
    silence: Option<(Duration, Duration)>,
}

impl Arrivals {
    /// Notes the sample `rtt` of a packet whose ACK batch arrived at `now`, with quinn's smoothed
    /// RTT `srtt` as it was before the batch. The packets of one batch share their `now`.
    pub(super) fn on_ack(&mut self, now: Instant, srtt: Duration, rtt: Duration) {
        let Some(latest) = self.latest.filter(|&latest| latest != now) else {
            self.latest = Some(now);
            self.lowest = Some(self.lowest.map_or(rtt, |lowest| lowest.min(rtt)));
            return;
        };
        let gap = now.saturating_duration_since(latest);
        let round_trip = srtt.max(self.lowest.unwrap_or_default());
        self.silence = self
            .interval
            .map(|interval| round_trip + interval)
            .filter(|&limit| gap > limit)
            .map(|limit| (limit, gap));
        self.interval = Some(self.interval.map_or(gap, |i| (i * 7 + gap) / 8));
        self.latest = Some(now);
        self.lowest = Some(rtt);
    }

    /// Whether `rtt`, a sample of the latest batch, waited out a silence: its packet waited longer
    /// than the limit, and it was sent before the silence began, one limit after the batch before.
    pub(super) fn silent(&self, rtt: Duration) -> bool {
        self.silence
            .is_some_and(|(limit, gap)| rtt > limit.max(gap - limit))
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
        if self.acks.silent(rtt) {
            self.record.silence_samples = self.record.silence_samples.saturating_add(1);
            return;
        }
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
mod tests;
