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
//! and at least four packets. Its clock starts once in-flight data has fallen to that window. The
//! new minimum is then taken from the samples since the probe started: the highest of the lowest
//! samples of the three values of `now` that gave the lowest ones, without the limit of a second,
//! or the lowest sample when the probe saw fewer than three values of `now`. On a round trip longer
//! than 200 ms the probe ends at the first ACK batch that acknowledges a packet sent since its
//! clock started (the end below), so the minimum it takes can come from batches that still carry
//! the queue the probe drained, and it is then too high. The rule for a lower sample corrects it
//! from the ACKs that follow: in the line simulator on a path of 200 ms, 229.92 ms became 202 ms 6
//! ms later. While the sender is app-limited the probe does not start, because the window does not
//! limit an app-limited sender. Nor does it start while the base-loss reading of the previous probe
//! is still open. ACKs that arrive during a probe count as app-limited for the delivery rate, so
//! the probe's own low samples do not lower the estimate. Linux BBR does the same during ProbeRTT
//! (`bbr_update_min_rtt` in `net/ipv4/tcp_bbr.c`).
//!
//! A lasting RTT rise therefore lowers throughput until the next probe, which starts 10 s after the
//! minimum was last taken, or later while the sender is app-limited. By then the estimate has
//! fallen to what the floor carries, so once the probe has taken the new minimum, the climb back to
//! the new bandwidth-delay product brings the startup gain back. A fall in RTT takes effect with
//! the third arrival that shows it. Each probe holds the window low for about a quarter of a
//! second.
//!
//! # The probe's end
//!
//! The probe ends at the first ACK batch at which [`PROBE_TIME`] has passed since its clock started
//! and a packet sent at or after that start has been acknowledged with a sample that is a reading.
//! That is BBR's exit condition, which draft-ietf-ccwg-bbr-07 section 5.3.4.1 states as "After
//! holding C.inflight to at most ProbeRTTCwnd() for at least BBR.ProbeRTTDuration (200 ms) and at
//! least one packet-timed round trip, BBR leaves ProbeRTT". The round trip is what the probe needs:
//! the queue this sender built has drained once a packet sent under the low window has come back,
//! and that packet's sample is one of the drained path.
//!
//! A timer of one smoothed RTT would stand for that round trip and does not measure it. quinn's
//! smoothed RTT takes an eighth of each new sample. After an outage of D seconds the first sample
//! is about D, the smoothed RTT about D/8, and its excess over the path's round trip then halves
//! about every 5 ACK frames: after an outage of 15 s on a path of 30 ms it stays above 200 ms for
//! about 18 frames. In the line simulator, on a path of 30 ms at 13 Mbit/s, a probe timed by it
//! held the window at half for 1.7 s after an outage of 15 s and 3.3 s after one of 30 s. Ended by
//! the round trip, the probe let the full rate back 0.4 to 0.6 s and 1.0 s after the outage.
//!
//! This end is the timer's, the first ACK batch at least 200 ms after the clock's start, when the
//! smoothed RTT is under 200 ms and a packet sent since the start has come back by then. It is
//! earlier where quinn's smoothed RTT is longer than both 200 ms and the round trip: after an
//! outage, and on a path of about 200 ms or more, whose smoothed RTT still holds the queue the
//! probe drains, by that queue's delay. It is later where the round trip comes back after both:
//! when the first samples since the start are set aside, when the path's delay has risen above the
//! smoothed RTT, and for an idle sender when ACKs of packets sent before the start still arrive
//! after the timer's time.
//!
//! The sample has to be a reading. A sample set aside after a silence is not taken into the probe's
//! samples, so a probe that ended on one would end without the sample it exists for. This costs the
//! batches until one carries a reading: one after an outage or an idle span, and two or three after
//! the receiver lengthens its interval between ACKs at once (the silence below).
//!
//! A sender with nothing to send receives no new ACKs, and its probe waits. The window limits
//! nothing while it waits, and the first reading of what the sender sends next ends the probe. When
//! no ACK arrived while the sender was idle, that ACK batch is also the first one after a timer
//! that ran out meanwhile, so it is the batch a timer ended the probe at too, unless its samples
//! are set aside. A probe whose round trip has not come back within [`MIN_RTT_LIFETIME`] of its
//! clock's start ends at the next ACK batch without it, set aside or not, and its base-loss reading
//! spans 200 ms (`base_loss.rs`). That bound is ours. A probe whose own packets do not come back
//! for that long has measured nothing, and a probe that holds the window low for longer than the
//! time between probes is outside the design.
//!
//! # A silence
//!
//! A sample reads the path only if ACKs were arriving while its packet waited. After an outage the
//! first ACK acknowledges packets sent before it, and their samples are about the outage's length.
//! Such a sample is set aside as no reading: it starts no probe, it is not taken into a running
//! probe's samples, and it leaves the minimum, its age and `probe_due` as they are, so the next
//! sample that is a reading starts the probe if one is due. A sample set aside is longer than
//! quinn's smoothed RTT and than the lowest sample of the batch before, each by the smoothed time
//! between batches, but it can be below a minimum that is stale and high. A probe started on that
//! ACK cuts the window to half the bandwidth-delay product while the packets lost in the outage
//! still count as in flight, so nothing can be sent until quinn's probe timeout fires: 13 s after
//! an outage of 15 s in the lab.
//!
//! The rule: an ACK batch ends a silence when the time since the batch before it is longer than a
//! limit, the round trip plus the smoothed time between batches. The round trip is the larger of
//! quinn's smoothed RTT and the lowest sample of the batch before, both as they were before this
//! batch. The lowest sample is that of the packets sent last, and it follows a rise of the path's
//! delay at once, which the smoothed RTT does only over several batches. A packet in flight at the
//! batch before had its ACK due within a round trip, and the receiver may hold it for one interval
//! between batches, so the silence begins one limit after the batch before. A sample of the batch
//! that ends the silence is no reading when it is longer than the limit, wherever in the silence
//! its packet was sent.
//!
//! Such a sample is of two kinds, and the rule cannot tell them apart and does not try. One kind
//! did not measure the path: its packet waited out the silence in whole or in part. It was sent
//! before the silence began, or it was sent during the silence while the ACK direction was dead in
//! an outage, while a run of ACKs was lost, or while the receiver lengthened its interval between
//! ACKs. The other kind did measure the path. After an idle span these are the first packets on a
//! path that got slower meanwhile, a lone packet whose ACK the peer delays, the ACK of a keep-alive
//! PING, and first packets delayed by a radio that wakes up or by the burst they are sent in. On a
//! path of 30 ms with ACK batches 2 ms apart the limit is about 32 ms, so after 1 s idle a packet
//! whose ACK the peer holds for 25 ms gives a sample of 55 ms, and it is set aside. Such a flow is
//! app-limited and starts no probe in any case, so only the count grows, on any round trip. The
//! cost of setting aside a sample of the second kind is at most one batch, as the premise below
//! says.
//!
//! The rule sets aside samples of packets sent during the silence for one outage in particular: the
//! data direction lets one of quinn's probe-timeout packets through early while the ACK direction
//! stays dead. The first ACK after the outage acknowledges that packet with a sample of nearly the
//! outage's length. quinn's loss delay is 1.25 times that sample, so the packets lost in the outage
//! stay in flight until quinn's loss timer fires. A probe started on that sample holds the window
//! at half the bandwidth-delay product below them. In the quinn simulation on a path of 60 ms, with
//! a probe-timeout packet sent 0.74 s into the outage delivered, a probe started on that sample
//! left the sender with nothing sent for 2.98 s after an outage of 15 s and for 6.73 s after one of
//! 30 s. With the sample set aside the window had room, quinn declared the outage's packets lost at
//! the next batch, and sending resumed 0.03 s after the outage in both.
//!
//! The rule needs room in the window for one packet after the batch that ends the silence. In the
//! quinn simulation on a path of 30 ms at 13 Mbit/s the window had none after an outage of 15 s,
//! and nothing was sent until quinn's probe timeout fired, 16.34 to 16.35 s after the outage. No
//! probe had started there, so setting samples aside does not shorten that wait. quinn sends no ACK
//! while its window is full and stream data waits, and that half is quinn's to change.
//!
//! This is right only if no batch that ends such a silence carries the only reading of a change of
//! the path. That is false in three cases. The path's delay can rise by more than the limit at
//! once: the first batch after the rise is then a silence and gives no reading, and the next batch,
//! which comes one interval later, gives it. The path's delay can rise by more than the limit
//! during a span with no ACK while the sender sent nothing or little, such as an idle span: the
//! first batch after it gives no reading and the next batch gives it. In the line simulator, idle
//! spans of 5 to 30 s after which the path was 65 to 200 ms slower set aside 2 to 68 samples. The
//! probe started on the second batch, 2 ms after the first, which delayed the new minimum by at
//! most 4 ms. And the receiver can lengthen its interval between ACKs at once to more than the
//! limit: each batch is then a silence until the smoothed interval and the lowest sample of the
//! batch before have grown to the new gap. The packets such a batch acknowledges last are readings
//! when their samples are within the limit. A window-limited sender that sent its newest packet
//! more than one limit before the batch has the whole batch set aside, as in the first batch after
//! a step from 2 to 200 ms. In the line simulator that step at 13 and at 150 Mbit/s gave 2 or 3
//! such batches in a row, and no probe start, minimum or rate changed against the rule switched
//! off. Lost ACKs make a silence too when the batches lost in a row span more than the limit; the
//! samples that waited them out measure the loss and not the path, and the later packets of the
//! same batch are readings when their samples are within the limit.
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
pub(super) const PROBE_TIME: Duration = Duration::from_millis(200);

/// Adds `delta` to `now`, halving `delta` on overflow so probe deadlines clamp cleanly instead of
/// panicking under `overflow-checks = true`.
pub(super) fn saturating_deadline(now: Instant, mut delta: Duration) -> Instant {
    if let Some(target) = now.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = now.checked_add(delta) {
            return target;
        }
    }
    now
}

/// How many ACK batches with different arrival times have to give an RTT sample under the minimum
/// before the minimum comes down, to the highest of their lowest samples.
const MIN_RTT_CONFIRMATIONS: usize = 3;

/// Monotonic timestamp abstraction for [`LowSamples`], [`Arrivals`], and `DeliveryRate`, allowing
/// Kani harnesses to drive the production code symbolically with nanosecond `u32` stamps and zero
/// OS syscalls (D169).
pub(crate) trait Stamp: Copy + Eq {
    /// Non-negative duration elapsed since `earlier`, saturating at zero if `self < earlier`.
    fn elapsed_since(self, earlier: Self) -> Duration;
}

impl Stamp for Instant {
    fn elapsed_since(self, earlier: Self) -> Duration {
        self.saturating_duration_since(earlier)
    }
}

impl Stamp for u32 {
    fn elapsed_since(self, earlier: Self) -> Duration {
        Duration::new(0, self.saturating_sub(earlier))
    }
}

/// The lowest RTT samples of up to [`MIN_RTT_CONFIRMATIONS`] arrival times. One `now` counts once;
/// the module documentation says why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LowSamples<T = Instant>([Option<(T, Duration)>; MIN_RTT_CONFIRMATIONS]);

impl<T> Default for LowSamples<T> {
    fn default() -> Self {
        Self([const { None }; MIN_RTT_CONFIRMATIONS])
    }
}

impl<T: Stamp> LowSamples<T> {
    /// Takes a sample that arrived at `now`. Entries older than `lifetime` are dropped first. The
    /// lowest sample per `now` is kept, for the [`MIN_RTT_CONFIRMATIONS`] values of `now` whose
    /// lowest sample is lowest.
    pub(crate) fn add(&mut self, now: T, rtt: Duration, lifetime: Option<Duration>) {
        if let Some(lifetime) = lifetime {
            for entry in &mut self.0 {
                if entry.is_some_and(|(at, _)| now.elapsed_since(at) > lifetime) {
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
    pub(crate) fn confirmed(&self) -> Option<Duration> {
        let mut highest = Duration::ZERO;
        for entry in &self.0 {
            highest = highest.max(entry.as_ref()?.1);
        }
        Some(highest)
    }

    /// The raw confirmation slots, for formal BFS verification (D169).
    #[cfg(test)]
    pub(crate) fn slots(&self) -> [Option<(T, Duration)>; MIN_RTT_CONFIRMATIONS] {
        self.0
    }
}

/// When ACK batches arrived, for the rule on a sample after a silence (the module documentation).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Arrivals<T = Instant> {
    /// The `now` of the latest ACK batch.
    latest: Option<T>,
    /// The lowest RTT sample of the latest batch so far.
    lowest: Option<Duration>,
    /// The time between ACK batches, smoothed by an eighth per batch as RFC 6298 smooths the RTT.
    interval: Option<Duration>,
    /// When the latest batch ended a silence: the limit.
    silence: Option<Duration>,
}

impl<T> Default for Arrivals<T> {
    fn default() -> Self {
        Self {
            latest: None,
            lowest: None,
            interval: None,
            silence: None,
        }
    }
}

impl<T: Stamp> Arrivals<T> {
    /// Notes the sample `rtt` of a packet whose ACK batch arrived at `now`, with quinn's smoothed
    /// RTT `srtt` as it was before the batch. The packets of one batch share their `now`.
    pub(crate) fn on_ack(&mut self, now: T, srtt: Duration, rtt: Duration) {
        let Some(latest) = self.latest.filter(|&latest| latest != now) else {
            self.latest = Some(now);
            self.lowest = Some(self.lowest.map_or(rtt, |lowest| lowest.min(rtt)));
            return;
        };
        let gap = now.elapsed_since(latest);
        let round_trip = srtt.max(self.lowest.unwrap_or_default());
        self.silence = self
            .interval
            .map(|interval| round_trip.saturating_add(interval))
            .filter(|&limit| gap > limit);
        self.interval = Some(
            self.interval
                .map_or(gap, |i| i.saturating_mul(7).saturating_add(gap) / 8),
        );
        self.latest = Some(now);
        self.lowest = Some(rtt);
    }

    /// Whether `rtt`, a sample of the latest batch, waited out a silence: the batch ended one, and
    /// the packet waited longer than the limit.
    pub(crate) fn silent(&self, rtt: Duration) -> bool {
        self.silence.is_some_and(|limit| rtt > limit)
    }

    /// The lowest RTT sample recorded in the latest batch, for formal and Kani proofs (D169).
    #[cfg(any(test, kani))]
    pub(crate) fn lowest(&self) -> Option<Duration> {
        self.lowest
    }

    /// The smoothed inter-batch interval, for formal and Kani proofs (D169).
    #[cfg(any(test, kani))]
    pub(crate) fn interval(&self) -> Option<Duration> {
        self.interval
    }

    /// The active silence threshold when the latest batch ended a silence, for BFS proofs (D169).
    #[cfg(test)]
    pub(crate) fn silence_limit(&self) -> Option<Duration> {
        self.silence
    }

    /// The arrival stamp of the latest batch, for BFS proofs (D169).
    #[cfg(test)]
    pub(crate) fn latest(&self) -> Option<T> {
        self.latest
    }
}

/// Phase of an active minimum-RTT probe: waiting for in-flight data to drain to the probe window,
/// or holding the probe window open since `since` while tracking whether a round trip completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbePhase {
    Draining,
    Timing { since: Instant, round: bool },
}

/// A probe that holds the window low to measure the minimum RTT again.
#[derive(Debug, Clone)]
pub(super) struct Probe {
    /// The lowest RTT sample since the probe started.
    pub(super) min: Duration,
    /// Current phase of the probe.
    pub(super) phase: ProbePhase,
}

#[cfg(test)]
impl Probe {
    pub(super) fn clock(&self) -> Option<Instant> {
        match self.phase {
            ProbePhase::Draining => None,
            ProbePhase::Timing { since, .. } => Some(since),
        }
    }

    pub(super) fn round_seen(&self) -> bool {
        matches!(self.phase, ProbePhase::Timing { round: true, .. })
    }
}

impl Bbr {
    /// The rules above for the RTT sample `rtt` of a packet sent at `sent` and acknowledged at
    /// `now`, once [`Bbr::record_ack`] has counted it.
    pub(super) fn on_rtt_sample(
        &mut self,
        now: Instant,
        sent: Instant,
        rtt: Duration,
        app_limited: bool,
    ) {
        if self.acks.silent(rtt) {
            self.record.silence_samples = self.record.silence_samples.saturating_add(1);
            return;
        }
        if let Some(probe) = &mut self.probe {
            probe.min = probe.min.min(rtt);
            self.low.add(now, rtt, None);
            // `clock` is the `now` the endpoint read for an earlier batch, and `sent` the time the
            // connection task read when it sent the packet, so the two can be out of order by a
            // batch. Either order is safe. A packet sent after the endpoint read `now` but before
            // that batch was handled compares as sent since the start, and quinn sent it under the
            // probe window or as a probe-timeout packet. A packet sent once in-flight data had
            // fallen through a loss pass or the loss timer, before the next batch starts the clock,
            // compares as sent before it, and the probe ends at most one batch later.
            if let ProbePhase::Timing { since, round } = &mut probe.phase
                && !*round
                && sent >= *since
            {
                *round = true;
                // The reading counts the packets sent from the clock's start for as long as the
                // probe's time or its round trip, whichever is longer, as a timer of one round trip
                // would have.
                self.base
                    .span_ends(saturating_deadline(*since, PROBE_TIME.max(rtt)));
            }
            return;
        }
        self.interval_min_rtt = Some(self.interval_min_rtt.map_or(rtt, |prev| prev.min(rtt)));
        match self.min_rtt {
            Some((min, at)) if rtt > min => {
                let expired =
                    self.probes.probe_due() || now.saturating_duration_since(at) > MIN_RTT_LIFETIME;
                if !app_limited && expired && !self.base.open() {
                    self.probes.on_probe_start();
                    self.interval_min_rtt = None;
                    // The round trip before the probe, by send time.
                    self.base.enter(now, min);
                    // This ACK is already in the open sample interval, and it did not count as a
                    // probe's. The record counts that interval with the cap and the window that
                    // held the sender through it, not the probe's.
                    self.before_probe = Some((self.cap, self.window));
                    self.probe = Some(Probe {
                        min: rtt,
                        phase: ProbePhase::Draining,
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
                    self.inflation.on_min_rtt_lowered();
                    self.low = LowSamples::default();
                    self.refresh();
                }
            }
            None => {
                self.min_rtt = Some((rtt, now));
                self.inflation.on_min_rtt_lowered();
                self.refresh();
            }
        }
    }

    /// Starts the probe's clock once in-flight data has fallen to the probe window, and ends the
    /// probe by the rule of the module documentation. Returns whether the probe ended.
    pub(super) fn update_probe(&mut self, now: Instant, in_flight: u64) -> bool {
        let cap = self.cap;
        let Some(probe) = &mut self.probe else {
            return false;
        };
        match probe.phase {
            ProbePhase::Draining if cap.is_none_or(|cap| in_flight <= cap) => {
                probe.phase = ProbePhase::Timing {
                    since: now,
                    round: false,
                };
                self.base.begin(now);
            }
            ProbePhase::Timing { since, round }
                if {
                    let elapsed = now.saturating_duration_since(since);
                    (round && elapsed >= PROBE_TIME) || elapsed >= MIN_RTT_LIFETIME
                } =>
            {
                // A probe too short for the confirmations takes its lowest sample.
                let min = self.low.confirmed().unwrap_or(probe.min);
                if self.min_rtt.is_none_or(|(old, _)| min < old) {
                    self.inflation.on_min_rtt_lowered();
                }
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
