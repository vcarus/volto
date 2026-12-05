//! The simulated sender, which drives the real controller across the path.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::copied::{MAX_BACKOFF_EXPONENT, PEER_MAX_ACK_DELAY, Pacer, Rtt, TIMER_GRANULARITY};
use super::path::{Rng, Scenario, mix};
use super::report::{Report, describe, nanos, to_f64, to_u64};
use crate::congestion::base_loss::{Closed, READINGS};
use crate::congestion::test_support::build;
use crate::congestion::{Bbr, INITIAL_WINDOW};
use crate::quicapi::congestion::Controller;

/// A packet that is in flight.
#[derive(Debug, Clone, Copy)]
struct Packet {
    pub(super) number: u64,
    pub(super) sent: u64,
    pub(super) size: u64,
}

/// The sums of one simulated second.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Second {
    pub(super) sent: u64,
    pub(super) delivered: u64,
    pub(super) lost: u64,
    /// Integrals over time, in the unit times nanoseconds.
    pub(super) window: f64,
    pub(super) estimate: f64,
    pub(super) in_flight_share: f64,
    pub(super) floor: f64,
    pub(super) gain: f64,
    pub(super) recovery_binding: f64,
    pub(super) base: f64,
    pub(super) probe: f64,
    pub(super) nanos: f64,
}

/// The sender, the path and the controller.
///
/// The sender is quinn-proto 0.11.19 reduced to what moves the controller.
/// Left out: the handshake unless [`Scenario::handshake`] models it (the run
/// starts with the RTT estimator holding one sample of the path's RTT, as
/// after a handshake), the peer's flow control except
/// [`Scenario::client_window`], the sender's `send_window`, ACK-only packets,
/// persistent congestion (which [`Bbr`] ignores), ECN, MTU discovery, the peer's ACK
/// delay (reported as zero), and loss or reordering of ACKs. Timers fire at
/// their exact time. The probe timeout is quinn's in its simplest form: when
/// no loss timer is set, it fires the smoothed RTT plus four RTT variations
/// plus the peer's 25 ms ACK delay after the last packet sent, doubled per
/// timeout in a row, and lets two packets out past the window and the pacer.
pub(super) struct Sim {
    pub(super) sc: Scenario,
    pub(super) c: Bbr,
    rng: Rng,
    episode_rng: Rng,
    t0: Instant,
    pub(super) pacer: Pacer,
    pub(super) rtt: Rtt,
    /// Delivered packets not yet acknowledged, in packet-number order, with
    /// the time their ACK reaches the sender.
    pending: VecDeque<(Packet, u64)>,
    /// Dropped packets not yet declared lost, in packet-number order.
    holes: VecDeque<Packet>,
    in_flight: u64,
    next_number: u64,
    /// The largest acknowledged packet number.
    largest_acked: Option<u64>,
    loss_time: Option<u64>,
    pacing_at: Option<u64>,
    /// Probe timeouts in a row, and packets they let out above the window.
    pto_count: u32,
    pub(super) timeouts: u32,
    pto_packets: u32,
    last_sent: u64,
    /// The policer's tokens and when they were last added.
    policer_tokens: f64,
    policer_at: u64,
    /// When the queue has sent everything it holds.
    queue_free_at: u64,
    /// Whether the path is in a lossy episode, and until when the state
    /// lasts.
    pub(super) lossy: bool,
    state_until: u64,
    pub(super) episodes: u64,
    pub(super) episode_drops: u64,
    /// How many packets have met the recorded sequence.
    trace_at: usize,
    outage_from: Option<u64>,
    pub(super) startup_end: Option<u64>,
    pub(super) startup_end_estimate: u64,
    pub(super) startup_lost: u64,
    /// The base-loss ring as last seen, to find each new reading.
    seen: (usize, usize, [u64; READINGS]),
    pub(super) readings: Vec<(u64, u64)>,
    /// When each probe started.
    pub(super) probes: Vec<u64>,
    /// The packets sent while each probe held its window.
    pub(super) probe_packets: Vec<u64>,
    pub(super) probe_starts: Vec<(f64, f64)>,
    /// The share missed at the latest probe entry, until `observe` takes it.
    entry_missed: Option<f64>,
    /// The send times of the packets acknowledged in the last two seconds.
    recent_acks: VecDeque<u64>,
    /// Whether the last transmit stopped at the client window.
    app_limited: bool,
    /// The latest reading's close as last seen, and the closes.
    closed_seen: Option<(Instant, Closed)>,
    pub(super) closes: Vec<(u64, String)>,
    /// The minimum RTT as last seen, and its changes.
    min_rtt_seen: Option<(Duration, Instant)>,
    pub(super) min_rtt_changes: Vec<(u64, Duration, bool)>,
    /// The latest time no probe was in progress.
    probe_seen: u64,
    pub(super) stopped: Option<u64>,
    /// Bytes that have arrived at the receiver, and when they first reached
    /// `Scenario::transfer`.
    pub(super) arrived: u64,
    pub(super) transferred: Option<u64>,
    /// Bytes that have arrived after the idle span, in all and in its first
    /// 1, 2 and 5 s, and when they first reached `Scenario::resumed_transfer`.
    resumed_arrived: u64,
    pub(super) resumed: [u64; 3],
    pub(super) resumed_transferred: Option<u64>,
    /// Packets sent and packets the drop stages dropped, per 100 ms.
    pub(super) spans: Vec<(u32, u32)>,
    clock: u64,
    pub(super) seconds: Vec<Second>,
}

impl Sim {
    pub(super) fn new(sc: Scenario) -> Self {
        let t0 = Instant::now();
        let mut c = build(sc.packet);
        if sc.before {
            c.before_base_loss();
        } else if let Some(bound) = sc.bound_ppm {
            c.base.bound = bound;
        }
        let rtt = Rtt {
            latest: sc.rtt,
            smoothed: Some(sc.rtt),
            var: sc.rtt / 2,
            min: sc.rtt,
        };
        let pacer = Pacer::new(rtt.get(), c.window(), sc.packet, t0);
        let seconds = vec![Second::default(); usize::try_from(sc.seconds).unwrap_or(0)];
        let mut episode_rng = Rng::new(sc.seed ^ 0x5EED_E915_0DE5);
        let state_until = sc
            .episodes
            .map_or(u64::MAX, |e| episode_rng.exponential(e.quiet));
        Self {
            policer_tokens: sc.policer.map_or(0.0, |p| p.depth),
            sc,
            seen: c.base.readings(),
            c,
            rng: Rng::new(sc.seed),
            episode_rng,
            t0,
            pacer,
            rtt,
            pending: VecDeque::new(),
            holes: VecDeque::new(),
            in_flight: 0,
            next_number: 0,
            largest_acked: None,
            loss_time: None,
            pacing_at: None,
            pto_count: 0,
            timeouts: 0,
            pto_packets: 0,
            last_sent: 0,
            policer_at: 0,
            queue_free_at: 0,
            lossy: false,
            state_until,
            episodes: 0,
            episode_drops: 0,
            trace_at: 0,
            outage_from: None,
            startup_end: None,
            startup_end_estimate: 0,
            startup_lost: 0,
            readings: Vec::new(),
            probes: Vec::new(),
            probe_packets: Vec::new(),
            probe_starts: Vec::new(),
            entry_missed: None,
            recent_acks: VecDeque::new(),
            app_limited: false,
            closed_seen: None,
            closes: Vec::new(),
            min_rtt_seen: None,
            min_rtt_changes: Vec::new(),
            probe_seen: 0,
            stopped: None,
            arrived: 0,
            transferred: None,
            resumed_arrived: 0,
            resumed: [0; 3],
            resumed_transferred: None,
            spans: vec![(0, 0); usize::try_from(sc.seconds * 10).unwrap_or(0)],
            clock: 0,
            seconds,
        }
    }

    pub(super) fn at(&self, ns: u64) -> Instant {
        self.t0 + Duration::from_nanos(ns)
    }

    pub(super) fn second(&mut self, ns: u64) -> Option<&mut Second> {
        self.seconds
            .get_mut(usize::try_from(ns / 1_000_000_000).unwrap_or(usize::MAX))
    }

    pub(super) fn span(&mut self, ns: u64) -> Option<&mut (u32, u32)> {
        self.spans
            .get_mut(usize::try_from(ns / 100_000_000).unwrap_or(usize::MAX))
    }

    /// Adds the controller's state from the clock to `to` to the per-second
    /// integrals.
    fn advance(&mut self, to: u64) {
        let window = self.c.window();
        let estimate = to_f64(self.c.rate.max().unwrap_or(0)) * 8.0 / 1e6;
        let floor = if self.c.cap == Some(INITIAL_WINDOW) {
            1.0
        } else {
            0.0
        };
        let share = to_f64(self.in_flight) / to_f64(window.max(1));
        let gain = to_f64(self.c.gain.permille);
        let cap_window = self.c.cap.unwrap_or(INITIAL_WINDOW);
        let binding = match self.c.recovery {
            Some(r) if self.c.startup.ended && r.window < cap_window => 1.0,
            _ => 0.0,
        };
        let base = to_f64(self.c.base.ppm()) / 1e6;
        let probe = if self.c.probe.is_some() { 1.0 } else { 0.0 };
        while self.clock < to {
            let end = to.min((self.clock / 1_000_000_000 + 1) * 1_000_000_000);
            let dt = to_f64(end - self.clock);
            if let Some(s) = self.second(self.clock) {
                s.window += to_f64(window) * dt;
                s.estimate += estimate * dt;
                s.in_flight_share += share * dt;
                s.floor += floor * dt;
                s.gain += gain * dt;
                s.recovery_binding += binding * dt;
                s.base += base * dt;
                s.probe += probe * dt;
                s.nanos += dt;
            }
            self.clock = end;
        }
    }

    /// The random drop share at `now`.
    pub(super) fn drop_share(&self, now: u64) -> f64 {
        self.sc
            .drop_steps
            .iter()
            .rev()
            .find(|&&(from, _)| now >= from * 1_000_000_000)
            .map_or(self.sc.drop_share, |&(_, share)| share)
    }

    /// The path's round-trip time without a queue for a packet sent at `now`.
    fn path_rtt(&self, now: u64) -> u64 {
        let rtt = self
            .sc
            .rtt_steps
            .iter()
            .rev()
            .find(|&&(from, _)| now >= from * 1_000_000_000)
            .map_or(self.sc.rtt, |&(_, rtt)| rtt);
        nanos(rtt)
    }

    /// Whether the sender has no data at `now`, and when it has again.
    fn idle_until(&self, now: u64) -> Option<u64> {
        let (from, until) = self.sc.idle?;
        (now >= nanos(from) && now < nanos(until)).then(|| nanos(until))
    }

    /// Passes one packet sent at `now` through the policer, the queue, the
    /// random drop, the episodes, the outage and the delay. Returns when it
    /// reaches the receiver, or `None` when the path drops it.
    fn carry(&mut self, now: u64, size: u64, number: u64) -> Option<u64> {
        let dropped =
            self.rng.unit() < self.drop_share(now) || self.sc.drop_packets.contains(&number);
        let mut in_episode = false;
        if let Some(e) = self.sc.episodes {
            while now >= self.state_until {
                self.lossy = !self.lossy;
                let mean = if self.lossy { e.lossy } else { e.quiet };
                self.episodes += u64::from(self.lossy);
                self.state_until += self.episode_rng.exponential(mean);
            }
            in_episode = self.lossy && self.episode_rng.unit() < e.share;
        }
        if let Some(p) = self.sc.policer {
            let elapsed = to_f64(now - self.policer_at) / 1e9;
            self.policer_tokens = (self.policer_tokens + elapsed * p.rate).min(p.depth);
            self.policer_at = now;
            if self.policer_tokens < to_f64(size) {
                return None;
            }
            self.policer_tokens -= to_f64(size);
        }
        let mut left = now;
        if let Some(q) = self.sc.queue {
            let backlog = to_f64(self.queue_free_at.saturating_sub(now)) / 1e9 * q.rate;
            if backlog + to_f64(size) > q.limit {
                return None;
            }
            left = self.queue_free_at.max(now) + to_u64(to_f64(size) / q.rate * 1e9);
            self.queue_free_at = left;
        }
        let outage = match (self.sc.outage, self.outage_from) {
            (Some(o), Some(from)) => now >= from && now < from + nanos(o.length),
            _ => false,
        };
        let traced = self.sc.traced_drop(self.trace_at);
        if self.sc.trace.is_some() {
            self.trace_at += 1;
        }
        if dropped || traced || in_episode || outage {
            self.episode_drops += u64::from(in_episode);
            if let Some(span) = self.span(now) {
                span.1 += 1;
            }
            return None;
        }
        Some(left + self.path_rtt(now) / 2)
    }

    /// When the ACK of a packet that reaches the sender at `back` is handled:
    /// at the next multiple of the batch time, plus that batch's offset.
    fn batch_time(&self, back: u64) -> u64 {
        let batch = nanos(self.sc.ack_batch);
        let index = back.div_ceil(batch);
        let jitter = nanos(self.sc.ack_jitter).min(batch - 1);
        let offset = if jitter == 0 {
            0
        } else {
            mix(self.sc.seed ^ index.wrapping_mul(0x2545_F491_4F6C_DD1D)) % jitter
        };
        index * batch + offset
    }

    /// quinn's `Connection::poll_transmit` for a sender that always has data:
    /// a packet goes out while in-flight data plus the packet is under the
    /// window and the pacer does not ask for a delay. A packet the probe
    /// timeout lets out skips the window check and the pacer, as quinn-proto
    /// 0.11.19 does: in `Connection::poll_transmit` both checks sit inside
    /// `loss_probes == 0`, although a comment there says that loss probes
    /// should be paced. It still takes the pacer's tokens.
    fn transmit(&mut self, now: u64) {
        self.pacing_at = None;
        let size = u64::from(self.sc.packet);
        loop {
            let window = self.c.window();
            let probe = self.pto_packets > 0;
            // quinn finds no stream data to send before it checks the window,
            // and reports that as app-limited.
            if let Some(h) = self.sc.handshake
                && now < nanos(h.bulk)
            {
                let flight = self.next_number / h.packets;
                let previous_acked = flight == 0
                    || self
                        .largest_acked
                        .is_some_and(|n| n >= (flight - 1) * h.packets);
                if flight >= h.flights || !previous_acked {
                    // An ACK or the start of the bulk data sends again.
                    self.app_limited = true;
                    self.pacing_at = Some(nanos(h.bulk));
                    return;
                }
            }
            if let Some(until) = self.idle_until(now) {
                self.app_limited = true;
                self.pacing_at = Some(until);
                return;
            }
            if self
                .sc
                .client_window
                .is_some_and(|w| self.in_flight + size > w)
            {
                self.app_limited = true;
                return;
            }
            self.app_limited = false;
            if !probe && self.in_flight + size >= window {
                return;
            }
            let at = self.at(now);
            if !probe
                && let Some(wake) =
                    self.pacer
                        .delay(self.rtt.get(), size, self.sc.packet, window, at)
            {
                let wake = nanos(wake.saturating_duration_since(self.t0));
                self.pacing_at = Some(wake.max(now + 1));
                return;
            }
            if probe {
                self.pto_packets -= 1;
            }
            self.pacer.on_transmit(self.sc.packet);
            let packet = Packet {
                number: self.next_number,
                sent: now,
                size,
            };
            self.next_number += 1;
            if self.c.probe.as_ref().is_some_and(|p| p.ends.is_some())
                && let Some(count) = self.probe_packets.last_mut()
            {
                *count += 1;
            }
            self.in_flight += size;
            // quinn calls it once per datagram batch, after the batch's
            // packets count as in flight.
            self.c.on_sent(self.at(now), size, packet.number);
            self.last_sent = now;
            if let Some(s) = self.second(now) {
                s.sent += size;
            }
            if let Some(span) = self.span(now) {
                span.0 += 1;
            }
            match self.carry(now, size, packet.number) {
                Some(arrived) => {
                    if let Some(s) = self.second(arrived) {
                        s.delivered += size;
                    }
                    self.arrived += size;
                    if self.transferred.is_none()
                        && self.sc.transfer.is_some_and(|bytes| self.arrived >= bytes)
                    {
                        self.transferred = Some(arrived);
                    }
                    self.count_resumed(arrived, size);
                    let back = self.batch_time(arrived + self.path_rtt(now) / 2);
                    self.pending.push_back((packet, back));
                }
                None => self.holes.push_back(packet),
            }
        }
    }

    /// Counts `size` bytes that arrived at `arrived` after the idle span.
    fn count_resumed(&mut self, arrived: u64, size: u64) {
        let Some((_, until)) = self.sc.idle else {
            return;
        };
        let Some(after) = arrived.checked_sub(nanos(until)) else {
            return;
        };
        for (sum, secs) in self.resumed.iter_mut().zip([1, 2, 5]) {
            if after < secs * 1_000_000_000 {
                *sum += size;
            }
        }
        self.resumed_arrived += size;
        if self.resumed_transferred.is_none()
            && self
                .sc
                .resumed_transfer
                .is_some_and(|bytes| self.resumed_arrived >= bytes)
        {
            self.resumed_transferred = Some(after);
        }
    }

    /// The share of the delivered packets sent in the minimum RTT before `now`
    /// that were acknowledged before `now`, when a probe is entered at `now`.
    fn missed_at_entry(&self, now: u64) -> f64 {
        let span = self.c.min_rtt.map_or(0, |(min, _)| nanos(min));
        let from = now.saturating_sub(span);
        let inside = |sent: u64| sent >= from && sent < now;
        let acked = self
            .recent_acks
            .iter()
            .filter(|&&sent| inside(sent))
            .count();
        let waiting = self.pending.iter().filter(|(p, _)| inside(p.sent)).count();
        to_f64(u64::try_from(acked).unwrap_or(0))
            / to_f64(u64::try_from(acked + waiting).unwrap_or(0)).max(1.0)
    }

    /// quinn's `Connection::on_ack_received` for the ACKs that have reached
    /// the sender by `now`. `on_packet_acked` calls `Controller::on_ack` per
    /// packet with the RTT estimator as it was before the frame. Then come
    /// `Controller::on_end_acks`, with in-flight data after the acknowledged
    /// packets and before the lost ones, the RTT update, and
    /// `detect_lost_packets`.
    pub(super) fn ack_batch(&mut self, now: u64) {
        let at = self.at(now);
        let srtt = self.rtt.get();
        let mut largest = None;
        while let Some(&(packet, back)) = self.pending.front() {
            if back > now {
                break;
            }
            self.pending.pop_front();
            self.in_flight -= packet.size;
            let sent = self.at(packet.sent);
            let entered = self.c.probe.is_none();
            self.c
                .record_ack(at, sent, packet.size, self.app_limited, srtt);
            if entered && self.c.probe.is_some() {
                self.entry_missed = Some(self.missed_at_entry(now));
            }
            self.recent_acks.push_back(packet.sent);
            while self
                .recent_acks
                .front()
                .is_some_and(|&at| at + 2_000_000_000 < now)
            {
                self.recent_acks.pop_front();
            }
            largest = Some(packet);
        }
        let Some(largest) = largest else {
            return;
        };
        self.pto_count = 0;
        self.largest_acked = Some(largest.number);
        self.c
            .on_end_acks(at, self.in_flight, self.app_limited, self.largest_acked);
        if let Some(permille) = self.sc.pinned_gain {
            self.c.gain.permille = permille;
            self.c.refresh();
        }
        self.trace_state(now, "acks", largest.number);
        self.rtt
            .update(Duration::ZERO, Duration::from_nanos(now - largest.sent));
        self.detect_lost(now);
    }

    /// One line of [`Scenario::trace_until`].
    fn trace_state(&self, now: u64, what: &str, number: u64) {
        if now >= nanos(self.sc.trace_until) {
            return;
        }
        eprintln!(
            "trace {:.3} s {what} {number}: startup ended {} {:?} estimate {} window {} in flight {} app-limited {} probe {} due {} repeat {}",
            to_f64(now) / 1e9,
            self.c.startup.ended,
            self.c.startup,
            self.c.rate.max().unwrap_or(0),
            self.c.window,
            self.in_flight,
            self.app_limited,
            self.c.probe.is_some(),
            self.c.probe_due,
            self.c.repeat,
        );
    }

    /// quinn's `Connection::detect_lost_packets`: a packet numbered below the
    /// largest acknowledged one is lost when it is old enough or, under a
    /// packet threshold, far enough behind. All lost bytes of one pass go to
    /// one `Controller::on_congestion_event`, with the send time of the newest
    /// lost packet. The oldest packet that is not lost yet sets the loss
    /// timer, which quinn's `on_loss_detection_timeout` serves with another
    /// pass.
    fn detect_lost(&mut self, now: u64) {
        let Some(largest) = self.largest_acked else {
            return;
        };
        let (packets, time) = self.sc.loss_rule.thresholds();
        let delay = nanos(self.rtt.conservative().mul_f32(time).max(TIMER_GRANULARITY));
        self.loss_time = None;
        let mut lost = 0;
        let mut last_sent = 0;
        while let Some(&p) = self.holes.front() {
            if p.number >= largest {
                break;
            }
            let old = now.saturating_sub(p.sent) >= delay;
            let behind = packets.is_some_and(|n| largest >= p.number + n);
            if !old && !behind {
                self.loss_time = Some(p.sent + delay);
                break;
            }
            self.holes.pop_front();
            self.in_flight -= p.size;
            lost += p.size;
            last_sent = p.sent;
        }
        if lost > 0 {
            if let Some(s) = self.second(now) {
                s.lost += lost;
            }
            if self.startup_end.is_none() {
                self.startup_lost += lost;
            }
            self.c
                .on_congestion_event(self.at(now), self.at(last_sent), false, lost);
            self.trace_state(now, "lost bytes", lost);
        }
    }

    /// quinn's probe timeout in its simplest form; see [`Sim`].
    fn pto_at(&self) -> Option<u64> {
        if self.loss_time.is_some() || self.in_flight == 0 {
            return None;
        }
        let base = self.rtt.get() + (4 * self.rtt.var).max(TIMER_GRANULARITY) + PEER_MAX_ACK_DELAY;
        Some(self.last_sent + (nanos(base) << self.pto_count.min(MAX_BACKOFF_EXPONENT)))
    }

    /// Notes what changed in the controller at `now`: the end of the first
    /// startup, a new base-loss reading, and the start of an outage.
    fn observe(&mut self, now: u64) {
        if self.startup_end.is_none() && self.c.startup.ended {
            self.startup_end = Some(now);
            self.startup_end_estimate = self.c.rate.max().unwrap_or(0);
        }
        let ring = self.c.base.readings();
        if ring != self.seen {
            let (len, next, readings) = ring;
            // A ring emptied after empty probes holds no new reading.
            if len > 0 {
                let newest = readings[(next + READINGS - 1) % READINGS];
                self.readings.push((now, newest));
            }
            self.seen = ring;
        }
        if self.c.min_rtt != self.min_rtt_seen {
            if let Some((value, _)) = self.c.min_rtt {
                let lower = self.min_rtt_seen.is_some_and(|(old, _)| value < old);
                self.min_rtt_changes.push((now, value, lower));
            }
            self.min_rtt_seen = self.c.min_rtt;
        }
        if self.c.last_closed != self.closed_seen {
            self.closed_seen = self.c.last_closed;
            if let Some((_, closed)) = self.c.last_closed {
                self.closes.push((now, describe(closed)));
            }
        }
        let probing = self.c.probe.is_some();
        if probing && self.probes.last().is_none_or(|&at| at < self.probe_seen) {
            self.probes.push(now);
            self.probe_packets.push(0);
            let estimate = to_f64(self.c.rate.max().unwrap_or(0)) * 8.0 / 1e6;
            let missed = self.entry_missed.take().unwrap_or(0.0);
            self.probe_starts.push((estimate, missed));
        }
        if !probing {
            self.probe_seen = now;
        }
        if let Some(o) = self.sc.outage
            && self.outage_from.is_none()
            && now >= nanos(o.at)
            && (!o.in_probe || self.c.probe.as_ref().is_some_and(|p| p.ends.is_some()))
        {
            self.outage_from = Some(now);
        }
    }

    pub(super) fn run(mut self) -> Report {
        let end = self.sc.seconds * 1_000_000_000;
        self.transmit(0);
        loop {
            let next = [
                self.pending.front().map(|&(_, back)| back),
                self.loss_time,
                self.pacing_at,
                self.pto_at(),
            ]
            .into_iter()
            .flatten()
            .min()
            .expect("the sender has a packet in flight or a timer");
            if next >= end {
                self.advance(end);
                break;
            }
            self.advance(next);
            if self.pending.front().is_some_and(|&(_, back)| back <= next) {
                self.ack_batch(next);
            }
            if self.loss_time.is_some_and(|t| t <= next) {
                self.detect_lost(next);
            }
            if self.pto_at().is_some_and(|t| t <= next) {
                self.pto_count += 1;
                self.timeouts += 1;
                self.pto_packets += 2;
            }
            self.observe(next);
            self.transmit(next);
            if self
                .sc
                .stop_window
                .is_some_and(|stop| self.c.window() >= stop)
            {
                self.stopped = Some(next);
                break;
            }
            if self.transferred.is_some_and(|at| next >= at) {
                break;
            }
        }
        self.report()
    }
}
