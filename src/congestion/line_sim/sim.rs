//! The simulated sender, which drives the real controller across the path.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::copied::{MAX_BACKOFF_EXPONENT, PEER_MAX_ACK_DELAY, Pacer, Rtt, TIMER_GRANULARITY};
use super::path::{Fate, Path, Scenario, mix};
use super::report::{Observations, Report, describe, nanos, to_f64};
use crate::congestion::base_loss::READINGS;
use crate::congestion::test_support::build;
use crate::congestion::{Bbr, INITIAL_WINDOW};
use crate::quicapi::congestion::Controller;

/// A packet that is in flight.
#[derive(Debug, Clone, Copy)]
pub(super) struct Packet {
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
/// The sender is quinn-proto 0.11.19 reduced to what moves the controller. Left out: the handshake
/// unless [`Scenario::handshake`] models it (the run starts with the RTT estimator holding one
/// sample of the path's RTT, as after a handshake), the peer's flow control except
/// [`Scenario::client_window`], the sender's `send_window`, ACK-only packets, persistent congestion
/// (which [`Bbr`] ignores), ECN, MTU discovery, the peer's ACK delay (reported as zero), and
/// reordering of ACKs. Timers fire at their exact time. The probe timeout is quinn's in its
/// simplest form: when no loss timer is set, it fires the smoothed RTT plus four RTT variations
/// plus the peer's 25 ms ACK delay after the last packet sent, doubled per timeout in a row, and
/// lets two packets out past the window and the pacer.
pub(super) struct Sim {
    pub(super) sc: Scenario,
    pub(super) c: Bbr,
    t0: Instant,
    pub(super) path: Path,
    pub(super) sender: Sender,
    pub(super) obs: Observations,
}

/// The sender's state, as quinn-proto keeps it for one path.
pub(super) struct Sender {
    pub(super) pacer: Pacer,
    pub(super) rtt: Rtt,
    /// Delivered packets not yet acknowledged, in packet-number order, with the time their ACK
    /// reaches the sender.
    pub(super) pending: VecDeque<(Packet, u64)>,
    /// Dropped packets not yet declared lost, in packet-number order.
    pub(super) holes: VecDeque<Packet>,
    pub(super) in_flight: u64,
    pub(super) next_number: u64,
    /// The largest acknowledged packet number.
    pub(super) largest_acked: Option<u64>,
    pub(super) loss_time: Option<u64>,
    pub(super) pacing_at: Option<u64>,
    /// Probe timeouts in a row, and packets they let out above the window.
    pub(super) pto_count: u32,
    pub(super) pto_packets: u32,
    pub(super) last_sent: u64,
    /// Whether the last transmit stopped at the client window.
    pub(super) app_limited: bool,
    /// When the task of `silence.rs` last found the silence due.
    pub(super) last_tick: Option<u64>,
    /// Whether `Scenario::unprotected_at` has already fired on `Watch`.
    pub(super) unprotected_notified: bool,
    /// Monotonic ACK arrival floor so return-path delay changes never reorder ACKs.
    pub(super) last_ack_at: u64,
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
        let seen = c.base.readings();
        Self {
            sc,
            c,
            t0,
            path: Path::new(&sc),
            sender: Sender {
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
                pto_packets: 0,
                last_sent: 0,
                app_limited: false,
                last_tick: None,
                unprotected_notified: false,
                last_ack_at: 0,
            },
            obs: Observations {
                timeouts: 0,
                timeouts_at: Vec::new(),
                silence_sends_at: Vec::new(),
                startup_end: None,
                startup_end_estimate: 0,
                startup_lost: 0,
                seen,
                readings: Vec::new(),
                probes: Vec::new(),
                probe_packets: Vec::new(),
                probe_starts: Vec::new(),
                entry_missed: None,
                recent_acks: VecDeque::new(),
                closed_seen: None,
                closes: Vec::new(),
                min_rtt_seen: None,
                min_rtt_changes: Vec::new(),
                probe_seen: 0,
                stopped: None,
                arrived: 0,
                passed: 0,
                transferred: None,
                resumed_arrived: 0,
                resumed: [0; 3],
                resumed_transferred: None,
                spans: vec![(0, 0); usize::try_from(sc.seconds * 10).unwrap_or(0)],
                clock: 0,
                seconds,
            },
        }
    }

    pub(super) fn at(&self, ns: u64) -> Instant {
        self.t0 + Duration::from_nanos(ns)
    }

    /// Adds the controller's state from the clock to `to` to the per-second integrals.
    fn advance(&mut self, to: u64) {
        // The stored window: a reading through `Controller::window` would take a ticket.
        let window = self.c.window;
        let estimate = to_f64(self.c.rate.max().unwrap_or(0)) * 8.0 / 1e6;
        let floor = if self.c.cap == Some(INITIAL_WINDOW) {
            1.0
        } else {
            0.0
        };
        let share = to_f64(self.sender.in_flight) / to_f64(window.max(1));
        let gain = to_f64(self.c.gain.permille);
        let cap_window = self.c.cap.unwrap_or(INITIAL_WINDOW);
        let binding = match self.c.recovery {
            Some(r) if self.c.startup.ended && r.window < cap_window => 1.0,
            _ => 0.0,
        };
        let base = to_f64(self.c.base.ppm()) / 1e6;
        let probe = if self.c.probe.is_some() { 1.0 } else { 0.0 };
        while self.obs.clock < to {
            let end = to.min((self.obs.clock / 1_000_000_000 + 1) * 1_000_000_000);
            let dt = to_f64(end - self.obs.clock);
            if let Some(s) = self.obs.second(self.obs.clock) {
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
            self.obs.clock = end;
        }
    }

    /// Whether the sender has no data at `now`, and when it has again.
    fn idle_until(&self, now: u64) -> Option<u64> {
        let (from, until) = self.sc.idle?;
        (now >= nanos(from) && now < nanos(until)).then(|| nanos(until))
    }

    /// When the ACK of a packet that reaches the sender at `back` is handled: at the next multiple
    /// of the batch time, plus that batch's offset.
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

    /// quinn's `Connection::poll_transmit` for a sender that always has data: a packet goes out
    /// while in-flight data plus the packet is under the window and the pacer does not ask for a
    /// delay. A packet the probe timeout lets out skips the window check and the pacer, as
    /// quinn-proto 0.11.19 does: in `Connection::poll_transmit` both checks sit inside
    /// `loss_probes == 0`, although a comment there says that loss probes should be paced. It still
    /// takes the pacer's tokens. The window is read where quinn reads it, once for the window check
    /// and once more for the pacer, because a reading during a silence takes a ticket.
    fn transmit(&mut self, now: u64) {
        self.sender.pacing_at = None;
        let size = u64::from(self.sc.packet);
        loop {
            let probe = self.sender.pto_packets > 0;
            // quinn finds no stream data to send before it checks the window, and reports that as
            // app-limited.
            if let Some(h) = self.sc.handshake
                && now < nanos(h.bulk)
            {
                let flight = self.sender.next_number / h.packets;
                let previous_acked = flight == 0
                    || self
                        .sender
                        .largest_acked
                        .is_some_and(|n| n >= (flight - 1) * h.packets);
                if flight >= h.flights || !previous_acked {
                    // An ACK or the start of the bulk data sends again.
                    self.sender.app_limited = true;
                    self.sender.pacing_at = Some(nanos(h.bulk));
                    return;
                }
            }
            if let Some(until) = self.idle_until(now) {
                self.sender.app_limited = true;
                self.sender.pacing_at = Some(until);
                return;
            }
            if let Some((from, until, w)) = self.sc.app_limited_window
                && now >= nanos(from)
                && now < nanos(until)
                && self.sender.in_flight + size > w
            {
                self.sender.app_limited = true;
                self.sender.pacing_at = Some(nanos(until));
                return;
            }
            if self
                .sc
                .client_window
                .is_some_and(|w| self.sender.in_flight + size > w)
            {
                self.sender.app_limited = true;
                return;
            }
            self.sender.app_limited = false;
            if !probe && self.sender.in_flight + size >= self.c.window() {
                return;
            }
            let at = self.at(now);
            if !probe
                && let Some(wake) = self.sender.pacer.delay(
                    self.sender.rtt.get(),
                    size,
                    self.sc.packet,
                    self.c.window(),
                    at,
                )
            {
                let wake = nanos(wake.saturating_duration_since(self.t0));
                self.sender.pacing_at = Some(wake.max(now + 1));
                return;
            }
            if probe {
                self.sender.pto_packets -= 1;
            }
            self.sender.pacer.on_transmit(self.sc.packet);
            let packet = Packet {
                number: self.sender.next_number,
                sent: now,
                size,
            };
            self.sender.next_number += 1;
            if self.c.probe.as_ref().is_some_and(|p| p.clock().is_some())
                && let Some(count) = self.obs.probe_packets.last_mut()
            {
                *count += 1;
            }
            self.sender.in_flight += size;
            // quinn calls it once per datagram batch, after the batch's packets count as in flight.
            let sends = self.c.record.silence_sends;
            self.c.on_sent(self.at(now), size, packet.number);
            if self.c.record.silence_sends > sends {
                self.obs.silence_sends_at.push(now);
            }
            self.sender.last_sent = now;
            if let Some(s) = self.obs.second(now) {
                s.sent += size;
            }
            if let Some(span) = self.obs.span(now) {
                span.0 += 1;
            }
            match self.path.carry(&self.sc, now, size, packet.number) {
                Fate::Arrives(arrived) => {
                    if let Some(s) = self.obs.second(arrived) {
                        s.delivered += size;
                    }
                    self.obs.arrived += size;
                    if self.obs.transferred.is_none()
                        && self
                            .sc
                            .transfer
                            .is_some_and(|bytes| self.obs.arrived >= bytes)
                    {
                        self.obs.transferred = Some(arrived);
                    }
                    self.count_resumed(arrived, size);
                    if let (Some(o), Some(from)) = (self.sc.outage, self.path.outage_from)
                        && now >= from
                        && now < from + nanos(o.length)
                    {
                        self.obs.passed += 1;
                    }
                    let base_back = arrived + self.sc.path_rtt(now) / 2;
                    let delayed_back = base_back + self.sc.return_extra_delay(arrived);
                    let monotonic_back = self.sender.last_ack_at.max(delayed_back);
                    self.sender.last_ack_at = monotonic_back;
                    let back = self.batch_time(monotonic_back);
                    self.sender.pending.push_back((packet, back));
                }
                Fate::Dropped => {
                    if let Some(span) = self.obs.span(now) {
                        span.1 += 1;
                    }
                    self.sender.holes.push_back(packet);
                }
                Fate::Limited => self.sender.holes.push_back(packet),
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
        for (sum, secs) in self.obs.resumed.iter_mut().zip([1, 2, 5]) {
            if after < secs * 1_000_000_000 {
                *sum += size;
            }
        }
        self.obs.resumed_arrived += size;
        if self.obs.resumed_transferred.is_none()
            && self
                .sc
                .resumed_transfer
                .is_some_and(|bytes| self.obs.resumed_arrived >= bytes)
        {
            self.obs.resumed_transferred = Some(after);
        }
    }

    /// The share of the delivered packets sent in the minimum RTT before `now` that were
    /// acknowledged before `now`, when a probe is entered at `now`.
    fn missed_at_entry(&self, now: u64) -> f64 {
        let span = self.c.min_rtt.map_or(0, |(min, _)| nanos(min));
        let from = now.saturating_sub(span);
        let inside = |sent: u64| sent >= from && sent < now;
        let acked = self
            .obs
            .recent_acks
            .iter()
            .filter(|&&sent| inside(sent))
            .count();
        let waiting = self
            .sender
            .pending
            .iter()
            .filter(|(p, _)| inside(p.sent))
            .count();
        to_f64(u64::try_from(acked).unwrap_or(0))
            / to_f64(u64::try_from(acked + waiting).unwrap_or(0)).max(1.0)
    }

    /// quinn's `Connection::on_ack_received` for the ACKs that have reached the sender by `now`.
    /// `on_packet_acked` calls `Controller::on_ack` per packet with the RTT estimator as it was
    /// before the frame. Then come `Controller::on_end_acks`, with in-flight data after the
    /// acknowledged packets and before the lost ones, the RTT update, and `detect_lost_packets`.
    pub(super) fn ack_batch(&mut self, now: u64) {
        if let Some(o) = self.sc.outage.filter(|o| o.both && !o.in_probe) {
            let (from, to) = (nanos(o.at), nanos(o.at + o.length));
            if now >= from && now < to {
                // The ACKs of the span are lost; the receiver's first ACK after it covers them.
                let release = self.batch_time(to + self.sc.path_rtt(to) / 2);
                for entry in self.sender.pending.iter_mut() {
                    if entry.1 > now {
                        break;
                    }
                    entry.1 = release;
                }
                return;
            }
        }
        if self.sc.ack_loss > 0.0
            && to_f64(mix(self.sc.seed ^ now.wrapping_mul(0x9E37_79B9)) % 1_000_000) / 1e6
                < self.sc.ack_loss
        {
            let next = self.batch_time(now + 1);
            for entry in self.sender.pending.iter_mut() {
                if entry.1 > now {
                    break;
                }
                entry.1 = next;
            }
            return;
        }
        let at = self.at(now);
        let srtt = self.sender.rtt.get();
        let mut largest = None;
        while let Some(&(packet, back)) = self.sender.pending.front() {
            if back > now {
                break;
            }
            self.sender.pending.pop_front();
            self.sender.in_flight -= packet.size;
            let sent = self.at(packet.sent);
            let entered = self.c.probe.is_none();
            self.c
                .record_ack(at, sent, packet.size, self.sender.app_limited, srtt);
            if entered && self.c.probe.is_some() {
                self.obs.entry_missed = Some(self.missed_at_entry(now));
            }
            self.obs.recent_acks.push_back(packet.sent);
            while self
                .obs
                .recent_acks
                .front()
                .is_some_and(|&at| at + 2_000_000_000 < now)
            {
                self.obs.recent_acks.pop_front();
            }
            largest = Some(packet);
        }
        let Some(largest) = largest else {
            return;
        };
        self.sender.pto_count = 0;
        self.sender.largest_acked = Some(largest.number);
        self.c.on_end_acks(
            at,
            self.sender.in_flight,
            self.sender.app_limited,
            self.sender.largest_acked,
        );
        if let Some(permille) = self.sc.pinned_gain {
            self.c.gain.permille = permille;
            self.c.refresh();
        }
        self.trace_state(now, "acks", largest.number);
        self.sender
            .rtt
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
            self.sender.in_flight,
            self.sender.app_limited,
            self.c.probe.is_some(),
            self.c.probes.probe_due,
            self.c.probes.repeat,
        );
    }

    /// quinn's `Connection::detect_lost_packets`: a packet numbered below the largest acknowledged
    /// one is lost when it is old enough or, under a packet threshold, far enough behind. All lost
    /// bytes of one pass go to one `Controller::on_congestion_event`, with the send time of the
    /// newest lost packet. The oldest packet that is not lost yet sets the loss timer, which
    /// quinn's `on_loss_detection_timeout` serves with another pass.
    fn detect_lost(&mut self, now: u64) {
        let Some(largest) = self.sender.largest_acked else {
            return;
        };
        let (packets, time) = self.sc.loss_rule.thresholds();
        let delay = nanos(
            self.sender
                .rtt
                .conservative()
                .mul_f32(time)
                .max(TIMER_GRANULARITY),
        );
        self.sender.loss_time = None;
        let mut lost = 0;
        let mut last_sent = 0;
        while let Some(&p) = self.sender.holes.front() {
            if p.number >= largest {
                break;
            }
            let old = now.saturating_sub(p.sent) >= delay;
            let behind = packets.is_some_and(|n| largest >= p.number + n);
            if !old && !behind {
                self.sender.loss_time = Some(p.sent + delay);
                break;
            }
            self.sender.holes.pop_front();
            self.sender.in_flight -= p.size;
            lost += p.size;
            last_sent = p.sent;
        }
        if lost > 0 {
            if let Some(s) = self.obs.second(now) {
                s.lost += lost;
            }
            if self.obs.startup_end.is_none() {
                self.obs.startup_lost += lost;
            }
            self.c
                .on_congestion_event(self.at(now), self.at(last_sent), false, lost);
            self.trace_state(now, "lost bytes", lost);
        }
    }

    /// quinn's probe timeout in its simplest form; see [`Sim`].
    fn pto_at(&self) -> Option<u64> {
        if self.sender.loss_time.is_some() || self.sender.in_flight == 0 {
            return None;
        }
        let base = self.sender.rtt.get()
            + (4 * self.sender.rtt.var).max(TIMER_GRANULARITY)
            + PEER_MAX_ACK_DELAY;
        Some(
            self.sender.last_sent
                + (nanos(base) << self.sender.pto_count.min(MAX_BACKOFF_EXPONENT)),
        )
    }

    /// The next wake of the task of `silence.rs` that finds the silence due: when it is due, and
    /// not before the scenario's wait after the last such wake. The task draws its wait at random;
    /// the simulator stays deterministic and takes the longest wait, or the shortest when the
    /// scenario asks for it. `None` without the task or while the window is not full. The wakes in
    /// between find nothing and wake nothing, so they are left out.
    fn tick_at(&self) -> Option<u64> {
        if !self.sc.watch {
            return None;
        }
        let due = nanos(self.c.watch().due()?.saturating_duration_since(self.t0));
        Some(
            self.sender
                .last_tick
                .map_or(due, |last| due.max(last + nanos(self.sc.wait))),
        )
    }

    /// Notes what changed in the controller at `now`: the end of the first startup, a new base-loss
    /// reading, and the start of an outage.
    fn observe(&mut self, now: u64) {
        if self.obs.startup_end.is_none() && self.c.startup.ended {
            self.obs.startup_end = Some(now);
            self.obs.startup_end_estimate = self.c.rate.max().unwrap_or(0);
        }
        let ring = self.c.base.readings();
        if ring != self.obs.seen {
            let (len, next, readings) = ring;
            // A ring emptied after empty probes holds no new reading.
            if len > 0 {
                let newest = readings[(next + READINGS - 1) % READINGS];
                self.obs.readings.push((now, newest));
            }
            self.obs.seen = ring;
        }
        if self.c.min_rtt != self.obs.min_rtt_seen {
            if let Some((value, _)) = self.c.min_rtt {
                let lower = self.obs.min_rtt_seen.is_some_and(|(old, _)| value < old);
                self.obs.min_rtt_changes.push((now, value, lower));
            }
            self.obs.min_rtt_seen = self.c.min_rtt;
        }
        if self.c.last_closed != self.obs.closed_seen {
            self.obs.closed_seen = self.c.last_closed;
            if let Some((_, closed)) = self.c.last_closed {
                self.obs.closes.push((now, describe(closed)));
            }
        }
        let probing = self.c.probe.is_some();
        if probing
            && self
                .obs
                .probes
                .last()
                .is_none_or(|&at| at < self.obs.probe_seen)
        {
            self.obs.probes.push(now);
            self.obs.probe_packets.push(0);
            let estimate = to_f64(self.c.rate.max().unwrap_or(0)) * 8.0 / 1e6;
            let missed = self.obs.entry_missed.take().unwrap_or(0.0);
            self.obs.probe_starts.push((estimate, missed));
        }
        if !probing {
            self.obs.probe_seen = now;
        }
        if let Some(o) = self.sc.outage
            && self.path.outage_from.is_none()
            && now >= nanos(o.at)
            && (!o.in_probe || self.c.probe.as_ref().is_some_and(|p| p.clock().is_some()))
        {
            self.path.outage_from = Some(now);
        }
    }

    pub(super) fn run(mut self) -> Report {
        let end = self.sc.seconds * 1_000_000_000;
        self.transmit(0);
        loop {
            let next = [
                self.sender.pending.front().map(|&(_, back)| back),
                self.sender.loss_time,
                self.sender.pacing_at,
                self.pto_at(),
                self.tick_at(),
                self.sc
                    .unprotected_at
                    .filter(|_| !self.sender.unprotected_notified)
                    .map(nanos),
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
            if self
                .sc
                .unprotected_at
                .is_some_and(|at| !self.sender.unprotected_notified && next >= nanos(at))
            {
                self.sender.unprotected_notified = true;
                self.c.watch().note_unprotected_transition();
            }
            if self
                .sender
                .pending
                .front()
                .is_some_and(|&(_, back)| back <= next)
            {
                self.ack_batch(next);
            }
            if self.sender.loss_time.is_some_and(|t| t <= next) {
                self.detect_lost(next);
            }
            if self.pto_at().is_some_and(|t| t <= next) {
                self.sender.pto_count += 1;
                self.obs.timeouts += 1;
                self.obs.timeouts_at.push(next);
                self.sender.pto_packets += 2;
            }
            // The task's wake runs quinn's `poll_transmit`, which `transmit` below is.
            if self.tick_at().is_some_and(|t| t <= next) {
                self.sender.last_tick = Some(next);
                self.c.watch().tick(self.at(next));
            }
            self.observe(next);
            self.transmit(next);
            if self
                .sc
                .stop_window
                .is_some_and(|stop| self.c.window >= stop)
            {
                self.obs.stopped = Some(next);
                break;
            }
            if self.obs.transferred.is_some_and(|at| next >= at) {
                break;
            }
        }
        self.report()
    }
}
