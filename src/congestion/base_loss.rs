//! The path's base loss: the share of packets it drops whatever the sender sends, and the factor by
//! which the window covers it. The reasoning and the measurements behind every rule here are in
//! D117. The rules are ours.
//!
//! quinn takes an acknowledged packet out of in-flight data one round trip after it was sent, and a
//! lost one only when it declares it lost, 1.25 round trips after it was sent
//! ([`super::LOSS_TIME_THRESHOLD`], D116). With a base loss p, a window of 1.25 times the
//! bandwidth-delay product therefore delivers 1.25 (1 - p) / (1 + 0.25 p) times the estimate. Above
//! about one sixth lost that is under one, each sample is lower than the estimate, and the window
//! falls to its floor however much the path carries. So outside the startup and a probe the window
//! is multiplied by (1 + t p) / (1 - p), where t is the time threshold minus one and p is the base
//! loss, at most [`BOUND_PPM`].
//!
//! # Where the base loss is read
//!
//! Loss the sender causes by sending above a rate limit or a queue is not base loss, and the window
//! does not cover it. A window that grew with that loss would grow without end at a limiter,
//! because what it adds is lost and covered again. So the base loss is read only where the sender's
//! rate cannot cause it: during a probe, whose window is half the estimated bandwidth-delay
//! product. The startup is no such place. It sends above the path by design. Behind a buffer of
//! under ten packets the probe's own sending causes loss too, because quinn's pacer sends at least
//! ten packets at once and those bursts overflow such a buffer at any rate. This is a known limit.
//!
//! A reading counts the bytes acknowledged and the bytes lost of the packets sent in a span that
//! starts when in-flight data has fallen to the probe window and lasts 200 ms or the probe's round
//! trip, whichever is longer. The round trip is the sample of the first packet sent in that span
//! whose ACK is a reading (`min_rtt.rs`). A probe that ends without one, at the bound of
//! `min_rtt.rs`, has a span of 200 ms. No span ends at the ACK batch that ends the probe. That
//! batch comes long after when the sender has gone idle, and a span that ended there would take in
//! the idle time and the first flight after it and pass the arrival test below whatever the path
//! did. The span's end is not known until the round trip is, and until then only packets sent in
//! its first 200 ms count, since the end is never earlier. A packet sent later and acknowledged or
//! declared lost before the round trip is known is not counted, even when the end later falls after
//! it. On a path whose round trip is longer than 200 ms the round trip of a probe that holds the
//! sender comes back about one round trip after the span's start, before any packet sent after its
//! first 200 ms is acknowledged or declared lost, unless the path's delay falls by more than 200 ms
//! within the probe. So such a reading still counts one round trip of the sending under the probe
//! window. After an idle span longer than 200 ms and than the round trip of the first packet sent
//! after it, the span ends before that packet; after a shorter one the span takes in the idle time
//! and the start of the sending after it, as a span of 200 ms always did. quinn reports a loss
//! detection pass as one congestion event with the send time of the newest packet it found lost, so
//! a pass counts whole when that packet was sent in the span. The reading closes [`CLOSE_RTTS`]
//! smoothed RTTs after the later of the span's end and the ACK batch that ended the probe, for the
//! reason [`BaseLoss::close`] gives, and the next probe waits for it to close. [`Closed`] lists
//! what a closed reading can come to.
//!
//! A probe that counted fewer than [`READING_PACKETS`] is not dropped: its bytes are carried into
//! the next probe's, and the reading completes at the probe where the sum reaches them. A probe at
//! half the window counts about the estimate times 200 ms or one round trip, whichever is longer,
//! over 2 (1 + p / 4), so a sender at the 240 kB floor on an RTT of 200 ms or more counts under 100
//! packets in one probe. A probe or a completed reading that lost [`OUTAGE_PPM`] or more fell
//! mostly into an outage and is dropped. A partial outage in the only reading can still raise the
//! base loss until the next probe, and a probe can read the loss of an episode; that tail is
//! accepted. A probe during a change of path can read too much loss, because quinn does not call
//! `Controller::on_ack` while it validates a new path (quinn-proto `src/connection/mod.rs`,
//! `Connection::on_packet_acked`) and still reports the losses. This is a known limit.
//!
//! The base loss is the lowest of the last [`READINGS`] readings. Loss that comes in episodes is
//! missing from some probes, and loss that is steady shows in all of them. So a rise in the path's
//! loss takes effect once every kept reading has risen, which is up to four probes. A single
//! reading acts: waiting for a second one cost more than it saved. [`EMPTY_PROBES`] probes in a row
//! that complete no kept reading clear the kept readings and the carry.
//!
//! # A reading tests its own premise
//!
//! A probe is under the path's rate only if half the estimate is, and right after a startup behind
//! a policer with a large burst allowance it is not: the allowance lets the startup measure several
//! times the token rate. On a path that delivers 1 - p of what is sent up to a limit, sending less
//! makes less arrive only under the limit. So the reading compares the arrival rate of the packets
//! sent while the probe held its window with the arrival rate of the packets sent in the round trip
//! before the probe was entered, counted the same way by send time over the minimum RTT before
//! entry, and is kept only when the ratio is at most [`VERIFY_PPM`]. The minimum RTT is the highest
//! of three low arrivals within a second, so a single round trip can be shorter than it by up to
//! the spread of those arrivals, and a packet of that round trip that was acknowledged before entry
//! is missed. That lowers the arrival rate before entry by the share missed and raises the ratio.
//!
//! A reading that fails is judged by what was sent in the two spans, acknowledged and lost, counted
//! the same way. When the probe did not lower the sending to [`VERIFY_PPM`] of the round trip
//! before it either, as when a client holds the sender, it says nothing about the path
//! ([`Closed::Unverified`]). When it did lower the sending and the arrivals stayed, the sender was
//! above the path's rate even at the probe's, and a base loss in force is what put it there or
//! keeps it there ([`Closed::Cleared`]). That inference is wrong in two cases, where a base loss
//! that was right is cleared until the next kept reading: a lossy path behind a policer whose burst
//! allowance is half a second to two seconds of its rate, where the confirming probe falls above
//! the limit; and an episode or a partial outage in the round trip before a probe, which lowers the
//! arrivals before it. The two rules are kept for what they prevent at a limit. A probe whose rate
//! stays above a limit while the allowance that fed the arrivals before it runs out inside it could
//! pass; `line_sim` did not reproduce that case.

use std::time::{Duration, Instant};

use super::min_rtt::PROBE_TIME;

/// How many readings the base loss is the lowest of. Our own value.
pub(crate) const READINGS: usize = 4;

/// The fewest packets of the current MTU a reading must have counted to be kept. Our own value. A
/// reading of 100 packets at a quarter lost has a standard error of about 0.04.
pub(super) const READING_PACKETS: u64 = 100;

/// How many smoothed RTTs after its probe ended a reading closes ([`BaseLoss::close`]). Our own
/// value. A packet of the span is acknowledged one round trip after it was sent or declared lost
/// [`super::LOSS_DELAY_EXTRA_PERMILLE`] of a round trip after that, and the second round trip
/// leaves room for a queue.
const CLOSE_RTTS: u32 = 2;

/// After this many probes in a row that completed no kept reading, the kept readings and the
/// carried bytes are cleared and the base loss is zero until a new reading. Our own value. On a
/// path where four probes together count under [`READING_PACKETS`], a base loss once read would
/// otherwise last for the whole connection.
pub(crate) const EMPTY_PROBES: u8 = 4;

/// The highest base loss the window covers, in parts per million: 40 percent, where the window is
/// 1.83 times what it is without loss. Our own value.
const BOUND_PPM: u64 = 400_000;

/// A reading of this share or more is dropped, in parts per million: 75 percent. Most of such a
/// probe fell into an outage. Our own value. A reading between [`BOUND_PPM`] and this is kept, and
/// the base loss is held at the bound where it is used: dropping every reading above the bound left
/// a path that drops 40 percent without any reading in one of three runs of `line_sim`.
const OUTAGE_PPM: u64 = 750_000;

/// The highest ratio, in parts per million, of the probe's arrival rate to the arrival rate of the
/// round trip before it at which a reading is kept: 0.75. Our own value. A probe at half the window
/// that is under the path's rate delivers about half of what the round trip before it delivered. A
/// probe still above a rate limit delivers as much, a ratio near 1, and its loss is the sender's
/// own.
const VERIFY_PPM: u64 = 750_000;

/// The share of its bytes a startup must have lost, in parts per million, for the first probe to
/// start when it ends rather than when the minimum RTT expires: 5 percent. Our own value. Under it
/// the factor the window would take is under 1.07.
pub(super) const EARLY_PROBE_PPM: u64 = 50_000;

/// The loss share of `lost` bytes among `acked + lost`, in parts per million; `None` when the two
/// are zero or fewer than `least` bytes.
pub(crate) fn share_ppm(acked: u64, lost: u64, least: u64) -> Option<u64> {
    let bytes = u128::from(acked) + u128::from(lost);
    if bytes == 0 || bytes < u128::from(least) {
        return None;
    }
    let ppm = u128::from(lost) * 1_000_000 / bytes.max(1);
    u64::try_from(ppm).ok()
}

/// The readings of the base loss and the one in progress; see the [module documentation](super).
#[derive(Debug, Clone, Copy)]
pub(crate) struct BaseLoss {
    /// The latest readings in parts per million, oldest overwritten first.
    readings: [u64; READINGS],
    /// How many of them there are.
    len: usize,
    next: usize,
    /// The reading in progress, if any.
    reading: Option<Reading>,
    /// The round trip before the probe of the reading in progress was entered, whose arrivals the
    /// probe's are compared with.
    before: Option<Reading>,
    /// Probes in a row that completed no kept reading.
    empty: u8,
    /// The bytes acknowledged and lost of the probes since the last completed reading that counted
    /// too few bytes, carried into the next one.
    carry: (u64, u64),
    /// [`BOUND_PPM`] in tests. With it at zero and `early` at `u64::MAX`, `line_sim` runs the
    /// controller as it was before the base loss was read. A build that is not a test has neither
    /// field and uses the constants.
    #[cfg(test)]
    pub(super) bound: u64,
    /// [`EARLY_PROBE_PPM`] in tests.
    #[cfg(test)]
    pub(super) early: u64,
}

impl Default for BaseLoss {
    fn default() -> Self {
        Self {
            readings: [0; READINGS],
            len: 0,
            next: 0,
            reading: None,
            before: None,
            empty: 0,
            carry: (0, 0),
            #[cfg(test)]
            bound: BOUND_PPM,
            #[cfg(test)]
            early: EARLY_PROBE_PPM,
        }
    }
}

/// What [`BaseLoss::close`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Closed {
    /// No reading was due to close.
    No,
    /// A reading completed and was kept. `ratio_ppm` is the probe's arrival rate over the arrival
    /// rate of the round trip before it. `share_ppm` is the loss share the reading itself read,
    /// with what was carried into it, which is not the base loss in force: that is the lowest of
    /// the kept readings.
    Kept { ratio_ppm: u64, share_ppm: u64 },
    /// The probe's bytes, `own` of them, are carried, because with the carry they are still too few
    /// for a reading. `lost_ppm` is the loss share of the carried bytes including this probe's.
    /// `cleared` when this was the [`EMPTY_PROBES`]-th probe in a row without a kept reading, which
    /// emptied the carry.
    Short {
        own: u64,
        lost_ppm: u64,
        ratio_ppm: u64,
        cleared: bool,
    },
    /// What arrived in the probe did not fall below [`VERIFY_PPM`] of what arrived in the round
    /// trip before it, or nothing arrived in that round trip, and neither did what was sent, so the
    /// probe was not under the path's rate and says nothing about it. Its bytes are dropped, not
    /// carried, and it does not count as a probe without a reading. `ratio_ppm` is `None` when
    /// nothing arrived before it, and `sent_ppm` is the same ratio of what was sent.
    Unverified {
        ratio_ppm: Option<u64>,
        sent_ppm: Option<u64>,
    },
    /// What was sent in the probe fell to [`VERIFY_PPM`] of what was sent in the round trip before
    /// it or less, and what arrived did not: the sender was above the path's rate even at the
    /// probe's. The kept readings and the carry are cleared, and the base loss is zero until a new
    /// reading.
    Cleared { ratio_ppm: u64, sent_ppm: u64 },
    /// The probe or the completed reading lost [`OUTAGE_PPM`] or more and was dropped. `cleared` as
    /// for `Short`.
    Dropped { cleared: bool },
}

/// The packets sent while a probe held its window.
#[derive(Debug, Clone, Copy)]
struct Reading {
    /// When in-flight data had fallen to the probe window.
    from: Instant,
    /// The end of the span, however late the ACK batch that ends the probe; `None` while the probe
    /// does not know its round trip yet. The end is then at least [`PROBE_TIME`] after `from`, and
    /// only the packets sent before that count.
    until: Option<Instant>,
    /// What the close counts from: `until`, or the ACK batch that ended the probe when it is later.
    /// `None` until the probe has ended.
    ended: Option<Instant>,
    /// Bytes acknowledged of the packets sent in between.
    acked: u64,
    /// Bytes lost of the packets sent in between.
    lost: u64,
}

impl Reading {
    fn covers(&self, sent: Instant) -> bool {
        sent >= self.from
            && match self.until {
                Some(until) => sent < until,
                None => sent.saturating_duration_since(self.from) < PROBE_TIME,
            }
    }

    fn nanos(&self) -> u128 {
        self.until.map_or(0, |until| {
            until.saturating_duration_since(self.from).as_nanos()
        })
    }
}

impl BaseLoss {
    /// The highest base loss the window covers: [`BOUND_PPM`] (unless overridden by a unit test).
    pub(super) fn bound_ppm(&self) -> u64 {
        #[cfg(not(test))]
        {
            BOUND_PPM
        }
        #[cfg(test)]
        {
            self.bound
        }
    }

    /// The startup loss from which the first probe starts early: [`EARLY_PROBE_PPM`] (unless
    /// overridden by a unit test).
    pub(super) fn early_probe_ppm(&self) -> u64 {
        #[cfg(not(test))]
        {
            EARLY_PROBE_PPM
        }
        #[cfg(test)]
        {
            self.early
        }
    }

    /// Whether a reading is kept.
    pub(super) fn has_reading(&self) -> bool {
        self.len > 0
    }

    /// Whether the reading of the last probe has not closed yet. A new probe waits for it, since
    /// entering replaces the round trip it is compared with and beginning replaces the reading.
    pub(super) fn open(&self) -> bool {
        self.reading.is_some()
    }

    /// The base loss in parts per million: the lowest of the kept readings, at most
    /// [`BaseLoss::bound_ppm`], and zero before the first reading.
    pub(super) fn ppm(&self) -> u64 {
        self.readings[..self.len]
            .iter()
            .copied()
            .min()
            .unwrap_or(0)
            .min(self.bound_ppm())
    }

    /// Resets the stored reading ring, empty-probe streak, and carried bytes.
    fn clear_readings(&mut self) {
        self.len = 0;
        self.next = 0;
        self.empty = 0;
        self.carry = (0, 0);
    }

    /// Discards FEC-masked readings, any open reading, and carried bytes when an active FEC sender
    /// crosses its bulk ceiling into unprotected sending (D150).
    pub(super) fn clear_unprotected(&mut self) {
        self.clear_readings();
        self.reading = None;
        self.before = None;
    }

    /// Keeps a reading, in place of the oldest when there are [`READINGS`] already.
    ///
    /// A reading of [`OUTAGE_PPM`] or more is dropped. Returns whether the reading was kept.
    pub(super) fn push(&mut self, ppm: u64) -> bool {
        if ppm >= OUTAGE_PPM {
            return false;
        }
        self.readings[self.next] = ppm;
        self.next = (self.next + 1) % READINGS;
        self.len = (self.len + 1).min(READINGS);
        self.empty = 0;
        true
    }

    /// Opens, at `now` when a probe is entered, the span of the round trip before it, `span` long,
    /// whose packets are counted by send time as the reading's are. `span` is the minimum RTT, so
    /// that no packet sent in it can have been acknowledged before `now`.
    pub(super) fn enter(&mut self, now: Instant, span: Duration) {
        self.before = Some(Reading {
            from: now.checked_sub(span).unwrap_or(now),
            until: Some(now),
            ended: Some(now),
            acked: 0,
            lost: 0,
        });
    }

    /// Starts a reading of the packets sent from `from`, when in-flight data has fallen to the
    /// probe window. Its span ends at [`Self::span_ends`].
    pub(super) fn begin(&mut self, from: Instant) {
        self.reading = Some(Reading {
            from,
            until: None,
            ended: None,
            acked: 0,
            lost: 0,
        });
    }

    /// Ends the span of the reading in progress at `until`, once the probe knows its round trip.
    /// `until` is at least [`PROBE_TIME`] after `from`, so nothing counted before the call was sent
    /// after it. The close counts from `until` until the probe has ended.
    pub(super) fn span_ends(&mut self, until: Instant) {
        if let Some(reading) = &mut self.reading {
            reading.until = Some(until);
            reading.ended = Some(until);
        }
    }

    /// Records that the ACK batch at `now` ended the probe of the reading in progress. A probe that
    /// ended without its round trip has a span of [`PROBE_TIME`].
    pub(super) fn probe_ended(&mut self, now: Instant) {
        if let Some(reading) = &mut self.reading {
            let until = *reading.until.get_or_insert_with(|| {
                super::min_rtt::saturating_deadline(reading.from, PROBE_TIME)
            });
            reading.ended = Some(until.max(now));
        }
    }

    /// Counts an acknowledged packet sent at `sent`.
    pub(super) fn on_ack(&mut self, sent: Instant, bytes: u64) {
        if let Some(reading) = &mut self.reading
            && reading.covers(sent)
        {
            reading.acked = reading.acked.saturating_add(bytes);
        }
        if let Some(before) = &mut self.before
            && before.covers(sent)
        {
            before.acked = before.acked.saturating_add(bytes);
        }
    }

    /// Counts the bytes of a loss detection pass whose newest lost packet was sent at `sent`. quinn
    /// reports one pass as one congestion event with the send time of that packet alone
    /// (quinn-proto `src/connection/mod.rs`, `Connection::detect_lost_packets`), so the whole pass
    /// counts when that packet was sent while the probe held its window, or in the round trip
    /// before it.
    pub(super) fn on_loss(&mut self, sent: Instant, bytes: u64) {
        if let Some(reading) = &mut self.reading
            && reading.covers(sent)
        {
            reading.lost = reading.lost.saturating_add(bytes);
        }
        if let Some(before) = &mut self.before
            && before.covers(sent)
        {
            before.lost = before.lost.saturating_add(bytes);
        }
    }

    /// Closes the reading [`CLOSE_RTTS`] smoothed RTTs after the later of the span's end and the
    /// ACK batch that ended the probe ([`Self::probe_ended`]). quinn-proto calls
    /// `Controller::on_end_acks` for an ACK frame before it runs the loss detection that frame
    /// triggers (`Connection::on_ack_received`), so the losses of a span that an outage outlasted
    /// arrive after the batch that ends its probe. A reading completes at `least` bytes. [`Closed`]
    /// lists the outcomes.
    pub(super) fn close(&mut self, now: Instant, srtt: Duration, least: u64) -> Closed {
        let Some(reading) = self.reading else {
            return Closed::No;
        };
        let Some(ended) = reading.ended else {
            return Closed::No;
        };
        if ended
            .checked_add(srtt.saturating_mul(CLOSE_RTTS))
            .is_none_or(|due| now < due)
        {
            return Closed::No;
        }
        self.reading = None;
        let before = self.before.take();
        let own = reading.acked.saturating_add(reading.lost);
        let outage = share_ppm(reading.acked, reading.lost, 1).is_some_and(|ppm| ppm >= OUTAGE_PPM);
        // What arrived of the packets sent in the probe, per time, over what arrived of the packets
        // sent in the round trip before it, per time; and the same of what was sent, acknowledged
        // and lost.
        let rate_ratio = |probe: u64, earlier: u64| {
            let before_len = before?.nanos();
            let probe_len = reading.nanos();
            if earlier == 0 || probe_len == 0 {
                return None;
            }
            let ratio = u128::from(probe)
                .saturating_mul(before_len)
                .saturating_mul(1_000_000)
                / probe_len.saturating_mul(u128::from(earlier));
            u64::try_from(ratio).ok()
        };
        let ratio_ppm = rate_ratio(reading.acked, before.map_or(0, |b| b.acked));
        let sent_ppm = rate_ratio(own, before.map_or(0, |b| b.acked.saturating_add(b.lost)));
        let verified = ratio_ppm.is_some_and(|ratio| ratio <= VERIFY_PPM);
        if !outage && !verified {
            if let (Some(ratio_ppm), Some(sent_ppm)) = (ratio_ppm, sent_ppm)
                && sent_ppm <= VERIFY_PPM
            {
                self.clear_readings();
                return Closed::Cleared {
                    ratio_ppm,
                    sent_ppm,
                };
            }
            return Closed::Unverified {
                ratio_ppm,
                sent_ppm,
            };
        }
        let ratio_ppm = ratio_ppm.unwrap_or(0);
        // The loss share of the carry when the probe is short.
        let short = if outage {
            None
        } else {
            let acked = self.carry.0.saturating_add(reading.acked);
            let lost = self.carry.1.saturating_add(reading.lost);
            match share_ppm(acked, lost, least) {
                Some(ppm) => {
                    self.carry = (0, 0);
                    if self.push(ppm) {
                        return Closed::Kept {
                            ratio_ppm,
                            share_ppm: ppm,
                        };
                    }
                    None
                }
                None => {
                    self.carry = (acked, lost);
                    Some(share_ppm(acked, lost, 1).unwrap_or(0))
                }
            }
        };
        self.empty = self.empty.saturating_add(1);
        let cleared = self.empty >= EMPTY_PROBES;
        if cleared {
            self.clear_readings();
        }
        match short {
            Some(lost_ppm) => Closed::Short {
                own,
                lost_ppm,
                ratio_ppm,
                cleared,
            },
            None => Closed::Dropped { cleared },
        }
    }
}

#[cfg(test)]
impl BaseLoss {
    /// How many readings there are, where the next one goes, and the ring.
    pub(super) fn readings(&self) -> (usize, usize, [u64; READINGS]) {
        (self.len, self.next, self.readings)
    }

    /// Exposes internal state for Tier-1 formal BFS model checking (D169).
    pub(crate) fn state_for_tests(&self) -> (usize, usize, [u64; READINGS], u8, (u64, u64), bool) {
        (
            self.len,
            self.next,
            self.readings,
            self.empty,
            self.carry,
            self.open(),
        )
    }

    /// Runs one complete probe lifecycle and returns its [`Closed`] verdict for Tier-1 formal BFS
    /// model checking (D169).
    pub(crate) fn run_probe_for_tests(
        &mut self,
        before_acked: u64,
        before_lost: u64,
        probe_acked: u64,
        probe_lost: u64,
        least: u64,
    ) -> Closed {
        let t0 = Instant::now();
        let span = Duration::from_millis(200);
        let srtt = Duration::from_millis(50);
        self.enter(t0, span);
        if before_acked > 0 {
            self.on_ack(t0 - Duration::from_millis(100), before_acked);
        }
        if before_lost > 0 {
            self.on_loss(t0 - Duration::from_millis(100), before_lost);
        }
        let from = t0 + Duration::from_millis(10);
        self.begin(from);
        self.span_ends(from + span);
        if probe_acked > 0 {
            self.on_ack(from + Duration::from_millis(50), probe_acked);
        }
        if probe_lost > 0 {
            self.on_loss(from + Duration::from_millis(50), probe_lost);
        }
        self.probe_ended(from + span);
        self.close(from + span + srtt * CLOSE_RTTS, srtt, least)
    }

    /// Calls `ppm` for Tier-1 formal BFS model checking (D169).
    pub(crate) fn ppm_for_tests(&self) -> u64 {
        self.ppm()
    }

    /// Calls `bound_ppm` for Tier-1 formal BFS model checking (D169).
    pub(crate) fn bound_ppm_for_tests(&self) -> u64 {
        self.bound_ppm()
    }

    /// Calls `clear_unprotected` for Tier-1 formal BFS model checking (D169).
    pub(crate) fn clear_unprotected_for_tests(&mut self) {
        self.clear_unprotected();
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{BOUND_PPM, BaseLoss, OUTAGE_PPM, READINGS};

    /// Proves over 5 unconstrained symbolic `u64` readings pushed sequentially into
    /// [`BaseLoss::default`] (zero `Instant`, zero `share_ppm`, zero heap) that `push` accepts
    /// iff `p < OUTAGE_PPM`, rejected pushes leave ring state and `ppm()` unchanged, kept pushes
    /// reset `empty == 0`, `len <= READINGS`, `next < READINGS`, `ppm() <= BOUND_PPM`, a 5th kept
    /// reading overwrites the oldest slot (`p0`), and `clear_unprotected` resets `has_reading()`
    /// and `ppm()` to zero (D117, D150, D169).
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_base_loss_ring_outage_and_bound_invariants() {
        let mut base = BaseLoss::default();
        assert!(!base.has_reading());
        assert!(base.ppm() == 0);
        assert!(base.len == 0 && base.next == 0);

        let p0: u64 = kani::any();
        let p1: u64 = kani::any();
        let p2: u64 = kani::any();
        let p3: u64 = kani::any();
        let p4: u64 = kani::any();
        let inputs = [p0, p1, p2, p3, p4];

        let mut step = 0usize;
        while step < 5 {
            let p = inputs[step];
            base.empty = kani::any();
            let prev_readings = base.readings;
            let prev_len = base.len;
            let prev_next = base.next;
            let prev_ppm = base.ppm();
            let prev_empty = base.empty;

            let kept = base.push(p);
            assert!(kept == (p < OUTAGE_PPM));
            if kept {
                assert!(base.empty == 0);
                assert!(base.has_reading());
            } else {
                assert!(
                    base.readings[0] == prev_readings[0]
                        && base.readings[1] == prev_readings[1]
                        && base.readings[2] == prev_readings[2]
                        && base.readings[3] == prev_readings[3]
                );
                assert!(base.len == prev_len);
                assert!(base.next == prev_next);
                assert!(base.ppm() == prev_ppm);
                assert!(base.empty == prev_empty);
            }
            assert!(base.len <= READINGS);
            assert!(base.next < READINGS);
            assert!(base.ppm() <= BOUND_PPM);

            if step == 3 && p0 < OUTAGE_PPM && p1 < OUTAGE_PPM && p2 < OUTAGE_PPM && p3 < OUTAGE_PPM
            {
                assert!(base.len == READINGS);
                assert!(base.ppm() == p0.min(p1).min(p2).min(p3).min(BOUND_PPM));
            }
            if step == 4
                && p0 < OUTAGE_PPM
                && p1 < OUTAGE_PPM
                && p2 < OUTAGE_PPM
                && p3 < OUTAGE_PPM
                && p4 < OUTAGE_PPM
            {
                assert!(base.len == READINGS);
                assert!(base.readings[0] == p4);
                assert!(base.ppm() == p1.min(p2).min(p3).min(p4).min(BOUND_PPM));
            }

            step += 1;
        }

        base.clear_unprotected();
        assert!(!base.has_reading());
        assert!(base.ppm() == 0);
        assert!(base.len == 0 && base.next == 0 && base.empty == 0);
    }
}

#[cfg(test)]
mod tests;
