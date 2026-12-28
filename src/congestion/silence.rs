//! A packet past the window now and then, while the window is full and no ACK arrives.
//!
//! # Why
//!
//! While in-flight data fills the window, quinn sends no stream data but in the probes of its probe
//! timeout, two packets per expiry. In quinn-proto 0.11.19 `Connection::poll_transmit` checks the
//! window only before an ack-eliciting packet while `loss_probes` is zero; besides the probes, what
//! still goes out is what is not checked: ACK-only packets, MTU probes and path challenges, none of
//! which carries the peer's data. RFC 9002 section 6.2.1 doubles the timeout at each expiry: "When
//! a PTO timer expires, the PTO backoff MUST be increased, resulting in the PTO period being set to
//! twice its current value." quinn resets the backoff only when an ACK arrives
//! (`Connection::on_ack_received`). Its period is `(pto_base + max_ack_delay)` times
//! `2^pto_count`, where `pto_base` is the smoothed RTT plus four RTT variations, at least 1 ms.
//! With a first period of 0.2 s the expiries fall 0.2, 0.6, 1.4, 3.0, 6.2, 12.6, 25.4 and 51 s
//! after the last ACK. So after an outage the path is back but nothing reaches the peer until the
//! next expiry: in the lab, 25.7 to 26.3 s after the start of an outage of 15 or of 25 s on a path
//! of 60 ms. An outage of D seconds costs up to D more. One that outlasts 25.4 s waits for the
//! expiry at 51 s, so under an idle timeout shorter than that, such as Surge's 30 s, it lasts until
//! the idle timeout closes the connection.
//!
//! # The rule
//!
//! The limit is [`SILENCE`] or two smoothed RTTs, whichever is longer. When the window has been
//! full for the limit and no ACK has arrived in that time, [`Bbr`](super::Bbr) answers quinn's next
//! reading of the window with `u64::MAX`, and the stored window after it. quinn reads the window
//! once per datagram at its congestion check and once more for its pacer after the check has
//! passed, so one datagram goes out past the window: the next one quinn builds, stream data with
//! the ACK frames quinn has pending. The next such datagram is due a limit after it, and a silence
//! gets at most [`SENDS_PER_SILENCE`] of them. The window, the estimate and every other state of
//! the controller are untouched. A window that is not full has no silence: the time the silence is
//! due is cleared, and a ticket issued before is dropped, whenever in-flight data or the window
//! leaves room.
//!
//! When the path is back, the first such datagram is acknowledged and quinn resets its backoff.
//! volto turns quinn's packet threshold off and sets its time threshold to 1.25
//! ([`LOSS_TIME_THRESHOLD`](super::LOSS_TIME_THRESHOLD)), so the same ACK batch declares lost each
//! earlier packet sent more than 1.25 times the larger of the smoothed and the latest RTT before
//! it. After a short sample that is every packet of the outage. After a long one, when the packet
//! acknowledged was sent during the outage, the packets sent past the window in that last span stay
//! in flight until the threshold passes for them.
//!
//! The probe timeout stays as RFC 9002 has it, but quinn counts it from its last ack-eliciting
//! packet, so each send past the window puts quinn's next expiry later. Once the expiries are
//! further apart than the sends, from about the third on a path of 60 ms, quinn sends no probe of
//! its own while the rule sends. That matters because quinn's probes are the only packets it cuts
//! to the minimum MTU of 1200 bytes, and a path that comes back with a smaller MTU drops every
//! full-size packet of the rule. So the rule stops after [`SENDS_PER_SILENCE`] sends, and quinn's
//! timer then expires at its current period after the last of them, about 1.6 s on a path of 60
//! ms, and doubles from there.
//!
//! That sets the rule's reach. The silence counts from the later of the last ACK batch and the time
//! the window became full. The first send comes 1.0 to 2.5 s into it, and the next ones a limit
//! apart or more: 1.0 to 1.5 s with the shortest limit, and up to about 2.5 s when a look lands
//! within the driver's latency before the silence is due. So the 20th lands about 20 to 31 s into
//! the silence. The rule covers outages up to about 20 s that begin while data is queued; see "The
//! premise" for one that begins with nothing queued. One that ends after the last send waits for
//! quinn's next expiry, which doubles from about 1.6 s. In the line simulator with the shortest
//! wait, on a path of 60 ms, the 20th send came 20 s into an outage of 24 s, quinn's expiries 1.8
//! and 5.6 s after it, and the first packet after the outage 1.6 to 1.7 s after its end.
//!
//! # RFC 9002 and RFC 8085
//!
//! RFC 9002 section 7: "An endpoint MUST NOT send a packet if it would cause bytes_in_flight (see
//! Appendix B.2) to be larger than the congestion window, unless the packet is sent on a PTO timer
//! expiration (see Section 6.2) or when entering recovery (see Section 7.3.2)." And: "If a sender
//! uses a different controller than that specified in this document, the chosen controller MUST
//! conform to the congestion control guidelines specified in Section 3.1 of \[RFC8085\]." RFC 8085
//! section 3.1.1: "expiry of the timer MUST be interpreted as an indication of congestion in the
//! network, causing the sending rate to be adapted to a safe conservative rate". Section 3.1.3, of
//! a destination that sends no return traffic: "Such applications SHOULD NOT send more than one UDP
//! datagram every 3 seconds and SHOULD use an even less aggressive rate when possible."
//!
//! This rule sends past the congestion window outside the two cases the first MUST names, it keeps
//! sending at the same rate while no ACK comes, and that rate is one datagram every 1.0 to 1.5 s.
//! That is a deliberate departure from both RFCs. It is bounded: one datagram per send, a send at
//! most every limit, the limit at least two smoothed RTTs, and at most [`SENDS_PER_SILENCE`] sends
//! per silence. Under the server's `silence_sends = false` the task issues no ticket, so the server
//! behaves as RFC 9002 has it.
//!
//! # The premise
//!
//! A window that has been full for a second without an ACK means that the path or its ACK direction
//! is down, or that the peer has stopped acknowledging. A packet now and then costs the path
//! nothing then. Where that is false: a round trip longer than a second gives one packet per wait
//! until the first ACK, and the limit is two smoothed RTTs once there is one; a receiver that is
//! alive and acknowledges late gets a packet early that it would have got anyway; a peer that is
//! gone gets [`SENDS_PER_SILENCE`] packets in the first 20 to 31 s; a path in overload that drops
//! everything gets one packet per wait more than quinn's probes, up to the same count. A sender
//! whose window is not full has no silence, so the rule does not act.
//!
//! The rule does not cover a silence that begins with nothing queued, as when the last window of a
//! transfer is already in flight. quinn reads the window only when it has ack-eliciting data to
//! send, so no reading takes the ticket, nothing goes past the window, and the wait is quinn's
//! probe timeout as before. The task then issues one ticket and wakes the driver once, and again
//! only after something took that ticket without sending: a reading of the connection's statistics
//! does, and the server reads them a few times while a tunnel waits for its last bytes to be
//! acknowledged. Each such reading costs one ticket, one wake a limit later, and one of the
//! silence's sends when the next batch of any kind goes out.
//!
//! # How the controller learns the time
//!
//! quinn reads the window with no time argument, and only when its connection's driver runs: on a
//! received packet, on one of its own timers, or on a wake. During an outage of both directions
//! none of these comes until the next expiry, which can be as far off as the time since the last
//! ACK; during an outage of one direction the peer's packets still wake it, but not on any
//! schedule. So a task per connection ([`run`]) looks at the silence after each wait. On a look
//! that finds the silence due and no ticket open it adds one to a count of tickets and wakes
//! quinn's driver through a call that changes nothing in quinn's state. The next reading of the
//! window takes the ticket. A look that finds a ticket open does nothing more: a wake that led to
//! no reading is not repeated, because quinn reads the window by itself once it has data to send.
//! The count, the tickets taken and the time the silence is due are atomics in [`Watch`], which
//! the controller and the task share. In the tests that build the controller alone, and under a
//! server's `silence_sends = false`, which runs the task without tickets, no ticket is ever issued
//! and the rule never acts.
//!
//! The same task watches for a panic in the controller: [`Watch`] also carries the flag that the
//! boundary of `super::guard` raises, and [`run`] returns when it is raised, so that
//! `src/conn.rs` at the server, and `src/client/link.rs` in `bauta`, closes the connection. That
//! is why both run the task under `bbr` whether or not the rule is on.
//!
//! Each wait is drawn anew, uniformly from 1.0 to 1.5 s ([`INTERVAL`] plus up to [`SPREAD`]). With
//! a fixed wait a peer that stops answering would get a full-size packet at an exact period, which
//! someone who drops a connection's packets on purpose could read, and no ordinary QUIC stack shows
//! one.
//!
//! The task asks the connection for its current controller at each look, because quinn builds a
//! new controller when the peer's address changes, and keeps the old one with the old path when
//! that path had been validated. Only a rebinding to another port of the same IPv4 address clones
//! the controller instead, so the old and the new share one [`Watch`] and keep their own counts. If
//! quinn then restores the old path, its controller takes at most the one ticket open per reading,
//! but it has its own count of sends, so one silence can then get more than [`SENDS_PER_SILENCE`]
//! sends, and its count of tickets taken is stale, so its next batch counts as a send. Each look
//! clones the controller under the connection's lock: one allocation of the size of
//! [`Guarded`](super::Guarded), at most 1472 bytes, a copy, and the clone of two `Arc`s of one
//! [`Watch`], all freed at once. The controller owns nothing else on the heap. The task looks once
//! more when it starts. `src/conn.rs` spawns the task only under `bbr`; under another controller
//! `current` would answer `None` and the task would end at its first look. Otherwise the task ends
//! when its connection's handler returns and drops it, or when the controller fails.
//!
//! On the hot path [`Silence::window`] costs one comparison when the window is not full, and two
//! relaxed atomic loads more when it is. Each ACK batch costs one atomic load and two stores.
//!
//! # Which readings take a ticket
//!
//! A reading takes the ticket whatever it then does. quinn reads the window in four places: the
//! congestion check before each datagram, the pacer once that check has passed,
//! `Connection::stats`, and `Pacer::new` when a path is cloned for a rebinding. The pacer's
//! reading follows the check's in the same datagram, so it finds the ticket taken. A ticket taken
//! by a reading that sent nothing, by the pacer's check blocking the datagram or by one of the
//! other two readers, is lost, and the next look issues another, because the time the silence is
//! due has not moved. In volto `stats` is read at the close, at the first authentication
//! (`AuthGate::mark_on`), by the receive check of a connection that has not authenticated, every
//! quarter of the delivery budget while a finished stream waits for its ACK, and on an oversize
//! datagram; none of them logs the window. A ticket that no reading takes stays open until one
//! does: when quinn has nothing ack-eliciting to send it does not check the window, and the next
//! datagram of stream data takes the ticket.
//!
//! A send is counted past the window ([`Silence::on_sent`], the record's `silence_sends`) when a
//! ticket was taken since the last datagram batch or ACK batch, so the count is of batches. So a
//! ticket taken by a reading that sent nothing makes the next batch count as a send, an ACK-only
//! batch or a batch of quinn's probes: it uses one of the [`SENDS_PER_SILENCE`] sends and sets the
//! next one due a limit later.
//!
//! # Whether the window is full
//!
//! The controller counts in-flight data itself, because quinn does not pass it to `window`: what
//! the latest ACK batch left in flight, less the bytes declared lost since, plus the bytes sent
//! since. The count serves only to decide whether the window is full, never what the answer lets
//! out. It can be low by an MTU probe sent since the last ACK batch, which quinn counts in flight
//! and does not report to `on_sent`, by up to one packet. quinn blocks a datagram with up to two
//! segments to send, the datagram and the packet it has built and not yet counted. So the window is
//! full when the count plus [`FULL_SLACK`] packets reaches it. After a migration the count can be
//! low by more: quinn reports, with the losses of the current path, the bytes lost on the previous
//! one, which were never in this count. Until the next ACK batch the rule then does not act.
//!
//! ACK-only datagrams, which quinn reports to `on_sent` and does not count in flight, would make
//! the count high by some 50 bytes each, and a connection that only receives sends nothing else: it
//! would reach a full window between two ACK batches. So a batch smaller than half a packet is not
//! added to the count ([`COUNTED_FROM_PERMILLE`]). Small ack-eliciting batches are left out with
//! them: a PING, a short datagram of a tunnel, a short piece of stream data. quinn counts those in
//! flight, so the count is low by the sum of them sent since the last ACK batch, the direction in
//! which the rule does not act. On a connection that carries many small flows beside a transfer the
//! window can then look not full when a silence begins. quinn's own probes are 1200 bytes and are
//! counted, so each expiry of its timer brings the count nearer, and the rule starts after one of
//! the early expiries, one limit later. The count can still be high by a lost MTU probe, which
//! quinn does not report. Then the controller sees a full window where quinn has room: the task
//! issues one ticket and wakes the driver once, a reading that would have passed takes the ticket,
//! and `silence_sends` counts a send that was not past the window. The reading still lets out one
//! datagram past the stored window at most. The next ACK batch sets the count again.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// The shortest silence after which a packet is sent past the window. Above the gap between ACKs
/// of any path the server carries bulk data on, and later than quinn's first two expiries on a path
/// of 60 ms (0.2 and 0.6 s), which cover a short outage without help.
pub(crate) const SILENCE: Duration = Duration::from_secs(1);

/// The most sends past the window in one silence, from one ACK batch to the next. After them
/// quinn's own probes, cut to the minimum MTU, go out again; see "The rule".
pub(crate) const SENDS_PER_SILENCE: u64 = 20;

/// The packets by which in-flight data as the controller counts it may be under the window and the
/// window still be full; see "Whether the window is full".
const FULL_SLACK: u64 = 3;

/// The share of a packet, in per mille, from which a batch is added to in-flight data as the
/// controller counts it: half. A smaller batch is taken for ACK-only datagrams, which quinn reports
/// to `on_sent` and does not count in flight; see "Whether the window is full".
const COUNTED_FROM_PERMILLE: u64 = 500;

/// The shortest wait of the task of a connection between two looks at the silence. Not longer than
/// [`SILENCE`], so a silence of the shortest limit is served within one wait.
pub(super) const INTERVAL: Duration = Duration::from_secs(1);

/// How much longer than [`INTERVAL`] a wait can be; see "How the controller learns the time".
const SPREAD: Duration = Duration::from_millis(500);

/// The longest wait of the task, and so the longest time after the path is back before the next
/// packet past the window goes out.
#[cfg(test)]
pub(super) const LONGEST_WAIT: Duration = INTERVAL.saturating_add(SPREAD);

/// Per-task SplitMix64 generator seeded once from AWS-LC so [`run`] draws uniform `1.0..=1.5 s`
/// waits without invoking `RAND_bytes` on every tick across idle connections. Falls back to the
/// longest wait if seeding fails.
struct WaitRng(Option<u64>);

impl WaitRng {
    fn new() -> Self {
        let mut seed = [0_u8; 8];
        let state = crate::tls::random_bytes(&mut seed)
            .ok()
            .map(|()| u64::from_le_bytes(seed));
        Self(state)
    }

    fn next_wait(&mut self) -> Duration {
        let max = INTERVAL.saturating_add(SPREAD);
        let Some(state) = &mut self.0 else {
            return max;
        };
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let (Ok(lo), Ok(hi)) = (
            u64::try_from(INTERVAL.as_micros()),
            u64::try_from(max.as_micros()),
        ) else {
            return max;
        };
        Duration::from_micros(crate::jitter::sample_u64(lo, hi, z))
    }
}

/// What the controller and the task of its connection share.
#[derive(Debug)]
pub(crate) struct Watch {
    /// What the time below counts from: when the controller was built.
    base: Instant,
    /// When the silence is due, in microseconds after `base`. `u64::MAX` while the window is not
    /// full and after the last send a silence may have.
    due: AtomicU64,
    /// Looks that found the silence due.
    tickets: AtomicU64,
    /// The count of tickets as the latest reading that took them found it, or as the controller
    /// dropped them.
    taken: AtomicU64,
    /// Whether a panic has failed the controller (`super::guard`).
    failed: AtomicBool,
    /// Woken when `failed` is set, so that the task does not wait for its next look.
    failure: Notify,
    /// Set once the connection's task has closed the connection of a failed controller
    /// ([`Failure::release_window`]).
    closing: AtomicBool,
    /// Incremented each time an active FEC sender crosses its bulk ceiling into unprotected sending
    /// so `Bbr` clears stale FEC-masked base-loss readings and probes the unmasked path (D150).
    unprotected_epoch: AtomicU64,
    /// Read-only mirror of `Bbr`'s latched `Startup`-overshoot state (armed once `Startup` fills
    /// the congestion window or grows `cap` past `INITIAL_WINDOW`, cleared when `Startup` ends) so
    /// the FEC sender skips framing during `Startup` capacity discovery without affecting short
    /// fetches or interactive traffic.
    startup_overshoot: AtomicBool,
}

impl Watch {
    fn new(base: Instant) -> Self {
        Self {
            base,
            due: AtomicU64::new(u64::MAX),
            tickets: AtomicU64::new(0),
            taken: AtomicU64::new(0),
            failed: AtomicBool::new(false),
            failure: Notify::new(),
            closing: AtomicBool::new(false),
            unprotected_epoch: AtomicU64::new(0),
            startup_overshoot: AtomicBool::new(false),
        }
    }

    /// Updates the read-only latched `Startup`-overshoot observer mirror.
    pub(crate) fn set_startup_overshoot(&self, overshoot: bool) {
        self.startup_overshoot.store(overshoot, Ordering::Relaxed);
    }

    /// Whether `Bbr` is currently inside a latched `Startup`-overshoot span.
    pub(crate) fn startup_overshoot(&self) -> bool {
        self.startup_overshoot.load(Ordering::Relaxed)
    }

    /// Records that an active FEC sender crossed its bulk ceiling into unprotected sending (D150).
    pub(crate) fn note_unprotected_transition(&self) {
        self.unprotected_epoch.fetch_add(1, Ordering::Relaxed);
    }

    /// The count of active-to-unprotected FEC ceiling transitions recorded on this controller.
    pub(crate) fn unprotected_epoch(&self) -> u64 {
        self.unprotected_epoch.load(Ordering::Relaxed)
    }

    /// When the controller was built: what the times here count from.
    pub(super) fn base(&self) -> Instant {
        self.base
    }

    /// Records that a panic has failed the controller, and wakes the task. `notify_one` keeps a
    /// permit when the task is not waiting yet, so the wake is not lost.
    pub(super) fn fail(&self) {
        self.failed.store(true, Ordering::Relaxed);
        self.failure.notify_one();
    }

    /// Whether a panic has failed the controller.
    pub(super) fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    /// Whether the connection of the failed controller has been closed, so that its window no
    /// longer holds anything back ([`Failure::release_window`]).
    pub(super) fn closing(&self) -> bool {
        self.closing.load(Ordering::Relaxed)
    }

    fn micros(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.base).as_micros()).unwrap_or(u64::MAX)
    }

    /// Issues a ticket when the silence is due at `now` and no ticket is open, and returns whether
    /// it did. The caller then wakes the connection's driver, so that quinn reads the window. An
    /// open ticket is taken by the next reading, which quinn makes by itself once it has data to
    /// send, so a wake that led to no reading is not repeated.
    ///
    /// The task runs without quinn's lock, so a look can fall inside the driver's work, in three
    /// places. Between the load of the due time and the issue, an ACK batch leaves one ticket open
    /// in the silence it starts. Between the reading that took a ticket and the `on_sent` that
    /// moves the due time, a look issues a ticket that the next reading takes, counted as a second
    /// send. Between two readings of one `poll_transmit`, a look issues a ticket that the second
    /// reading takes, in the same batch. Each costs one datagram more past the window; each place
    /// lasts microseconds against a look every 1.0 to 1.5 s, so about once in 1e5 sends.
    pub(crate) fn tick(&self, now: Instant) -> bool {
        if self.micros(now) < self.due.load(Ordering::Relaxed) {
            return false;
        }
        if self.tickets.load(Ordering::Relaxed) != self.taken.load(Ordering::Relaxed) {
            return false;
        }
        self.tickets.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Whether a silence ticket has been issued and not yet taken by a reading of the window.
    /// `Connection::stats` reads the controller's window, so callers polling `stats()` skip the
    /// read while a ticket is open and waiting for quinn's driver.
    pub(crate) fn has_open_ticket(&self) -> bool {
        self.tickets.load(Ordering::Relaxed) != self.taken.load(Ordering::Relaxed)
    }

    /// When the silence is due, or `None` while it is not. For the line simulator and formal model
    /// checks (D169).
    #[cfg(test)]
    pub(crate) fn due(&self) -> Option<Instant> {
        let due = self.due.load(Ordering::Relaxed);
        (due != u64::MAX).then(|| saturating_add_std_instant(self.base, Duration::from_micros(due)))
    }

    /// Current `(tickets, taken)` atomic counters, for formal model checks (D169).
    #[cfg(test)]
    pub(crate) fn tickets_and_taken(&self) -> (u64, u64) {
        (
            self.tickets.load(Ordering::Relaxed),
            self.taken.load(Ordering::Relaxed),
        )
    }

    /// Opens a silence ticket directly, for unit tests verifying that `stats()` callers skip the
    /// read while a ticket is open.
    #[cfg(test)]
    pub(crate) fn open_ticket_for_test(&self) {
        self.tickets.fetch_add(1, Ordering::Relaxed);
    }

    /// Sets the silence due a limit after `now`, or clears it with `None`.
    fn set_due(&self, after: Option<(Instant, Duration)>) {
        let due = after.map_or(u64::MAX, |(now, limit)| {
            let limit = u64::try_from(limit.as_micros()).unwrap_or(u64::MAX);
            self.micros(now).saturating_add(limit)
        });
        self.due.store(due, Ordering::Relaxed);
    }

    /// Drops every ticket issued so far, and returns the count of them.
    fn drop_tickets(&self) -> u64 {
        let tickets = self.tickets.load(Ordering::Relaxed);
        self.taken.store(tickets, Ordering::Relaxed);
        tickets
    }
}

/// How the task of [`run`] ended.
#[derive(Debug)]
pub(crate) enum Ended {
    /// A panic failed the controller of the connection's current path (`super::guard`).
    Failed(Failure),
    /// The connection runs a controller other than `bbr`.
    Other,
}

/// A controller that a panic failed, as the task of [`run`] hands it to the code that closes its
/// connection.
#[derive(Debug)]
pub(crate) struct Failure(Arc<Watch>);

impl Failure {
    /// Lets the failed controller's window hold nothing back: from now on it answers `u64::MAX`
    /// rather than `super::guard::FAILED_WINDOW`. Called right after the connection has been
    /// closed, and followed by a wake of quinn's driver, which the close may already have run
    /// while the window still held.
    ///
    /// The reason is the CONNECTION_CLOSE. quinn-proto 0.11.19 `Connection::poll_transmit` runs
    /// its congestion check before it writes the close, and it checks whenever the Data space has
    /// something ack-eliciting to send, which stream data queued before the close still is. A
    /// closed connection ignores the ACKs that would take packets out of flight. So with one full
    /// packet in flight the failed window of two packets would hold the close for good, and the
    /// peer would learn of the end only at its idle timeout.
    ///
    /// After the close quinn writes only ACK and CONNECTION_CLOSE frames, so no stream data passes
    /// the open window. quinn's congestion check adds a packet to the bytes in flight and compares
    /// the sum with the window, which cannot reach `u64::MAX`. Its pacer clamps its burst to 10 to
    /// 256 packets whatever the window, and does not pace above `u32::MAX` (`Pacer::delay`). The
    /// other readings of the window are statistics.
    ///
    /// The flag is set after the close and not before it, so that no queued stream data leaves
    /// past the open window while the connection is still open.
    pub(crate) fn release_window(&self) {
        self.0.closing.store(true, Ordering::Relaxed);
    }
}

/// Looks at the silence of the connection's current controller after each `1.0..=1.5 s` wait, and
/// calls `wake` when the look issued a ticket, when `tickets` is set. `current` answers the
/// [`Watch`] of that controller, `None` under a controller other than `bbr`, which ends the task
/// with [`Ended::Other`]. The task ends with [`Ended::Failed`] when a look finds the controller
/// failed by a panic, or as soon as the controller it last looked at fails; otherwise it runs until
/// it is dropped. The time is Tokio's, which quinn's Tokio runtime also hands the controller.
///
/// It looks once before the first wait, to have a [`Watch`] whose failure it can wait on, and then
/// once after each wait.
pub(crate) async fn run(
    mut current: impl FnMut() -> Option<Arc<Watch>>,
    tickets: bool,
    wake: impl Fn(),
) -> Ended {
    let Some(mut watch) = current() else {
        return Ended::Other;
    };
    let mut rng = WaitRng::new();
    let sleep = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(sleep);
    loop {
        if watch.failed() {
            return Ended::Failed(Failure(watch));
        }
        sleep.as_mut().reset(saturating_add_instant(
            tokio::time::Instant::now(),
            rng.next_wait(),
        ));
        tokio::select! {
            () = &mut sleep => {}
            () = watch.failure.notified() => return Ended::Failed(Failure(watch)),
        }
        let Some(now_current) = current() else {
            return Ended::Other;
        };
        watch = now_current;
        if watch.failed() {
            return Ended::Failed(Failure(watch));
        }
        if tickets && watch.tick(tokio::time::Instant::now().into_std()) {
            wake();
        }
    }
}

/// The controller's side of the rule; see the [module documentation](self).
#[derive(Debug, Clone)]
pub(crate) struct Silence {
    watch: Arc<Watch>,
    /// In-flight data as the controller counts it; see "Whether the window is full".
    in_flight: u64,
    /// The count of tickets taken at the last datagram batch or ACK batch, or when the tickets
    /// were last dropped.
    used: u64,
    /// Whether the window was full at the last change of in-flight data or of the window.
    full: bool,
    /// The silence limit: [`SILENCE`] or two smoothed RTTs, whichever is longer.
    limit: Duration,
    /// The sends past the window since the last ACK batch.
    sends: u64,
    /// The time of the latest event, for a change of the window that comes with no time.
    last: Instant,
    /// The latest [`Watch::unprotected_epoch`] value already handed off to `Bbr`.
    unprotected_epoch: u64,
}

impl Silence {
    pub(crate) fn new(base: Instant) -> Self {
        Self {
            watch: Arc::new(Watch::new(base)),
            in_flight: 0,
            used: 0,
            full: false,
            limit: SILENCE,
            sends: 0,
            last: base,
            unprotected_epoch: 0,
        }
    }

    /// Returns whether the FEC sender crossed into unprotected sending since the last handoff, and
    /// advances the observed epoch when it did.
    pub(crate) fn take_unprotected_transition(&mut self) -> bool {
        let epoch = self.watch.unprotected_epoch();
        if epoch == self.unprotected_epoch {
            return false;
        }
        self.unprotected_epoch = epoch;
        true
    }

    /// The state the task of the connection needs.
    pub(crate) fn watch(&self) -> Arc<Watch> {
        Arc::clone(&self.watch)
    }

    /// Whether the congestion window was full at the latest update.
    pub(crate) fn is_full(&self) -> bool {
        self.full
    }

    /// Updates the read-only `Startup`-overshoot observer on the shared [`Watch`].
    pub(crate) fn set_startup_overshoot(&self, overshoot: bool) {
        self.watch.set_startup_overshoot(overshoot);
    }

    /// What the controller answers a reading of `window`, the window it has stored: `u64::MAX` when
    /// the window is full, the silence has sends left and a ticket is open, which the reading then
    /// takes; the stored window otherwise.
    pub(crate) fn window(&self, window: u64) -> u64 {
        if !self.full || self.sends >= SENDS_PER_SILENCE {
            return window;
        }
        let tickets = self.watch.tickets.load(Ordering::Relaxed);
        if tickets == self.watch.taken.load(Ordering::Relaxed) {
            return window;
        }
        self.watch.taken.store(tickets, Ordering::Relaxed);
        u64::MAX
    }

    /// Counts a batch of `bytes` sent at `now`, and returns whether it was sent past the window:
    /// whether a reading took a ticket since the last batch. Such a send sets the next one due a
    /// limit later, or never again in this silence after its last send. A batch smaller than half
    /// a packet counts as such a send but is not added to in-flight data.
    pub(crate) fn on_sent(&mut self, now: Instant, bytes: u64, window: u64, mtu: u64) -> bool {
        let taken = self.watch.taken.load(Ordering::Relaxed);
        let past = taken != self.used;
        if past {
            self.used = taken;
            self.sends += 1;
            let left = self.sends < SENDS_PER_SILENCE;
            self.watch.set_due(left.then_some((now, self.limit)));
        }
        if bytes.saturating_mul(1000) >= mtu.saturating_mul(COUNTED_FROM_PERMILLE) {
            self.in_flight = self.in_flight.saturating_add(bytes);
        }
        self.update(now, window, mtu);
        past
    }

    /// Takes quinn's in-flight data at the end of an ACK batch at `now`, and closes the silence:
    /// the tickets issued so far are dropped, the count of sends starts again, and the limit counts
    /// from `now` if the window is still full.
    pub(crate) fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        srtt: Duration,
        window: u64,
        mtu: u64,
    ) {
        self.in_flight = in_flight;
        self.used = self.watch.drop_tickets();
        self.limit = SILENCE.max(srtt.saturating_mul(2));
        self.sends = 0;
        self.last = now;
        self.full = is_full(self.in_flight, window, mtu);
        self.watch.set_due(self.full.then_some((now, self.limit)));
    }

    /// Takes `bytes` declared lost at `now` out of in-flight data.
    pub(crate) fn on_lost(&mut self, now: Instant, bytes: u64, window: u64, mtu: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        self.update(now, window, mtu);
    }

    /// Takes a window that changed with no event of its own, at the time of the latest event.
    pub(crate) fn on_window(&mut self, window: u64, mtu: u64) {
        self.update(self.last, window, mtu);
    }

    /// Slack packets added to `in_flight` when testing whether the congestion window is full
    /// (D158, D169).
    #[cfg(kani)]
    pub(crate) const FULL_SLACK_PACKETS: u64 = FULL_SLACK;

    /// Organic bytes in flight after subtracting `silence_bytes_in_flight` probes sent past the
    /// window so silence probes cannot self-sustain a full-window signal (D158, D169).
    #[cfg(kani)]
    pub(crate) const fn counted_in_flight(
        bytes_in_flight: u64,
        silence_bytes_in_flight: u64,
    ) -> u64 {
        bytes_in_flight.saturating_sub(silence_bytes_in_flight)
    }

    /// Pure window-fullness predicate matching [`is_full`] (D158, D169).
    #[cfg(kani)]
    pub(crate) const fn is_full_window(in_flight: u64, window: u64, mtu: u64) -> bool {
        is_full(in_flight, window, mtu)
    }

    /// Current sends past the window in this silence, for formal model checks (D169).
    #[cfg(test)]
    pub(crate) fn sends(&self) -> u64 {
        self.sends
    }

    /// Current tracked in-flight bytes, for formal model checks (D169).
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> u64 {
        self.in_flight
    }

    /// Current silence limit duration, for formal model checks (D169).
    #[cfg(test)]
    pub(crate) fn limit(&self) -> Duration {
        self.limit
    }

    /// When the window has become full at `now`, sets the silence due a limit later; when it has
    /// left room, clears it. Either way a ticket issued before belongs to no silence and is
    /// dropped.
    fn update(&mut self, now: Instant, window: u64, mtu: u64) {
        self.last = now;
        let full = is_full(self.in_flight, window, mtu);
        if full == self.full {
            return;
        }
        self.full = full;
        self.used = self.watch.drop_tickets();
        let due = full && self.sends < SENDS_PER_SILENCE;
        self.watch.set_due(due.then_some((now, self.limit)));
    }
}

/// Whether `in_flight` as the controller counts it fills `window`; see "Whether the window is
/// full".
const fn is_full(in_flight: u64, window: u64, mtu: u64) -> bool {
    in_flight.saturating_add(FULL_SLACK.saturating_mul(mtu)) >= window
}

/// Adds `delta` to `now`, clamping by halving `delta` on overflow so `overflow-checks = true`
/// never panics and a saturated deadline stays far in the future instead of firing at `now`.
fn saturating_add_instant(now: tokio::time::Instant, mut delta: Duration) -> tokio::time::Instant {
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

/// `std::time::Instant` counterpart to [`saturating_add_instant`] for test observers.
#[cfg(test)]
fn saturating_add_std_instant(now: Instant, mut delta: Duration) -> Instant {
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

#[cfg(test)]
mod tests;

#[cfg(test)]
mod deadline_tests {
    use std::time::Duration;

    use super::{is_full, saturating_add_instant};

    #[test]
    fn silence_arithmetic_handles_extreme_inputs_without_panicking() {
        let now = tokio::time::Instant::now();
        assert!(saturating_add_instant(now, Duration::MAX) > now);
        assert!(is_full(0, u64::MAX, u64::MAX));
    }
}
