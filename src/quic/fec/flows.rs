//! The flows a layer protects: the table every layer of an endpoint shares, the handle its caller
//! holds, and each flow's receiver and timer; its sender is [`Sender`]. The sender and the
//! receiver are under locks of their own; [`Shared`] says which path takes which.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio::task::AbortHandle;

use super::now;
use super::sender::Sender;
use super::trailer::{Direction, FLOWS, Fields, Kind, Origin, TRAILER_LEN, mask_body};
use crate::fec::{Decoder, Fates, MAX_DATAGRAM, MOST, repairs};
use crate::quic::obfuscation::Keys;

/// How long a burst stays open after its first source before it closes with fewer than 32.
pub(super) const BURST_TIME: Duration = Duration::from_millis(5);

/// How old a source may be at a close for the repairs to cover it until the first reading of the
/// round trip time ([`Flow::set_age`]).
pub(super) const FIRST_AGE: Duration = Duration::from_millis(25);

/// The bounds of the age, whatever the round trip time reads.
pub(crate) const AGES: std::ops::RangeInclusive<Duration> =
    Duration::from_millis(10)..=Duration::from_millis(300);

/// Bounds the encoding-window age to three quarters of `rtt`, clamped to [`AGES`] without
/// overflowing `Duration::MAX`.
pub(crate) fn bounded_age(rtt: Duration) -> Duration {
    (rtt.saturating_mul(3) / 4).clamp(*AGES.start(), *AGES.end())
}

/// The flows of one endpoint, shared by every layer that wraps one of its sockets. Cloning it
/// shares the table.
#[derive(Clone)]
pub(crate) struct Flows(Arc<Table>);

struct Table {
    keys: Arc<Keys>,
    /// The largest datagram the end puts on the wire, trailer included ([`Flows::new`]).
    largest: AtomicUsize,
    /// The registered flows, read without the lock so that a layer with none does nothing.
    count: AtomicUsize,
    /// Registered flows whose outgoing direction currently frames trailers.
    active_senders: AtomicUsize,
    /// Registered flows whose incoming direction currently expects trailers.
    active_receivers: AtomicUsize,
    registry: Mutex<Registry>,
    /// Given only to the flows [`Flows::join`] makes: a server has no identity for a client's line.
    memory: Arc<Memory>,
}

/// The repairs per full burst the client's last flow asked of the server, and those the server
/// asked of it, which a flow the client joins starts with. Each direction expires after
/// [`crate::fec::MAX_AGE`] (`60 s`, matching `Fates::recent`) so stale high repair counts from an
/// earlier transient outage do not carry over across reconnects (D150). A client holds one flow at
/// a time except while a new connection replaces an old one; then the flow that writes last wins.
#[derive(Default)]
struct MemoryState {
    asked: Option<(Instant, u8)>,
    repairs: Option<(Instant, u8)>,
}

#[derive(Default)]
struct Memory(Mutex<MemoryState>);

impl Memory {
    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn asked_at(&self, now: Instant) -> u8 {
        self.lock()
            .asked
            .filter(|&(at, _)| now.saturating_duration_since(at) <= crate::fec::MAX_AGE)
            .map_or(0, |(_, repairs)| repairs)
    }

    fn set_asked_at(&self, repairs: u8, now: Instant) {
        self.lock().asked = Some((now, repairs));
    }

    fn repairs_at(&self, now: Instant) -> u8 {
        self.lock()
            .repairs
            .filter(|&(at, _)| now.saturating_duration_since(at) <= crate::fec::MAX_AGE)
            .map_or(0, |(_, repairs)| repairs)
    }

    fn set_repairs_at(&self, repairs: u8, now: Instant) {
        self.lock().repairs = Some((now, repairs));
    }
}

#[derive(Default)]
struct Registry {
    by_number: HashMap<u16, Arc<Shared>>,
    /// The flow that frames what is sent to each address ([`Flows::by_peer`]).
    by_peer: HashMap<SocketAddr, Arc<Shared>>,
    /// Where the server's search for a free number starts: one past the number it gave last, so a
    /// freed number is given again after every other, and late datagrams of an ended flow rarely
    /// meet a new one.
    next: u16,
}

impl Flows {
    /// An empty table whose trailers are sealed under `keys`, on an end that puts no datagram
    /// longer than `largest` bytes on the wire.
    pub(crate) fn new(keys: Arc<Keys>, largest: usize) -> Self {
        Self(Arc::new(Table {
            keys,
            largest: AtomicUsize::new(largest),
            count: AtomicUsize::new(0),
            active_senders: AtomicUsize::new(0),
            active_receivers: AtomicUsize::new(0),
            registry: Mutex::default(),
            memory: Arc::default(),
        }))
    }

    /// A table under a fixed key that frames datagrams of every length the code takes, for the
    /// tests outside `crate::quic` that need one.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::new(
            Arc::new(Keys::derive(&[7; crate::config::OBFUSCATION_KEY_LEN])),
            MAX_DATAGRAM + TRAILER_LEN,
        )
    }

    /// Lowers the largest datagram the end puts on the wire to `largest`, if that is lower. A
    /// reload of the server's `mtu_upper_bound` calls it: a lower bound holds for every connection
    /// from then on, and a higher one would not hold for the connections accepted before it.
    pub(crate) fn lower_largest(&self, largest: usize) {
        self.0.largest.fetch_min(largest, Ordering::Relaxed);
    }

    /// The largest wire datagram ceiling currently enforced by this FEC layer.
    pub(crate) fn largest(&self) -> usize {
        self.0.largest.load(Ordering::Relaxed)
    }

    /// The longest datagram the layer frames: one that the trailer keeps within the end's largest,
    /// and that the code takes.
    pub(in crate::quic) fn largest_source(&self) -> usize {
        let largest = self.0.largest.load(Ordering::Relaxed);
        largest.saturating_sub(TRAILER_LEN).min(MAX_DATAGRAM)
    }

    /// The largest framed datagram the layer expects to receive: the end's largest wire datagram,
    /// capped at [`super::SLOT`].
    pub(super) fn receive_slot(&self) -> usize {
        self.0.largest.load(Ordering::Relaxed).min(super::SLOT)
    }

    /// The server's registration: a flow under a free number and a salt drawn for it, or `None`
    /// when all 2048 numbers are taken. Needs a tokio runtime, which runs the flow's timer.
    ///
    /// The salt is 62 random bits, the most a varint carries, and gives the flow keys of its own
    /// ([`Direction`]): a datagram of an earlier flow under the same number, of another server
    /// process, or from a holder of the obfuscation key alone fails the flow's check.
    pub(crate) fn assign(&self) -> Option<Flow> {
        let mut salt = [0; 8];
        crate::tls::random_bytes(&mut salt).expect("the system's random number generator");
        let salt = u64::from_le_bytes(salt) >> 2;
        let mut registry = self.registry();
        let number = (0..FLOWS)
            .map(|offset| (registry.next + offset) % FLOWS)
            .find(|number| !registry.by_number.contains_key(number))?;
        registry.next = (number + 1) % FLOWS;
        Some(self.register(&mut registry, number, salt, Origin::Server))
    }

    /// The client's registration: a flow under the number and the salt the server gave, or `None`
    /// when the number is 2048 or more or already registered. Needs a tokio runtime, as
    /// [`Flows::assign`] does.
    ///
    /// A registered number keeps its flow. One server name may answer for two hosts, whose flows
    /// may share a number, so the flow held may be live. The client meets a number held for a
    /// connection to an earlier server process by asking again (`control::protect`).
    ///
    /// The flow starts with the table's memory: it asks the server first for what the last flow
    /// asked last ([`Flow::first_ask`]), and plans what the server asked of the last flow until the
    /// server's REPORT says otherwise. It writes both to the memory as they change.
    pub(crate) fn join(&self, number: u16, salt: u64) -> Option<Flow> {
        let mut registry = self.registry();
        (number < FLOWS && !registry.by_number.contains_key(&number))
            .then(|| self.register(&mut registry, number, salt, Origin::Client))
    }

    /// Registers flow `number` of `salt` on the end that sends as `origin`. A client's flow starts
    /// from the table's memory.
    fn register(&self, registry: &mut Registry, number: u16, salt: u64, origin: Origin) -> Flow {
        let (peer, memory) = match origin {
            Origin::Server => (Origin::Client, None),
            Origin::Client => (Origin::Server, Some(self.0.memory.clone())),
        };
        let repairs = memory.as_ref().map_or(0, |memory| memory.repairs_at(now()));
        let keys = &self.0.keys;
        let sending = Direction::new(keys, salt, origin);
        let shared = Arc::new(Shared {
            number,
            receiving: Direction::new(keys, salt, peer),
            sender: Mutex::new(Sender::new(number, keys.clone(), sending, repairs)),
            receiver: Mutex::new(Receiver::new()),
            sending_framed: AtomicBool::new(true),
            receiving_framed: AtomicBool::new(true),
            peer_lost: AtomicU64::new(0),
            peer_recovered: AtomicU64::new(0),
            opened: Notify::new(),
            #[cfg(test)]
            wakes: AtomicUsize::new(0),
            #[cfg(test)]
            readings: AtomicUsize::new(0),
        });
        registry.by_number.insert(number, shared.clone());
        self.0.count.fetch_add(1, Ordering::Release);
        self.0.active_senders.fetch_add(1, Ordering::Release);
        self.0.active_receivers.fetch_add(1, Ordering::Release);
        let timer = tokio::spawn(close_on_time(shared.clone())).abort_handle();
        let tally = Tally(Arc::new(Mutex::new(TallyState::Live(Arc::downgrade(
            &shared,
        )))));
        Flow {
            flows: self.clone(),
            shared,
            tally,
            timer,
            salt,
            peer: Mutex::default(),
            memory,
        }
    }

    pub(super) fn keys(&self) -> &Keys {
        &self.0.keys
    }

    /// Whether any flow is registered.
    pub(super) fn any(&self) -> bool {
        self.0.count.load(Ordering::Acquire) > 0
    }

    /// How many flows are currently registered.
    pub(crate) fn len(&self) -> usize {
        self.0.count.load(Ordering::Acquire)
    }

    /// Returns `(active_senders, active_receivers)` for live status snapshots (D166, D168).
    pub(crate) fn active_counts(&self) -> (usize, usize) {
        (
            self.0.active_senders.load(Ordering::Relaxed),
            self.0.active_receivers.load(Ordering::Relaxed),
        )
    }

    /// Whether any registered flow currently frames outgoing datagrams.
    pub(super) fn any_sending(&self) -> bool {
        self.0.active_senders.load(Ordering::Acquire) > 0
    }

    /// Whether any registered flow currently expects framed incoming datagrams.
    pub(super) fn any_receiving(&self) -> bool {
        self.0.active_receivers.load(Ordering::Acquire) > 0
    }

    /// Number of registered flows currently framing outgoing datagrams, for formal model checks.
    #[cfg(test)]
    pub(crate) fn active_senders_count(&self) -> usize {
        self.0.active_senders.load(Ordering::Acquire)
    }

    /// Number of registered flows currently expecting framed incoming datagrams, for formal model
    /// checks.
    #[cfg(test)]
    pub(crate) fn active_receivers_count(&self) -> usize {
        self.0.active_receivers.load(Ordering::Acquire)
    }

    /// Whether any registered flow currently frames outgoing datagrams, for formal model checks.
    #[cfg(test)]
    pub(crate) fn any_sending_for_test(&self) -> bool {
        self.any_sending()
    }

    /// Whether any registered flow currently expects framed incoming datagrams, for formal model
    /// checks.
    #[cfg(test)]
    pub(crate) fn any_receiving_for_test(&self) -> bool {
        self.any_receiving()
    }

    /// Flow number currently mapped to `peer` in `by_peer`, for formal model checks.
    #[cfg(test)]
    pub(crate) fn peer_flow_number(&self, peer: SocketAddr) -> Option<u16> {
        self.by_peer(peer).map(|shared| shared.number())
    }

    /// Whether `number` is currently registered in `by_number`, for formal model checks.
    #[cfg(test)]
    pub(crate) fn has_number(&self, number: u16) -> bool {
        self.by_number(number).is_some()
    }

    /// The flow that frames every masked datagram sent to `peer`, of whichever connection: the one
    /// that set it last, unless that flow ended or set another since, or the table forgot it
    /// ([`Flows::forget_peer`]).
    pub(super) fn by_peer(&self, peer: SocketAddr) -> Option<Arc<Shared>> {
        self.any()
            .then(|| self.registry().by_peer.get(&peer).cloned())
            .flatten()
    }

    /// Forgets which flow frames what is sent to `peer`, so it goes out unframed until a flow sets
    /// `peer` again. The flow stays registered and still receives, and it does not take `peer`
    /// back by itself. Its drop releases only an address it still holds, so an entry that a later
    /// flow set stays.
    ///
    /// The client calls it before each connection attempt. A flow of an older connection to the
    /// same address may be one the server process there no longer holds, which then reads none of
    /// the new connection's handshake. Unframed, every server process reads it, and the new
    /// connection's flow takes the address once it joins.
    pub(crate) fn forget_peer(&self, peer: SocketAddr) {
        self.registry().by_peer.remove(&peer);
    }

    pub(super) fn by_number(&self, number: u16) -> Option<Arc<Shared>> {
        self.registry().by_number.get(&number).cloned()
    }

    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.0
            .registry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// One registered flow. Dropping it ends the flow: its number and address are freed, its timer
/// ends, and its state goes with the last datagram in flight through a layer.
pub(crate) struct Flow {
    flows: Flows,
    shared: Arc<Shared>,
    /// Shared tally handle snapshotted in [`Drop`] so callers holding a [`Tally`] never pin
    /// `shared` after this flow ends (D150, D166).
    tally: Tally,
    timer: AbortHandle,
    salt: u64,
    /// The address set last, which the flow holds in the table unless a later flow set it or the
    /// table forgot it. Taken under the table's lock.
    peer: Mutex<Option<SocketAddr>>,
    /// The table's memory on a flow the client joined, `None` on the server's.
    memory: Option<Arc<Memory>>,
}

impl Flow {
    pub(crate) fn number(&self) -> u16 {
        self.shared.number
    }

    /// The salt the flow's keys are expanded with, which the server sends the client.
    pub(crate) fn salt(&self) -> u64 {
        self.salt
    }

    /// Frames under this flow every masked datagram sent to `peer`, of whichever connection, until
    /// the flow ends or sets another address, a later flow sets `peer`, or the table forgets it
    /// ([`Flows::forget_peer`]). A flow that lost the address does not take it back by itself.
    pub(crate) fn set_peer(&self, peer: SocketAddr) {
        let mut registry = self.flows.registry();
        if let Some(old) = self.peer().replace(peer) {
            release(&mut registry, old, &self.shared);
        }
        registry.by_peer.insert(peer, self.shared.clone());
    }

    fn peer(&self) -> MutexGuard<'_, Option<SocketAddr>> {
        self.peer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Attaches the connection's congestion-controller watch so ceiling cutoffs notify base-loss
    /// probing (D150).
    pub(crate) fn set_watch(&self, watch: Option<Arc<crate::congestion::Watch>>) {
        self.shared.sender().set_watch(watch);
    }

    /// Sets the repairs a full burst plans, which the peer asked for; above 32 reads as 32. The
    /// burst open now keeps what it planned.
    pub(crate) fn set_repairs(&self, repairs: u8) {
        let repairs = repairs.min(MOST);
        self.shared.sender().repairs = repairs;
        if let Some(memory) = &self.memory {
            memory.set_repairs_at(repairs, now());
        }
    }

    /// Sets the flow's ceiling: a bucket of `depth` bytes filled at `rate` bytes a second, which
    /// starts at `ceiling::DEPTH` and `ceiling::RATE`. A depth of 0 protects no burst.
    pub(crate) fn set_ceiling(&self, depth: u32, rate: u32) {
        self.shared.sender().ceiling.set(depth, rate, now());
    }

    /// Sets how old a source may be at a close for the repairs to cover it, from the connection's
    /// smoothed round trip time `rtt`: three quarters of it, held to [`AGES`]. Until the first
    /// call it is [`FIRST_AGE`].
    ///
    /// This is our own reading of RFC 8681 section 3.3, which removes a source from the encoding
    /// window "when an ADU has reached its maximum validity duration in case of a real-time flow".
    /// A recovered datagram is useful until the transport's own retransmission of it would arrive,
    /// about one round trip after the loss, so one round trip is that validity. The window is held
    /// to three quarters of it as appendix C.1 sizes the encoding window against the decoding one:
    /// "WSR = 191 is considered as a reasonable value (the resulting encoding to decoding window
    /// size ratio is then close to 0.75)". Our measurement on recorded lines agreed: a bound of a
    /// half and one of three quarters left the same residual loss within a short deadline, three
    /// quarters left less within a long one, and the whole round trip was worse in some cases.
    pub(crate) fn set_age(&self, rtt: Duration) {
        self.shared.sender().age = bounded_age(rtt);
    }

    /// This end's rule read from the fates of the peer's sources, under the receiver's lock alone.
    pub(crate) fn reading(&self) -> Reading {
        #[cfg(test)]
        self.shared.readings.fetch_add(1, Ordering::Relaxed);
        let receiver = self.shared.receiver();
        Reading {
            repairs: repairs(receiver.fates.recent(now())),
            newest: receiver.fates.highest(),
        }
    }

    /// The repairs per full burst this end asks of the peer before its rule answers: on a flow the
    /// client joined, what the table's last flow asked within [`crate::fec::MAX_AGE`]; on the
    /// server's, 0.
    pub(crate) fn first_ask(&self) -> u8 {
        self.memory
            .as_ref()
            .map_or(0, |memory| memory.asked_at(now()))
    }

    /// Records that this end asked the peer for `repairs` per full burst, updating the client
    /// table's line memory only when `remember` is `true` so startup echoes and counter-only
    /// refreshes do not extend the [`crate::fec::MAX_AGE`] TTL (D150, D171).
    pub(crate) fn asked(&self, repairs: u8, remember: bool) {
        if remember && let Some(memory) = &self.memory {
            memory.set_asked_at(repairs, now());
        }
        let counts = &mut self.shared.receiver().counts;
        counts.asked = repairs;
        counts.asked_most = counts.asked_most.max(repairs);
    }

    /// Turns outgoing wire framing on or off for this flow while holding the sender lock so
    /// concurrent sends observe the transition atomically and no pending burst or quiet repairs
    /// can emit after pausing.
    pub(crate) fn set_sending_framed(&self, active: bool) {
        let mut sender = self.shared.sender();
        sender.set_framing(active);
        if self.shared.sending_framed.swap(active, Ordering::AcqRel) != active {
            if active {
                self.flows.0.active_senders.fetch_add(1, Ordering::Release);
            } else {
                self.flows.0.active_senders.fetch_sub(1, Ordering::Release);
            }
        }
    }

    /// Turns incoming trailer inspection on or off for this flow, updating the table's active
    /// receiver count so `Protected::poll_recv` skips trailer checks once all flows are dormant.
    pub(crate) fn set_receiving_framed(&self, active: bool) {
        if self.shared.receiving_framed.swap(active, Ordering::AcqRel) != active {
            if active {
                self.flows
                    .0
                    .active_receivers
                    .fetch_add(1, Ordering::Release);
            } else {
                self.flows
                    .0
                    .active_receivers
                    .fetch_sub(1, Ordering::Release);
            }
        }
    }

    /// Re-enables incoming trailer inspection and clears the sliding fate window and decoder state
    /// while preserving cumulative settled counts.
    pub(crate) fn resume_receiving(&self) {
        self.set_receiving_framed(true);
        let mut receiver = self.shared.receiver();
        receiver.fates.reset_window();
        receiver.decoder.reset();
    }

    /// Clears the sliding fate window while preserving cumulative settled counts, used when
    /// `PolicerGuard` clamps a self-congesting repair rate.
    pub(crate) fn reset_fates_window(&self) {
        self.shared.receiver().fates.reset_window();
    }

    /// Cumulative receiver counters `(arrived, lost, recovered, repairs_received)` under the
    /// receiver lock alone, for `PolicerGuard` and peer count feedback (D150, D171).
    pub(crate) fn recv_counters(&self) -> (u64, u64, u64, u64) {
        let receiver = self.shared.receiver();
        let (arrived, lost) = receiver.fates.settled();
        (
            arrived,
            lost,
            receiver.counts.recovered,
            receiver.counts.repairs_received,
        )
    }

    /// Records cumulative downlink `(lost, recovered)` counts reported by the peer in
    /// `Message::Report`, keeping monotonic maxima without taking any lock (D171).
    pub(crate) fn record_peer_counts(&self, lost: u64, recovered: u64) {
        self.shared.peer_lost.fetch_max(lost, Ordering::Relaxed);
        self.shared
            .peer_recovered
            .fetch_max(recovered, Ordering::Relaxed);
    }

    /// What the flow did so far, read when the caller asks and still readable after the flow ends.
    pub(crate) fn tally(&self) -> Tally {
        self.tally.clone()
    }

    /// The flow's state, for the layer's tests and its seam.
    pub(super) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// Whether outgoing wire framing is currently active on this flow, for formal model checks.
    #[cfg(test)]
    pub(crate) fn is_sending_framed(&self) -> bool {
        self.shared.is_sending_framed()
    }

    /// Whether incoming trailer inspection is currently active on this flow, for formal model
    /// checks.
    #[cfg(test)]
    pub(crate) fn is_receiving_framed(&self) -> bool {
        self.shared.is_receiving_framed()
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.timer.abort();
        {
            let mut registry = self.flows.registry();
            if let Entry::Occupied(entry) = registry.by_number.entry(self.shared.number)
                && Arc::ptr_eq(entry.get(), &self.shared)
            {
                entry.remove();
                self.flows.0.count.fetch_sub(1, Ordering::Release);
                if self.shared.sending_framed.swap(false, Ordering::AcqRel) {
                    self.flows.0.active_senders.fetch_sub(1, Ordering::Release);
                }
                if self.shared.receiving_framed.swap(false, Ordering::AcqRel) {
                    self.flows
                        .0
                        .active_receivers
                        .fetch_sub(1, Ordering::Release);
                }
            }
            if let Some(peer) = *self.peer() {
                release(&mut registry, peer, &self.shared);
            }
        }
        // Snapshot after releasing the registry lock so `Registry`, `Sender`/`Receiver`, and tally
        // locks are never nested, and `Tally` stops referencing `Shared` before `self.shared` drops
        // (D150, D166).
        let counts = snapshot_counts(&self.shared);
        *self.tally.0.lock().unwrap_or_else(PoisonError::into_inner) = TallyState::Final(counts);
    }
}

/// Removes `peer` from the registry if `shared` holds it.
fn release(registry: &mut Registry, peer: SocketAddr, shared: &Arc<Shared>) {
    if let Entry::Occupied(entry) = registry.by_peer.entry(peer)
        && Arc::ptr_eq(entry.get(), shared)
    {
        entry.remove();
    }
}

/// What [`Flow::reading`] gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reading {
    /// The repairs per full burst the rule asks of the peer, from the recent fates; `None` while
    /// they are too few to judge.
    pub(crate) repairs: Option<u8>,
    /// The highest sequence number of the peer's sources that arrived, `None` before the first.
    pub(crate) newest: Option<u32>,
}

/// Backing state of [`Tally`]: weak while the [`Flow`] lives so `Tally` never keeps the flow's
/// ~800 KiB sender and receiver buffers alive past `Flow::drop`, then snapshotted on drop (D150,
/// D166).
enum TallyState {
    Live(Weak<Shared>),
    Final(Counts),
}

/// The counts of one flow, readable for as long as the caller holds it, after the flow ended too.
#[derive(Clone)]
pub(crate) struct Tally(Arc<Mutex<TallyState>>);

impl std::fmt::Debug for Tally {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.counts().fmt(f)
    }
}

/// Reads the sender's counts, then the receiver's, each under its own lock alone.
fn snapshot_counts(shared: &Shared) -> Counts {
    let sender = shared.sender().counts();
    let receiver = shared.receiver();
    let (sources_arrived, sources_lost) = receiver.fates.settled();
    Counts {
        sources_sent: sender.sources_sent,
        sources_protected: sender.sources_protected,
        sources_over: sender.sources_over,
        bursts_closed: sender.bursts_closed,
        repairs_sent: sender.repairs_sent,
        repairs_extra: sender.repairs_extra,
        repairs_refused: sender.repairs_refused,
        covered: sender.covered,
        sources_arrived,
        sources_lost,
        recovered: receiver.counts.recovered,
        repairs_received: receiver.counts.repairs_received,
        asked: receiver.counts.asked,
        asked_most: receiver.counts.asked_most,
        peer_lost: shared.peer_lost.load(Ordering::Relaxed),
        peer_recovered: shared.peer_recovered.load(Ordering::Relaxed),
    }
}

impl Tally {
    /// Reads the sender's counts, then the receiver's, each under its own lock alone while the flow
    /// is live, or returns the final snapshot captured when the flow dropped.
    pub(crate) fn counts(&self) -> Counts {
        let live = {
            let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            match &*state {
                TallyState::Final(counts) => return *counts,
                TallyState::Live(shared) => shared.upgrade(),
            }
        };
        live.map_or_else(Counts::default, |shared| snapshot_counts(&shared))
    }
}

/// What a flow did so far: this end as the sender, then the peer's sources as this end received
/// them, then what this end asked of the peer. Sources sent with R = 0 while under the ceiling are
/// `sources_sent - sources_protected - sources_over`, the mean burst is `sources_protected /
/// bursts_closed`, and the mean window is `covered / repairs_sent`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    // This end as the sender.
    /// Sources sent with a trailer.
    pub(crate) sources_sent: u64,
    /// Sources sent into a protected burst.
    pub(crate) sources_protected: u64,
    /// Sources sent outside any burst because the flow was over the ceiling.
    pub(crate) sources_over: u64,
    /// Protected bursts closed, full or on time.
    pub(crate) bursts_closed: u64,
    /// Repairs the socket took.
    pub(crate) repairs_sent: u64,
    /// The repairs among `repairs_sent` past the `ceil(R * k / 32)` of their burst of k sources:
    /// those a burst alone in its window adds, and those sent when the flow went quiet.
    pub(crate) repairs_extra: u64,
    /// Repairs the socket refused, which are dropped and never sent again.
    pub(crate) repairs_refused: u64,
    /// The sources the repairs the socket took cover, summed over those repairs: a mean above the
    /// mean burst says the windows reach back past their own burst.
    pub(crate) covered: u64,
    // The peer's sources and repairs, as this end received them.
    /// Sources the fates settled as arrived by themselves.
    pub(crate) sources_arrived: u64,
    /// Sources the fates settled as lost, the recovered among them.
    pub(crate) sources_lost: u64,
    /// Sources recovered from repairs and handed up.
    pub(crate) recovered: u64,
    /// Repairs that arrived.
    pub(crate) repairs_received: u64,
    // What this end asked of the peer.
    /// The repairs per full burst this end asked for last.
    pub(crate) asked: u8,
    /// The most repairs per full burst this end asked for.
    pub(crate) asked_most: u8,
    // What the peer reported about what this end sent.
    /// Cumulative sources the peer settled as lost on this end's outbound direction (D171).
    pub(crate) peer_lost: u64,
    /// Cumulative sources the peer recovered from this end's repairs (D171).
    pub(crate) peer_recovered: u64,
}

/// A flow as the layers and its timer reach it.
///
/// Its state is two halves, each under its own lock: the [`Sender`], which the send path and the
/// timer take, and the [`Receiver`], which the receive path takes. A close does its arithmetic and
/// sends its repairs under the sender's lock and no other: a send that closes a burst took the
/// table's lock only to find this flow and released it, and writes into a buffer of its own, not
/// under a lock (`super::Protected::try_send`). So the receive path, and a send to another flow
/// or to an address with no flow, never waits on a close. No path holds both locks, and none takes
/// the table's lock while it holds one of them.
pub(super) struct Shared {
    number: u16,
    /// The keys of what the peer sends on the flow, which a received datagram's check is verified
    /// under.
    receiving: Direction,
    sender: Mutex<Sender>,
    receiver: Mutex<Receiver>,
    /// Whether this flow currently counts toward `Table::active_senders`.
    sending_framed: AtomicBool,
    /// Whether this flow currently counts toward `Table::active_receivers`.
    receiving_framed: AtomicBool,
    /// Cumulative downlink source loss and FEC recovery counts reported by the peer (D171).
    peer_lost: AtomicU64,
    peer_recovered: AtomicU64,
    /// Woken when a burst opens, so that the timer closes it on time.
    opened: Notify,
    /// How often the timer was woken, for the tests.
    #[cfg(test)]
    pub(super) wakes: AtomicUsize,
    /// How often [`Flow::reading`] ran, for the tests.
    #[cfg(test)]
    pub(super) readings: AtomicUsize,
}

impl Shared {
    /// The flow's number, for the layer's tests.
    #[cfg(test)]
    pub(super) fn number(&self) -> u16 {
        self.number
    }

    /// Whether outgoing wire framing is currently active.
    pub(super) fn is_sending_framed(&self) -> bool {
        self.sending_framed.load(Ordering::Acquire)
    }

    /// Whether incoming trailer inspection is currently active, for tests.
    #[cfg(test)]
    pub(super) fn is_receiving_framed(&self) -> bool {
        self.receiving_framed.load(Ordering::Acquire)
    }

    pub(super) fn receiving(&self) -> &Direction {
        &self.receiving
    }

    pub(super) fn sender(&self) -> MutexGuard<'_, Sender> {
        self.sender.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn receiver(&self) -> MutexGuard<'_, Receiver> {
        self.receiver.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the flow's timer for a burst that opened, so that it closes the burst on time. The
    /// send path calls it when [`Sender::sent`] says a burst opened, still under the sender's lock.
    pub(super) fn opened(&self) {
        self.opened.notify_one();
    }

    /// When the timer has work ([`Sender::due`]). The sender's lock is released on return, before
    /// the timer waits.
    fn due(&self) -> Option<Instant> {
        self.sender().due()
    }

    /// Sends what is pending if it is due at `now`, under the sender's lock.
    fn send_if_due(&self, now: Instant) {
        self.sender().send_if_due(now);
    }
}

/// Closes each burst of `shared` [`BURST_TIME`] after its first source, unless it filled first,
/// and sends the repairs a close left once the flow has been quiet for the close's age.
///
/// The wait for a deadline also ends when a burst opens: a burst that opens while the task waits
/// for the quiet repairs is due before them. `Notify::notify_one` keeps its permit when the task is
/// not waiting, so a burst that opens between the read of the deadline and the wait is not missed.
/// An idle flow wakes the task once per close that left quiet repairs, and not after that.
async fn close_on_time(shared: Arc<Shared>) {
    let sleep = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(sleep);
    loop {
        match shared.due() {
            None => shared.opened.notified().await,
            Some(due) => {
                sleep.as_mut().reset(due.into());
                // Poll `opened` first to match `timeout_at` so an already-pending `Notify` permit
                // is consumed rather than left unconsumed if `due` has also elapsed.
                tokio::select! {
                    biased;
                    () = shared.opened.notified() => {}
                    () = &mut sleep => shared.send_if_due(now()),
                }
            }
        }
        #[cfg(test)]
        shared.wakes.fetch_add(1, Ordering::Relaxed);
    }
}

/// The receiver's fields of [`Counts`] and what this end asked of the peer.
#[derive(Default)]
struct ReceiverCounts {
    recovered: u64,
    repairs_received: u64,
    asked: u8,
    asked_most: u8,
}

/// The flow as this end receives it.
pub(super) struct Receiver {
    decoder: Decoder,
    fates: Fates,
    counts: ReceiverCounts,
}

impl Receiver {
    /// The decoder's [`Decoder::symbol_room`], then the fates' [`Fates::room`], for the test that
    /// weighs a flow.
    pub(super) fn room(&self) -> ((usize, usize), (usize, usize)) {
        (self.decoder.symbol_room(), self.fates.room())
    }

    fn new() -> Self {
        Self {
            decoder: Decoder::default(),
            fates: Fates::new(),
            counts: ReceiverCounts::default(),
        }
    }

    /// Takes source `seq` of the peer's, which arrived by itself at `now` and is handed up, and
    /// gives `recovered` each datagram it let the decoder recover.
    pub(super) fn source(
        &mut self,
        seq: u32,
        datagram: &[u8],
        now: Instant,
        mut recovered: impl FnMut(&[u8]),
    ) {
        self.fates.arrived(seq, now);
        for (_, datagram) in self.decoder.source(seq, datagram) {
            self.counts.recovered = self.counts.recovered.saturating_add(1);
            recovered(datagram);
        }
    }

    /// Takes the peer's repair of `fields` whose body is `body`, masked under `direction`, and
    /// gives `recovered` each datagram it let the decoder recover. The symbol is the length field
    /// from the trailer, then the body unmasked; a body longer than any datagram is no symbol.
    pub(super) fn repair(
        &mut self,
        direction: &Direction,
        fields: Fields,
        body: &[u8],
        mut recovered: impl FnMut(&[u8]),
    ) {
        let Kind::Repair {
            size,
            index,
            length,
        } = fields.kind
        else {
            return;
        };
        self.counts.repairs_received = self.counts.repairs_received.saturating_add(1);
        let Some(symbol_len) = body
            .len()
            .checked_add(2)
            .filter(|&len| len <= MAX_DATAGRAM + 2)
        else {
            return;
        };
        for (_, datagram) in
            self.decoder
                .repair_with(fields.seq, size, index, symbol_len, |symbol| {
                    let (head, rest) = symbol.split_at_mut(2);
                    head.copy_from_slice(&length);
                    rest.copy_from_slice(body);
                    mask_body(direction, fields, rest);
                })
        {
            self.counts.recovered = self.counts.recovered.saturating_add(1);
            recovered(datagram);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fec::Encoder;

    /// `ReceiverCounts::recovered` and `repairs_received` saturate at `u64::MAX` instead of
    /// overflowing on both repair-triggered and source-triggered recoveries.
    #[test]
    fn receiver_counts_saturate_at_u64_max() {
        let keys = Keys::derive(&[7u8; 32]);
        let direction = Direction::new(&keys, 42, Origin::Client);
        let now = Instant::now();

        let mut receiver = Receiver::new();
        receiver.counts.recovered = u64::MAX;
        receiver.counts.repairs_received = u64::MAX;

        // Burst 1: deliver source 1 then repair, triggering recovery inside `Receiver::repair`.
        let mut encoder = Encoder::default();
        encoder.open(2);
        encoder.push(0, b"alpha-0", now);
        encoder.push(1, b"beta-1", now);
        let (window, _) = encoder.close(now, FIRST_AGE);
        let repair1 = encoder.repairs(&window).next().expect("burst 1 repair");
        let (len1, raw1) = repair1.symbol.split_at(2);
        let fields1 = Fields {
            flow: 1,
            seq: repair1.first,
            kind: Kind::Repair {
                size: repair1.size,
                index: repair1.index,
                length: [len1[0], len1[1]],
            },
        };
        let mut body1 = raw1.to_vec();
        mask_body(&direction, fields1, &mut body1);

        let mut got = Vec::new();
        receiver.source(1, b"beta-1", now, |d| got.push(d.to_vec()));
        receiver.repair(&direction, fields1, &body1, |d| got.push(d.to_vec()));
        assert_eq!(got, vec![b"alpha-0".to_vec()]);
        assert_eq!(receiver.counts.repairs_received, u64::MAX);
        assert_eq!(receiver.counts.recovered, u64::MAX);

        // Burst 2: deliver repair then source 3, triggering recovery inside `Receiver::source`.
        let mut encoder2 = Encoder::default();
        encoder2.open(2);
        encoder2.push(2, b"gamma-2", now);
        encoder2.push(3, b"delta-3", now);
        let (window2, _) = encoder2.close(now, FIRST_AGE);
        let repair2 = encoder2.repairs(&window2).next().expect("burst 2 repair");
        let (len2, raw2) = repair2.symbol.split_at(2);
        let fields2 = Fields {
            flow: 1,
            seq: repair2.first,
            kind: Kind::Repair {
                size: repair2.size,
                index: repair2.index,
                length: [len2[0], len2[1]],
            },
        };
        let mut body2 = raw2.to_vec();
        mask_body(&direction, fields2, &mut body2);

        got.clear();
        receiver.repair(&direction, fields2, &body2, |d| got.push(d.to_vec()));
        receiver.source(3, b"delta-3", now, |d| got.push(d.to_vec()));
        assert_eq!(got, vec![b"gamma-2".to_vec()]);
        assert_eq!(receiver.counts.repairs_received, u64::MAX);
        assert_eq!(receiver.counts.recovered, u64::MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn memory_expires_after_max_age() {
        let base = Instant::now();
        let mem = Memory::default();
        mem.set_asked_at(8, base);
        mem.set_repairs_at(16, base);
        assert_eq!(mem.asked_at(base + crate::fec::MAX_AGE), 8);
        assert_eq!(mem.repairs_at(base + crate::fec::MAX_AGE), 16);
        assert_eq!(
            mem.asked_at(base + crate::fec::MAX_AGE + Duration::from_nanos(1)),
            0
        );
        assert_eq!(
            mem.repairs_at(base + crate::fec::MAX_AGE + Duration::from_nanos(1)),
            0
        );

        let flows = Flows::for_tests();
        let first = flows.join(1, 0).expect("free flow");
        first.asked(8, true);
        first.set_repairs(16);
        drop(first);

        // Halfway through TTL, an unremembered startup echo / counter-only flush must not extend
        // the `MAX_AGE` deadline while still recording the flow's local `asked` counts.
        tokio::time::advance(crate::fec::MAX_AGE / 2).await;
        let middle = flows.join(2, 0).expect("free flow");
        assert_eq!(middle.first_ask(), 8);
        assert_eq!(middle.shared().sender().repairs, 16);
        middle.asked(8, false);
        assert_eq!(middle.tally().counts().asked, 8);
        assert_eq!(middle.tally().counts().asked_most, 8);
        drop(middle);

        // Exactly at `MAX_AGE` from the original write: still valid.
        tokio::time::advance(crate::fec::MAX_AGE / 2).await;
        let at_edge = flows.join(3, 0).expect("free flow");
        assert_eq!(at_edge.first_ask(), 8);
        assert_eq!(at_edge.shared().sender().repairs, 16);
        drop(at_edge);

        // 1 ns past `MAX_AGE`: expired despite the unremembered `asked(8, false)` at T/2.
        tokio::time::advance(Duration::from_nanos(1)).await;
        let expired = flows.join(4, 0).expect("free flow");
        assert_eq!(expired.first_ask(), 0);
        assert_eq!(expired.shared().sender().repairs, 0);
    }
}
