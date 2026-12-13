//! The flows a layer protects: the table every layer of an endpoint shares, the handle its caller
//! holds, and each flow's sender, receiver and timer. The sender and the receiver are under locks
//! of their own; [`Shared`] says which path takes which.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio::task::AbortHandle;

use super::ceiling::Bucket;
use super::now;
use super::trailer::{Direction, FLOWS, Fields, Kind, Origin, TRAILER_LEN, frame, mask_body};
use crate::fec::{Decoder, Encoder, Fates, MAX_DATAGRAM, MOST, Repair, Window, add, repairs};
use crate::quic::obfuscation::Keys;
use crate::quicapi::AsyncUdpSocket;
use crate::quicapi::udp::Transmit;

/// How long a burst stays open after its first source before it closes with fewer than 32.
pub(super) const BURST_TIME: Duration = Duration::from_millis(5);

/// How old a source may be at a close for the repairs to cover it until the first reading of the
/// round trip time ([`Flow::set_age`]).
pub(super) const FIRST_AGE: Duration = Duration::from_millis(25);

/// The bounds of the age, whatever the round trip time reads.
const AGES: std::ops::RangeInclusive<Duration> =
    Duration::from_millis(10)..=Duration::from_millis(300);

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
    registry: Mutex<Registry>,
    /// Given only to the flows [`Flows::join`] makes: a server has no identity for a client's line.
    memory: Arc<Memory>,
}

/// The repairs per full burst the client's last flow asked of the server, and those the server
/// asked of it, which a flow the client joins starts with. Nothing expires them: a new connection
/// runs on the same line. A client holds one flow at a time except while a new connection replaces
/// an old one; then the flow that writes last wins.
#[derive(Default)]
struct Memory {
    asked: AtomicU8,
    repairs: AtomicU8,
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

    /// The longest datagram the layer frames: one that the trailer keeps within the end's largest,
    /// and that the code takes.
    pub(super) fn largest_source(&self) -> usize {
        let largest = self.0.largest.load(Ordering::Relaxed);
        largest.saturating_sub(TRAILER_LEN).min(MAX_DATAGRAM)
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
        let repairs = memory
            .as_ref()
            .map_or(0, |memory| memory.repairs.load(Ordering::Relaxed));
        let keys = &self.0.keys;
        let shared = Arc::new(Shared {
            number,
            keys: keys.clone(),
            sending: Direction::new(keys, salt, origin),
            receiving: Direction::new(keys, salt, peer),
            sender: Mutex::new(Sender::new(now(), repairs)),
            receiver: Mutex::new(Receiver::new()),
            opened: Notify::new(),
            #[cfg(test)]
            wakes: AtomicUsize::new(0),
            #[cfg(test)]
            readings: AtomicUsize::new(0),
        });
        registry.by_number.insert(number, shared.clone());
        self.0.count.fetch_add(1, Ordering::Release);
        let timer = tokio::spawn(close_on_time(shared.clone())).abort_handle();
        Flow {
            flows: self.clone(),
            shared,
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

    /// Sets the repairs a full burst plans, which the peer asked for; above 32 reads as 32. The
    /// burst open now keeps what it planned.
    pub(crate) fn set_repairs(&self, repairs: u8) {
        let repairs = repairs.min(MOST);
        self.shared.sender().repairs = repairs;
        if let Some(memory) = &self.memory {
            memory.repairs.store(repairs, Ordering::Relaxed);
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
        self.shared.sender().age = (rtt * 3 / 4).clamp(*AGES.start(), *AGES.end());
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
    /// client joined, what the table's last flow asked last; on the server's, 0.
    pub(crate) fn first_ask(&self) -> u8 {
        self.memory
            .as_ref()
            .map_or(0, |memory| memory.asked.load(Ordering::Relaxed))
    }

    /// Records that this end asked the peer for `repairs` per full burst.
    pub(crate) fn asked(&self, repairs: u8) {
        if let Some(memory) = &self.memory {
            memory.asked.store(repairs, Ordering::Relaxed);
        }
        let counts = &mut self.shared.receiver().counts;
        counts.asked = repairs;
        counts.asked_most = counts.asked_most.max(repairs);
    }

    /// What the flow did so far, read when the caller asks and still readable after the flow ends.
    pub(crate) fn tally(&self) -> Tally {
        Tally(self.shared.clone())
    }

    /// The flow's state, for the layer's tests.
    #[cfg(test)]
    pub(super) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.timer.abort();
        let mut registry = self.flows.registry();
        if let Entry::Occupied(entry) = registry.by_number.entry(self.shared.number)
            && Arc::ptr_eq(entry.get(), &self.shared)
        {
            entry.remove();
            self.flows.0.count.fetch_sub(1, Ordering::Release);
        }
        if let Some(peer) = *self.peer() {
            release(&mut registry, peer, &self.shared);
        }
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

/// The counts of one flow, readable for as long as the caller holds it, after the flow ended too.
#[derive(Clone)]
pub(crate) struct Tally(Arc<Shared>);

/// Shows the counts.
impl std::fmt::Debug for Tally {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.counts().fmt(f)
    }
}

impl Tally {
    /// Reads the sender's counts, then the receiver's, each under its own lock alone.
    pub(crate) fn counts(&self) -> Counts {
        let sender = self.0.sender().counts;
        let receiver = self.0.receiver();
        let (sources_arrived, sources_lost) = receiver.fates.settled();
        Counts {
            sources_arrived,
            sources_lost,
            recovered: receiver.counts.recovered,
            repairs_received: receiver.counts.repairs_received,
            asked: receiver.counts.asked,
            asked_most: receiver.counts.asked_most,
            ..sender
        }
    }
}

/// What a flow did so far: this end as the sender, then the peer's sources as this end received
/// them, then what this end asked of the peer. Sources sent with R = 0 are `sources_sent -
/// sources_protected - sources_over`, the mean burst is `sources_protected / bursts_closed`, and
/// the mean window is `covered / repairs_sent`.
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
    /// The fields key of every flow of the table.
    keys: Arc<Keys>,
    /// The keys of what this end sends on the flow.
    sending: Direction,
    /// The keys of what the peer sends on the flow, which a received datagram's check is verified
    /// under.
    receiving: Direction,
    sender: Mutex<Sender>,
    receiver: Mutex<Receiver>,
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
    pub(super) fn number(&self) -> u16 {
        self.number
    }

    pub(super) fn sending(&self) -> &Direction {
        &self.sending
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

    /// Takes the sources of a transmit that `route` carried, framed from `sender.next` on: consumes
    /// their sequence numbers and drains the ceiling. A source opens a burst only while R is above
    /// 0 and the flow is not over the ceiling; an open burst takes every source until it closes.
    /// Any source cancels the repairs the last close left for the flow going quiet.
    pub(super) fn sent<'a>(
        &self,
        sender: &mut Sender,
        datagrams: impl Iterator<Item = &'a [u8]>,
        route: &Route,
        now: Instant,
    ) {
        // An open burst's repairs go through the socket of its last source, so a burst that one of
        // these sources fills sends them through `route`.
        if let Some(Pending {
            route: last,
            stage: Stage::Open,
            ..
        }) = &mut sender.pending
        {
            *last = route.clone();
        }
        for datagram in datagrams {
            sender
                .pending
                .take_if(|pending| matches!(pending.stage, Stage::Quiet(_)));
            let over = sender.ceiling.drain(datagram.len(), now);
            if sender.pending.is_none() && sender.repairs > 0 && !over {
                sender.encoder.open(sender.repairs);
                sender.pending = Some(Pending {
                    due: now + BURST_TIME,
                    route: route.clone(),
                    paid: 0,
                    stage: Stage::Open,
                });
                self.opened.notify_one();
            }
            if let Some(pending) = &mut sender.pending {
                pending.paid += datagram.len();
                sender.encoder.push(sender.next, datagram, now);
                sender.counts.sources_protected += 1;
                if sender.encoder.is_full() {
                    sender.send_pending(self, now);
                }
            } else if over {
                sender.counts.sources_over += 1;
            }
            sender.next = add(sender.next, 1);
            sender.counts.sources_sent += 1;
        }
    }

    /// When the timer has work: the open burst's close, or the repairs the last close left for the
    /// flow going quiet.
    fn due(&self) -> Option<Instant> {
        self.sender().pending.as_ref().map(|pending| pending.due)
    }

    /// Sends what is pending if it is due at `now`.
    fn send_if_due(&self, now: Instant) {
        let mut sender = self.sender();
        if sender
            .pending
            .as_ref()
            .is_some_and(|pending| pending.due <= now)
        {
            sender.send_pending(self, now);
        }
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
    loop {
        match shared.due() {
            None => shared.opened.notified().await,
            Some(due) => {
                let opened = shared.opened.notified();
                if tokio::time::timeout_at(due.into(), opened).await.is_err() {
                    shared.send_if_due(now());
                }
            }
        }
        #[cfg(test)]
        shared.wakes.fetch_add(1, Ordering::Relaxed);
    }
}

/// The socket a source went out through, and where to; a burst's repairs follow its last source.
#[derive(Clone)]
pub(super) struct Route {
    pub(super) socket: Arc<dyn AsyncUdpSocket>,
    pub(super) destination: SocketAddr,
    pub(super) src_ip: Option<IpAddr>,
}

/// What a sender's timer waits for: an open burst, or the repairs its close left for the flow
/// going quiet. A source cancels the second before it can open a burst.
pub(super) struct Pending {
    /// When the timer acts: the burst's close, or the quiet repairs.
    due: Instant,
    /// The route of the burst's last source, which its repairs take.
    route: Route,
    /// The bytes of the burst's sources that its repairs may still take without draining the
    /// ceiling.
    paid: usize,
    stage: Stage,
}

enum Stage {
    /// The burst is open and takes every source.
    Open,
    /// The burst is closed and left these repairs for the flow going quiet.
    Quiet(Window),
}

/// The repairs of one call, framed in the sender's `scratch`.
struct Framed {
    /// The length of each on the wire, 0 when there are none: its trailer and a body as long as
    /// the longest source of its window.
    each: usize,
    /// The sources their window covers.
    size: u8,
    /// How many are not extra; they come before the extra ones.
    ordinary: usize,
}

/// The flow as this end sends it.
pub(super) struct Sender {
    /// The repairs a full burst plans, 0..=32; with 0 no burst opens.
    repairs: u8,
    /// How old a source may be at a close for the repairs to cover it.
    pub(super) age: Duration,
    /// The sequence number of the next source.
    pub(super) next: u32,
    encoder: Encoder,
    pub(super) pending: Option<Pending>,
    ceiling: Bucket,
    /// The repairs of a close, or of the flow going quiet, with their trailers, kept so that a
    /// close allocates nothing once it has grown to the largest.
    scratch: Vec<u8>,
    /// The sender's fields of [`Counts`]; the others stay 0.
    counts: Counts,
}

impl Sender {
    /// A sender that plans `repairs` per full burst until the peer asks otherwise.
    fn new(now: Instant, repairs: u8) -> Self {
        Self {
            repairs,
            age: FIRST_AGE,
            next: 0,
            encoder: Encoder::default(),
            pending: None,
            ceiling: Bucket::new(now),
            scratch: Vec::new(),
            counts: Counts::default(),
        }
    }

    /// Sends the pending repairs of `flow`, whose sender this is, at `now`: those of the open
    /// burst, which it closes, or those its close left for the flow going quiet. A close that
    /// leaves quiet repairs holds them due one age after `now`, the age it used for its window.
    fn send_pending(&mut self, flow: &Shared, now: Instant) {
        let Some(mut pending) = self.pending.take() else {
            return;
        };
        let (window, quiet) = match pending.stage {
            Stage::Open => {
                self.counts.bursts_closed += 1;
                self.encoder.close(now, self.age)
            }
            Stage::Quiet(window) => (window, None),
        };
        let framed = frame_repairs(flow, self.encoder.repairs(&window), &mut self.scratch);
        self.transmit(&pending.route, &framed, &mut pending.paid, now);
        self.pending = quiet.map(|window| Pending {
            due: now + self.age,
            stage: Stage::Quiet(window),
            ..pending
        });
    }

    /// Sends the repairs framed in `scratch` through `route` at `now`, as one transmit of equal
    /// segments where the socket takes several. A repair the socket refuses is counted and dropped.
    /// The bodies of those the socket takes are paid from `paid` as far as it goes, and drain the
    /// ceiling by the rest (`super::ceiling`). They go out whatever the bucket holds: a drain that
    /// finds it short puts the flow over the ceiling, so no burst opens after this one until it
    /// refills, and the ceiling's bound allows for the one burst.
    fn transmit(&mut self, route: &Route, framed: &Framed, paid: &mut usize, now: Instant) {
        let each = framed.each;
        if each == 0 {
            return;
        }
        let batch = each * route.socket.max_transmit_segments().max(1);
        let mut before = 0;
        for contents in self.scratch.chunks(batch) {
            let count = contents.len() / each;
            let transmit = Transmit {
                destination: route.destination,
                ecn: None,
                contents,
                segment_size: (count > 1).then_some(each),
                src_ip: route.src_ip,
            };
            let ordinary = framed.ordinary.saturating_sub(before).min(count);
            let extra = u64::try_from(count - ordinary).unwrap_or(u64::MAX);
            before += count;
            let bodies = count * (each - TRAILER_LEN);
            let count = u64::try_from(count).unwrap_or(u64::MAX);
            if route.socket.try_send(&transmit).is_ok() {
                if bodies > *paid {
                    self.ceiling.drain(bodies - *paid, now);
                }
                *paid = paid.saturating_sub(bodies);
                self.counts.repairs_sent += count;
                self.counts.repairs_extra += extra;
                self.counts.covered += count * u64::from(framed.size);
            } else {
                self.counts.repairs_refused += count;
            }
        }
    }
}

/// Frames `repairs`, which share one window, of `flow` into `scratch`, each followed by its
/// trailer.
fn frame_repairs<'a>(
    flow: &Shared,
    repairs: impl Iterator<Item = Repair<'a>>,
    scratch: &mut Vec<u8>,
) -> Framed {
    scratch.clear();
    let mut framed = Framed {
        each: 0,
        size: 0,
        ordinary: 0,
    };
    for repair in repairs {
        // The length field goes into the trailer, so a repair is as long on the wire as the
        // longest source of its window.
        let (length, body) = repair.symbol.split_at(2);
        let kind = Kind::Repair {
            size: repair.size,
            index: repair.index,
            length: [length[0], length[1]],
        };
        let fields = Fields {
            flow: flow.number,
            seq: repair.first,
            kind,
        };
        frame(&flow.keys, &flow.sending, body, fields, scratch);
        (framed.each, framed.size) = (body.len() + TRAILER_LEN, repair.size);
        framed.ordinary += usize::from(!repair.extra);
    }
    framed
}

/// The flow as this end receives it.
pub(super) struct Receiver {
    decoder: Decoder,
    fates: Fates,
    /// The receiver's fields of [`Counts`] and what this end asked of the peer; the others stay 0.
    counts: Counts,
}

impl Receiver {
    fn new() -> Self {
        Self {
            decoder: Decoder::default(),
            fates: Fates::new(),
            counts: Counts::default(),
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
            self.counts.recovered += 1;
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
        self.counts.repairs_received += 1;
        let mut symbol = [0; MAX_DATAGRAM + 2];
        let Some(symbol) = symbol.get_mut(..2 + body.len()) else {
            return;
        };
        let (head, rest) = symbol.split_at_mut(2);
        head.copy_from_slice(&length);
        rest.copy_from_slice(body);
        mask_body(direction, fields, rest);
        for (_, datagram) in self.decoder.repair(fields.seq, size, index, symbol) {
            self.counts.recovered += 1;
            recovered(datagram);
        }
    }
}
