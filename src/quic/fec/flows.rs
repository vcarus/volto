//! The flows a layer protects: the table every layer of an endpoint shares, the handle its caller
//! holds, and each flow's sender, receiver and timer.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio::task::AbortHandle;

use super::ceiling::Bucket;
use super::now;
use super::trailer::{FLOWS, Fields, Kind, TRAILER_LEN, frame, mask_body};
use crate::fec::{Decoder, Encoder, Fates, MAX_DATAGRAM, MOST, add, repairs};
use crate::quic::obfuscation::Keys;
use crate::quicapi::AsyncUdpSocket;
use crate::quicapi::udp::Transmit;

/// How long a block stays open after its first source before it closes with fewer than 32.
pub(super) const BLOCK_TIME: Duration = Duration::from_millis(5);

/// The flows of one endpoint, shared by every layer that wraps one of its sockets. Cloning it
/// shares the table.
#[derive(Clone)]
pub(crate) struct Flows(Arc<Table>);

struct Table {
    keys: Arc<Keys>,
    /// The registered flows, read without the lock so that a layer with none does nothing.
    count: AtomicUsize,
    registry: Mutex<Registry>,
}

#[derive(Default)]
struct Registry {
    by_number: HashMap<u16, Arc<Shared>>,
    /// The flow that set each address last.
    by_peer: HashMap<SocketAddr, Arc<Shared>>,
    /// Where the server's search for a free number starts: one past the number it gave last, so a
    /// freed number is given again after every other, and late datagrams of an ended flow rarely
    /// meet a new one.
    next: u16,
}

impl Flows {
    /// An empty table whose trailers are sealed under `keys`.
    pub(crate) fn new(keys: Arc<Keys>) -> Self {
        Self(Arc::new(Table {
            keys,
            count: AtomicUsize::new(0),
            registry: Mutex::default(),
        }))
    }

    /// A table under a fixed key, for the tests outside `crate::quic` that need one.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::new(Arc::new(Keys::derive(
            &[7; crate::config::OBFUSCATION_KEY_LEN],
        )))
    }

    /// The server's registration: a flow under a free number, or `None` when all 4096 are taken.
    /// Needs a tokio runtime, which runs the flow's timer.
    pub(crate) fn assign(&self) -> Option<Flow> {
        let mut registry = self.registry();
        let number = (0..FLOWS)
            .map(|offset| (registry.next + offset) % FLOWS)
            .find(|number| !registry.by_number.contains_key(number))?;
        registry.next = (number + 1) % FLOWS;
        Some(self.register(&mut registry, number))
    }

    /// The client's registration: a flow under the number the server gave, or `None` when the
    /// number is 4096 or more or already registered. Needs a tokio runtime, as
    /// [`Flows::assign`] does.
    pub(crate) fn join(&self, number: u16) -> Option<Flow> {
        let mut registry = self.registry();
        (number < FLOWS && !registry.by_number.contains_key(&number))
            .then(|| self.register(&mut registry, number))
    }

    fn register(&self, registry: &mut Registry, number: u16) -> Flow {
        let shared = Arc::new(Shared {
            number,
            keys: self.0.keys.clone(),
            state: Mutex::new(State::new(now())),
            opened: Notify::new(),
            #[cfg(test)]
            wakes: AtomicUsize::new(0),
        });
        registry.by_number.insert(number, shared.clone());
        self.0.count.fetch_add(1, Ordering::Release);
        let timer = tokio::spawn(close_on_time(shared.clone())).abort_handle();
        Flow {
            flows: self.clone(),
            shared,
            timer,
        }
    }

    pub(super) fn keys(&self) -> &Keys {
        &self.0.keys
    }

    /// Whether any flow is registered.
    pub(super) fn any(&self) -> bool {
        self.0.count.load(Ordering::Acquire) > 0
    }

    /// The flow that set `peer` last.
    pub(super) fn by_peer(&self, peer: SocketAddr) -> Option<Arc<Shared>> {
        self.any()
            .then(|| self.registry().by_peer.get(&peer).cloned())
            .flatten()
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
}

impl Flow {
    pub(crate) fn number(&self) -> u16 {
        self.shared.number
    }

    /// Sends the flow's datagrams to `peer` framed, and hands its recovered datagrams up as from
    /// `peer`. The address belongs to the flow that set it last; another flow that set it before
    /// sends unframed until it sets one again.
    pub(crate) fn set_peer(&self, peer: SocketAddr) {
        let mut registry = self.flows.registry();
        if let Some(old) = self.shared.state().peer.replace(peer) {
            release(&mut registry, old, &self.shared);
        }
        registry.by_peer.insert(peer, self.shared.clone());
    }

    /// Sets the repairs a full block plans, which the peer asked for; above 32 reads as 32. The
    /// block open now keeps what it planned.
    pub(crate) fn set_repairs(&self, repairs: u8) {
        self.shared.state().repairs = repairs.min(MOST);
    }

    /// Sets the flow's ceiling: a bucket of `depth` bytes filled at `rate` bytes a second, which
    /// starts at `ceiling::DEPTH` and `ceiling::RATE`. A depth of 0 protects no block.
    pub(crate) fn set_ceiling(&self, depth: u32, rate: u32) {
        self.shared.state().ceiling.set(depth, rate, now());
    }

    /// The repairs per full block this end's rule asks of the peer, from the recent fates of the
    /// peer's sources; `None` while they are too few to judge.
    pub(crate) fn wanted(&self) -> Option<u8> {
        repairs(self.shared.state().fates.recent(now()))
    }

    /// Records that this end asked the peer for `repairs` per full block.
    pub(crate) fn asked(&self, repairs: u8) {
        let counts = &mut self.shared.state().counts;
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
        if let Some(peer) = self.shared.state().peer {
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
    pub(crate) fn counts(&self) -> Counts {
        let state = self.0.state();
        let (sources_arrived, sources_lost) = state.fates.settled();
        Counts {
            sources_arrived,
            sources_lost,
            ..state.counts
        }
    }
}

/// What a flow did so far: this end as the sender, then the peer's sources as this end received
/// them, then what this end asked of the peer. Sources sent with R = 0 are `sources_sent -
/// sources_protected - sources_over`, and the mean block is `sources_protected / blocks_closed`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    // This end as the sender.
    /// Sources sent with a trailer.
    pub(crate) sources_sent: u64,
    /// Sources sent into a protected block.
    pub(crate) sources_protected: u64,
    /// Sources sent outside any block because the flow was over the ceiling.
    pub(crate) sources_over: u64,
    /// Protected blocks closed, full or on time.
    pub(crate) blocks_closed: u64,
    /// Repairs the socket took.
    pub(crate) repairs_sent: u64,
    /// Repairs the socket refused, which are dropped and never sent again.
    pub(crate) repairs_refused: u64,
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
    /// The repairs per full block this end asked for last.
    pub(crate) asked: u8,
    /// The most repairs per full block this end asked for.
    pub(crate) asked_most: u8,
}

/// A flow as the layers and its timer reach it.
pub(super) struct Shared {
    number: u16,
    keys: Arc<Keys>,
    state: Mutex<State>,
    /// Woken when a block opens, so that the timer closes it on time.
    opened: Notify,
    /// How often the timer was woken, for the tests.
    #[cfg(test)]
    pub(super) wakes: AtomicUsize,
}

impl Shared {
    pub(super) fn number(&self) -> u16 {
        self.number
    }

    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the sources of a transmit that `route` carried, framed from `state.next` on: consumes
    /// their sequence numbers and drains the ceiling. A source opens a block only while R is above
    /// 0 and the flow is not over the ceiling; an open block takes every source until it closes.
    pub(super) fn sent<'a>(
        &self,
        state: &mut State,
        datagrams: impl Iterator<Item = &'a [u8]>,
        route: &Route,
        now: Instant,
    ) {
        for datagram in datagrams {
            let over = state.ceiling.drain(datagram.len(), now);
            if state.block.is_none() && state.repairs > 0 && !over {
                state.encoder.open(state.repairs);
                state.block = Some(Block {
                    first: state.next,
                    opened: now,
                    route: route.clone(),
                });
                self.opened.notify_one();
            }
            if state.block.is_some() {
                state.encoder.push(datagram);
                state.counts.sources_protected += 1;
                if state.encoder.is_full() {
                    state.close(&self.keys, self.number);
                }
            } else if over {
                state.counts.sources_over += 1;
            }
            state.next = add(state.next, 1);
            state.counts.sources_sent += 1;
        }
        if let Some(block) = &mut state.block {
            block.route = route.clone();
        }
    }

    /// When the open block is due to close.
    fn due(&self) -> Option<Instant> {
        self.state()
            .block
            .as_ref()
            .map(|block| block.opened + BLOCK_TIME)
    }

    /// Closes the open block if it is due at `now`.
    fn close_if_due(&self, now: Instant) {
        let mut state = self.state();
        if state
            .block
            .as_ref()
            .is_some_and(|block| block.opened + BLOCK_TIME <= now)
        {
            state.close(&self.keys, self.number);
        }
    }
}

/// Closes each block of `shared` [`BLOCK_TIME`] after its first source, unless it filled first.
async fn close_on_time(shared: Arc<Shared>) {
    loop {
        shared.opened.notified().await;
        #[cfg(test)]
        shared.wakes.fetch_add(1, Ordering::Relaxed);
        while let Some(due) = shared.due() {
            tokio::time::sleep_until(due.into()).await;
            shared.close_if_due(now());
        }
    }
}

/// The socket a source went out through, and where to; a block's repairs follow its last source.
#[derive(Clone)]
pub(super) struct Route {
    pub(super) socket: Arc<dyn AsyncUdpSocket>,
    pub(super) destination: SocketAddr,
    pub(super) src_ip: Option<IpAddr>,
}

/// The open block of a sender, which exists only while it is protected.
pub(super) struct Block {
    first: u32,
    opened: Instant,
    route: Route,
}

pub(super) struct State {
    pub(super) peer: Option<SocketAddr>,
    /// The repairs a full block plans, 0..=32; with 0 no block opens.
    repairs: u8,
    /// The sequence number of the next source.
    pub(super) next: u32,
    encoder: Encoder,
    pub(super) block: Option<Block>,
    ceiling: Bucket,
    /// The repairs of a closing block with their trailers, kept so that a close allocates nothing
    /// once it has grown to the largest.
    scratch: Vec<u8>,
    decoder: Decoder,
    fates: Fates,
    counts: Counts,
}

impl State {
    fn new(now: Instant) -> Self {
        Self {
            peer: None,
            repairs: 0,
            next: 0,
            encoder: Encoder::default(),
            block: None,
            ceiling: Bucket::new(now),
            scratch: Vec::new(),
            decoder: Decoder::default(),
            fates: Fates::new(),
            counts: Counts::default(),
        }
    }

    /// Closes the open block and sends its repairs through the socket of its last source, as one
    /// transmit of equal segments where the socket takes several. A repair the socket refuses is
    /// counted and dropped.
    fn close(&mut self, keys: &Keys, flow: u16) {
        let Some(Block { first, route, .. }) = self.block.take() else {
            return;
        };
        self.counts.blocks_closed += 1;
        self.scratch.clear();
        let mut each = 0;
        for repair in self.encoder.close() {
            // The length field goes into the trailer, so a repair is as long on the wire as the
            // longest source of its block.
            let (length, body) = repair.symbol.split_at(2);
            let kind = Kind::Repair {
                k: repair.k,
                index: repair.index,
                length: [length[0], length[1]],
            };
            let fields = Fields {
                flow,
                seq: first,
                kind,
            };
            frame(keys, body, fields, &mut self.scratch);
            each = body.len() + TRAILER_LEN;
        }
        if each == 0 {
            return;
        }
        let batch = each * route.socket.max_transmit_segments().max(1);
        for contents in self.scratch.chunks(batch) {
            let count = contents.len() / each;
            let transmit = Transmit {
                destination: route.destination,
                ecn: None,
                contents,
                segment_size: (count > 1).then_some(each),
                src_ip: route.src_ip,
            };
            let counter = match route.socket.try_send(&transmit) {
                Ok(()) => &mut self.counts.repairs_sent,
                Err(_) => &mut self.counts.repairs_refused,
            };
            *counter += u64::try_from(count).unwrap_or(u64::MAX);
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

    /// Takes the peer's repair of `fields` whose masked body is `body`, and gives `recovered` each
    /// datagram it let the decoder recover. The symbol is the length field from the trailer, then
    /// the body unmasked; a body longer than any datagram is no symbol.
    pub(super) fn repair(
        &mut self,
        keys: &Keys,
        fields: Fields,
        body: &[u8],
        mut recovered: impl FnMut(&[u8]),
    ) {
        let Kind::Repair { k, index, length } = fields.kind else {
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
        mask_body(keys, fields, rest);
        for (_, datagram) in self.decoder.repair(fields.seq, k, index, symbol) {
            self.counts.recovered += 1;
            recovered(datagram);
        }
    }
}
