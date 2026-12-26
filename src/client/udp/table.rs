//! The flows of one association: which target has a flow, which was refused, and when each was last
//! used.
//!
//! The table holds the sending end of each flow's queue, and the flow's permit from the link. A
//! flow ends when its entry leaves the table: the queue then closes, and the flow sees that. The
//! permit goes back to the link at the same moment, unless another association has taken it
//! (`super::permits`); the entry then leaves when the association reads that ([`Table::evicted`]).
//!
//! The table also keeps the association's one timer for the entries' expiries.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::time::{Instant, Sleep};

use super::FLOW_TIMEOUT;
use super::flow::Outcome;
use super::permits::Permit;
use crate::client::socks5::{Address, AddressRef, Host, HostRef};
use crate::datagram::UdpPayloadBuf;

/// Lookup key shared by owned [`Target`] entries and borrowed [`AddressRef`] / [`Address`] queries
/// so domain-addressed UDP hits allocate nothing.
trait Key {
    fn port(&self) -> u16;
    fn host(&self) -> HostRef<'_>;
}

impl Key for Address {
    fn port(&self) -> u16 {
        self.port
    }

    fn host(&self) -> HostRef<'_> {
        match &self.host {
            Host::Ip(ip) => HostRef::Ip(*ip),
            Host::Name(name) => HostRef::Name(name),
        }
    }
}

impl Key for AddressRef<'_> {
    fn port(&self) -> u16 {
        self.port
    }

    fn host(&self) -> HostRef<'_> {
        self.host
    }
}

/// Owned map key wrapping `Arc<Address>` with `Borrow<dyn Key>` for zero-allocation lookups.
#[derive(Clone)]
struct Target(Arc<Address>);

impl Key for Target {
    fn port(&self) -> u16 {
        self.0.port()
    }

    fn host(&self) -> HostRef<'_> {
        self.0.host()
    }
}

impl<'a> Borrow<dyn Key + 'a> for Target {
    fn borrow(&self) -> &(dyn Key + 'a) {
        self
    }
}

impl PartialEq for dyn Key + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.port() == other.port() && self.host() == other.host()
    }
}

impl Eq for dyn Key + '_ {}

impl Hash for dyn Key + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.port().hash(state);
        self.host().hash(state);
    }
}

/// Coerces any [`Key`] reference to `&dyn Key` without an `as` cast.
fn as_key<K: Key>(key: &K) -> &dyn Key {
    key
}

impl PartialEq for Target {
    fn eq(&self, other: &Self) -> bool {
        as_key(self) == as_key(other)
    }
}

impl Eq for Target {}

impl Hash for Target {
    fn hash<H: Hasher>(&self, state: &mut H) {
        as_key(self).hash(state);
    }
}

/// The most targets one association keeps in its table, refused ones included.
///
/// The link's bound, [`crate::client::MAX_UDP_FLOWS`], counts open flows only. A refused target
/// holds no flow, so this bound is what limits the memory refused targets take. 256 is twice the
/// link's bound, so an association can hold every flow the link allows and as many refused targets.
const MAX_ENTRIES: usize = 256;

/// How long a target stays refused after a failure that may pass: a status other than 2xx or 4xx,
/// such as the 502, 503 or 504 a server sends for a resolver that timed out or a network it cannot
/// reach, or a request that got no response.
///
/// Our choice. Datagrams to such a target then open at most one request every 5 s, where without a
/// wait each datagram would open one. A failure that has passed costs at most 5 s more, which is
/// within the time a resolver waits before it repeats a query.
pub(crate) const RETRY_AFTER: Duration = Duration::from_secs(5);

/// The flows of one association.
#[cfg_attr(not(test), derive(Default))]
pub(crate) struct Table {
    entries: HashMap<Target, Entry>,
    /// The id the next flow gets.
    next_id: u64,
    timer: Timer,
    #[cfg(test)]
    max_entries: usize,
}

#[cfg(test)]
impl Default for Table {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            next_id: 0,
            timer: Timer::default(),
            max_entries: MAX_ENTRIES,
        }
    }
}

/// The table's one timer, kept for the table's life.
///
/// A timer made for each wait enters tokio's timer wheel when the wait finds nothing, and leaves it
/// when a datagram arrives. That is once per datagram in each direction. A kept timer enters the
/// wheel when it is set.
///
/// Our rule: while the table holds an entry, the timer fires no later than the earliest expiry in
/// it. A payload only moves an expiry later, so it leaves the timer alone. The timer then fires
/// early, [`Table::expire`] takes out nothing, and the timer is set to the earliest expiry. That is
/// one reset per timeout of traffic, not one per payload. Only a new entry and the end of a flow
/// can bring an expiry earlier, and each sets the timer again when it does.
struct Timer {
    sleep: Pin<Box<Sleep>>,
    /// Whether `sleep` is set. It is unset only while the table is empty, which has no expiry.
    armed: bool,
}

impl Default for Timer {
    fn default() -> Self {
        Self {
            sleep: Box::pin(tokio::time::sleep_until(Instant::now())),
            armed: false,
        }
    }
}

impl Timer {
    /// Makes the timer fire no later than `at`.
    fn by(&mut self, at: Instant) {
        if !self.armed || at < self.sleep.deadline() {
            self.sleep.as_mut().reset(at);
            self.armed = true;
        }
    }

    /// Sets the timer to `at`, or leaves it unset with no `at`.
    fn set(&mut self, at: Option<Instant>) {
        self.armed = false;
        if let Some(at) = at {
            self.by(at);
        }
    }
}

/// One target in the table.
struct Entry {
    /// Tells this flow's end apart from the end of an earlier flow to the same target.
    id: u64,
    /// When a payload last crossed the flow in either direction, or when the target was refused.
    used: Instant,
    state: State,
}

/// Whether a target has a flow, or is refused.
enum State {
    /// The flow's queue, and its permit from the link.
    Open(mpsc::Sender<UdpPayloadBuf>, Permit),
    /// The server refused the target, or the request failed. Payloads are dropped until the time
    /// given.
    Refused(Instant),
}

/// Adds `delta` to `base`, clamping cleanly when `base + delta` overflows `Instant`'s range.
///
/// Halving `delta` until `checked_add` succeeds keeps every expiry monotonic and far in the future
/// without panicking under `overflow-checks = true`.
fn saturating_deadline(base: Instant, mut delta: Duration) -> Instant {
    if let Some(target) = base.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = base.checked_add(delta) {
            return target;
        }
    }
    base
}

impl Entry {
    /// When the entry leaves the table, unless it is used before.
    fn expiry(&self) -> Instant {
        match self.state {
            State::Open(..) => saturating_deadline(self.used, FLOW_TIMEOUT),
            State::Refused(until) => until,
        }
    }
}

/// What [`Table::deliver`] did with a payload.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Delivery {
    /// It is in the flow's queue.
    Queued,
    /// The flow's queue was full, so it was dropped.
    Full,
    /// The target was refused, so it was dropped.
    Refused,
    /// The target has no flow.
    NoFlow,
    /// The flow's queue is closed, but its outcome has not yet been recorded by [`Table::ended`].
    Closed,
}

impl Table {
    /// Puts `payload` in the queue of the flow for `target`, allocating only once a queue slot is
    /// reserved.
    ///
    /// A flow whose queue closed returns [`Delivery::Closed`] without removing the entry so the
    /// caller can reap the flow's [`Outcome`] first and preserve refusal or failure holds.
    pub(super) fn deliver(
        &mut self,
        target: AddressRef<'_>,
        payload: &[u8],
        now: Instant,
    ) -> Delivery {
        let Some(entry) = self.entries.get_mut(as_key(&target)) else {
            return Delivery::NoFlow;
        };
        let State::Open(queue, permit) = &entry.state else {
            return Delivery::Refused;
        };
        match queue.try_reserve() {
            Ok(slot) => {
                slot.send(UdpPayloadBuf::copy_from(payload));
                entry.used = now;
                permit.touch(now);
                Delivery::Queued
            }
            Err(TrySendError::Full(())) => Delivery::Full,
            Err(TrySendError::Closed(())) => Delivery::Closed,
        }
    }

    /// Whether `target` currently has an open flow entry.
    pub(crate) fn is_open(&self, target: AddressRef<'_>) -> bool {
        matches!(
            self.entries.get(as_key(&target)),
            Some(Entry {
                state: State::Open(..),
                ..
            })
        )
    }

    /// Removes an open flow entry whose queue closed before its [`Outcome`] could be reaped (e.g.
    /// a lagging or panicked task).
    pub(super) fn remove_closed(&mut self, target: AddressRef<'_>) {
        if self.is_open(target) {
            self.entries.remove(as_key(&target));
        }
    }

    /// Adds a flow for `target` with `queue` and `permit`, and returns its id.
    ///
    /// At [`MAX_ENTRIES`] the entry used the longest time ago leaves first.
    pub(super) fn open(
        &mut self,
        target: Arc<Address>,
        queue: mpsc::Sender<UdpPayloadBuf>,
        permit: Permit,
        now: Instant,
    ) -> u64 {
        #[cfg(test)]
        let max_entries = self.max_entries;
        #[cfg(not(test))]
        let max_entries = MAX_ENTRIES;
        if self.entries.len() >= max_entries
            && let Some(oldest) = self.oldest(false)
        {
            self.entries.remove(&oldest);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        permit.touch(now);
        let entry = Entry {
            id,
            used: now,
            state: State::Open(queue, permit),
        };
        // This sets the timer only when it is unset. Every entry already in the table expires no
        // later than this one.
        self.timer.by(entry.expiry());
        self.entries.insert(Target(target), entry);
        id
    }

    /// Ends the open flow used the longest time ago, and returns its permit refreshed to `now` for
    /// a new flow. `None` when no flow is open.
    ///
    /// A flow whose permit another association has taken is ended on the way and passed over, so
    /// after `None` the table holds no open flow.
    pub(super) fn end_oldest_flow(&mut self, now: Instant) -> Option<Permit> {
        loop {
            let oldest = self.oldest(true)?;
            if let Some(Entry {
                state: State::Open(_, permit),
                ..
            }) = self.entries.remove(&oldest)
                && permit.reuse(now)
            {
                return Some(permit);
            }
        }
    }

    /// Ends the open flow whose permit has the key `key`, which another association has taken. A
    /// flow that has already left the table changes nothing.
    pub(super) fn evicted(&mut self, key: u64) {
        self.entries.retain(
            |_, entry| !matches!(&entry.state, State::Open(_, permit) if permit.key() == key),
        );
    }

    /// The target whose entry was used the longest time ago, among the open flows only when
    /// `open_only`.
    fn oldest(&self, open_only: bool) -> Option<Target> {
        self.entries
            .iter()
            .filter(|(_, entry)| !open_only || matches!(entry.state, State::Open(..)))
            .min_by_key(|(_, entry)| entry.used)
            .map(|(target, _)| target.clone())
    }

    /// Records that a payload from `target` crossed its flow.
    pub(crate) fn used(&mut self, target: &Address, now: Instant) {
        if let Some(entry) = self.entries.get_mut(as_key(target)) {
            entry.used = now;
            if let State::Open(_, permit) = &entry.state {
                permit.touch(now);
            }
        }
    }

    /// Records the end of flow `id` to `target`, which ended with `outcome`.
    ///
    /// A target refused with [`Outcome::Refused`] stays in the table for [`FLOW_TIMEOUT`], and one
    /// that ended with [`Outcome::Failed`] for [`RETRY_AFTER`], so it is not asked again for every
    /// payload. After [`Outcome::Ended`] the entry leaves at once. A flow that has already left the
    /// table, or been followed by another, changes nothing.
    pub(crate) fn ended(&mut self, target: &Address, id: u64, outcome: Outcome, now: Instant) {
        let Some(entry) = self
            .entries
            .get_mut(as_key(target))
            .filter(|entry| entry.id == id)
        else {
            return;
        };
        let hold = match outcome {
            Outcome::Refused => FLOW_TIMEOUT,
            Outcome::Failed => RETRY_AFTER,
            Outcome::Ended => {
                self.entries.remove(as_key(target));
                return;
            }
        };
        entry.state = State::Refused(saturating_deadline(now, hold));
        entry.used = now;
        // A failure held for `RETRY_AFTER` can expire before the time the timer is set for.
        self.timer.by(entry.expiry());
    }

    /// When the next entry is due to leave the table, if there is one.
    fn next_expiry(&self) -> Option<Instant> {
        self.entries.values().map(Entry::expiry).min()
    }

    /// Waits until the timer fires, which is when an entry may have expired. A table that has
    /// become empty fires once more at most, and then waits for ever.
    ///
    /// It is cancel safe: the timer is the table's, not the wait's.
    pub(super) async fn due(&mut self) {
        if self.timer.armed {
            self.timer.sleep.as_mut().await;
        } else {
            std::future::pending().await
        }
    }

    /// Takes out every entry whose time has passed, which ends its flow, and sets the timer to the
    /// earliest expiry left.
    pub(crate) fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, entry| now < entry.expiry());
        self.timer.set(self.next_expiry());
    }

    /// Creates a table with an explicit entry cap for bounded exhaustive model checking.
    #[cfg(test)]
    pub(crate) fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries,
            ..Self::default()
        }
    }

    /// Opens a flow for `target` at `now` using a reusable test permit pool for model checking.
    #[cfg(test)]
    pub(crate) fn open_for_test(
        &mut self,
        target: Arc<Address>,
        now: Instant,
        pool: &TestPermits,
    ) -> u64 {
        let permit = pool.0.free(&pool.1, now).expect("a free permit");
        let (queue, _rx) = mpsc::channel(1);
        self.open(target, queue, permit, now)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn entry_id(&self, target: AddressRef<'_>) -> Option<u64> {
        self.entries.get(as_key(&target)).map(|entry| entry.id)
    }

    #[cfg(test)]
    pub(crate) fn is_refused(&self, target: AddressRef<'_>) -> bool {
        matches!(
            self.entries.get(as_key(&target)),
            Some(Entry {
                state: State::Refused(..),
                ..
            })
        )
    }

    #[cfg(test)]
    pub(crate) fn timer_deadline(&self) -> Option<Instant> {
        self.timer.armed.then(|| self.timer.sleep.deadline())
    }

    #[cfg(test)]
    pub(crate) fn next_expiry_for_test(&self) -> Option<Instant> {
        self.next_expiry()
    }
}

/// Reusable permit pool for bounded exhaustive model checking of [`Table`].
#[cfg(test)]
pub(crate) struct TestPermits(Arc<super::permits::Permits>, super::permits::Owner);

#[cfg(test)]
impl TestPermits {
    pub(crate) fn new(count: usize) -> Self {
        let (owner, _evictions) = mpsc::unbounded_channel();
        Self(Arc::new(super::permits::Permits::new(count)), owner)
    }
}

#[cfg(test)]
mod tests;
