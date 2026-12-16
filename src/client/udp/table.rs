//! The flows of one association: which target has a flow, which was refused, and when each was last
//! used.
//!
//! The table holds the sending end of each flow's queue, and the flow's permit from the link. A
//! flow ends when its entry leaves the table: the queue then closes, and the flow sees that. The
//! permit goes back to the link at the same moment, unless another association has taken it
//! (`super::permits`); the entry then leaves when the association reads that ([`Table::evicted`]).
//!
//! The table also keeps the association's one timer for the entries' expiries.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::time::{Instant, Sleep};

use super::FLOW_TIMEOUT;
use super::flow::Outcome;
use super::permits::Permit;
use crate::client::socks5::Address;
use crate::datagram::UdpPayloadBuf;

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
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// The flows of one association.
#[derive(Default)]
pub(super) struct Table {
    entries: HashMap<Arc<Address>, Entry>,
    /// The id the next flow gets.
    next_id: u64,
    timer: Timer,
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

impl Entry {
    /// When the entry leaves the table, unless it is used before.
    fn expiry(&self) -> Instant {
        match self.state {
            State::Open(..) => self.used + FLOW_TIMEOUT,
            State::Refused(until) => until,
        }
    }
}

/// What [`Table::deliver`] did with a payload.
#[derive(Debug)]
pub(super) enum Delivery {
    /// It is in the flow's queue.
    Queued,
    /// The flow's queue was full, so it was dropped.
    Full,
    /// The target was refused, so it was dropped.
    Refused,
    /// The target has no flow. The payload comes back for a new one.
    NoFlow(UdpPayloadBuf),
}

impl Table {
    /// Puts `payload` in the queue of the flow for `target`.
    ///
    /// A flow that has ended but whose end has not been recorded yet counts as no flow, so the
    /// payload can open the next one.
    pub(super) fn deliver(
        &mut self,
        target: &Address,
        payload: UdpPayloadBuf,
        now: Instant,
    ) -> Delivery {
        let Some(entry) = self.entries.get_mut(target) else {
            return Delivery::NoFlow(payload);
        };
        let State::Open(queue, permit) = &entry.state else {
            return Delivery::Refused;
        };
        match queue.try_send(payload) {
            Ok(()) => {
                entry.used = now;
                permit.touch(now);
                Delivery::Queued
            }
            Err(TrySendError::Full(_)) => Delivery::Full,
            Err(TrySendError::Closed(payload)) => {
                self.entries.remove(target);
                Delivery::NoFlow(payload)
            }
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
        if self.entries.len() >= MAX_ENTRIES
            && let Some(oldest) = self.oldest(false)
        {
            self.entries.remove(&oldest);
        }
        let id = self.next_id;
        self.next_id += 1;
        permit.touch(now);
        let entry = Entry {
            id,
            used: now,
            state: State::Open(queue, permit),
        };
        // This sets the timer only when it is unset. Every entry already in the table expires no
        // later than this one.
        self.timer.by(entry.expiry());
        self.entries.insert(target, entry);
        id
    }

    /// Ends the open flow used the longest time ago, and returns its permit for a new flow. `None`
    /// when no flow is open.
    ///
    /// A flow whose permit another association has taken is ended on the way and passed over, so
    /// after `None` the table holds no open flow.
    pub(super) fn end_oldest_flow(&mut self) -> Option<Permit> {
        loop {
            let oldest = self.oldest(true)?;
            if let Some(Entry {
                state: State::Open(_, permit),
                ..
            }) = self.entries.remove(&oldest)
                && permit.held()
            {
                return Some(permit);
            }
        }
    }

    /// Ends the open flow whose permit has the key `key`, which another association has taken. A
    /// flow that has already left the table changes nothing.
    pub(super) fn evicted(&mut self, key: u64) {
        let taken =
            |entry: &Entry| matches!(&entry.state, State::Open(_, permit) if permit.key() == key);
        let found = self.entries.iter().find(|(_, entry)| taken(entry));
        if let Some(target) = found.map(|(target, _)| target.clone()) {
            self.entries.remove(&target);
        }
    }

    /// The target whose entry was used the longest time ago, among the open flows only when
    /// `open_only`.
    fn oldest(&self, open_only: bool) -> Option<Arc<Address>> {
        self.entries
            .iter()
            .filter(|(_, entry)| !open_only || matches!(entry.state, State::Open(..)))
            .min_by_key(|(_, entry)| entry.used)
            .map(|(target, _)| target.clone())
    }

    /// Records that a payload from `target` crossed its flow.
    pub(super) fn used(&mut self, target: &Address, now: Instant) {
        if let Some(entry) = self.entries.get_mut(target) {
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
    pub(super) fn ended(&mut self, target: &Address, id: u64, outcome: Outcome, now: Instant) {
        let Some(entry) = self.entries.get_mut(target).filter(|entry| entry.id == id) else {
            return;
        };
        let hold = match outcome {
            Outcome::Refused => FLOW_TIMEOUT,
            Outcome::Failed => RETRY_AFTER,
            Outcome::Ended => {
                self.entries.remove(target);
                return;
            }
        };
        entry.state = State::Refused(now + hold);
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
    pub(super) fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, entry| now < entry.expiry());
        self.timer.set(self.next_expiry());
    }
}

#[cfg(test)]
mod tests;
