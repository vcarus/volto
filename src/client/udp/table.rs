//! The flows of one association: which target has a flow, which was refused,
//! and when each was last used.
//!
//! The table holds the sending end of each flow's queue, and the flow's
//! permit from the link. A flow ends when its entry leaves the table: the
//! queue then closes, and the flow sees that. The permit goes back to the
//! link at the same moment.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::time::Instant;

use super::FLOW_TIMEOUT;
use super::flow::Outcome;
use crate::client::socks5::Address;

/// The most targets one association keeps in its table, refused ones
/// included.
///
/// The link's bound, [`crate::client::MAX_UDP_FLOWS`], counts open flows only.
/// A refused target holds no flow, so this bound is what limits the memory
/// refused targets take. 256 is twice the link's bound, so an association
/// can hold every flow the link allows and as many refused targets.
const MAX_ENTRIES: usize = 256;

/// How long a target stays refused after a failure that may pass: a status
/// other than 2xx or 4xx, such as the 502, 503 or 504 a server sends for a
/// resolver that timed out or a network it cannot reach, or a request that
/// got no response.
///
/// Our choice. Datagrams to such a target then open at most one request every
/// 5 s, where without a wait each datagram would open one. A failure that has
/// passed costs at most 5 s more, which is within the time a resolver waits
/// before it repeats a query.
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// The flows of one association.
#[derive(Default)]
pub(super) struct Table {
    entries: HashMap<Arc<Address>, Entry>,
    /// The id the next flow gets.
    next_id: u64,
}

/// One target in the table.
struct Entry {
    /// Tells this flow's end apart from the end of an earlier flow to the
    /// same target.
    id: u64,
    /// When a payload last crossed the flow in either direction, or when the
    /// target was refused.
    used: Instant,
    state: State,
}

/// Whether a target has a flow, or is refused.
enum State {
    /// The flow's queue, and its permit from the link.
    Open(mpsc::Sender<Bytes>, OwnedSemaphorePermit),
    /// The server refused the target, or the request failed. Payloads are
    /// dropped until the time given.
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
    NoFlow(Bytes),
}

impl Table {
    /// Puts `payload` in the queue of the flow for `target`.
    ///
    /// A flow that has ended but whose end has not been recorded yet counts
    /// as no flow, so the payload can open the next one.
    pub(super) fn deliver(&mut self, target: &Address, payload: Bytes, now: Instant) -> Delivery {
        let Some(entry) = self.entries.get_mut(target) else {
            return Delivery::NoFlow(payload);
        };
        let State::Open(queue, _) = &entry.state else {
            return Delivery::Refused;
        };
        match queue.try_send(payload) {
            Ok(()) => {
                entry.used = now;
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
        queue: mpsc::Sender<Bytes>,
        permit: OwnedSemaphorePermit,
        now: Instant,
    ) -> u64 {
        if self.entries.len() >= MAX_ENTRIES
            && let Some(oldest) = self.oldest(false)
        {
            self.entries.remove(&oldest);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.entries.insert(
            target,
            Entry {
                id,
                used: now,
                state: State::Open(queue, permit),
            },
        );
        id
    }

    /// Ends the open flow used the longest time ago, and returns its permit
    /// for a new flow. `None` when no flow is open.
    pub(super) fn end_oldest_flow(&mut self) -> Option<OwnedSemaphorePermit> {
        let oldest = self.oldest(true)?;
        match self.entries.remove(&oldest)?.state {
            State::Open(_, permit) => Some(permit),
            State::Refused(_) => None,
        }
    }

    /// The target whose entry was used the longest time ago, among the open
    /// flows only when `open_only`.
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
        }
    }

    /// Records the end of flow `id` to `target`, which ended with `outcome`.
    ///
    /// A target refused with [`Outcome::Refused`] stays in the table for
    /// [`FLOW_TIMEOUT`], and one that ended with [`Outcome::Failed`] for
    /// [`RETRY_AFTER`], so it is not asked again for every payload. After
    /// [`Outcome::Ended`] the entry leaves at once. A flow that has already
    /// left the table, or been followed by another, changes nothing.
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
    }

    /// When the next entry is due to leave the table, if there is one.
    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.entries.values().map(Entry::expiry).min()
    }

    /// Takes out every entry whose time has passed, which ends its flow.
    pub(super) fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, entry| now < entry.expiry());
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use tokio::sync::Semaphore;

    use super::*;
    use crate::client::socks5::Host;

    /// The target at 192.0.2.1 and `port`.
    fn target(port: u16) -> Arc<Address> {
        Arc::new(Address {
            host: Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
            port,
        })
    }

    /// Opens a flow to `port` at `now`, with a permit of its own, and
    /// returns its id and queue.
    fn open(table: &mut Table, port: u16, now: Instant) -> (u64, mpsc::Receiver<Bytes>) {
        open_with(table, &Arc::new(Semaphore::new(1)), port, now)
    }

    /// Opens a flow to `port` at `now`, with a permit from `link`, and
    /// returns its id and queue.
    fn open_with(
        table: &mut Table,
        link: &Arc<Semaphore>,
        port: u16,
        now: Instant,
    ) -> (u64, mpsc::Receiver<Bytes>) {
        let permit = link.clone().try_acquire_owned().expect("a free permit");
        let (queue, flow) = mpsc::channel(1);
        (table.open(target(port), queue, permit, now), flow)
    }

    /// The oldest open flow ends and hands over its permit. A refused target
    /// holds no permit and is passed over.
    #[tokio::test]
    async fn the_oldest_open_flow_gives_up_its_permit() {
        let start = Instant::now();
        let link = Arc::new(Semaphore::new(3));
        let mut table = Table::default();
        let (refused, _) = open_with(&mut table, &link, 1, start);
        let (_, mut oldest) = open_with(&mut table, &link, 2, start + Duration::from_secs(1));
        let (_, mut newest) = open_with(&mut table, &link, 3, start + Duration::from_secs(2));
        table.ended(&target(1), refused, Outcome::Refused, start);
        assert_eq!(
            link.available_permits(),
            1,
            "the refusal gave its permit back"
        );

        let permit = table.end_oldest_flow().expect("an open flow");
        assert!(oldest.recv().await.is_none(), "port 2 was used longest ago");
        assert!(
            newest
                .try_recv()
                .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
        );
        assert_eq!(link.available_permits(), 1, "the permit was handed over");
        drop(permit);
        assert_eq!(link.available_permits(), 2);

        assert!(table.end_oldest_flow().is_some());
        assert!(table.end_oldest_flow().is_none(), "no open flow is left");
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), start),
            Delivery::Refused
        ));
    }

    /// Every way an entry leaves the table gives its permit back.
    #[tokio::test]
    async fn an_entry_that_leaves_gives_its_permit_back() {
        let start = Instant::now();
        let link = Arc::new(Semaphore::new(3));
        let mut table = Table::default();
        let (ended, _) = open_with(&mut table, &link, 1, start);
        let (_, closed) = open_with(&mut table, &link, 2, start);
        let (_, _idle) = open_with(&mut table, &link, 3, start);
        assert_eq!(link.available_permits(), 0);

        table.ended(&target(1), ended, Outcome::Ended, start);
        assert_eq!(link.available_permits(), 1);
        drop(closed);
        let _ = table.deliver(&target(2), Bytes::new(), start);
        assert_eq!(link.available_permits(), 2);
        table.expire(start + FLOW_TIMEOUT);
        assert_eq!(link.available_permits(), 3);
    }

    #[tokio::test]
    async fn a_payload_reaches_its_targets_flow_and_no_other() {
        let now = Instant::now();
        let mut table = Table::default();
        let (_, mut first) = open(&mut table, 1, now);
        let (_, mut second) = open(&mut table, 2, now);

        assert!(matches!(
            table.deliver(&target(2), Bytes::from_static(b"two"), now),
            Delivery::Queued
        ));
        assert_eq!(second.try_recv().ok(), Some(Bytes::from_static(b"two")));
        assert!(first.try_recv().is_err());
        assert!(matches!(
            table.deliver(&target(3), Bytes::from_static(b"three"), now),
            Delivery::NoFlow(payload) if payload == "three"
        ));
    }

    #[tokio::test]
    async fn a_full_queue_drops_and_a_closed_one_opens_the_next_flow() {
        let now = Instant::now();
        let mut table = Table::default();
        let (_, flow) = open(&mut table, 1, now);

        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), now),
            Delivery::Queued
        ));
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), now),
            Delivery::Full
        ));
        drop(flow);
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), now),
            Delivery::NoFlow(_)
        ));
        assert_eq!(table.next_expiry(), None, "the ended flow left the table");
    }

    #[tokio::test]
    async fn a_4xx_refusal_stays_until_the_timeout() {
        let start = Instant::now();
        let mut table = Table::default();
        let (id, _flow) = open(&mut table, 1, start);

        let refused_at = start + Duration::from_secs(5);
        table.ended(&target(1), id, Outcome::Refused, refused_at);
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), refused_at + FLOW_TIMEOUT / 2),
            Delivery::Refused
        ));
        assert_eq!(table.next_expiry(), Some(refused_at + FLOW_TIMEOUT));

        table.expire(refused_at + FLOW_TIMEOUT);
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), refused_at + FLOW_TIMEOUT),
            Delivery::NoFlow(_)
        ));
    }

    #[tokio::test]
    async fn a_failure_that_may_pass_is_held_for_a_short_time() {
        let start = Instant::now();
        let mut table = Table::default();
        let (id, _flow) = open(&mut table, 1, start);

        let failed_at = start + Duration::from_secs(5);
        table.ended(&target(1), id, Outcome::Failed, failed_at);
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), failed_at + RETRY_AFTER / 2),
            Delivery::Refused
        ));
        assert_eq!(table.next_expiry(), Some(failed_at + RETRY_AFTER));

        table.expire(failed_at + RETRY_AFTER);
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), failed_at + RETRY_AFTER),
            Delivery::NoFlow(_)
        ));
    }

    #[tokio::test]
    async fn a_flow_that_ended_after_its_tunnel_leaves_at_once() {
        let now = Instant::now();
        let mut table = Table::default();
        let (id, _flow) = open(&mut table, 1, now);

        table.ended(&target(1), id, Outcome::Ended, now);
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), now),
            Delivery::NoFlow(_)
        ));
        assert_eq!(table.next_expiry(), None);
    }

    #[tokio::test]
    async fn the_end_of_an_earlier_flow_leaves_the_next_one_alone() {
        let now = Instant::now();
        let mut table = Table::default();
        let (first, first_flow) = open(&mut table, 1, now);
        drop(first_flow);
        let _ = table.deliver(&target(1), Bytes::new(), now);
        let (_, mut second) = open(&mut table, 1, now);

        table.ended(&target(1), first, Outcome::Ended, now);
        assert!(matches!(
            table.deliver(&target(1), Bytes::new(), now),
            Delivery::Queued
        ));
        assert!(second.try_recv().is_ok());
    }

    #[tokio::test]
    async fn a_flow_unused_for_the_timeout_ends() {
        let start = Instant::now();
        let mut table = Table::default();
        let (_, mut idle) = open(&mut table, 1, start);
        let (_, mut busy) = open(&mut table, 2, start);
        let later = start + FLOW_TIMEOUT / 2;
        table.used(&target(2), later);

        table.expire(start + FLOW_TIMEOUT);
        assert!(idle.recv().await.is_none(), "the idle flow's queue closed");
        assert!(
            busy.try_recv()
                .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
        );
        assert_eq!(table.next_expiry(), Some(later + FLOW_TIMEOUT));
    }

    #[tokio::test]
    async fn at_the_bound_the_flow_used_longest_ago_ends() {
        let start = Instant::now();
        let mut table = Table::default();
        let mut flows: Vec<_> = (0..MAX_ENTRIES)
            .map(|nth| {
                let port = u16::try_from(nth + 1).expect("a port");
                let at = start + Duration::from_secs(u64::from(port));
                open(&mut table, port, at).1
            })
            .collect();
        table.used(&target(1), start + Duration::from_secs(1000));

        let (_, _newest) = open(&mut table, 9999, start + Duration::from_secs(1001));
        assert!(
            flows[1].recv().await.is_none(),
            "port 2 was used longest ago"
        );
        assert!(
            flows[0]
                .try_recv()
                .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
        );
        assert_eq!(table.entries.len(), MAX_ENTRIES);
    }
}
