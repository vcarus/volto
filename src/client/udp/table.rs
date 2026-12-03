//! The flows of one association: which target has a flow, which was refused,
//! and when each was last used.
//!
//! The table holds the sending end of each flow's queue. A flow ends when its
//! entry leaves the table: the queue then closes, and the flow sees that.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::time::Instant;

use super::FLOW_TIMEOUT;
use crate::client::socks5::Address;

/// The most flows one association keeps at once.
///
/// Each flow holds one request stream on the shared connection until it ends.
/// A `volto` server lets a client open 1024 at once by default
/// (`limits.max_streams_bidi`), and the TCP tunnels and the other
/// associations need theirs too. 256 is a quarter of that. It is still far
/// more targets than most programs use at once: a resolver, a game server or
/// a QUIC server is one each.
const MAX_FLOWS: usize = 256;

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
    /// The flow's queue, or `None` once the server refused the target.
    queue: Option<mpsc::Sender<Bytes>>,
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
        let Some(queue) = &entry.queue else {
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

    /// Adds a flow for `target` with `queue`, and returns its id.
    ///
    /// At [`MAX_FLOWS`] the entry used the longest time ago leaves first.
    pub(super) fn open(
        &mut self,
        target: Arc<Address>,
        queue: mpsc::Sender<Bytes>,
        now: Instant,
    ) -> u64 {
        if self.entries.len() >= MAX_FLOWS
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(target, _)| target.clone())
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
                queue: Some(queue),
            },
        );
        id
    }

    /// Records that a payload from `target` crossed its flow.
    pub(super) fn used(&mut self, target: &Address, now: Instant) {
        if let Some(entry) = self.entries.get_mut(target) {
            entry.used = now;
        }
    }

    /// Records the end of flow `id` to `target`: refused by the server, or
    /// ended in any other way.
    ///
    /// A refused target stays in the table until [`FLOW_TIMEOUT`] has passed,
    /// so it is not asked again for every payload. A flow that has already
    /// left the table, or been followed by another, changes nothing.
    pub(super) fn ended(&mut self, target: &Address, id: u64, refused: bool, now: Instant) {
        let Some(entry) = self.entries.get_mut(target).filter(|entry| entry.id == id) else {
            return;
        };
        if refused {
            entry.queue = None;
            entry.used = now;
        } else {
            self.entries.remove(target);
        }
    }

    /// When the next entry is due to leave the table, if there is one.
    pub(super) fn next_expiry(&self) -> Option<Instant> {
        let oldest = self.entries.values().map(|entry| entry.used).min()?;
        Some(oldest + FLOW_TIMEOUT)
    }

    /// Takes out every entry unused for [`FLOW_TIMEOUT`], which ends its flow.
    pub(super) fn expire(&mut self, now: Instant) {
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.used) < FLOW_TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::*;
    use crate::client::socks5::Host;

    /// The target at 192.0.2.1 and `port`.
    fn target(port: u16) -> Arc<Address> {
        Arc::new(Address {
            host: Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
            port,
        })
    }

    /// Opens a flow to `port` at `now`, and returns its id and queue.
    fn open(table: &mut Table, port: u16, now: Instant) -> (u64, mpsc::Receiver<Bytes>) {
        let (queue, flow) = mpsc::channel(1);
        (table.open(target(port), queue, now), flow)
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
    async fn a_refused_target_stays_refused_until_the_timeout() {
        let start = Instant::now();
        let mut table = Table::default();
        let (id, _flow) = open(&mut table, 1, start);

        let refused_at = start + Duration::from_secs(5);
        table.ended(&target(1), id, true, refused_at);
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
    async fn the_end_of_an_earlier_flow_leaves_the_next_one_alone() {
        let now = Instant::now();
        let mut table = Table::default();
        let (first, first_flow) = open(&mut table, 1, now);
        drop(first_flow);
        let _ = table.deliver(&target(1), Bytes::new(), now);
        let (_, mut second) = open(&mut table, 1, now);

        table.ended(&target(1), first, false, now);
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
        let mut flows: Vec<_> = (0..MAX_FLOWS)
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
        assert_eq!(table.entries.len(), MAX_FLOWS);
    }
}
