//! The permits of the UDP flows, over every association of the link.
//!
//! An open flow holds one of [`crate::client::MAX_UDP_FLOWS`] permits. A new flow takes a free one.
//! When none is free, its association ends its own flow used longest ago and gives that flow's
//! permit to the new one (`Table::end_oldest_flow`). An association with no open flow of its own
//! takes the permit of the flow used longest ago over every association ([`Permits::take_oldest`]),
//! so that the flows of one association cannot keep another from opening any. The association that
//! held the permit learns of it from its channel of evictions and ends the flow there, as it ends a
//! flow of its own.
//!
//! Each open flow has a record here, which holds its permit. The records are behind one lock, taken
//! when a flow opens or ends and when a permit is taken from another association, and never for a
//! datagram. A datagram writes the time its flow was used into an atomic that the record shares.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::time::Instant;

/// Where an association hears that another association took the permit of one of its flows: the key
/// of that flow's [`Permit`].
pub(super) type Evictions = UnboundedReceiver<u64>;

/// The sending end of an association's [`Evictions`], which every record of its flows holds.
pub(crate) type Owner = UnboundedSender<u64>;

/// The permits of the link's UDP flows, and the record of each open flow.
pub(crate) struct Permits {
    /// Maximum number of open flows allowed across every association at once.
    capacity: usize,
    records: Mutex<Records>,
    /// The origin of the times the records hold.
    origin: Instant,
}

/// Every open flow's record, by the key of its [`Permit`].
#[derive(Default)]
struct Records {
    open: HashMap<u64, Record>,
    /// The key the next record gets.
    next: u64,
}

/// What the link knows of one open flow.
struct Record {
    /// Nanoseconds from [`Permits::origin`] to the flow's last use.
    used: Arc<AtomicU64>,
    /// The association the flow belongs to.
    owner: Owner,
}

/// One open flow's hold on a permit. Its drop gives the permit back, unless another association
/// took it first.
pub(crate) struct Permit {
    permits: Arc<Permits>,
    key: u64,
    used: Arc<AtomicU64>,
}

impl Permits {
    /// `count` permits, all free.
    pub(crate) fn new(count: usize) -> Self {
        Self {
            capacity: count,
            records: Mutex::default(),
            origin: Instant::now(),
        }
    }

    /// A free permit for a flow of `owner` opened `now`, or `None` when every permit is held.
    pub(crate) fn free(self: &Arc<Self>, owner: &Owner, now: Instant) -> Option<Permit> {
        let mut records = self.lock();
        if records.open.len() >= self.capacity {
            return None;
        }
        Some(self.record(&mut records, owner, now))
    }

    /// The permit of the flow used longest ago over every association, for a flow of `owner` opened
    /// `now`, or `None` when no flow holds one.
    ///
    /// The association that held it is sent the flow's key, and ends that flow when it reads it.
    /// Until then the flow runs without a permit, as a flow its own association ended runs until it
    /// sees its queue closed.
    pub(crate) fn take_oldest(self: &Arc<Self>, owner: &Owner, now: Instant) -> Option<Permit> {
        let mut records = self.lock();
        let oldest = records
            .open
            .iter()
            .min_by_key(|(_, record)| record.used.load(Relaxed))
            .map(|(&key, _)| key)?;
        let taken = records.open.remove(&oldest)?;
        // An association that has ended has dropped its receiver, and every permit of its flows
        // with it, so a failed send leaves nothing behind.
        let _ = taken.owner.send(oldest);
        Some(self.record(&mut records, owner, now))
    }

    /// The permits no flow holds.
    #[cfg(test)]
    pub(crate) fn available(&self) -> usize {
        self.capacity.saturating_sub(self.lock().open.len())
    }

    /// Number of live flow records currently holding a permit, for model checking (D169).
    #[cfg(test)]
    pub(crate) fn live_records(&self) -> usize {
        self.lock().open.len()
    }

    /// Records a flow of `owner` opened `now` under the permits lock.
    fn record(self: &Arc<Self>, records: &mut Records, owner: &Owner, now: Instant) -> Permit {
        let key = records.next;
        records.next = records.next.wrapping_add(1);
        let used = Arc::new(AtomicU64::new(self.since_origin(now)));
        records.open.insert(
            key,
            Record {
                used: used.clone(),
                owner: owner.clone(),
            },
        );
        Permit {
            permits: self.clone(),
            key,
            used,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Records> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The nanoseconds from `origin` to `now`, saturating at zero if `now` precedes `origin`. A
    /// `u64` holds 584 years of them.
    fn since_origin(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.origin).as_nanos()).unwrap_or(u64::MAX)
    }
}

impl Permit {
    /// The key [`Permits::take_oldest`] sends to the association when it takes this permit.
    pub(crate) fn key(&self) -> u64 {
        self.key
    }

    /// Records that the flow was used `now`.
    pub(crate) fn touch(&self, now: Instant) {
        self.used.store(self.permits.since_origin(now), Relaxed);
    }

    /// Returns the timestamp of the flow's opening or most recent [`Self::touch`].
    pub(crate) fn last_used(&self) -> Instant {
        let nanos = self.used.load(Relaxed);
        self.permits
            .origin
            .checked_add(std::time::Duration::from_nanos(nanos))
            .unwrap_or(self.permits.origin)
    }

    /// Checks whether this permit is still held and refreshes its timestamp to `now` under the
    /// permits lock so another association cannot steal it as oldest before the new flow opens.
    pub(crate) fn reuse(&self, now: Instant) -> bool {
        let records = self.permits.lock();
        if records.open.contains_key(&self.key) {
            self.used.store(self.permits.since_origin(now), Relaxed);
            true
        } else {
            false
        }
    }

    /// Whether the flow still holds its permit: another association has not taken it.
    #[cfg(test)]
    pub(crate) fn held(&self) -> bool {
        self.permits.lock().open.contains_key(&self.key)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.permits.lock().open.remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::mpsc;

    use super::*;

    /// With every permit held, an association takes the permit of the flow used longest ago over
    /// every association, its association hears which one, and no permit is made or lost.
    #[tokio::test]
    async fn the_flow_used_longest_ago_over_every_association_gives_up_its_permit() {
        let start = Instant::now();
        let permits = Arc::new(Permits::new(3));
        let (first, mut first_evictions) = mpsc::unbounded_channel();
        let (second, mut second_evictions) = mpsc::unbounded_channel();
        let (third, _third_evictions) = mpsc::unbounded_channel();
        let a = permits.free(&first, start).expect("a free permit");
        let b = permits
            .free(&first, start + Duration::from_secs(1))
            .expect("a free permit");
        let c = permits
            .free(&second, start + Duration::from_secs(2))
            .expect("a free permit");
        assert!(
            permits.free(&third, start).is_none(),
            "every permit is held"
        );
        a.touch(start + Duration::from_secs(3));

        let taken = permits
            .take_oldest(&third, start + Duration::from_secs(4))
            .expect("a permit to take");
        assert_eq!(
            first_evictions.try_recv().ok(),
            Some(b.key()),
            "b was used longest ago"
        );
        assert!(second_evictions.try_recv().is_err());
        assert!(!b.held() && a.held() && c.held() && taken.held());

        drop(b);
        assert_eq!(
            permits.available(),
            0,
            "the taken permit stays with the new flow"
        );
        drop(taken);
        assert_eq!(permits.available(), 1);
        drop((a, c));
        assert_eq!(permits.available(), 3);
        assert!(
            permits.take_oldest(&third, start).is_none(),
            "no flow holds a permit"
        );
    }

    #[tokio::test]
    async fn zero_capacity_grants_no_permits_and_takes_none() {
        let start = Instant::now();
        let permits = Arc::new(Permits::new(0));
        let (owner, _evictions) = mpsc::unbounded_channel();
        assert_eq!(permits.available(), 0);
        assert!(permits.free(&owner, start).is_none());
        assert!(permits.take_oldest(&owner, start).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn since_origin_saturates_when_now_precedes_origin() {
        let earlier = Instant::now();
        tokio::time::advance(Duration::from_secs(5)).await;
        let permits = Arc::new(Permits::new(1));
        assert_eq!(permits.since_origin(earlier), 0);

        let (owner, _evictions) = mpsc::unbounded_channel();
        let permit = permits
            .free(&owner, earlier)
            .expect("earlier timestamp saturates instead of panicking");
        permit.touch(earlier);
        assert!(permit.reuse(earlier));
    }
}
