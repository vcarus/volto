//! The target addresses that recently did not answer a connect attempt, which a TCP tunnel's walk
//! tries after a target's other addresses (D134).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::walk::{Later, Walk, first_reachable_then};

/// How long an address that did not answer is tried after a target's other addresses, counted from
/// the most recent attempt on it that did not answer (D134).
///
/// Our own rule, not a protocol number. Long enough that an address which accepts nothing is not
/// tried first again on every request in that time. An address that was slow once costs at most
/// this long behind the target's other addresses, and it is still tried in its turn, so it can
/// answer and be forgotten sooner.
pub const SLOW_ADDRESS_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// The most addresses `SlowAddresses` holds at once (D134).
///
/// Our own rule, not a protocol number. An authenticated client can add an address only by making
/// this host dial it and wait for at least [`super::CONNECT_ATTEMPT_DELAY`], one tunnel per try.
/// The table never grows past this bound, and a full table drops its expired entries first and then
/// the entry that did not answer longest ago.
///
/// What a client can do to another client's tunnels through the table is bounded by what an entry
/// does. It can push an address out, which puts that address back in resolution order. It can also
/// put an address in: a name it controls that resolves to an address which needs longer than the
/// delay to connect, beside an address of its own that answers at once, records the first one. For
/// [`SLOW_ADDRESS_LIFETIME`] every tunnel then starts that address after its target's other
/// addresses. No address is skipped, so the cost to the other tunnel is the place in the order, and
/// a target with one address is walked as before.
pub const SLOW_ADDRESS_CAPACITY: usize = 256;

/// The target addresses that recently did not answer a connect attempt, with when each last did not
/// answer (D134).
///
/// One table for a server, shared by every connection, because what it records is this host's route
/// to an address, and a client spreads its requests over many connections. Nothing is persisted.
/// The lock is a `std::sync::Mutex`, held for one map operation and never across an await.
#[derive(Debug, Default)]
pub(crate) struct SlowAddresses {
    missed: Mutex<HashMap<SocketAddr, Instant>>,
    /// Lock-free mirror of `missed.len()`, updated under the mutex with `Release` and read with
    /// `Acquire` so empty-table lookups and forgets skip both the lock and `Instant::now()`.
    count: AtomicUsize,
    /// Optional capacity override for finite-state model checks; compiled out in non-test builds
    /// so production uses [`SLOW_ADDRESS_CAPACITY`] directly.
    #[cfg(test)]
    capacity: Option<usize>,
}

impl SlowAddresses {
    /// An empty table.
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// An empty table with a smaller capacity for exhaustive model checking (D169).
    #[cfg(test)]
    pub(crate) fn with_capacity_for_tests(capacity: usize) -> Self {
        assert!(capacity >= 1, "capacity is at least one");
        Self {
            missed: Mutex::new(HashMap::new()),
            count: AtomicUsize::new(0),
            capacity: Some(capacity),
        }
    }

    /// The effective capacity of this table.
    fn capacity(&self) -> usize {
        #[cfg(test)]
        if let Some(capacity) = self.capacity {
            return capacity;
        }
        SLOW_ADDRESS_CAPACITY
    }

    /// How long ago `address` last did not answer, or `None` when it is not remembered or that was
    /// [`SLOW_ADDRESS_LIFETIME`] or longer ago.
    pub(crate) fn since(&self, address: SocketAddr) -> Option<Duration> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.since_at(address, Instant::now())
    }

    /// [`Self::since`] at an explicit clock reading, shared with model checks.
    pub(crate) fn since_at(&self, address: SocketAddr, now: Instant) -> Option<Duration> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut missed = self.lock();
        let at = *missed.get(&address)?;
        let ago = now.saturating_duration_since(at);
        if ago >= SLOW_ADDRESS_LIFETIME {
            missed.remove(&address);
            self.count.store(missed.len(), Ordering::Release);
            return None;
        }
        Some(ago)
    }

    /// Records that `address` did not answer now.
    #[cfg(test)]
    pub(crate) fn record(&self, address: SocketAddr) {
        self.record_at(address, Instant::now());
    }

    /// [`Self::record`] at an explicit clock reading, shared with model checks.
    #[cfg(test)]
    pub(crate) fn record_at(&self, address: SocketAddr, now: Instant) {
        let mut missed = self.lock();
        Self::record_locked(&mut missed, self.capacity(), address, now);
        self.count.store(missed.len(), Ordering::Release);
    }

    /// Inserts or refreshes `address` under an already-held lock, evicting expired entries first
    /// and then the oldest entry if the table is still at `capacity` (D134).
    fn record_locked(
        missed: &mut HashMap<SocketAddr, Instant>,
        capacity: usize,
        address: SocketAddr,
        now: Instant,
    ) {
        if !missed.contains_key(&address) && missed.len() >= capacity {
            missed.retain(|_, at| now.saturating_duration_since(*at) < SLOW_ADDRESS_LIFETIME);
            if missed.len() >= capacity {
                let oldest = missed
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(address, _)| *address);
                if let Some(oldest) = oldest {
                    missed.remove(&oldest);
                }
            }
        }
        missed.insert(address, now);
    }

    /// Forgets `address`, which has answered.
    pub(crate) fn forget(&self, address: SocketAddr) {
        if self.count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut missed = self.lock();
        if missed.remove(&address).is_some() {
            self.count.store(missed.len(), Ordering::Release);
        }
    }

    /// [`first_reachable_then`] with this table: the walk orders the addresses by what the table
    /// remembers, and the table then learns what the walk found.
    ///
    /// The one place the two are joined, so a TCP tunnel and the tests of the walk run the same
    /// composition. The other arguments are the walk's own.
    pub(crate) async fn walk<T, D, F, L, S, G>(
        &self,
        first: Vec<SocketAddr>,
        later: Option<Later<L>>,
        budget: Option<Duration>,
        dial: D,
        spare: S,
        failed: &'static str,
    ) -> Walk<T>
    where
        D: Fn(SocketAddr) -> F,
        F: std::future::Future<Output = std::io::Result<T>>,
        L: std::future::Future<Output = Vec<SocketAddr>>,
        S: Fn() -> Option<G>,
    {
        let walk = first_reachable_then(
            first,
            later,
            budget,
            dial,
            spare,
            |address| self.since(address),
            failed,
        )
        .await;
        self.learn(&walk);
        walk
    }

    /// Records what `walk` learned under a single lock acquisition: each address that did not
    /// answer is remembered, and the address that answered is forgotten. When nothing was silent
    /// and the table is empty, neither the lock nor `Instant::now()` is touched.
    fn learn<T>(&self, walk: &Walk<T>) {
        if walk.silent.is_empty() {
            if let Some(address) = walk.reached {
                self.forget(address);
            }
            return;
        }
        let now = Instant::now();
        let capacity = self.capacity();
        let mut missed = self.lock();
        for &address in &walk.silent {
            Self::record_locked(&mut missed, capacity, address, now);
        }
        if let Some(address) = walk.reached {
            missed.remove(&address);
        }
        self.count.store(missed.len(), Ordering::Release);
    }

    /// How many addresses the table holds, expired ones included.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let len = self.lock().len();
        debug_assert_eq!(self.count.load(Ordering::Acquire), len);
        len
    }

    /// Poisoning would mean a panic inside one map operation, which leaves the map whole. The
    /// alternative is a panic on a tunnel's setup path.
    fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddr, Instant>> {
        self.missed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::lab::{Dial, at, ms, new_lab, reached};

    /// A remembered address that answers is forgotten, so the walk after that tries it in
    /// resolution order again (D134).
    #[tokio::test(start_paused = true)]
    async fn a_remembered_address_that_answers_is_forgotten() {
        let lab = new_lab();
        let addresses = ["192.0.2.1", "192.0.2.2"];
        lab.walk(&addresses, Some(ms(10_000)), |address| {
            if address == at("192.0.2.1") {
                Dial::Silent
            } else {
                Dial::Connects(ms(0))
            }
        })
        .await;
        assert_eq!(lab.slow.since(at("192.0.2.1")), Some(ms(0)));

        // Tried second, and reached when the first refuses.
        let answers = lab
            .walk(&addresses, Some(ms(10_000)), |address| {
                if address == at("192.0.2.1") {
                    Dial::Connects(ms(0))
                } else {
                    Dial::Refuses(ms(0))
                }
            })
            .await;
        assert_eq!(reached(&answers), at("192.0.2.1"));
        assert_eq!(lab.slow.since(at("192.0.2.1")), None);
        assert_eq!(lab.slow.len(), 0);

        let after = lab
            .walk(&addresses, Some(ms(10_000)), |_| Dial::Connects(ms(0)))
            .await;
        assert_eq!(reached(&after), at("192.0.2.1"));
        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(250)),
                (at("192.0.2.2"), ms(250)),
                (at("192.0.2.1"), ms(250)),
                (at("192.0.2.1"), ms(250)),
            ]
        );
    }

    /// [`SLOW_ADDRESS_LIFETIME`] after it last did not answer, a remembered address is tried in
    /// resolution order again, and not a millisecond before (D134).
    ///
    /// [`SLOW_ADDRESS_LIFETIME`]: crate::tunnel::SLOW_ADDRESS_LIFETIME
    #[tokio::test(start_paused = true)]
    async fn after_the_lifetime_a_remembered_address_is_first_again() {
        let lifetime = crate::tunnel::SLOW_ADDRESS_LIFETIME;
        let lab = new_lab();
        let addresses = ["192.0.2.1", "192.0.2.2"];
        let plan = |address| {
            if address == at("192.0.2.1") {
                Dial::Silent
            } else {
                Dial::Connects(ms(0))
            }
        };
        lab.walk(&addresses, Some(ms(10_000)), plan).await;
        // Remembered at 250 ms.

        tokio::time::advance(lifetime - ms(1)).await;
        let before = lab.walk(&addresses, Some(ms(10_000)), plan).await;
        assert_eq!(before.addresses, vec![at("192.0.2.2"), at("192.0.2.1")]);
        assert_eq!(before.attempts, 1);

        tokio::time::advance(ms(1)).await;
        let after = lab.walk(&addresses, Some(ms(10_000)), plan).await;
        assert_eq!(after.addresses, vec![at("192.0.2.1"), at("192.0.2.2")]);
        assert_eq!(
            lab.dialled()[3..],
            [
                (at("192.0.2.1"), ms(250) + lifetime),
                (at("192.0.2.2"), ms(500) + lifetime),
            ]
        );
    }

    /// The table holds at most [`SLOW_ADDRESS_CAPACITY`] addresses. A new address in a full table
    /// takes the place of the expired entries first, and when none has expired, of the entry that
    /// did not answer longest ago (D134).
    ///
    /// [`SLOW_ADDRESS_CAPACITY`]: crate::tunnel::SLOW_ADDRESS_CAPACITY
    #[tokio::test(start_paused = true)]
    async fn a_full_table_drops_expired_entries_first_and_then_the_oldest() {
        use crate::tunnel::{SLOW_ADDRESS_CAPACITY, SLOW_ADDRESS_LIFETIME, SlowAddresses};

        let numbered = |n: usize| {
            SocketAddr::new(
                std::net::Ipv4Addr::from(u32::try_from(n).expect("small") + 0x0a00_0000).into(),
                443,
            )
        };
        let table = SlowAddresses::new();
        // Entry n did not answer at n seconds.
        for n in 0..SLOW_ADDRESS_CAPACITY {
            table.record(numbered(n));
            tokio::time::advance(ms(1_000)).await;
        }
        assert_eq!(table.len(), SLOW_ADDRESS_CAPACITY);

        // Entries 0 to 9 have expired, 9 at this very instant, and they stay until a full table
        // drops them.
        tokio::time::advance(SLOW_ADDRESS_LIFETIME + ms(9_000) - ms(256_000)).await;
        assert_eq!(table.len(), SLOW_ADDRESS_CAPACITY);
        let new = numbered(SLOW_ADDRESS_CAPACITY);
        table.record(new);
        assert_eq!(table.len(), SLOW_ADDRESS_CAPACITY - 9);
        assert_eq!(table.since(numbered(9)), None);
        assert!(table.since(numbered(10)).is_some());
        assert_eq!(table.since(new), Some(ms(0)));

        // Full again with nothing expired: the oldest entry, 10, goes.
        for n in 1..10 {
            table.record(numbered(SLOW_ADDRESS_CAPACITY + n));
        }
        assert_eq!(table.len(), SLOW_ADDRESS_CAPACITY);
        table.record(numbered(SLOW_ADDRESS_CAPACITY + 10));
        assert_eq!(table.len(), SLOW_ADDRESS_CAPACITY);
        assert_eq!(table.since(numbered(10)), None);
        assert!(table.since(numbered(11)).is_some());
        assert!(table.since(new).is_some());

        // An address already in a full table is refreshed in place, and nothing is dropped for it.
        table.record(numbered(11));
        assert_eq!(table.len(), SLOW_ADDRESS_CAPACITY);
        assert_eq!(table.since(numbered(11)), Some(ms(0)));
        assert!(table.since(numbered(12)).is_some());
    }
}
