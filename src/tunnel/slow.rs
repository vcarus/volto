//! The target addresses that recently did not answer a connect attempt, which
//! a TCP tunnel's walk tries after a target's other addresses (D134).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::walk::{Later, Walk, first_reachable_then};

/// How long an address that did not answer is tried after a target's other
/// addresses, counted from the most recent attempt on it that did not answer
/// (D134).
///
/// Our own rule, not a protocol number. Long enough that an address which
/// accepts nothing is not tried first again on every request in that time. An
/// address that was slow once costs at most this long behind the target's
/// other addresses, and it is still tried in its turn, so it can answer and be
/// forgotten sooner.
pub const SLOW_ADDRESS_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// The most addresses [`SlowAddresses`] holds at once (D134).
///
/// Our own rule, not a protocol number. An authenticated client can add an
/// address only by making this host dial it and wait for at least
/// [`super::CONNECT_ATTEMPT_DELAY`], one tunnel per try. The table never
/// grows past this bound, and a full table drops its expired entries first
/// and then the entry that did not answer longest ago.
///
/// What a client can do to another client's tunnels through the table is
/// bounded by what an entry does. It can push an address out, which puts that
/// address back in resolution order. It can also put an address in: a name it
/// controls that resolves to an address which needs longer than the delay to
/// connect, beside an address of its own that answers at once, records the
/// first one. For [`SLOW_ADDRESS_LIFETIME`] every tunnel then starts that
/// address after its target's other addresses. No address is skipped, so the
/// cost to the other tunnel is the place in the order, and a target with one
/// address is walked as before.
pub const SLOW_ADDRESS_CAPACITY: usize = 256;

/// The target addresses that recently did not answer a connect attempt, with
/// when each last did not answer (D134).
///
/// One table for a server, shared by every connection, because what it
/// records is this host's route to an address, and a client spreads its
/// requests over many connections. Nothing is persisted. The lock is a
/// `std::sync::Mutex`, held for one map operation and never across an await.
#[derive(Debug, Default)]
pub struct SlowAddresses {
    missed: Mutex<HashMap<SocketAddr, Instant>>,
}

impl SlowAddresses {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// How long ago `address` last did not answer, or `None` when it is not
    /// remembered or that was [`SLOW_ADDRESS_LIFETIME`] or longer ago.
    pub(crate) fn since(&self, address: SocketAddr) -> Option<Duration> {
        let mut missed = self.lock();
        let at = *missed.get(&address)?;
        let ago = at.elapsed();
        if ago >= SLOW_ADDRESS_LIFETIME {
            missed.remove(&address);
            return None;
        }
        Some(ago)
    }

    /// Records that `address` did not answer now.
    pub(crate) fn record(&self, address: SocketAddr) {
        let now = Instant::now();
        let mut missed = self.lock();
        if !missed.contains_key(&address) && missed.len() >= SLOW_ADDRESS_CAPACITY {
            missed.retain(|_, at| now.duration_since(*at) < SLOW_ADDRESS_LIFETIME);
            if missed.len() >= SLOW_ADDRESS_CAPACITY {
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
        self.lock().remove(&address);
    }

    /// [`first_reachable_then`] with this table: the walk orders the addresses
    /// by what the table remembers, and the table then learns what the walk
    /// found.
    ///
    /// The one place the two are joined, so a TCP tunnel and the tests of the
    /// walk run the same composition. The other arguments are the walk's own.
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

    /// Records what `walk` learned: each address that did not answer is
    /// remembered, and the address that answered is forgotten.
    fn learn<T>(&self, walk: &Walk<T>) {
        for address in &walk.silent {
            self.record(*address);
        }
        if let Some(address) = walk.reached {
            self.forget(address);
        }
    }

    /// How many addresses the table holds, expired ones included.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }

    /// Poisoning would mean a panic inside one map operation, which leaves
    /// the map whole. The alternative is a panic on a tunnel's setup path.
    fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddr, Instant>> {
        self.missed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
