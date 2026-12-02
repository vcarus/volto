//! The target addresses that recently did not answer a connect attempt, which
//! a TCP tunnel's walk tries after a target's other addresses (D134).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::walk::Walk;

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
/// [`super::CONNECT_ATTEMPT_DELAY`], one tunnel per try. This bound keeps even
/// that harmless: the table never grows past it, and a full table drops its
/// expired entries first and then the entry that did not answer longest ago.
/// The worst a client can do is push another target's address out of the
/// table, which puts that address back in resolution order.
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

    /// Records what `walk` learned: each address that did not answer is
    /// remembered, and the address that answered is forgotten.
    pub(crate) fn learn<T>(&self, walk: &Walk<T>) {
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
