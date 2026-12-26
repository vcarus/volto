//! What the gate enforces, and the handle a reload replaces it through.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::Names;
use super::hold::Memory;
use crate::tls::EchKeySet;

/// What the gate enforces: the names a ClientHello may carry, the ECH keys, and whether ECH is
/// required.
///
/// Built from `[security] expected_sni`, `[security] require_ech` and the keys `server.ech_key` and
/// `server.ech_previous_key` name, at bind and on every reload. The gate is on when the list holds
/// a name or there is a key; with neither, every datagram passes untouched until the drain begins
/// (`Expected::close`). A key turns on the hold the module documentation describes.
#[derive(Debug)]
pub struct Policy {
    pub(super) names: Names,
    pub(super) ech: Option<Arc<EchKeySet>>,
    pub(super) require_ech: bool,
}

impl Policy {
    /// The policy of `names`, the ECH keys `ech` and `require_ech`.
    ///
    /// `require_ech` is read only where there is a key: the configuration refuses it without one at
    /// startup, by `--check-config` and on reload, so no running server holds that pair.
    pub fn new(names: Names, ech: Option<Arc<EchKeySet>>, require_ech: bool) -> Self {
        Self {
            names,
            ech,
            require_ech,
        }
    }

    /// Whether the gate judges anything at all.
    pub(super) fn is_on(&self) -> bool {
        !self.names.is_empty() || self.ech.is_some()
    }

    /// The names a ClientHello without ECH has to carry, or an empty list for any name.
    #[cfg(test)]
    pub(crate) fn names(&self) -> &Names {
        &self.names
    }

    /// Exposes [`Policy::is_on`] to `crate::formal::gate` (D169).
    #[cfg(test)]
    pub(crate) fn is_on_for_tests(&self) -> bool {
        self.is_on()
    }

    /// Whether an ECH key set is configured on this policy, for `crate::formal::gate` (D169).
    #[cfg(test)]
    pub(crate) fn has_ech_for_tests(&self) -> bool {
        self.ech.is_some()
    }

    /// Whether ECH is required on this policy, for `crate::formal::gate` (D169).
    #[cfg(test)]
    pub(crate) fn requires_ech_for_tests(&self) -> bool {
        self.require_ech
    }
}

/// A policy of names alone: no ECH key, so no hold.
impl From<Names> for Policy {
    fn from(names: Names) -> Self {
        Self::new(names, None, false)
    }
}

/// Puts `new` in force, with what the change does to the hold: no key empties it. The replay record
/// is left as it is. [`Expected::set`] says why.
pub(super) fn follow(memory: &mut Memory, new: Arc<Policy>) {
    if new.ech.is_none() {
        memory.hold.clear();
    }
    memory.policy = new;
}

/// The policy the gate is enforcing right now, and the state it keeps.
///
/// A `SIGHUP` replaces the policy, so the handle is shared rather than copied: the socket wrapper
/// is built once at bind time and has to see a reload without being rebuilt, since rebuilding it
/// would mean rebinding the port.
///
/// The policy sits under one lock with the hold and the replay record, which live here rather than
/// in `Gate` because a reload has to reach the hold: a policy without a key clears it. A receive
/// batch takes the lock only if a datagram carries a long header, and reads the policy under it.
///
/// The flag beside it answers "is the gate on at all" without taking the lock, because a gate that
/// is off is the shipped default. A gate that is off then costs a receive batch four atomic loads
/// and no lock.
#[derive(Clone)]
pub(crate) struct Expected(pub(super) Arc<Held>);

/// The policy with the hold, and the flag that says whether it is on.
pub(super) struct Held {
    /// The policy, the hold and the replay record, which only a policy with a key uses.
    memory: Mutex<Memory>,
    /// Whether the policy is on. Written after it, read before it.
    any: AtomicBool,
    /// Whether `memory` has released datagrams waiting for the next receive call. Written under the
    /// `memory` lock.
    pub(super) releasing: AtomicBool,
    /// Whether the server has stopped taking new connections. Set once, by [`Expected::close`], and
    /// never cleared.
    closed: AtomicBool,
}

impl fmt::Debug for Expected {
    /// Hand-written because the hold is not `Debug`: it is datagrams.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Expected").field(&self.current()).finish()
    }
}

impl Expected {
    /// A handle starting on `policy`, with an empty hold.
    pub(crate) fn new(policy: impl Into<Policy>) -> Self {
        let policy = policy.into();
        let any = AtomicBool::new(policy.is_on());
        Self(Arc::new(Held {
            memory: Mutex::new(Memory::new(Arc::new(policy))),
            any,
            releasing: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        }))
    }

    /// Replaces the policy, for every datagram received from now on.
    ///
    /// The flag is a shortcut for a gate that is off, read without the lock. A batch that reads a
    /// stale flag either passes as if it arrived before the reload, or takes the lock and reads the
    /// policy in force, which `screen_holding` checks again.
    ///
    /// The replay record is never emptied by a reload. An entry is the `enc` of a flight some key
    /// opened, and the copy it guards against is that flight sent again from another address, which
    /// opens for as long as the server accepts that key. A rotation, where the old current key
    /// becomes the previous key, therefore has to keep every entry. A key that a reload removes can
    /// come back in a later reload, and its recorded flights open again then, so its entries are
    /// kept as well. While the key is not accepted they match nothing, because a flight under it
    /// does not open and never reaches the record. They leave as every entry does, with the older
    /// of the record's two maps when the newer one is full (`replay::REPLAY_ENTRIES`).
    ///
    /// A policy without a key empties the hold, because nothing would judge what it holds; the
    /// clients of those flights send them again and the gate passes them as it now does. That
    /// happens under the lock the policy itself sits under, and a receive batch reads the policy
    /// only under that lock. So no flight is held, judged or recorded under a policy that is no
    /// longer in force, however a receive call and a reload interleave (D115): a flight held just
    /// before the reload is in the hold the reload clears, and one that arrives just after is
    /// judged by the new policy.
    pub(crate) fn set(&self, policy: impl Into<Policy>) {
        let policy = Arc::new(policy.into());
        let any = policy.is_on();
        follow(&mut self.memory(), policy);
        self.0.any.store(any, Ordering::Release);
    }

    /// Stops every new handshake at the socket, for the rest of the process: from the next receive
    /// call on, [`Gate`](super::Gate) drops every datagram that starts with an Initial packet,
    /// whatever the policy says and whether it is on or off, and delivers nothing more out of the
    /// hold.
    ///
    /// `Server::drain` calls this just before it removes the endpoint's server configuration.
    /// Without it the shutdown grace is the one time the endpoint answers a stranger: quinn-proto
    /// 0.11.19 `Endpoint::handle_first_packet` answers an Initial it cannot route with a Stateless
    /// Reset when the endpoint has no server configuration, which is the case from the drain's
    /// first step until the process ends.
    ///
    /// The rule is on the packet type alone because the gate cannot know which connections the
    /// endpoint still holds. So it also drops the later Initial packets of a handshake that was in
    /// flight when the drain began, and that handshake ends at the client's timeout. Nothing is
    /// lost by that: such a connection would be born under a GOAWAY and could carry no request. An
    /// established connection sends no Initial packet, so its traffic is untouched.
    ///
    /// The order against the server configuration is what makes this exact. quinn's endpoint driver
    /// holds the endpoint's mutex from `poll_recv` through the handling of the batch it returned
    /// (quinn 0.11.12 `EndpointDriver::poll`), and `Endpoint::set_server_config` takes the same
    /// mutex. A batch received before this store is therefore handled whole while the server
    /// configuration is still present, and every batch received after the configuration is gone was
    /// screened with the flag set, as long as the caller stores first and removes second.
    ///
    /// The hold is left as it is: nothing delivers from it again, it is bounded, and the process is
    /// ending.
    pub(crate) fn close(&self) {
        self.0.closed.store(true, Ordering::Release);
    }

    /// Whether [`Expected::close`] was called.
    pub(super) fn closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }

    /// Whether the policy in force judges anything, without taking the lock.
    pub(super) fn any(&self) -> bool {
        self.0.any.load(Ordering::Acquire)
    }

    /// The policy in force.
    pub(crate) fn current(&self) -> Arc<Policy> {
        Arc::clone(&self.memory().policy)
    }

    /// The policy, the hold and the replay record.
    ///
    /// Nothing that runs under this lock may panic on any input, because a panic under `poll_recv`
    /// ends every connection of the endpoint. `poll_recv` runs inside quinn's endpoint driver,
    /// which holds the endpoint's own mutex across it (quinn 0.11.12 `src/endpoint.rs`,
    /// `EndpointDriver::poll`). A panic that unwound out of that function would poison that mutex;
    /// tokio would drop the driver while it unwinds, quinn's `Drop for EndpointDriver` would call
    /// `lock().unwrap()` on the poisoned mutex, and a panic in a destructor during unwinding aborts
    /// the process. So `Gate::poll_recv` catches the panic before it leaves, and fails the endpoint
    /// in order instead: it says how. The hold may then be half changed, which is why the endpoint
    /// stops rather than go on. Taking over a poisoned guard here therefore matters only for a
    /// panic on the reload side, in [`Expected::set`], which would leave the next datagram judged
    /// against whatever the hold then holds, and that is bounded either way.
    pub(super) fn memory(&self) -> MutexGuard<'_, Memory> {
        self.0.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
impl Expected {
    /// Exposes [`Expected::any`] to `crate::formal::gate` (D169).
    pub(crate) fn any_for_tests(&self) -> bool {
        self.any()
    }

    /// Exposes [`Expected::closed`] to `crate::formal::gate` (D169).
    pub(crate) fn is_closed_for_tests(&self) -> bool {
        self.closed()
    }

    /// Exposes the locked [`Memory`] to `crate::formal::gate` (D169).
    pub(crate) fn memory_for_tests(&self) -> MutexGuard<'_, Memory> {
        self.memory()
    }

    /// Inserts `enc` from `from` into the replay record under the `memory` lock and reports
    /// whether it was admitted, for `crate::formal::gate` (D169).
    pub(crate) fn admit_replay_for_tests(&self, enc: &[u8], from: std::net::SocketAddr) -> bool {
        self.memory().replay.admit(enc, from)
    }

    /// Returns the number of entries currently in the replay record, for `crate::formal::gate`
    /// (D169).
    pub(crate) fn replay_len_for_tests(&self) -> usize {
        self.memory().replay.len()
    }
}
