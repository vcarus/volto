//! The per-connection context, the configuration generation it was accepted under, the count of a
//! connection's failed setups, and its authentication failure buckets.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use crate::auth::Authenticator;
use crate::config::{Config, IpFamilyPreference};
use crate::policy::Policy;
use crate::quic::{AuthGate, MarkOutcome};
use crate::quicapi;

use super::quota::Quota;
use super::slow::SlowAddresses;
use super::udp::budget;

/// Everything a request handler needs from the connection it arrived on.
///
/// Built once per connection and held in an `Arc`, so sharing it with a request costs one refcount
/// bump rather than a copy of every field. Not [`Clone`]: one `Arc` is the only sharing a
/// connection's requests need.
///
/// Not every member is settled when the first request arrives. The peer's SETTINGS, which
/// `peer_settings` shows, are read on the control stream by a task of its own, so a request can be
/// routed before they have been read. [`udp::run`] waits for them, within a bound, before it sets
/// up a session (D119). `unanswered`, `unanswered_closures` and `datagram_room` change for the life
/// of the connection.
///
/// [`udp::run`]: super::udp::run
pub(crate) struct Context {
    /// The QUIC connection this request arrived on.
    ///
    /// Most uses are a datagram being sent, and only the sending half: an inbound datagram is
    /// routed to the request stream it names by the HTTP/3 connection, and reaches a session
    /// through the [`crate::h3api::DatagramReceiver`] that stream handed it (D79). The other use is
    /// a connection-wide decision a request can reach: raising the stream allowance once a request
    /// authenticates (`Context::mark_authenticated`).
    pub(crate) quic: quicapi::Connection,
    /// What the peer's SETTINGS say about HTTP Datagrams, and whether they have been read.
    ///
    /// RFC 9297 §2.1.1 forbids sending QUIC datagrams until the peer has advertised
    /// `SETTINGS_H3_DATAGRAM = 1`; until then a session falls back to DATAGRAM capsules on the
    /// request stream. A view of the HTTP/3 connection's own state rather than a copy of it, for
    /// the reason [`crate::h3api::Connection::peer_settings`] gives.
    pub(crate) peer_settings: crate::h3api::PeerSettings,
    /// The configuration generation this connection was accepted under, for the credentials every
    /// request is checked against and the destinations this proxy may reach.
    pub(crate) generation: Arc<Generation>,
    /// Authentication failures seen on this connection so far, bucketed by who they were aimed at.
    ///
    /// Connection-scoped on purpose: no shared table across connections means no eviction policy
    /// and no memory that an attacker can grow. The lock is a `std::sync::Mutex`, held for a bucket
    /// lookup and a sum and never across an await; it is here rather than an atomic because the
    /// buckets and the total taken from them have to move together.
    pub(crate) auth_failures: Mutex<AuthFailures>,
    /// Whether `auth_failures` holds any bucket that [`AuthFailures::clear_for`] can reset.
    ///
    /// Updated only while holding `auth_failures` (with `Release`) and checked with `Acquire` in
    /// [`Self::mark_authenticated`], so clean connections skip locking `auth_failures` on every
    /// authenticated request.
    has_clearable_failures: AtomicBool,
    /// Failures tolerated before the connection is closed. Zero disables it.
    pub(crate) max_auth_failures: u32,
    /// Whether any request on this connection has passed the credentials check.
    ///
    /// One cell with three states, and never cleared. It is what lifts D76's bound on how long a
    /// connection may go without sending a request: a client that has proved who it is may hold an
    /// idle connection for as long as the transport's own idle timeout allows, which is what makes
    /// a proxy worth reconnecting to. A server with no users configured has nothing to check, so
    /// its first request opens it too. The state means "this peer passed the credentials check",
    /// not "credentials were seen".
    ///
    /// The third state is the accept loop's: an eviction claims the cell with a compare-and-swap,
    /// so a request racing an eviction either opens the gate first (and the slot stays) or finds it
    /// taken and is refused. An evicted gate reads closed, so the connection stays under every
    /// pre-authentication bound for the moment it has left.
    ///
    /// Owned by [`crate::quic`] rather than allocated here, because it is read from outside the
    /// connection as well: the accept loop needs to know which of its connections has never passed
    /// the credentials check, so that a full server can take that slot back rather than refuse a
    /// client that has credentials.
    pub(crate) authenticated: AuthGate,
    /// The peer's address, for logs that a fail2ban rule can act on.
    pub(crate) remote: std::net::SocketAddr,
    /// How many tunnels this connection may hold open at once.
    pub(crate) quota: Quota,
    /// The bidirectional stream allowance this connection is granted once it has authenticated:
    /// `[limits] max_streams_bidi`, in full.
    ///
    /// It is not what the handshake advertised. A connection is accepted on the small allowance
    /// `quic::INITIAL_BIDI_STREAMS` describes and raised to this by `Context::mark_authenticated`,
    /// so the number is carried here for the one moment it is needed. It is snapshotted with the
    /// rest of this connection's `[limits]`, so a reload changes what connections accepted from
    /// then on are worth and leaves a running one alone.
    pub(crate) max_streams_bidi: u32,
    /// How many tunnels this connection has been granted a slot for so far.
    ///
    /// Counted once per request that gets past [`Quota::acquire`], TCP and CONNECT-UDP alike, so
    /// this is slots taken rather than requests made: a request refused before the slot never
    /// reaches it. That is a 407, a malformed message, an overlong TCP `:authority`, the tunnel
    /// limit itself, and a 501 for a method other than CONNECT or a `:protocol` this server does
    /// not serve, since the request is routed before the slot is taken. A request refused after
    /// the slot is counted: the 400 for a malformed TCP authority or a malformed CONNECT-UDP
    /// request is decided after the slot. It is *not* tunnels that carried anything either: the
    /// slot is taken before the target is judged, so a destination the policy rejects and a target
    /// that cannot be reached are both counted here. Owned by [`crate::quic`], which reads it once
    /// when the connection ends to report it on the closing line (D72); nothing here ever reads it
    /// back.
    pub(crate) tunnels: Arc<AtomicU64>,
    /// The setups on this connection that failed at the lookup or at the target; see
    /// [`FailedSetups`]. Owned by [`crate::quic`] as `tunnels` is.
    pub(crate) failed_setups: Arc<FailedSetups>,
    /// The longest one tunnel may make no progress before it is given up on.
    ///
    /// Both tunnel kinds spend it, which is why it is not named for either: a CONNECT-UDP session
    /// that goes this long without a packet in either direction is reclaimed, and once one
    /// direction of a TCP tunnel has ended cleanly, each write in the surviving direction has this
    /// long to complete (`tcp::relay` module docs). Both come from `[limits] udp_session_timeout`,
    /// whose name covers only the CONNECT-UDP half for compatibility. This field documents the
    /// other half.
    pub(crate) stall_budget: Duration,
    /// Budget for reaching a target, or `None` when it is disabled.
    ///
    /// Spent twice per request and separately: once on name resolution, once on the whole list of
    /// addresses it resolved to. The slot is taken before either, and a TCP tunnel's 200, written
    /// before the walk over the addresses or after it ([`Self::answer_before_connect`]), is written
    /// under [`crate::h3api::Stream::respond_within`]'s bound of one connection idle timeout. So
    /// the worst case a tunnel slot is held before any byte flows is twice this plus one idle
    /// timeout.
    pub(crate) connect_timeout: Option<Duration>,
    /// This connection's share of the blocking pool, spent on name resolution.
    ///
    /// Per connection rather than per request, because what it bounds is a connection: one reserved
    /// lookup slot nobody can take away plus a capped draw on the server-wide allowance, so a
    /// client whose targets never resolve can neither park the whole pool nor stop anyone else's
    /// names from resolving (D90).
    pub(crate) resolver: crate::net::ConnectionResolver,
    /// The target addresses that recently did not answer a connect attempt, which a TCP tunnel
    /// tries after a target's other addresses (D134).
    ///
    /// One table for the server rather than one per connection, because what it records is this
    /// host's route to an address. Owned by [`crate::quic`], which hands the same table to every
    /// connection.
    pub(crate) slow_addresses: Arc<SlowAddresses>,
    /// Which address family a resolved target is tried on first.
    ///
    /// Snapshotted with the rest of the connection's `[limits]`, so a reload changes what
    /// connections accepted from then on do and leaves a running one alone.
    pub(crate) ip_family_preference: IpFamilyPreference,
    /// Whether a TCP tunnel answers its 200 before its target connects (`[limits]
    /// answer_before_connect`, D135).
    ///
    /// Snapshotted with the rest of the connection's `[limits]`, as `ip_family_preference` is.
    pub(crate) answer_before_connect: bool,
    /// Whether `[server] session_auth` is enabled for this connection (D139).
    ///
    /// Snapshotted per connection from the configuration generation it was accepted under.
    pub(crate) session_auth: bool,
    /// The first authenticated username remembered on this connection, for debug logs on subsequent
    /// credential-less requests when [`Self::session_active`] holds.
    session_user: OnceLock<Option<Box<str>>>,
    /// Packets this connection's UDP sessions may send towards targets that have never answered,
    /// per session and in total (RFC 9298 §7, D84).
    pub(crate) unanswered: budget::Unanswered,
    /// How many sessions this connection has lost to the unanswered total, and when that is worth
    /// saying out loud again.
    ///
    /// One line per closed session would be one line per stream a peer opens, which is the flood
    /// [`crate::logfmt::Sampler`] exists to stop.
    pub(crate) unanswered_closures: crate::logfmt::Sampler,
    /// How many destinations this connection's policy has refused, and when that is worth saying
    /// out loud again.
    ///
    /// The line is INFO: the refusal is the intended answer, and a client inside the tunnel that
    /// tries a private address is not a fault of this host. It is still evidence, since a client
    /// probing loopback through the proxy is what SSRF looks like from here, and the shipped
    /// `volto=info` filter keeps it. It is also cheap for a peer to provoke: an IP literal takes no
    /// resolver slot, opens no socket, and holds its tunnel slot only for as long as the refusal
    /// takes. One line per request would let a peer decide how much of this host's journal is left
    /// for anybody else. See [`crate::logfmt::Sampler`] for the schedule and for why silencing the
    /// repeats was not the answer.
    pub(crate) policy_refusals: crate::logfmt::Sampler,
    /// The same, for requests refused because this connection is already holding every tunnel it
    /// may.
    ///
    /// Reaching the limit costs a peer `max_targets_per_conn` live tunnels. Staying there costs it
    /// nothing, and without sampling every further request would be a warning for as long as it
    /// kept asking.
    pub(crate) limit_refusals: crate::logfmt::Sampler,
    /// How many target addresses this connection could not dial because the own-address probe had
    /// no answer for them.
    ///
    /// The line is a WARN, because the cause is this host running short of something, which an
    /// operator has to see (D89). A peer can provoke one per address it names while the shortage
    /// lasts, so the line is sampled.
    pub(crate) unknown_probes: crate::logfmt::Sampler,
    /// A lower bound of the room left in quinn's outgoing datagram queue, shared by the
    /// connection's sessions because they share the queue.
    pub(super) datagram_room: budget::DatagramRoom,
}

/// One configuration generation as its connections use it: the configuration, and the credentials
/// and destination rules built from it.
///
/// Built once per generation by [`crate::quic`] and shared by every connection accepted under it,
/// so a server with many connections holds one copy of each configured password and of the
/// denied-port list, not one per connection.
pub(crate) struct Generation {
    /// The configuration.
    pub(crate) config: Arc<Config>,
    /// The credentials every request is checked against.
    pub(crate) auth: Authenticator,
    /// Which destinations this proxy may reach.
    pub(crate) policy: Policy,
}

impl Generation {
    /// The generation of `config`.
    pub(crate) fn new(config: Arc<Config>) -> Self {
        Self {
            auth: Authenticator::new(&config.auth),
            policy: Policy::new(&config.security),
            config,
        }
    }
}

/// What the server hands each connection it accepts, for the connection's [`Context`].
pub(crate) struct Shares {
    /// The configuration generation the connection was accepted under, with the credentials and
    /// destination rules built from it.
    pub(crate) generation: Arc<Generation>,
    /// The connection's own view of the server's blocking-pool allowance, which bounds the threads
    /// its name lookups can hold (D90).
    pub(crate) resolver: crate::net::ConnectionResolver,
    /// The server's one table of target addresses that recently did not answer, which every
    /// connection's TCP tunnels share (D134).
    pub(crate) slow_addresses: Arc<SlowAddresses>,
    /// Whether a request on the connection has passed the credentials check
    /// ([`Context::authenticated`]).
    pub(crate) authenticated: AuthGate,
}

#[cfg(test)]
impl Shares {
    /// The shares of a test connection accepted under `generation`: a resolver budget sized for
    /// the default `max_connections`, a table of slow addresses of its own, and a gate nothing has
    /// passed.
    pub(crate) fn for_tests(generation: Arc<Generation>) -> Self {
        Self {
            generation,
            resolver: crate::net::ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS)
                .per_connection(),
            slow_addresses: Arc::default(),
            authenticated: AuthGate::closed(),
        }
    }
}

impl Context {
    /// Builds the context for one accepted connection.
    ///
    /// `peer_settings` comes from the HTTP/3 connection, whose control stream reader updates what
    /// it shows. `shares` is what the server hands the connection.
    pub(crate) fn new(
        quic: quicapi::Connection,
        peer_settings: crate::h3api::PeerSettings,
        shares: Shares,
        tunnels: Arc<AtomicU64>,
        failed_setups: Arc<FailedSetups>,
    ) -> Self {
        let Shares {
            generation,
            resolver,
            slow_addresses,
            authenticated,
        } = shares;
        let config = &generation.config;
        Self {
            remote: quic.remote_address(),
            auth_failures: Mutex::new(AuthFailures::default()),
            has_clearable_failures: AtomicBool::new(false),
            max_auth_failures: config.security.max_auth_failures,
            authenticated,
            quic,
            peer_settings,
            quota: Quota::new(config.limits.max_targets_per_conn),
            max_streams_bidi: config.limits.max_streams_bidi,
            tunnels,
            failed_setups,
            stall_budget: config.limits.udp_session_timeout(),
            connect_timeout: config.limits.connect_timeout(),
            resolver,
            slow_addresses,
            ip_family_preference: config.limits.ip_family_preference,
            answer_before_connect: config.limits.answer_before_connect,
            session_auth: config.server.session_auth,
            session_user: OnceLock::new(),
            unanswered: budget::Unanswered::new(config.security.unanswered_packet_budget),
            policy_refusals: crate::logfmt::Sampler::new(),
            limit_refusals: crate::logfmt::Sampler::new(),
            unknown_probes: crate::logfmt::Sampler::new(),
            unanswered_closures: crate::logfmt::Sampler::new(),
            datagram_room: budget::DatagramRoom::default(),
            generation,
        }
    }

    /// Records one request's failed authentication claims under a single lock, reporting whether
    /// the connection stayed within `max_auth_failures`, just spent it, or had already spent it.
    ///
    /// Counts across the whole connection, so opening more streams does not reset the budget, and
    /// the answer is about the *total* of every bucket. A request that succeeds *as `username`*
    /// clears one of them; see [`Self::mark_authenticated`] and [`AuthFailures::record_batch`].
    pub(crate) fn record_auth_failures<'a>(
        &self,
        claims: impl IntoIterator<Item = Option<&'a str>>,
    ) -> AuthCap {
        let mut failures = self.auth_failures();
        let cap = failures.record_batch(&self.generation.auth, claims, self.max_auth_failures);
        self.has_clearable_failures
            .store(failures.has_clearable(), Ordering::Release);
        cap
    }

    /// Poisoning would mean a panic between the bucket writes in [`AuthFailures::record_batch`];
    /// one of them is a plain counter with nothing to observe half-written, and the alternative is
    /// a panic on a path whose job is to answer 407.
    fn auth_failures(&self) -> MutexGuard<'_, AuthFailures> {
        self.auth_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether QUIC datagrams may be sent to the peer right now.
    pub(crate) fn datagrams_allowed(&self) -> bool {
        self.peer_settings.datagrams()
    }

    /// Records that a request on this connection got past the credentials check, and clears the
    /// failures that success answers for.
    ///
    /// Returns whether the request may proceed. `false` means the accept loop claimed this
    /// connection for eviction first: the caller must return without routing the request or opening
    /// a target socket, because the connection is already being closed. The eviction signal, not a
    /// response written here, is what ends it.
    ///
    /// Clearing keeps an authenticated client's occasional failures from adding up to
    /// `max_auth_failures`; [`AuthFailures`] says which buckets a success clears and why.
    ///
    /// # The stream allowance
    ///
    /// This is also where a connection stops being worth `quic::INITIAL_BIDI_STREAMS` request
    /// streams and becomes worth `[limits] max_streams_bidi` of them. A compare-and-swap rather
    /// than a `store` because that raise must happen exactly once: every CONNECT on this connection
    /// carries credentials and so arrives here, and the request tasks run concurrently, so the
    /// transition to authenticated is the only thing that names one of them the first. Every later
    /// success takes the same path and grants nothing, which is what it means for the allowance to
    /// be a property of the connection rather than of the request. An evicted gate grants nothing
    /// and clears nothing, because the request it belongs to must not proceed. On that first
    /// transition the gate also keeps what the connection had received, for its closing line.
    ///
    /// Done before the failure counters below rather than after, so this holds no lock of ours
    /// while it takes quinn's.
    pub(crate) fn mark_authenticated(&self, username: Option<&str>) -> bool {
        match self.authenticated.mark_on(&self.quic) {
            MarkOutcome::First => {
                crate::quic::admit_configured_streams(&self.quic, self.max_streams_bidi);
            }
            MarkOutcome::Already => {}
            MarkOutcome::Evicted => return false,
        }

        if self.has_clearable_failures.load(Ordering::Acquire) {
            let mut failures = self.auth_failures();
            failures.clear_for(username);
            self.has_clearable_failures
                .store(failures.has_clearable(), Ordering::Release);
        }
        true
    }

    /// Whether any request on this connection has passed the credentials check (D76).
    pub(crate) fn is_authenticated(&self) -> bool {
        self.authenticated.is_open()
    }

    /// Remembers the username that authenticated this connection's session, keeping the first.
    pub(crate) fn remember_session_user(&self, username: Option<&str>) {
        let _ = self.session_user.get_or_init(|| username.map(Box::from));
    }

    /// The username remembered when this connection authenticated, if any.
    pub(crate) fn session_user(&self) -> Option<&str> {
        self.session_user.get().and_then(Option::as_deref)
    }

    /// Whether both ends enabled connection-level session auth and RFC 9114 §4.4 response order
    /// (`[server] session_auth = true` and peer `SETTING_VOLTO_SESSION = 1`, D139).
    pub(crate) fn session_active(&self) -> bool {
        self.session_auth && self.peer_settings.session_auth()
    }

    /// Builds an empty [`AuthFailures`] for finite-state model checks (D169).
    #[cfg(test)]
    pub(crate) fn new_auth_failures_for_tests() -> AuthFailures {
        AuthFailures::default()
    }
}

/// The tunnel setups of one connection that failed because the name did not resolve or the target
/// could not be dialled: those answered with a 502, a 503 or a 504, those answered with a 500
/// because this host had no socket left to dial with (`status::is_local_exhaustion`) or could not
/// tell whether it holds an address the policy allowed, with no other left to dial
/// ([`super::admit::Judged::Unknown`]), and the TCP connects that failed after an early 200 and
/// ended in a reset of the stream (D135).
///
/// Such a setup prints at debug only, as every refusal does, because a peer can provoke as many as
/// it likes (D97). The one exception is the WARN of an address the own-address probe had no answer
/// for, which is sampled per connection for that reason ([`Context::unknown_probes`]). These counts
/// are what the production level keeps of them, and they cost one line: the connection's closing
/// line prints them once. A setup the policy refused, or one refused at the tunnel limit, is not
/// counted here.
#[derive(Debug, Default)]
pub(crate) struct FailedSetups {
    resolves: AtomicU64,
    connects: AtomicU64,
    millis: AtomicU64,
}

/// Adds `delta` to `counter`, clamping at `u64::MAX` instead of wrapping on long-lived connections.
fn saturating_fetch_add(counter: &AtomicU64, delta: u64) {
    if delta == 0 {
        return;
    }
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(delta))
    });
}

impl FailedSetups {
    /// Counts a lookup that failed or ran out of its budget after `waited`.
    pub(crate) fn resolve(&self, waited: Duration) {
        saturating_fetch_add(&self.resolves, 1);
        self.wait(waited);
    }

    /// Counts a target none of whose addresses was reached. `waited` is the lookup plus the walk
    /// over the addresses, when there was one.
    pub(crate) fn connect(&self, waited: Duration) {
        saturating_fetch_add(&self.connects, 1);
        self.wait(waited);
    }

    fn wait(&self, waited: Duration) {
        let millis = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX);
        saturating_fetch_add(&self.millis, millis);
    }

    /// How many lookups failed, how many targets could not be reached, and how long those setups
    /// took in sum, in milliseconds.
    pub(crate) fn read(&self) -> (u64, u64, u64) {
        (
            self.resolves.load(Ordering::Relaxed),
            self.connects.load(Ordering::Relaxed),
            self.millis.load(Ordering::Relaxed),
        )
    }
}

/// Where a connection stands against `security.max_auth_failures` after recording a batch of
/// failed claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthCap {
    /// Still below the cap (or the cap is disabled at 0).
    Within,
    /// This batch crossed the cap for the first time; the caller closes the connection once.
    JustSpent,
    /// An earlier batch already crossed the cap; the connection is already closing.
    AlreadySpent,
}

/// The authentication failures one connection has run up, in buckets.
///
/// Which bucket a failure lands in is what makes clearing them on success honest. `auth.users` is a
/// list, so a peer can hold one valid credential and guess at another user's password with it: with
/// one counter cleared by any success, it interleaves a good request between guesses and never
/// reaches `max_auth_failures`. One counter *per user-id guessed at* closes that, and keeps the
/// case the clearing exists for: one client, one credential, an app that drops the header now and
/// then.
///
/// A single counter charged to the first failure that named somebody is not enough either: the peer
/// opens each cycle with a deliberate failure as *itself*, which claims the counter, and its
/// success as itself then clears the whole thing, guesses at everybody else included.
///
/// The cap is on the **total** across the buckets, not on any one of them. A per-bucket cap would
/// hand a guesser `max_auth_failures - 1` free guesses for every configured user rather than that
/// many for the whole connection.
///
/// One connection holds at most `|configured users| + 2` counters, and every key is a copy of a
/// name from the configuration file, so a peer cannot grow this by inventing user-ids however many
/// it invents.
#[derive(Default)]
pub(crate) struct AuthFailures {
    /// One counter per configured user-id a failure has named, created when that name is first
    /// guessed at.
    ///
    /// A success as that user clears its counter and nothing else. Keyed by a name that compared
    /// equal to a configured one, so the key's length comes from the configuration file rather than
    /// from the peer. A user-id too long to log is cut by [`crate::logfmt::bounded_bytes`] where
    /// `Authenticator::check` builds the refusal, and therefore matches nothing here, so its
    /// guesses land in `unconfigured` below.
    configured: std::collections::HashMap<String, u32>,
    /// Failures naming a user-id nobody has.
    ///
    /// One bucket for all of them, and no success ever clears it: succeeding as a user that does
    /// not exist is not a thing that can happen, so a success says nothing about these at all. This
    /// is where a scan lands.
    unconfigured: u32,
    /// Failures that named nobody.
    ///
    /// They carried no user-id this server could read (no credentials field at all, or one it could
    /// not parse), so they are the benign case: the app that dropped the header, not the peer that
    /// guessed. Any success clears this one, because any success is a client proving it is that
    /// client.
    ///
    /// It cannot be used to hide a guess: a guess names somebody and is charged to that name's
    /// bucket however many credential-less requests are sent around it.
    anonymous: u32,
    /// Sticky latch set once `total() >= cap`. Prevents concurrent failures or an interleaved
    /// `clear_for` from firing a second `JustSpent` transition on the same connection.
    spent: bool,
}

impl AuthFailures {
    /// Records every failed claim in `claims` under one lock acquisition, returning whether the
    /// connection is still within `cap`, just crossed it, or had already crossed it.
    ///
    /// Each claim is the user-id the failing credential named, or `None` when it carried none this
    /// server could read. A `cap` of zero disables the cap.
    pub(crate) fn record_batch<'a>(
        &mut self,
        auth: &Authenticator,
        claims: impl IntoIterator<Item = Option<&'a str>>,
        cap: u32,
    ) -> AuthCap {
        if self.spent {
            return AuthCap::AlreadySpent;
        }
        for username in claims {
            self.charge_one(auth, username);
        }
        if cap > 0 && self.total() >= cap {
            self.spent = true;
            AuthCap::JustSpent
        } else {
            AuthCap::Within
        }
    }

    /// Charges one failed claim to its bucket.
    fn charge_one(&mut self, auth: &Authenticator, username: Option<&str>) {
        match username {
            // A name that exists: its own bucket, which only a success as that user clears. Looked
            // up before it is inserted, so only the first failure as a name copies it.
            Some(username) if auth.is_configured(username) => {
                match self.configured.get_mut(username) {
                    Some(bucket) => *bucket = bucket.saturating_add(1),
                    None => {
                        self.configured.insert(username.to_owned(), 1);
                    }
                }
            }
            // A name nobody has, so nobody can ever succeed as it.
            Some(_) => self.unconfigured = self.unconfigured.saturating_add(1),
            // Nobody named at all: the benign case, cleared by any success.
            None => self.anonymous = self.anonymous.saturating_add(1),
        }
    }

    /// Records a single failure, reporting whether the total has reached `cap`.
    #[cfg(test)]
    pub(crate) fn record(
        &mut self,
        auth: &Authenticator,
        username: Option<&str>,
        cap: u32,
    ) -> bool {
        self.record_batch(auth, [username], cap) != AuthCap::Within
    }

    /// Clears what a success as `username` answers for: that user's own bucket, and the failures
    /// that named nobody.
    ///
    /// Once `self.spent` is set, clearing is a no-op so a concurrent authenticated request cannot
    /// drop `total()` below `cap` and trigger a second closing warning on the same connection.
    ///
    /// `None` is a success on a server with no users configured, which has no user's bucket to
    /// clear.
    pub(crate) fn clear_for(&mut self, username: Option<&str>) {
        if self.spent {
            return;
        }
        // The request that forgot its header rather than the one that guessed: any success answers
        // for those.
        self.anonymous = 0;

        if let Some(username) = username {
            self.configured.remove(username);
        }
    }

    /// Whether any bucket that [`Self::clear_for`] can reset is currently non-empty.
    ///
    /// `unconfigured` is never cleared by a successful request, so failures there alone do not
    /// require [`Context::mark_authenticated`] to acquire the failure mutex.
    pub(crate) fn has_clearable(&self) -> bool {
        !self.configured.is_empty() || self.anonymous > 0
    }

    /// Failures across every bucket, which is what the cap is measured against.
    ///
    /// Saturating rather than wrapping: `max_auth_failures = 0` disables the cap and nothing then
    /// ever clears a bucket, so a connection left open long enough could otherwise overflow the
    /// sum. Saturated is the correct answer: a total that large is over any cap there could be.
    fn total(&self) -> u32 {
        self.configured
            .values()
            .copied()
            .chain([self.unconfigured, self.anonymous])
            .fold(0u32, u32::saturating_add)
    }

    /// Number of configured user buckets currently allocated (D169 model check).
    #[cfg(test)]
    pub(crate) fn configured_len_for_tests(&self) -> usize {
        self.configured.len()
    }

    /// Snapshot of `(configured(u0), configured(u1), unconfigured, anonymous, spent)` for model
    /// checks (D169).
    #[cfg(test)]
    pub(crate) fn snapshot_for_tests(&self, u0: &str, u1: &str) -> (u32, u32, u32, u32, bool) {
        (
            self.configured.get(u0).copied().unwrap_or(0),
            self.configured.get(u1).copied().unwrap_or(0),
            self.unconfigured,
            self.anonymous,
            self.spent,
        )
    }
}

#[cfg(test)]
mod failed_setups_tests {
    use super::*;

    /// All three counters saturate at `u64::MAX` instead of wrapping to zero.
    #[test]
    fn failed_setups_counters_saturate_at_u64_max() {
        let setups = FailedSetups {
            resolves: AtomicU64::new(u64::MAX - 1),
            connects: AtomicU64::new(u64::MAX - 1),
            millis: AtomicU64::new(u64::MAX - 5),
        };

        setups.resolve(Duration::from_millis(10));
        assert_eq!(setups.read(), (u64::MAX, u64::MAX - 1, u64::MAX));

        setups.resolve(Duration::MAX);
        assert_eq!(setups.read(), (u64::MAX, u64::MAX - 1, u64::MAX));

        setups.connect(Duration::from_millis(10));
        assert_eq!(setups.read(), (u64::MAX, u64::MAX, u64::MAX));

        setups.connect(Duration::MAX);
        assert_eq!(setups.read(), (u64::MAX, u64::MAX, u64::MAX));
    }
}

#[cfg(test)]
mod tests;
