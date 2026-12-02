//! The per-connection context, the configuration generation it was accepted
//! under, and the count of a connection's failed setups.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::auth::Authenticator;
use crate::config::{Config, IpFamilyPreference};
use crate::policy::Policy;
use crate::quic::{AuthGate, MarkOutcome};
use crate::quicapi;

use super::quota::{self, AuthFailures, Quota};
use super::slow::SlowAddresses;

/// How many times over a connection may spend `unanswered_packet_budget` before
/// its sessions are closed instead of muted.
///
/// The per-session budget is the RFC 9298 §7 mitigation and it is the right unit
/// for one conversation: a handshake that legitimately needs several packets
/// before the first reply must not break, and the default of 64 is generous for
/// exactly that reason. What it does not bound is how many conversations a
/// connection may start, so this multiplier is what turns the mitigation into a
/// bound.
///
/// Eight, because a client with several targets that are slow or unreachable at
/// once is ordinary (a resolver that is down, a peer-to-peer application
/// probing a stale address list), and one that has spent eight full session
/// budgets without a single target ever answering is not doing that any more.
/// The product is what a connection can reflect at silent targets in its whole
/// life: 512 packets at the defaults, where the per-session budget alone sets no
/// limit. A client that wants another allowance pays for another handshake,
/// which is the price this server charges everywhere else.
///
/// Not a configuration key. `unanswered_packet_budget` already carries the
/// meaning "how much this proxy will send into silence", an operator who
/// changes it moves both halves together, and zero switches both off. A second
/// key would be a second thing to get wrong for a bound that is a multiple of
/// the first (D86 counts the configuration surface as a cost).
pub const CONNECTION_UNANSWERED_MULTIPLIER: u32 = 8;

// A multiplier of one would make the connection's allowance the session's, so
// a client could reflect its whole budget again at every new session and the
// bound this constant exists to add would not exist.
const _: () = assert!(CONNECTION_UNANSWERED_MULTIPLIER >= 2);

// The product is taken with `saturating_mul`, which is right for a value an
// operator chose but would be silent for the shipped one: a default that
// saturated would mean the connection budget is `u32::MAX` rather than eight
// session budgets, and the arithmetic in the constant's doc above would be
// wrong.
const _: () = assert!(
    crate::config::DEFAULT_UNANSWERED_PACKET_BUDGET
        .checked_mul(CONNECTION_UNANSWERED_MULTIPLIER)
        .is_some()
);

/// Everything a request handler needs from the connection it arrived on.
///
/// Built once per connection and held in an `Arc`, so sharing it with a request
/// costs one refcount bump rather than a copy of every field. Not [`Clone`]:
/// one `Arc` is the only sharing a connection's requests need.
///
/// Not every member is settled when the first request arrives. The peer's
/// SETTINGS, which `peer_settings` shows, are read on the control stream by a
/// task of its own, so a request can be routed before they have been read.
/// [`udp::run`] waits for them, within a bound, before it sets up a session
/// (D119). `unanswered`, `unanswered_closures` and `datagram_room` change for
/// the life of the connection.
///
/// [`udp::run`]: super::udp::run
pub struct Context {
    /// The QUIC connection this request arrived on.
    ///
    /// Most uses are a datagram being sent, and only the sending half: an
    /// inbound datagram is routed to the request stream it names by the HTTP/3
    /// connection, and reaches a session through the
    /// [`crate::h3api::DatagramReceiver`] that stream handed it (D79). The other
    /// use is a connection-wide decision a request can reach: raising the
    /// stream allowance once a request authenticates
    /// (`Context::mark_authenticated`).
    pub quic: quicapi::Connection,
    /// What the peer's SETTINGS say about HTTP Datagrams, and whether they
    /// have been read.
    ///
    /// RFC 9297 §2.1.1 forbids sending QUIC datagrams until the peer has
    /// advertised `SETTINGS_H3_DATAGRAM = 1`; until then a session falls back
    /// to DATAGRAM capsules on the request stream. A view of the HTTP/3
    /// connection's own state rather than a copy of it, for the reason
    /// [`crate::h3api::Connection::peer_settings`] gives.
    pub peer_settings: crate::h3api::PeerSettings,
    /// The configuration generation this connection was accepted under, for
    /// the credentials every request is checked against and the destinations
    /// this proxy may reach.
    pub generation: Arc<Generation>,
    /// Authentication failures seen on this connection so far, bucketed by who
    /// they were aimed at.
    ///
    /// Connection-scoped on purpose: no shared table across connections means no
    /// eviction policy and no memory that an attacker can grow. The lock is a
    /// `std::sync::Mutex`, held for a bucket lookup and a sum and never across
    /// an await; it is here rather than an atomic because the buckets and the
    /// total taken from them have to move together.
    pub auth_failures: Mutex<AuthFailures>,
    /// Failures tolerated before the connection is closed. Zero disables it.
    pub max_auth_failures: u32,
    /// Whether any request on this connection has passed the credentials check.
    ///
    /// One cell with three states, and never cleared. It is what lifts D76's
    /// bound on how long a connection may go without sending a request: a
    /// client that has proved who it is may hold an idle connection for as long
    /// as the transport's own idle timeout allows, which is what makes a proxy
    /// worth reconnecting to. A server with no users configured has nothing to
    /// check, so its first request opens it too. The state means "this peer
    /// passed the credentials check", not "credentials were seen".
    ///
    /// The third state is the accept loop's: an eviction claims the cell with a
    /// compare-and-swap, so a request racing an eviction either opens the gate
    /// first (and the slot stays) or finds it taken and is refused. An evicted
    /// gate reads closed, so the connection stays under every
    /// pre-authentication bound for the moment it has left.
    ///
    /// Owned by [`crate::quic`] rather than allocated here, because it is read
    /// from outside the connection as well: the accept loop needs to know which
    /// of its connections has never passed the credentials check, so that a
    /// full server can take that slot back rather than refuse a client that has
    /// credentials.
    pub authenticated: AuthGate,
    /// The peer's address, for logs that a fail2ban rule can act on.
    pub remote: std::net::SocketAddr,
    /// How many tunnels this connection may hold open at once.
    pub quota: Quota,
    /// The bidirectional stream allowance this connection is granted once it
    /// has authenticated: `[limits] max_streams_bidi`, in full.
    ///
    /// It is not what the handshake advertised. A connection is accepted on the
    /// small allowance `quic::INITIAL_BIDI_STREAMS` describes and raised to this
    /// by `Context::mark_authenticated`, so the number is carried here for the
    /// one moment it is needed. It is snapshotted with the rest of this
    /// connection's `[limits]`, so a reload changes what connections accepted
    /// from then on are worth and leaves a running one alone.
    pub max_streams_bidi: u32,
    /// How many tunnels this connection has been granted a slot for so far.
    ///
    /// Counted once per request that gets past [`Quota::acquire`], TCP and
    /// CONNECT-UDP alike, so this is slots taken rather than requests made: a
    /// request refused before the slot (407, a malformed message, the tunnel
    /// limit itself) never reaches it. It is *not* tunnels that carried
    /// anything, though: the slot is taken before the target is judged, so a
    /// destination the policy rejects and a target that cannot be reached are
    /// both counted here. Owned by [`crate::quic`], which reads it once when
    /// the connection ends to report it on the closing line (D72); nothing here
    /// ever reads it back.
    pub tunnels: Arc<AtomicU64>,
    /// The setups on this connection that failed at the lookup or at the
    /// target; see [`FailedSetups`]. Owned by [`crate::quic`] as `tunnels` is.
    pub failed_setups: Arc<FailedSetups>,
    /// The longest one tunnel may make no progress before it is given up on.
    ///
    /// Both tunnel kinds spend it, which is why it is not named for either: a
    /// CONNECT-UDP session that goes this long without a packet in either
    /// direction is reclaimed, and once one direction of a TCP tunnel has ended
    /// cleanly, each write in the surviving direction has this long to complete
    /// (`tcp` module docs). Both come from `[limits] udp_session_timeout`,
    /// whose name covers only the CONNECT-UDP half for compatibility. This
    /// field documents the other half.
    pub stall_budget: Duration,
    /// Budget for reaching a target, or `None` when it is disabled.
    ///
    /// Spent twice per request and separately: once on name resolution, once on
    /// the whole list of addresses it resolved to. The slot is taken before
    /// either, and a TCP tunnel's 200, written before the walk over the
    /// addresses or after it ([`Self::answer_before_connect`]), is written
    /// under [`crate::h3api::Stream::respond_within`]'s bound of one
    /// connection idle timeout. So the worst case a tunnel slot is held before
    /// any byte flows is twice this plus one idle timeout.
    pub connect_timeout: Option<Duration>,
    /// This connection's share of the blocking pool, spent on name resolution.
    ///
    /// Per connection rather than per request, because what it bounds is a
    /// connection: one reserved lookup slot nobody can take away plus a capped
    /// draw on the server-wide allowance, so a client whose targets never
    /// resolve can neither park the whole pool nor stop anyone else's names
    /// from resolving (D90).
    pub resolver: crate::net::ConnectionResolver,
    /// The target addresses that recently did not answer a connect attempt,
    /// which a TCP tunnel tries after a target's other addresses (D134).
    ///
    /// One table for the server rather than one per connection, because what
    /// it records is this host's route to an address. Owned by
    /// [`crate::quic`], which hands the same table to every connection.
    pub slow_addresses: Arc<SlowAddresses>,
    /// Which address family a resolved target is tried on first.
    ///
    /// Snapshotted with the rest of the connection's `[limits]`, so a reload
    /// changes what connections accepted from then on do and leaves a running
    /// one alone.
    pub ip_family_preference: IpFamilyPreference,
    /// Whether a TCP tunnel answers its 200 before its target connects
    /// (`[limits] answer_before_connect`, D135).
    ///
    /// Snapshotted with the rest of the connection's `[limits]`, as
    /// `ip_family_preference` is.
    pub answer_before_connect: bool,
    /// Packets this connection's UDP sessions may send towards targets that
    /// have never answered, per session and in total (RFC 9298 §7, D84).
    pub(crate) unanswered: quota::Unanswered,
    /// How many sessions this connection has lost to the unanswered total, and
    /// when that is worth saying out loud again.
    ///
    /// One line per closed session would be one line per stream a peer opens,
    /// which is the flood [`crate::logfmt::Sampler`] exists to stop.
    pub unanswered_closures: crate::logfmt::Sampler,
    /// How many destinations this connection's policy has refused, and when
    /// that is worth saying out loud again.
    ///
    /// The line is INFO: the refusal is the intended answer, and a client
    /// inside the tunnel that tries a private address is not a fault of this
    /// host. It is still evidence, since a client probing loopback through the
    /// proxy is what SSRF looks like from here, and the shipped `volto=info`
    /// filter keeps it. It is also cheap for a peer to provoke: an IP literal
    /// takes no resolver slot, opens no socket, and holds its tunnel slot only
    /// for as long as the refusal takes. One line per request would let a peer
    /// decide how much of this host's journal is left for anybody else. See
    /// [`crate::logfmt::Sampler`] for the schedule and for why silencing the
    /// repeats was not the answer.
    pub policy_refusals: crate::logfmt::Sampler,
    /// The same, for requests refused because this connection is already
    /// holding every tunnel it may.
    ///
    /// Reaching the limit costs a peer `max_targets_per_conn` live tunnels.
    /// Staying there costs it nothing, and without sampling every further
    /// request would be a warning for as long as it kept asking.
    pub limit_refusals: crate::logfmt::Sampler,
    /// A lower bound of the room left in quinn's outgoing datagram queue,
    /// shared by the connection's sessions because they share the queue.
    pub(super) datagram_room: quota::DatagramRoom,
}

/// One configuration generation as its connections use it: the configuration,
/// and the credentials and destination rules built from it.
///
/// Built once per generation by [`crate::quic`] and shared by every connection
/// accepted under it, so a server with many connections holds one copy of each
/// configured password and of the denied-port list, not one per connection.
pub struct Generation {
    /// The configuration.
    pub config: Arc<Config>,
    /// The credentials every request is checked against.
    pub auth: Authenticator,
    /// Which destinations this proxy may reach.
    pub policy: Policy,
}

impl Generation {
    /// The generation of `config`.
    pub fn new(config: Arc<Config>) -> Self {
        Self {
            auth: Authenticator::new(&config.auth),
            policy: Policy::new(&config.security),
            config,
        }
    }
}

impl Context {
    /// Builds the context for one accepted connection.
    ///
    /// `peer_settings` comes from the HTTP/3 connection, whose control stream
    /// reader updates what it shows. `resolver` is this connection's own view
    /// of the server's blocking-pool allowance, and `slow_addresses` is the
    /// server's one table of addresses that did not answer.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is a distinct value its owner built outside the connection"
    )]
    pub fn new(
        generation: Arc<Generation>,
        quic: quicapi::Connection,
        peer_settings: crate::h3api::PeerSettings,
        resolver: crate::net::ConnectionResolver,
        slow_addresses: Arc<SlowAddresses>,
        tunnels: Arc<AtomicU64>,
        failed_setups: Arc<FailedSetups>,
        authenticated: AuthGate,
    ) -> Self {
        let config = &generation.config;
        Self {
            remote: quic.remote_address(),
            auth_failures: Mutex::new(AuthFailures::default()),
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
            unanswered: quota::Unanswered::new(config.security.unanswered_packet_budget),
            policy_refusals: crate::logfmt::Sampler::new(),
            limit_refusals: crate::logfmt::Sampler::new(),
            unanswered_closures: crate::logfmt::Sampler::new(),
            datagram_room: quota::DatagramRoom::default(),
            generation,
        }
    }

    /// Records an authentication failure, reporting whether that was one too many.
    ///
    /// Counts across the whole connection, so opening more streams does not reset
    /// the budget, and the answer is about the *total* of every bucket. A request
    /// that succeeds *as `username`* clears one of them; see
    /// [`Self::mark_authenticated`] and [`AuthFailures::record`].
    pub(crate) fn record_auth_failure(&self, username: Option<&str>) -> bool {
        self.auth_failures()
            .record(&self.generation.auth, username, self.max_auth_failures)
    }

    /// Poisoning would mean a panic between the bucket writes in
    /// [`AuthFailures::record`]; every one of them is a plain counter with
    /// nothing to observe half-written, and the alternative is a panic on a
    /// path whose job is to answer 407.
    fn auth_failures(&self) -> MutexGuard<'_, AuthFailures> {
        self.auth_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether QUIC datagrams may be sent to the peer right now.
    pub(crate) fn datagrams_allowed(&self) -> bool {
        self.peer_settings.datagrams()
    }

    /// Records that a request on this connection got past the credentials check,
    /// and clears the failures that success answers for.
    ///
    /// Returns whether the request may proceed. `false` means the accept loop
    /// claimed this connection for eviction first: the caller must return
    /// without routing the request or opening a target socket, because the
    /// connection is already being closed. The eviction signal, not a response
    /// written here, is what ends it.
    ///
    /// Clearing keeps an authenticated client's occasional failures from adding
    /// up to `max_auth_failures`; [`AuthFailures`] says which buckets a success
    /// clears and why.
    ///
    /// # The stream allowance
    ///
    /// This is also where a connection stops being worth
    /// `quic::INITIAL_BIDI_STREAMS` request streams and becomes worth
    /// `[limits] max_streams_bidi` of them. A compare-and-swap rather than a
    /// `store` because that raise must happen exactly once: every CONNECT on
    /// this connection carries credentials and so arrives here, and the request
    /// tasks run concurrently, so the transition to authenticated is the only
    /// thing that names one of them the first. Every later success takes the
    /// same path and grants nothing, which is what it means for the allowance
    /// to be a property of the connection rather than of the request. An
    /// evicted gate grants nothing and clears nothing, because the request it
    /// belongs to must not proceed.
    ///
    /// Done before the failure counters below rather than after, so this holds
    /// no lock of ours while it takes quinn's.
    pub(crate) fn mark_authenticated(&self, username: Option<&str>) -> bool {
        match self.authenticated.mark() {
            MarkOutcome::First => {
                crate::quic::admit_configured_streams(&self.quic, self.max_streams_bidi);
            }
            MarkOutcome::Already => {}
            MarkOutcome::Evicted => return false,
        }

        self.auth_failures().clear_for(username);
        true
    }

    /// Whether any request on this connection has passed the credentials check
    /// (D76).
    pub(crate) fn is_authenticated(&self) -> bool {
        self.authenticated.is_open()
    }
}

/// The tunnel setups of one connection that failed because the name did not
/// resolve or the target could not be reached: those answered with a 502, a
/// 503 or a 504, and the TCP connects that failed after an early 200 and ended
/// in a reset of the stream (D135).
///
/// Such a setup prints at debug only, as every refusal does, because a peer
/// can provoke as many as it likes (D97). These counts are what the production
/// level keeps of them, and they cost one line: the connection's closing line
/// prints them once. A setup the policy refused, or one refused at the tunnel
/// limit, is not counted here.
#[derive(Debug, Default)]
pub struct FailedSetups {
    resolves: AtomicU64,
    connects: AtomicU64,
    millis: AtomicU64,
}

impl FailedSetups {
    /// Counts a lookup that failed or ran out of its budget after `waited`.
    pub(crate) fn resolve(&self, waited: Duration) {
        self.resolves.fetch_add(1, Ordering::Relaxed);
        self.wait(waited);
    }

    /// Counts a target none of whose addresses could be reached. `waited` is
    /// the lookup plus the walk over the addresses.
    pub(crate) fn connect(&self, waited: Duration) {
        self.connects.fetch_add(1, Ordering::Relaxed);
        self.wait(waited);
    }

    fn wait(&self, waited: Duration) {
        let millis = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX);
        self.millis.fetch_add(millis, Ordering::Relaxed);
    }

    /// How many lookups failed, how many targets could not be reached, and
    /// how long those setups took in sum, in milliseconds.
    pub fn read(&self) -> (u64, u64, u64) {
        (
            self.resolves.load(Ordering::Relaxed),
            self.connects.load(Ordering::Relaxed),
            self.millis.load(Ordering::Relaxed),
        )
    }
}
