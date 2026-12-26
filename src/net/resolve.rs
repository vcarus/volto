//! Name resolution: one lookup of one family or of both, and the D90 budget of lookup slots every
//! lookup takes.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use crate::config::IpFamilyPreference;

/// One address family, as a lookup can be limited to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// A records, IPv4 addresses.
    Ipv4,
    /// AAAA records, IPv6 addresses.
    Ipv6,
}

impl Family {
    /// The family `preference` asks for first, or `None` for
    /// [`System`](IpFamilyPreference::System), which asks for both in one call.
    pub(crate) fn preferred(preference: IpFamilyPreference) -> Option<Self> {
        match preference {
            IpFamilyPreference::Ipv4 => Some(Self::Ipv4),
            IpFamilyPreference::Ipv6 => Some(Self::Ipv6),
            IpFamilyPreference::System => None,
        }
    }

    /// The family that is not this one.
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Ipv4 => Self::Ipv6,
            Self::Ipv6 => Self::Ipv4,
        }
    }

    /// Whether `address` is of this family.
    fn holds(self, address: &SocketAddr) -> bool {
        address.is_ipv6() == (self == Self::Ipv6)
    }
}

/// Whether a lookup error says the name has no address of the family asked for, rather than that
/// the lookup itself failed.
///
/// That is `EAI_NODATA` from a lookup of one family, and an answer that held no address at all.
/// Both carry a private marker type, which is what this checks for. The [`io::ErrorKind`] alone
/// cannot say it: an `EAI_SYSTEM` failure carries the `errno` of the call, and that can be
/// `ENOENT`.
pub(crate) fn is_no_data(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<NoAddress>())
}

/// The error of a lookup that found the name but no address of the family it asked for. Its text is
/// the resolver's own.
#[derive(Debug)]
struct NoAddress(String);

impl std::fmt::Display for NoAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoAddress {}

/// A [`NoAddress`] error with `message` as its text.
fn no_address(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, NoAddress(message))
}

/// `host` read as an IP address, which resolves to itself.
///
/// An IPv6 literal is written bare: the brackets belong to the syntax a target arrived in, and each
/// of the two places a target arrives has already taken them off: `tunnel::tcp` splitting an RFC
/// 3986 authority, `tunnel::udp` decoding an RFC 9298 template, which carries them bare to begin
/// with. Stripping them here as well would mean accepting a host neither of those produced, and
/// answering `example.com]:443` by dialling `example.com`.
pub(crate) fn literal(host: &str, port: u16) -> Option<SocketAddr> {
    host.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port))
}

/// The answer of a lookup [`System::spawn`] started.
async fn answered(
    host: &str,
    lookup: JoinHandle<io::Result<Vec<SocketAddr>>>,
) -> io::Result<Vec<SocketAddr>> {
    let addresses = match lookup.await {
        Ok(addresses) => addresses?,
        // The runtime is shutting down, or the resolver call panicked. Neither is an answer about
        // the name.
        Err(error) => return Err(io::Error::other(error)),
    };

    if addresses.is_empty() {
        return Err(no_address(format!("{host} resolved to no addresses")));
    }

    Ok(addresses)
}

/// The resolver a lookup is asked of.
///
/// In a build that is not a test there is one: the system's `getaddrinfo`. The tests put a stand-in
/// in its place (`ResolverBudget::per_connection_with`), so that they say what each family answers
/// and when, on tokio's clock.
#[derive(Clone)]
enum System {
    /// `getaddrinfo`, on a thread of the blocking pool.
    Getaddrinfo,
    /// A test's stand-in, run as a task of the runtime.
    #[cfg(test)]
    StandIn(StandIn),
}

/// A test's stand-in for `getaddrinfo`: the addresses `host` has in the family asked for, or in
/// both for `None`, with the port still to be set.
#[cfg(test)]
pub(crate) type StandIn = Arc<
    dyn Fn(
            &str,
            Option<Family>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = io::Result<Vec<std::net::IpAddr>>> + Send>,
        > + Send
        + Sync,
>;

impl std::fmt::Debug for System {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Getaddrinfo => f.write_str("Getaddrinfo"),
            #[cfg(test)]
            Self::StandIn(_) => f.write_str("StandIn"),
        }
    }
}

impl System {
    /// Starts a lookup of `host` in `family`, or in both families for `None`, holding `slot` until
    /// it returns.
    ///
    /// `None` is the call `std::net::ToSocketAddrs` makes. A family is asked through
    /// [`one_family`]. Either answer is cut to [`MAX_ADDRESSES_PER_FAMILY`] of each family
    /// ([`kept`]).
    ///
    /// The blocking task is spawned here rather than left to `tokio::net::lookup_host`, which
    /// spawns the same task, because the slot has to be dropped by the *thread*, not by the future.
    /// A `connect_timeout` that expires drops the caller, and `getaddrinfo` is not cancellable: the
    /// thread stays in the resolver until the stub gives up, five seconds per attempt on a stock
    /// `resolv.conf` and tens of seconds where the nameserver answers nothing at all. A slot
    /// released at that moment would say a thread is free while the thread it stands for is still
    /// gone, which is the accounting that lets a client park the pool one `connect_timeout` at a
    /// time (D90).
    fn spawn(
        &self,
        host: Arc<str>,
        port: u16,
        family: Option<Family>,
        slot: LookupSlot,
    ) -> JoinHandle<io::Result<Vec<SocketAddr>>> {
        match self {
            Self::Getaddrinfo => tokio::task::spawn_blocking(move || {
                let addresses = match family {
                    None => std::net::ToSocketAddrs::to_socket_addrs(&(&*host, port))
                        .map(|answers| kept(answers.map(Ok), port, None)),
                    Some(family) => one_family(&host, port, family),
                };
                // Explicit, and last: the slot is what the thread is holding, so it is given back
                // where the thread finishes rather than where the caller does.
                drop(slot);
                addresses
            }),
            #[cfg(test)]
            Self::StandIn(stand_in) => {
                let answer = stand_in(&host, family);
                tokio::spawn(async move {
                    let answer = answer.await;
                    drop(slot);
                    answer.map(|ips| {
                        ips.into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect()
                    })
                })
            }
        }
    }
}

/// Asks the system resolver for the addresses of `host` in `family` alone.
///
/// The hint is what makes the C library send one query: with `AF_INET` musl and glibc send an A
/// query and no AAAA query, and with `AF_INET6` the reverse. `std` passes no family, so it always
/// waits for both answers.
///
/// The socket type is `SOCK_STREAM`, as `std` asks, because without one every address comes back
/// once per socket type. `EAI_NODATA`, a name with no address of this family, becomes a
/// [`NoAddress`] error with the resolver's text; every other error keeps the text `std` would give
/// it.
fn one_family(host: &str, port: u16, family: Family) -> io::Result<Vec<SocketAddr>> {
    let hints = dns_lookup::AddrInfoHints {
        socktype: dns_lookup::SockType::Stream.into(),
        address: match family {
            Family::Ipv4 => dns_lookup::AddrFamily::Inet,
            Family::Ipv6 => dns_lookup::AddrFamily::Inet6,
        }
        .into(),
        ..dns_lookup::AddrInfoHints::default()
    };

    let answers = dns_lookup::getaddrinfo(Some(host), None, Some(hints)).map_err(lookup_error)?;
    Ok(kept(
        answers.map(|answer| answer.map(|answer| answer.sockaddr)),
        port,
        Some(family),
    ))
}

/// A `dns-lookup` error as the [`io::Error`] the rest of the crate reads.
fn lookup_error(error: dns_lookup::LookupError) -> io::Error {
    match error.kind() {
        dns_lookup::LookupErrorKind::NoData => no_address(error.to_string()),
        _ => error.into(),
    }
}

/// The most addresses of one family a lookup keeps, the first in the resolver's order.
///
/// Our own bound. The C library's is the only other one: musl stops at 48 addresses for a name
/// (`MAXADDRS` in its `lookup.h`), and glibc has no limit, so an answer that came over TCP can
/// carry thousands. Each address kept costs a tunnel up to two `bind(2)` probes of the own-address
/// check on a worker thread, so sixteen of each family, 32 in all, bound the probes at 64 per name.
/// The case this gives up: a name whose first 16 addresses of a family all fail fast is not walked
/// to its 17th.
const MAX_ADDRESSES_PER_FAMILY: usize = 16;

/// The addresses of an answer, in the resolver's order, each once, with `port` set, and at most
/// [`MAX_ADDRESSES_PER_FAMILY`] of each family.
///
/// The C library hands back every address of a lookup of one family with port 0, because no
/// service was named. An entry it cannot read is skipped, as `std` skips one. With `family`, an
/// address of the other family is dropped, so the list is of `family` whatever the C library does
/// with the hint. An address it lists twice is kept once: glibc lists `127.0.0.1` twice for
/// `localhost` under an IPv4 hint, because it reads the `::1 localhost` line of `/etc/hosts` as
/// `127.0.0.1` too.
fn kept(
    answers: impl Iterator<Item = io::Result<SocketAddr>>,
    port: u16,
    family: Option<Family>,
) -> Vec<SocketAddr> {
    let mut counts = [0usize; 2];
    let target_total = match family {
        Some(_) => MAX_ADDRESSES_PER_FAMILY,
        None => 2 * MAX_ADDRESSES_PER_FAMILY,
    };
    let mut addresses: Vec<SocketAddr> =
        Vec::with_capacity(answers.size_hint().0.min(target_total));
    for mut address in answers.filter_map(Result::ok) {
        address.set_port(port);
        let slot = usize::from(address.is_ipv6());
        if family.is_none_or(|family| family.holds(&address))
            && counts[slot] < MAX_ADDRESSES_PER_FAMILY
            && !addresses.contains(&address)
        {
            counts[slot] += 1;
            addresses.push(address);
            if addresses.len() == target_total {
                break;
            }
        }
    }
    addresses
}

/// Name lookups the whole process may have in flight beyond the one every connection keeps in
/// reserve.
///
/// The number this bounds is threads, not queries: a lookup holds a thread of the runtime's
/// *blocking* pool until `getaddrinfo` returns, whatever the client does meanwhile
/// (`System::spawn`). So an unbounded proxy converts one client's black-holed names directly into
/// parked threads, and the pool is process-wide: with the default `max_connections` x
/// `max_targets_per_conn` at 65 536 in-flight requests against tokio's 512 threads, two
/// connections' worth of hung lookups leave every *other* connection's resolution waiting for a
/// thread, including names that never needed the resolver at all (D90).
pub const SHARED_LOOKUPS: usize = 128;

/// Lookups one connection may take from [`SHARED_LOOKUPS`] at once.
///
/// The reserved slot below is what guarantees progress; this is what keeps the guarantee worth
/// having. A connection opening a page's worth of tunnels wants its lookups to run at once, so the
/// figure is well clear of a browser's per-page domain count, and four connections at it exhaust
/// the shared allowance. That is the point at which everyone else falls back on their reserved slot
/// rather than on nothing.
pub const BURST_LOOKUPS: usize = 32;

/// Blocking threads the pool keeps clear of name resolution.
///
/// One other user of the blocking pool exists: the `SIGHUP` reload, which `main` runs through
/// `spawn_blocking` because it reads and parses files. The headroom is what keeps a reload from
/// queueing behind lookups when every lookup slot is taken, and one reload at a time needs one
/// thread of it. The rest is for the day another user appears, and so that the arithmetic below
/// never has to be exact. D90 says to recompute this when one does.
const LOOKUP_FREE_THREADS: usize = 64;

/// Connections the blocking pool is sized to reserve a lookup slot for.
///
/// `max_connections` is an operator's number and may be raised without limit (or switched off
/// entirely, which is what `0` means), while a thread is a real resource. Past this ceiling the
/// reservation is best-effort: connections still have their slot, but the server-wide reserved
/// allowance ([`reserved_lookups`]) has fewer permits than there are connections, so a reserved
/// lookup may wait for another connection's to finish.
const RESERVED_LOOKUP_CEILING: usize = 1024;

/// Reserved-slot lookups the whole server may have in flight at once: `min(max_connections, 1024)`,
/// and the ceiling when `max_connections` is `0`.
///
/// One per connection the pool is sized for. A reserved-slot lookup holds one of these as well as
/// its connection's own slot and gives both back in the blocking thread, so connection turnover
/// cannot hand out more reserved slots than the pool has threads for (D90).
// A `u32` is always a `usize` on both supported targets, and a `const fn` may not call `TryFrom` to
// say so.
#[allow(clippy::as_conversions)]
pub(crate) const fn reserved_lookups(max_connections: u32) -> usize {
    // `0` is "uncapped", so the ceiling is the answer.
    if max_connections == 0 || max_connections as usize > RESERVED_LOOKUP_CEILING {
        RESERVED_LOOKUP_CEILING
    } else {
        max_connections as usize
    }
}

/// The blocking pool the runtime is built with, in threads.
///
/// Sized from the configuration rather than left at tokio's 512 so that the two numbers that matter
/// are related on purpose: every connection's reserved lookup slot has a thread to run on, the
/// shared allowance has its own, and `LOOKUP_FREE_THREADS` are left over. Threads are created on
/// demand and reaped when idle, so this is a ceiling and not an allocation: a server with three
/// clients holds three of them.
///
/// Startup-only: a `SIGHUP` that raises `max_connections` does not resize the pool, and does not
/// grow `reserved_lookups` either, so the reservation for the connections it adds is best-effort in
/// the same way `RESERVED_LOOKUP_CEILING` describes.
pub const fn blocking_pool_size(max_connections: u32) -> usize {
    reserved_lookups(max_connections) + SHARED_LOOKUPS + LOOKUP_FREE_THREADS
}

/// The server's share of the blocking pool, handed out one connection at a time.
///
/// Every connection gets its own view of it ([`ResolverBudget::per_connection`]), which is the
/// whole design: what one connection can take away from the others is bounded, and what it keeps
/// for itself cannot be taken by another connection. See [`ConnectionResolver`].
#[derive(Clone, Debug)]
pub struct ResolverBudget {
    /// The reserved allowance, [`reserved_lookups`] permits.
    reserved: Arc<Semaphore>,
    /// The shared allowance, [`SHARED_LOOKUPS`] permits.
    shared: Arc<Semaphore>,
}

impl ResolverBudget {
    /// The budget for one server whose blocking pool was sized from `max_connections` by
    /// [`blocking_pool_size`].
    pub fn new(max_connections: u32) -> Self {
        Self {
            reserved: Arc::new(Semaphore::new(reserved_lookups(max_connections))),
            shared: Arc::new(Semaphore::new(SHARED_LOOKUPS)),
        }
    }

    /// One connection's view of it.
    pub fn per_connection(&self) -> ConnectionResolver {
        self.view(System::Getaddrinfo)
    }

    /// One connection's view of it, asking `stand_in` instead of the system resolver. The budget is
    /// the real one.
    #[cfg(test)]
    pub(crate) fn per_connection_with(&self, stand_in: StandIn) -> ConnectionResolver {
        self.view(System::StandIn(stand_in))
    }

    /// The whole shared allowance, held until the permit is dropped, which is how hostile
    /// connections that never let go leave it.
    #[cfg(test)]
    pub(crate) fn hold_shared(&self) -> OwnedSemaphorePermit {
        self.shared
            .clone()
            .try_acquire_many_owned(u32::try_from(SHARED_LOOKUPS).expect("128 fits a u32"))
            .expect("the shared allowance starts whole")
    }

    fn view(&self, system: System) -> ConnectionResolver {
        ConnectionResolver {
            reserved: Arc::new(Semaphore::new(1)),
            reserved_allowance: self.reserved.clone(),
            burst: Arc::new(Semaphore::new(BURST_LOOKUPS)),
            shared: self.shared.clone(),
            system,
        }
    }
}

/// Burst permits a connection may have in use and still start the other family's lookup at once:
/// fewer than this many.
///
/// Half of [`BURST_LOOKUPS`]. Our own rule, not a protocol number. A connection that opens a page's
/// worth of tunnels at once therefore starts each preferred lookup as it would without this rule,
/// and starts few of the second lookups beside them. A second lookup that is not started at once is
/// asked for later, if it is needed at all ([`OtherFamily`]).
const SPARE_BURST_IN_USE: usize = BURST_LOOKUPS / 2;

/// What one connection may ask the resolver to do at once.
///
/// Two tiers, because a single shared pool answers only one of the two questions worth asking:
///
/// * **One reserved slot**, held by this connection alone and by nothing else. No other connection
///   can use it, so among live connections none is starved outright: at worst its lookups run one
///   at a time. This is the guarantee, with the one limit the next sentence states; the shared
///   allowance is only ever an optimisation on top of it. After heavy connection turnover a
///   reserved lookup may wait for a permit of `reserved_lookups` that a closed connection's lookup
///   still holds, which is bounded by the host resolver's timeout.
/// * **[`BURST_LOOKUPS`] from the shared allowance**, so ordinary use (a client opening thirty
///   tunnels at once) still resolves them in parallel, while one connection can never hold more
///   than its share of the pool.
///
/// The waiting itself is inside the caller's `connect_timeout`, so a lookup that cannot get a slot
/// in time is refused exactly as a resolver that did not answer in time is, with the same 504 and
/// the same `Proxy-Status` (D90). One of these per connection, made by
/// [`ResolverBudget::per_connection`] and held for the connection's whole life by its
/// `crate::tunnel::Context`. Deliberately not [`Clone`]: the bound is the connection's, so a second
/// handle counting separately would be no bound at all. With one owner, the semaphores need no
/// outer `Arc`; each has its own because `acquire_owned` needs one.
#[derive(Debug)]
pub struct ConnectionResolver {
    /// This connection's own slot. One permit, never shared.
    reserved: Arc<Semaphore>,
    /// The server-wide reserved allowance, from [`ResolverBudget`].
    reserved_allowance: Arc<Semaphore>,
    /// How much of the shared allowance this connection may hold at once.
    burst: Arc<Semaphore>,
    /// The server-wide allowance, from [`ResolverBudget`].
    shared: Arc<Semaphore>,
    /// The resolver the lookups are asked of.
    system: System,
}

impl ConnectionResolver {
    /// The addresses of `host` in both families, in the resolver's order, with a slot in the
    /// blocking pool taken for the length of the lookup.
    ///
    /// An IP literal never reaches the resolver and so never occupies a thread: it is answered
    /// without taking a slot at all, which keeps the budget spent on the only thing that can block.
    pub(crate) async fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Some(address) = literal(host, port) {
            return Ok(vec![address]);
        }

        let slot = self.acquire().await;
        answered(host, self.system.spawn(Arc::from(host), port, None, slot)).await
    }

    /// `lookup` of `family` alone, with the lookup of the other family started beside it when this
    /// connection has a slot to spare.
    ///
    /// This lookup takes its slot exactly as `lookup` does. Once it holds one, `other` is started
    /// at once if a slot of the shared allowance is spare (`SPARE_BURST_IN_USE`), and is left
    /// unstarted otherwise. Either way the answer returned is this family's alone, and it does not
    /// wait for `other`.
    ///
    /// `other` is borrowed rather than returned so that it keeps its lookup when the caller stops
    /// waiting for this one, which is what a `connect_timeout` that expires does. The caller
    /// answers IP literals.
    pub async fn lookup_family(
        &self,
        host: &str,
        port: u16,
        family: Family,
        other: &mut OtherFamily,
    ) -> io::Result<Vec<SocketAddr>> {
        let slot = self.acquire().await;
        // Reuse `other`'s `Arc<str>` host when both lookups target the same name so dual-family
        // resolution allocates the host string once instead of three times.
        let owned = if &*other.host == host {
            Arc::clone(&other.host)
        } else {
            Arc::from(host)
        };
        let lookup = self.system.spawn(owned, port, Some(family), slot);
        other.start_if_spare(self);
        answered(host, lookup).await
    }

    /// A slot for a lookup nobody waits for yet, if one is free right now.
    ///
    /// Taken from the shared allowance only, and only while fewer than [`SPARE_BURST_IN_USE`] of
    /// this connection's burst permits are in use. Never the reserved slot, and never by waiting: a
    /// lookup that may not be needed must not take the slot that the next name's lookup waits for.
    fn spare(&self) -> Option<LookupSlot> {
        if BURST_LOOKUPS.saturating_sub(self.burst.available_permits()) >= SPARE_BURST_IN_USE {
            return None;
        }
        let burst = self.burst.clone().try_acquire_owned().ok()?;
        let shared = self.shared.clone().try_acquire_owned().ok()?;

        Some(LookupSlot::Shared {
            _burst: burst,
            _shared: shared,
        })
    }

    /// Takes this connection's reserved slot or a share of the allowance, whichever is free first.
    ///
    /// A race rather than a check-then-queue, because the reserved slot can free *while* a lookup
    /// waits: the shared allowance may not come back for tens of seconds under attack, while the
    /// reserved slot turns over as fast as this connection's own lookups finish. A lookup parked on
    /// the shared queue therefore keeps a claim on the reserved slot too. That is what makes
    /// "serial at worst" literally true instead of "one lookup per burst of arrivals". `biased`
    /// puts the reserved slot first so a free one is taken before the shared allowance is touched.
    ///
    /// Within each branch the order is not interchangeable: the per-connection permit is taken
    /// *first*, so a connection already at its own limit queues on that limit rather than on the
    /// server's, and never holds a server-wide permit while it waits on its own limit. Losing the
    /// race drops that branch and gives back whatever it held.
    ///
    /// No semaphore is ever closed, and a closed one is the only error `acquire_owned` has.
    async fn acquire(&self) -> LookupSlot {
        // Uncontended fast path preserving D90's reserved-before-shared priority and
        // per-connection-before-global order without building the `select!` state machine. If the
        // server-wide permit is empty, the local permit drops immediately before falling through.
        if let Ok(own) = self.reserved.clone().try_acquire_owned()
            && let Ok(allowance) = self.reserved_allowance.clone().try_acquire_owned()
        {
            return LookupSlot::Reserved {
                _slot: own,
                _allowance: allowance,
            };
        }
        if let Ok(burst) = self.burst.clone().try_acquire_owned()
            && let Ok(shared) = self.shared.clone().try_acquire_owned()
        {
            return LookupSlot::Shared {
                _burst: burst,
                _shared: shared,
            };
        }

        let from_reserved = async {
            let own = self
                .reserved
                .clone()
                .acquire_owned()
                .await
                .expect("the budget is never closed");
            let allowance = self
                .reserved_allowance
                .clone()
                .acquire_owned()
                .await
                .expect("the budget is never closed");

            LookupSlot::Reserved {
                _slot: own,
                _allowance: allowance,
            }
        };

        let from_shared = async {
            let burst = self
                .burst
                .clone()
                .acquire_owned()
                .await
                .expect("the budget is never closed");
            let shared = self
                .shared
                .clone()
                .acquire_owned()
                .await
                .expect("the budget is never closed");

            LookupSlot::Shared {
                _burst: burst,
                _shared: shared,
            }
        };

        tokio::select! {
            biased;
            slot = from_reserved => slot,
            slot = from_shared => slot,
        }
    }
}

/// A lookup's claim on the blocking pool, released when it is dropped.
///
/// Owned rather than borrowed because of where it is dropped: it travels into the blocking task and
/// is released there, outliving the future that asked for it whenever a `connect_timeout` expires
/// first. See [`System::spawn`].
#[derive(Debug)]
enum LookupSlot {
    /// The connection's own slot, and the server-wide reserved permit it stands for.
    ///
    /// Named with a leading underscore because it is never read: a permit is held, not consulted,
    /// and releasing it is what dropping this does.
    Reserved {
        _slot: OwnedSemaphorePermit,
        _allowance: OwnedSemaphorePermit,
    },
    /// One of the connection's burst permits, and the shared one it stands for.
    Shared {
        _burst: OwnedSemaphorePermit,
        _shared: OwnedSemaphorePermit,
    },
}

/// The lookup of the family a preference puts second.
///
/// Started beside the preferred family's lookup when the connection has a slot to spare
/// ([`ConnectionResolver::lookup_family`]), and otherwise only when `addresses` is first awaited,
/// which a tunnel does only once it needs this family. A lookup that has started holds its slot
/// until the resolver returns, as every lookup does, even when this value is dropped first.
#[derive(Debug)]
pub struct OtherFamily {
    host: Arc<str>,
    port: u16,
    family: Family,
    state: OtherState,
}

#[derive(Debug)]
enum OtherState {
    /// No slot was spare when the preferred lookup started.
    NotStarted,
    /// The lookup is running, or has returned and not been read yet.
    Running(JoinHandle<io::Result<Vec<SocketAddr>>>),
}

impl OtherFamily {
    /// The lookup of `host` in `family`, not yet started.
    pub fn new(host: &str, port: u16, family: Family) -> Self {
        Self {
            host: Arc::from(host),
            port,
            family,
            state: OtherState::NotStarted,
        }
    }

    /// Whether the lookup has been started.
    pub(crate) fn is_started(&self) -> bool {
        !matches!(self.state, OtherState::NotStarted)
    }

    /// Starts the lookup on a spare slot of `resolver`, if it has one.
    fn start_if_spare(&mut self, resolver: &ConnectionResolver) {
        if self.is_started() {
            return;
        }
        if let Some(slot) = resolver.spare() {
            self.state = OtherState::Running(self.spawn(resolver, slot));
        }
    }

    fn spawn(
        &self,
        resolver: &ConnectionResolver,
        slot: LookupSlot,
    ) -> JoinHandle<io::Result<Vec<SocketAddr>>> {
        resolver
            .system
            .spawn(Arc::clone(&self.host), self.port, Some(self.family), slot)
    }

    /// The answer of this lookup, starting it now if it has not started.
    ///
    /// A lookup started here takes its slot the normal way, as [`ConnectionResolver::lookup`] does,
    /// because it is now the lookup a tunnel waits for. A caller that stops waiting drops the slot
    /// not yet taken, and a lookup already started runs on with its slot, as every lookup does.
    pub(crate) async fn addresses(
        self,
        resolver: &ConnectionResolver,
    ) -> io::Result<Vec<SocketAddr>> {
        let lookup = match self.state {
            OtherState::NotStarted => self.spawn(resolver, resolver.acquire().await),
            OtherState::Running(lookup) => lookup,
        };
        answered(&self.host, lookup).await
    }
}

#[cfg(test)]
mod tests;
