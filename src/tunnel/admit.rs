//! The destination policy applied to a target, and the answer a request gets when none of the
//! target's addresses may be dialled.

use std::time::Duration;

use tracing::{debug, info, warn};

use crate::config::IpFamilyPreference;
use crate::h3api::{Fields, Stream};
use crate::policy;

use super::resolve::{ask_other, resolve_within_from};
use super::{Context, ProxyError, ResolveFailure, accept_then_close, refuse_because, timed};

/// A target [`admit_target`] let through.
#[derive(Debug)]
pub(crate) struct Admitted {
    /// The addresses the tunnel may dial first, in the order to try them: those of the preferred
    /// family that passed the destination policy, or, when none did, those of the other family that
    /// passed it. Never empty.
    pub(crate) addresses: Vec<std::net::SocketAddr>,
    /// The other family's lookup, when its answer has not been read yet. A tunnel waits for it
    /// beside an attempt when it is already running or once every address above has been started,
    /// and alone only once every address above has failed ([`first_reachable_then`]). Its addresses
    /// still have to pass the destination policy ([`later_addresses`]). `None` for `system`, for an
    /// IP literal, and when `addresses` already are the other family's.
    ///
    /// [`first_reachable_then`]: super::first_reachable_then
    /// [`later_addresses`]: super::later_addresses
    pub(crate) later: Option<crate::net::OtherFamily>,
    /// When the resolution budget runs out, or `None` when there is none.
    pub(crate) deadline: Option<tokio::time::Instant>,
    /// How long the tunnel waited on lookups so far: the wait for a lookup slot plus the lookup
    /// ([`crate::net::ConnectionResolver::lookup`]), and the other family's lookup when the policy
    /// left none of the first family. An IP literal asks no resolver and reads zero. Each tunnel
    /// adds any later wait for the other family and prints the sum as `resolve_ms` on its
    /// established line.
    pub(crate) resolve: Duration,
}

/// Whether a resolved address is one of this proxy's own.
///
/// RFC 9298 §7, on the software that trusts a request for having come from the host it runs on:
/// "This could lead to unauthorized access by UDP proxying clients unless the UDP proxy disallows
/// UDP proxying requests to vulnerable targets, such as the UDP proxy's own addresses and
/// localhost, link-local, multicast, and broadcast addresses. UDP proxies can use the
/// destination_ip_prohibited Proxy Error Type from Section 2.3.5 of [PROXY-STATUS] when rejecting
/// such requests." Four of those five classes are [`Policy`]'s two buckets. This is the fifth, and
/// it is the one no address range describes: which addresses are the proxy's own is a fact about
/// the host rather than about the address, so it is asked of the kernel
/// ([`crate::net::AddressProber::holds`]) rather than matched against a list.
///
/// The class is not lifted by `allow_private_networks`, because the reason is a different one. That
/// switch is the operator saying which *address space* this proxy may reach; this rule is about the
/// proxy itself, and a target that is this host is the escalation the section describes whatever
/// the address space says.
///
/// **Loopback is deliberately not here.** The sentence above names "localhost" as a class beside
/// "the proxy's own addresses", and this crate implements that class in the private bucket, where
/// `allow_private_networks` decides it: off by default, and reachable only where an operator has
/// said in the configuration file that local address space is a legitimate destination. Folding
/// loopback in here would overrule that decision, and it would do it for every service on the host
/// rather than for this proxy.
///
/// The question is asked of every form in which the host could hold the target
/// ([`own_address_probes_array`]), and the `SocketAddr` keeps the scope ID that selects the
/// interface for a link-local address.
///
/// The cost is one `bind(2)` per form per allowed address per tunnel opened, and an address has at
/// most two forms. That is per request and never per packet, and it is paid only by addresses the
/// policy has already let through.
///
/// `holds` asks the kernel ([`crate::net::AddressProber::holds`]). A form it holds makes the
/// address the proxy's own. Otherwise a form it has no answer for makes the answer unknown, and
/// only when every form is shown not to be held is the address someone else's.
///
/// [`Policy`]: crate::policy::Policy
fn is_the_proxys_own(
    address: std::net::SocketAddr,
    mut holds: impl FnMut(std::net::SocketAddr) -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    let mut unknown = None;
    for probe in own_address_probes_array(address).into_iter().flatten() {
        match holds(probe) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(error) => unknown = Some(error),
        }
    }
    unknown.map_or(Ok(false), Err)
}

/// The addresses [`is_the_proxys_own`] binds to ask whether `address` is this host's, each at
/// port 0.
///
/// A target can name this host in two forms, and both are probed:
///
/// * The address as written, in its [`policy::canonical`] form. A host that runs a transition
///   mechanism holds that IPv6 address on an interface: a Teredo client on its tunnel interface, or
///   a 6to4 host behind a 1:1 NAT, which holds `2002:<public>::1` while no interface carries the
///   public IPv4 address.
/// * The IPv4 address it carries. For NAT64, 6to4 and Teredo that is [`policy::routed_form`], the
///   address a host routing the prefix reaches. For an IPv4-compatible `::a.b.c.d` it is the last
///   32 bits, which `routed_form` leaves alone. A stack that still honours that deprecated range
///   reaches `a.b.c.d`, and on one that does not the target reaches nothing, so refusing it costs
///   no destination.
///
/// The IPv6 form keeps the scope ID, because a link-local address is selected by it. An IPv4 form
/// has no scope.
///
/// A loopback form is left out, because loopback is the private bucket's class (see
/// [`is_the_proxys_own`]). An IPv4-mapped address has one form, the IPv4 address it stands for, and
/// the list holds no address twice.
///
/// Pure, so both forms and the scope are tested without a transition or link-local address on the
/// test host.
pub(crate) fn own_address_probes_array(
    address: std::net::SocketAddr,
) -> [Option<std::net::SocketAddr>; 2] {
    use std::net::{IpAddr, SocketAddr, SocketAddrV6};

    let written = match (policy::canonical(address.ip()), address) {
        (IpAddr::V6(v6), SocketAddr::V6(original)) => SocketAddr::V6(SocketAddrV6::new(
            v6,
            0,
            original.flowinfo(),
            original.scope_id(),
        )),
        (ip, _) => SocketAddr::new(ip, 0),
    };

    let carried = match policy::routed_form(address.ip()) {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => policy::non_routed_ipv4(v6),
    };

    let mut probes = [None; 2];
    let mut len = 0;
    if !written.ip().is_loopback() {
        probes[0] = Some(written);
        len = 1;
    }
    if let Some(v4) = carried {
        let second = SocketAddr::new(v4.into(), 0);
        if !second.ip().is_loopback() && probes[0] != Some(second) {
            probes[len] = Some(second);
        }
    }
    probes
}

#[cfg(test)]
fn own_address_probes(address: std::net::SocketAddr) -> Vec<std::net::SocketAddr> {
    own_address_probes_array(address)
        .into_iter()
        .flatten()
        .collect()
}

/// Turns a request's target into the addresses it may be dialled on, answering the request itself
/// when there are none it may use.
///
/// `Some` carries a non-empty, policy-filtered, family-ordered list, ready for the caller to dial,
/// the other family's lookup when it is still to be read, and the time the resolution took
/// ([`Admitted`]). `None` means the request has **already been answered** (with a 403, a 502, a
/// 504, or the 200 that closes on the spot), and the caller has nothing left to do but return.
///
/// The order of the three steps is part of the design:
///
/// * The port rule needs no address, so it is applied before the resolver is asked anything: a
///   denied port cannot be used to make the proxy run lookups.
/// * Resolution is explicit, rather than left to the connect call, so the addresses are visible to
///   the policy below. [`resolve_within_from`] bounds it and asks for the families in the preferred
///   order. A resolver failure is not the client's fault (decision D9), so it is a 502 with the RFC
///   9209 reason rather than a 400, and a resolver that never answered is a 504 `dns_timeout`
///   instead.
/// * A name resolving to a mix of public and private addresses keeps only the public ones, so DNS
///   rebinding onto loopback gains nothing. What survives that filter is then asked
///   [`is_the_proxys_own`]. When no address of the preferred family survives, the other family is
///   read and filtered before anything is decided, so what follows is judged on both families
///   together ([`judge_from`]).
///
/// A target whose every address is the unspecified one is accepted and closed on the spot
/// ([`accept_then_close`], decision D49). A target with no address left to dial, one of which the
/// policy allowed and the own-address probe had no answer for, gets the 500 of
/// `proxy_internal_error`, because this host ran short of something and the target is not to blame
/// (D89). Every other refusal keeps its 403 with the RFC 9209 reason.
///
/// `accepted_fields` supplies what an accepted response of the caller's tunnel type has to carry:
/// nothing for a TCP tunnel, the RFC 9297 `Capsule-Protocol` field for CONNECT-UDP. Deferred, so
/// only the one path that sends a 200 pays for building it.
pub(crate) async fn admit_target(
    host: &str,
    port: u16,
    started: tokio::time::Instant,
    ctx: &Context,
    stream: &mut Stream,
    accepted_fields: impl FnOnce() -> Fields,
) -> Option<Admitted> {
    let stream_id = stream.id();

    if !ctx.generation.policy.allows_port(port) {
        debug!(stream_id, host, port, "target port denied by policy");
        refuse_because(stream, ProxyError::HttpRequestDenied).await;
        return None;
    }

    let judged = judge_from(
        host,
        port,
        &ctx.resolver,
        started,
        ctx.connect_timeout,
        ctx.ip_family_preference,
        |addresses| usable_addresses(ctx, stream_id, host, port, addresses),
    )
    .await;

    match judged {
        Judged::Admitted(admitted) => Some(admitted),
        Judged::Unresolved(failure, resolve) => {
            let error = failure.proxy_error();
            ctx.failed_setups.resolve(resolve);
            debug!(
                remote = %ctx.remote,
                stream_id,
                host,
                port,
                reason = %failure,
                resolve_ms = resolve.as_millis(),
                "failed to resolve target"
            );
            refuse_because(stream, error).await;
            None
        }
        Judged::Blackhole(addresses) => {
            info!(
                log_id = "t9hu0cd2",
                remote = %ctx.remote,
                stream_id,
                host,
                port,
                addresses = %crate::logfmt::addresses(&addresses),
                "every address of the target is a DNS blackhole"
            );
            accept_then_close(stream, accepted_fields()).await;
            None
        }
        Judged::Prohibited(addresses) => {
            // INFO on a doubling schedule rather than every time, for the reason
            // [`Context::policy_refusals`] gives.
            match ctx.policy_refusals.record() {
                Some(refusals) => info!(
                    log_id = "ucmaf4w6",
                    remote = %ctx.remote,
                    stream_id,
                    host,
                    port,
                    addresses = %crate::logfmt::addresses(&addresses),
                    refusals,
                    "every address of the target is prohibited by policy; further refusals on \
                     this connection are logged at debug level until the count doubles"
                ),
                None => debug!(
                    remote = %ctx.remote,
                    stream_id,
                    host,
                    port,
                    addresses = %crate::logfmt::addresses(&addresses),
                    "every address of the target is prohibited by policy"
                ),
            }
            refuse_because(stream, ProxyError::DestinationIpProhibited).await;
            None
        }
        Judged::Unknown(resolve) => {
            // A failed connect, as a dial that ran out of descriptors is. Nothing was dialled, so
            // the wait is the lookup.
            ctx.failed_setups.connect(resolve);
            refuse_because(stream, ProxyError::ProxyInternalError).await;
            None
        }
    }
}

/// What the destination policy made of a list of addresses.
#[derive(Debug, Default)]
pub(crate) struct Usable {
    /// The addresses a tunnel may dial, in the order given.
    pub(crate) addresses: Vec<std::net::SocketAddr>,
    /// How many addresses the policy allowed that this host holds.
    pub(super) own: usize,
    /// The addresses the policy allowed that the own-address probe had no answer for, each with
    /// the probe's error. None of them is dialled.
    pub(super) unknown: Vec<(std::net::SocketAddr, std::io::Error)>,
}

/// The addresses of `addresses` that [`Policy`] allows and that `holds` shows are not
/// [`is_the_proxys_own`], in the same order, an IPv4-mapped one in its [`policy::canonical`] form.
///
/// Every other address is kept as it came, so an IPv6 scope, which selects the interface of a
/// link-local address, survives. Both tunnel kinds dial an IPv4-mapped address (`::ffff:a.b.c.d`)
/// as the IPv4 address the policy judged. On an IPv6 socket a host with
/// `net.ipv6.bindv6only = 1` refuses the connect, and a UDP session's packets would leave as IPv4
/// without the IPv4 "don't fragment" setting.
///
/// [`Policy`]: crate::policy::Policy
pub(super) fn sift(
    policy: &policy::Policy,
    addresses: &[std::net::SocketAddr],
    mut holds: impl FnMut(std::net::SocketAddr) -> std::io::Result<bool>,
) -> Usable {
    let mut usable = Usable::default();
    for address in addresses
        .iter()
        .copied()
        .filter(|address| policy.allows_address(address.ip()))
    {
        match is_the_proxys_own(address, &mut holds) {
            Ok(false) => {
                // Reserve once on the first admitted address so all-denied targets allocate zero
                // bytes while multi-address DNS results avoid repeated Vec growth reallocations.
                if usable.addresses.is_empty() {
                    usable.addresses.reserve(addresses.len());
                }
                usable
                    .addresses
                    .push(match policy::canonical(address.ip()) {
                        ipv4 @ std::net::IpAddr::V4(_) => {
                            std::net::SocketAddr::new(ipv4, address.port())
                        }
                        std::net::IpAddr::V6(_) => address,
                    });
            }
            Ok(true) => usable.own = usable.own.saturating_add(1),
            Err(error) => usable.unknown.push((address, error)),
        }
    }
    usable
}

/// [`sift`] with the kernel's answer, and its lines.
///
/// An address whose probe had no answer writes a WARN on a doubling schedule, for the reason
/// [`Context::unknown_probes`] gives.
pub(crate) fn usable_addresses(
    ctx: &Context,
    stream_id: u64,
    host: &str,
    port: u16,
    addresses: &[std::net::SocketAddr],
) -> Usable {
    let mut prober = crate::net::AddressProber::new();
    let usable = sift(&ctx.generation.policy, addresses, |address| {
        prober.holds(address)
    });
    if usable.own > 0 {
        debug!(
            stream_id,
            host,
            port,
            refused = usable.own,
            "refused an address this host holds as one of the proxy's own"
        );
    }
    for (address, error) in &usable.unknown {
        match ctx.unknown_probes.record() {
            Some(unknown) => warn!(
                log_id = "2htspka7",
                remote = %ctx.remote,
                stream_id,
                host,
                port,
                %address,
                %error,
                unknown,
                "could not tell whether this host holds a target address, so it is not dialled; \
                 further ones on this connection are logged at debug level until the count doubles"
            ),
            None => debug!(
                remote = %ctx.remote,
                stream_id,
                host,
                port,
                %address,
                %error,
                "could not tell whether this host holds a target address, so it is not dialled"
            ),
        }
    }
    usable
}

/// What [`judge_from`] decided about a target.
#[derive(Debug)]
pub(super) enum Judged {
    /// The tunnel may dial it.
    Admitted(Admitted),
    /// The name did not resolve, after this long.
    Unresolved(ResolveFailure, Duration),
    /// Every address, of both families, is the unspecified one.
    Blackhole(Vec<std::net::SocketAddr>),
    /// No address passed the policy. These are all of them, of both families.
    Prohibited(Vec<std::net::SocketAddr>),
    /// No address is left to dial, and the own-address probe had no answer for one the policy
    /// allowed. The lookup took this long.
    Unknown(Duration),
}

/// Resolves a target and applies `usable`, the destination policy, to what it resolved to.
///
/// The preferred family is judged first. When none of its addresses passes, the other family is
/// read before anything is decided, so the request is answered as it would be with both families in
/// one list: the other family's usable addresses if it has any, and otherwise the blackhole or
/// refusal judged on both families together. The other family's lookup failing here counts as no
/// address, inside the resolution budget.
pub(super) async fn judge_from(
    host: &str,
    port: u16,
    resolver: &crate::net::ConnectionResolver,
    started: tokio::time::Instant,
    budget: Option<Duration>,
    family: IpFamilyPreference,
    usable: impl Fn(&[std::net::SocketAddr]) -> Usable,
) -> Judged {
    let resolved = match resolve_within_from(host, port, resolver, started, budget, family).await {
        Ok(resolved) => resolved,
        Err(failure) => return Judged::Unresolved(failure, started.elapsed()),
    };
    // IP literals ask no resolver; skip reading the clock so literal setup pays zero extra
    // clock_gettime calls.
    let mut resolve = if resolved.literal {
        Duration::ZERO
    } else {
        started.elapsed()
    };

    let first = usable(&resolved.addresses);
    if !first.addresses.is_empty() {
        return Judged::Admitted(Admitted {
            addresses: first.addresses,
            later: resolved.other,
            deadline: resolved.deadline,
            resolve,
        });
    }

    let mut addresses = resolved.addresses;
    let mut unknown = !first.unknown.is_empty();
    let mut allowed = Vec::new();
    if let Some(other) = resolved.other {
        let limit = resolved.deadline.zip(budget);
        let (found, took) = timed(ask_other(other, resolver, limit)).await;
        resolve = resolve.saturating_add(took);
        if let Ok(found) = found {
            let other = usable(&found);
            unknown |= !other.unknown.is_empty();
            allowed = other.addresses;
            addresses.extend(found);
        }
    }

    if !allowed.is_empty() {
        Judged::Admitted(Admitted {
            addresses: allowed,
            later: None,
            deadline: resolved.deadline,
            resolve,
        })
    } else if unknown {
        Judged::Unknown(resolve)
    } else if policy::is_dns_blackhole(&addresses) {
        Judged::Blackhole(addresses)
    } else {
        Judged::Prohibited(addresses)
    }
}

/// Test convenience wrapper around [`judge_from`] anchoring on `Instant::now`.
#[cfg(test)]
pub(super) async fn judge(
    host: &str,
    port: u16,
    resolver: &crate::net::ConnectionResolver,
    budget: Option<Duration>,
    family: IpFamilyPreference,
    usable: impl Fn(&[std::net::SocketAddr]) -> Usable,
) -> Judged {
    judge_from(
        host,
        port,
        resolver,
        tokio::time::Instant::now(),
        budget,
        family,
        usable,
    )
    .await
}

#[cfg(test)]
mod tests;
