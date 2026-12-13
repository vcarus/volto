//! The destination policy applied to a target, and the answer a request gets when none of the
//! target's addresses may be dialled.

use std::time::Duration;

use tracing::{debug, info, warn};

use crate::config::IpFamilyPreference;
use crate::h3api::{Fields, Stream};
use crate::policy;

use super::resolve::{ask_other, resolve_within};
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
/// ([`crate::net::holds_address`]) rather than matched against a list.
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
/// ([`own_address_probes`]), and the `SocketAddr` keeps the scope ID that selects the interface for
/// a link-local address.
///
/// The cost is one `bind(2)` per form per allowed address per tunnel opened, and an address has at
/// most two forms. That is per request and never per packet, and it is paid only by addresses the
/// policy has already let through.
///
/// `holds` asks the kernel ([`crate::net::holds_address`]). A form it holds makes the address the
/// proxy's own. Otherwise a form it has no answer for makes the answer unknown, and only when every
/// form is shown not to be held is the address someone else's.
///
/// [`Policy`]: crate::policy::Policy
fn is_the_proxys_own(
    address: std::net::SocketAddr,
    holds: impl Fn(std::net::SocketAddr) -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    let mut unknown = None;
    for probe in own_address_probes(address) {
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
fn own_address_probes(address: std::net::SocketAddr) -> Vec<std::net::SocketAddr> {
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
        // `compatible_ipv4` returns `::` and `::1` as 0.0.0.0 and 0.0.0.1, which are not what those
        // two addresses mean, so neither carries an IPv4 form here.
        IpAddr::V6(v6) if !v6.is_unspecified() && !v6.is_loopback() => policy::compatible_ipv4(v6),
        IpAddr::V6(_) => None,
    };

    let mut probes = Vec::with_capacity(2);
    for probe in [
        Some(written),
        carried.map(|v4| SocketAddr::new(v4.into(), 0)),
    ]
    .into_iter()
    .flatten()
    {
        if !probe.ip().is_loopback() && !probes.contains(&probe) {
            probes.push(probe);
        }
    }
    probes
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
///   the policy below. [`resolve_within`] bounds it and asks for the families in the preferred
///   order. A resolver failure is not the client's fault (decision D9), so it is a 502 with the RFC
///   9209 reason rather than a 400, and a resolver that never answered is a 504 `dns_timeout`
///   instead.
/// * A name resolving to a mix of public and private addresses keeps only the public ones, so DNS
///   rebinding onto loopback gains nothing. What survives that filter is then asked
///   [`is_the_proxys_own`]. When no address of the preferred family survives, the other family is
///   read and filtered before anything is decided, so what follows is judged on both families
///   together ([`judge`]).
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

    let judged = judge(
        host,
        port,
        &ctx.resolver,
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
    holds: impl Fn(std::net::SocketAddr) -> std::io::Result<bool>,
) -> Usable {
    let mut usable = Usable::default();
    for address in policy.allowed_addresses(addresses) {
        match is_the_proxys_own(address, &holds) {
            Ok(false) => usable
                .addresses
                .push(match policy::canonical(address.ip()) {
                    ipv4 @ std::net::IpAddr::V4(_) => {
                        std::net::SocketAddr::new(ipv4, address.port())
                    }
                    std::net::IpAddr::V6(_) => address,
                }),
            Ok(true) => usable.own += 1,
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
    let usable = sift(&ctx.generation.policy, addresses, crate::net::holds_address);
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

/// What [`judge`] decided about a target.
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
pub(super) async fn judge(
    host: &str,
    port: u16,
    resolver: &crate::net::ConnectionResolver,
    budget: Option<Duration>,
    family: IpFamilyPreference,
    usable: impl Fn(&[std::net::SocketAddr]) -> Usable,
) -> Judged {
    let (resolved, mut resolve) = timed(resolve_within(host, port, resolver, budget, family)).await;
    let resolved = match resolved {
        Ok(resolved) => resolved,
        Err(failure) => return Judged::Unresolved(failure, resolve),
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
        resolve += took;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::lab::{Answer, Lab, at, ms};
    use std::net::{IpAddr, SocketAddr};

    /// [`is_the_proxys_own`] with the kernel's answer, which these tests need to be a known one.
    fn own(address: SocketAddr) -> bool {
        is_the_proxys_own(address, crate::net::holds_address).expect("the probe answers")
    }

    /// The RFC 9298 §7 class, in both directions.
    ///
    /// Loopback is the case worth pinning: it *is* an address this host holds, the kernel binds it
    /// happily, and it must still answer `false` here because "localhost" is the private bucket's
    /// class and `allow_private_networks` is what decides it. `::ffff:127.0.0.1` is the same
    /// address in an IPv6 hat and has to be canonicalised before the question is asked at all.
    #[test]
    fn only_a_non_loopback_address_of_this_host_is_the_proxys_own() {
        for literal in ["127.0.0.1:0", "[::1]:0", "[::ffff:127.0.0.1]:0"] {
            assert!(
                !own(literal.parse().expect("a socket address")),
                "{literal} is the localhost class, not this one"
            );
        }

        // RFC 5737 TEST-NET-1: on no interface anywhere.
        assert!(!own("192.0.2.1:0".parse().expect("a socket address")));

        // And the class itself, on a host that has an address to show it with.
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind a probe socket");
        if socket.connect("192.0.2.1:9").is_ok() {
            let held = socket.local_addr().expect("a local address");
            if !held.ip().is_loopback() && !held.ip().is_unspecified() {
                assert!(own(held), "{held} is an address this host holds");
            }
        }
    }

    /// The scope ID of a link-local target reaches the bind.
    ///
    /// Binding `fe80::1` without the scope that selects its interface fails even on a host that
    /// holds it, so a probe that dropped the scope would call an own link-local address someone
    /// else's. A test host cannot be relied on to carry a link-local address, so the probe
    /// addresses are asserted instead of the bind.
    #[test]
    fn a_link_local_target_is_probed_with_its_scope() {
        for (target, scope) in [("[fe80::1%7]:443", 7), ("[fe80::1]:443", 0)] {
            let target: std::net::SocketAddr = target.parse().expect("a socket address");
            let probes = own_address_probes(target);
            assert_eq!(probes.len(), 1, "{target}: {probes:?}");
            let std::net::SocketAddr::V6(probe) = probes[0] else {
                panic!("{target} must be probed as IPv6");
            };
            assert_eq!(
                probe.ip(),
                &"fe80::1".parse::<std::net::Ipv6Addr>().unwrap()
            );
            assert_eq!(probe.scope_id(), scope, "{target}");
            assert_eq!(probe.port(), 0, "{target}");
        }
    }

    /// An IPv6 address that carries an IPv4 address is probed in both forms.
    ///
    /// The routed form is what a host that routes the prefix reaches, so a form of this host's own
    /// IPv4 address is the proxy's own. The address as written is what an interface carries on a
    /// host that runs the transition mechanism itself: a Teredo client holds its Teredo address on
    /// its tunnel interface, and a 6to4 host behind a 1:1 NAT holds `2002:<public>::1` while no
    /// interface carries the public IPv4 address. Each of those targets reaches this host, so the
    /// check asks about both forms.
    ///
    /// Every vector embeds 192.0.2.45. The Teredo one follows the RFC 4380 §4 layout, with
    /// 192.0.2.1 (`c000:201`) as the server field and a client field, `3fff:fdd2`, that is
    /// 192.0.2.45 with every bit inverted. The scope ID on the Teredo literal is there to show that
    /// it is kept on the IPv6 probe, which is the form a scope belongs to.
    #[test]
    fn a_transition_address_is_probed_as_written_and_as_routed() {
        let carried: std::net::SocketAddr = "192.0.2.45:0".parse().unwrap();
        for written in [
            "[64:ff9b::c000:22d]:22",
            "[2002:c000:22d::1]:22",
            "[2001:0:c000:201:8000:63bf:3fff:fdd2]:22",
            "[::c000:22d]:22",
        ] {
            let target: std::net::SocketAddr = written.parse().expect("a socket address");
            let as_written = std::net::SocketAddr::new(target.ip(), 0);
            let probes = own_address_probes(target);
            assert!(
                probes.contains(&as_written),
                "{written} must be probed as written: {probes:?}"
            );
            assert!(
                probes.contains(&carried),
                "{written} must be probed as the {carried} it carries: {probes:?}"
            );
            assert_eq!(probes.len(), 2, "{written}: {probes:?}");
        }

        let scoped: std::net::SocketAddr = "[2001:0:c000:201:8000:63bf:3fff:fdd2%7]:22"
            .parse()
            .expect("a socket address");
        let probes = own_address_probes(scoped);
        assert!(
            probes.contains(&std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                "2001:0:c000:201:8000:63bf:3fff:fdd2".parse().unwrap(),
                0,
                0,
                7,
            ))),
            "the scope stays on the IPv6 probe: {probes:?}"
        );
        assert!(probes.contains(&carried), "{probes:?}");
    }

    /// Forms that carry no second address are probed once, and loopback is not probed at all.
    ///
    /// An IPv4-mapped address is the IPv4 address it stands for, so that is its one probe. Loopback
    /// is the private bucket's class, so neither `::1` nor a transition form of 127.0.0.1 is ever
    /// asked about as loopback. The NAT64 form of 127.0.0.1 is still probed as written, because an
    /// interface could carry that IPv6 address.
    #[test]
    fn single_forms_and_loopback_are_probed_as_they_route() {
        let probes = own_address_probes("[::ffff:192.0.2.45]:22".parse().unwrap());
        assert_eq!(probes, vec!["192.0.2.45:0".parse().unwrap()]);

        for loopback in ["127.0.0.1:22", "[::1]:22", "[::ffff:127.0.0.1]:22"] {
            assert!(
                own_address_probes(loopback.parse().unwrap()).is_empty(),
                "{loopback}"
            );
        }

        let probes = own_address_probes("[64:ff9b::7f00:1]:22".parse().unwrap());
        assert_eq!(probes, vec!["[64:ff9b::7f00:1]:0".parse().unwrap()]);

        // `::` is IPv4-compatible in form, and it is probed as written only.
        let probes = own_address_probes("[::]:22".parse().unwrap());
        assert_eq!(probes, vec!["[::]:0".parse().unwrap()]);
    }

    /// The same rule against this host's real address, where one can be found.
    ///
    /// The tests above pin the probe addresses on every host. This one checks that
    /// [`is_the_proxys_own`] asks the kernel about each of them, using the address the kernel picks
    /// as the source towards a documentation address. The three transition forms of that address
    /// are on no interface, so only their routed form can make the answer true.
    ///
    /// A host with no route to 192.0.2.1, or no non-loopback IPv4 source address, has nothing to
    /// build the forms from. Such a host skips with a line on stderr. When `CI` is set the skip is
    /// a failure instead, because every CI runner has an IPv4 route and a skip there means the
    /// discovery broke.
    #[test]
    fn transition_forms_of_this_hosts_own_address_are_refused() {
        let skip = |why: &str| {
            assert!(
                std::env::var_os("CI").is_none(),
                "{why}; a CI runner has an IPv4 route, so the transition forms would go \
                 untested"
            );
            eprintln!("skipping: {why}");
        };

        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind a probe socket");
        if socket.connect("192.0.2.1:9").is_err() {
            skip("this host has no route towards 192.0.2.1 to discover its own IPv4 address");
            return;
        }

        let mine = match socket.local_addr().expect("a local address").ip() {
            std::net::IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => v4,
            _ => {
                skip(
                    "this host has no non-loopback IPv4 address to build the transition forms from",
                );
                return;
            }
        };
        let octets = mine.octets();

        // 64:ff9b::/96: the address is in the last 32 bits.
        let mut nat64 = [0u8; 16];
        nat64[..4].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
        nat64[12..].copy_from_slice(&octets);

        // 2002::/16: the address is at bits 16-47.
        let mut six_to_four = [0u8; 16];
        six_to_four[..2].copy_from_slice(&[0x20, 0x02]);
        six_to_four[2..6].copy_from_slice(&octets);

        // 2001::/32: the client's address is the last 32 bits, every bit inverted.
        let mut teredo = [0u8; 16];
        teredo[..4].copy_from_slice(&[0x20, 0x01, 0x00, 0x00]);
        for (byte, own_byte) in teredo[12..].iter_mut().zip(octets) {
            *byte = own_byte ^ 0xff;
        }

        for (form, name) in [
            (std::net::IpAddr::V6(nat64.into()), "NAT64"),
            (std::net::IpAddr::V6(six_to_four.into()), "6to4"),
            (std::net::IpAddr::V6(teredo.into()), "Teredo"),
        ] {
            let address = std::net::SocketAddr::new(form, 0);
            assert!(
                own(address),
                "the {name} form {address} carries this host's own {mine} and must be \
                 recognised as one of the proxy's own"
            );
        }
    }

    /// The destination policy sees both families before it refuses: an address of the other family
    /// that passes is admitted, and the blackhole check and the refusal are judged on both families
    /// together, as on one list.
    #[tokio::test(start_paused = true)]
    async fn the_blackhole_and_the_refusal_are_judged_on_both_families() {
        // Unspecified, loopback and RFC 1918 refused, the rest allowed.
        fn allowed(address: &SocketAddr) -> bool {
            let ip = address.ip();
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !matches!(ip, IpAddr::V4(v4) if v4.is_private())
        }

        let cases: [(Answer, Answer, &str, Vec<SocketAddr>); 5] = [
            (
                Answer::Addresses(ms(10), vec!["0.0.0.0"]),
                Answer::Addresses(ms(20), vec!["::"]),
                "blackhole",
                vec![at("0.0.0.0"), at("::")],
            ),
            (
                Answer::Addresses(ms(10), vec!["0.0.0.0"]),
                Answer::NoData(ms(20)),
                "blackhole",
                vec![at("0.0.0.0")],
            ),
            (
                Answer::Addresses(ms(10), vec!["0.0.0.0"]),
                Answer::Addresses(ms(20), vec!["::1"]),
                "prohibited",
                vec![at("0.0.0.0"), at("::1")],
            ),
            (
                Answer::Addresses(ms(10), vec!["10.0.0.1"]),
                Answer::Addresses(ms(20), vec!["2001:db8::1"]),
                "admitted",
                vec![at("2001:db8::1")],
            ),
            (
                Answer::Addresses(ms(10), vec!["0.0.0.0", "192.0.2.1"]),
                Answer::Addresses(ms(20), vec!["::"]),
                "admitted",
                vec![at("192.0.2.1")],
            ),
        ];

        for (v4_answer, v6_answer, expected, addresses) in cases {
            let lab = Lab::new(v4_answer.clone(), v6_answer.clone(), Answer::Never);
            let judged = lab
                .judge(IpFamilyPreference::Ipv4, Some(ms(5_000)), allowed)
                .await;

            let case = format!("{v4_answer:?} then {v6_answer:?}: {judged:?}");
            match (expected, judged) {
                ("blackhole", Judged::Blackhole(seen))
                | ("prohibited", Judged::Prohibited(seen)) => {
                    assert_eq!(seen, addresses, "{case}");
                }
                ("admitted", Judged::Admitted(admitted)) => {
                    assert_eq!(admitted.addresses, addresses, "{case}");
                }
                _ => panic!("expected {expected}, {case}"),
            }
        }
    }

    /// [`judge`] with the real destination policy refuses a never-allowed address in every form a
    /// target can carry it, with private space open and closed: a name that resolves only to
    /// multicast addresses, and the multicast and broadcast addresses as literals, written plain
    /// and in the IPv4-mapped, IPv4-compatible and IPv4-translated forms. Each is
    /// [`Judged::Prohibited`] with the one address it named: refused with the 403, never dialled,
    /// and not the blackhole of D49.
    ///
    /// The `usable` judgement is [`usable_addresses`] without the context it logs with:
    /// [`crate::policy::Policy::allowed_addresses`] built from the `[security]` table, then
    /// [`is_the_proxys_own`].
    #[tokio::test(start_paused = true)]
    async fn never_allowed_addresses_are_prohibited_in_every_carried_form() {
        let literals = [
            "224.0.0.1",
            "::ffff:224.0.0.1",
            "::224.0.0.1",
            "::ffff:0:224.0.0.1",
            "255.255.255.255",
            "::ffff:255.255.255.255",
            "::255.255.255.255",
            "::ffff:0:255.255.255.255",
        ];
        for allow_private_networks in [true, false] {
            let policy = crate::policy::Policy::new(&crate::config::Security {
                allow_private_networks,
                ..crate::config::Security::default()
            });
            let usable =
                |addresses: &[SocketAddr]| sift(&policy, addresses, crate::net::holds_address);

            // A name answered with multicast addresses alone, in each family.
            let lab = Lab::new(
                Answer::Addresses(ms(10), vec!["224.0.0.1"]),
                Answer::Addresses(ms(20), vec!["ff02::1"]),
                Answer::Never,
            );
            let judged = judge(
                "example.test",
                443,
                &lab.resolver,
                Some(ms(5_000)),
                IpFamilyPreference::Ipv4,
                usable,
            )
            .await;
            match judged {
                Judged::Prohibited(seen) => assert_eq!(
                    seen,
                    vec![at("224.0.0.1"), at("ff02::1")],
                    "allow_private_networks = {allow_private_networks}"
                ),
                other => panic!(
                    "a name of multicast addresses alone, allow_private_networks = \
                     {allow_private_networks}: {other:?}"
                ),
            }

            for literal in literals {
                let lab = Lab::new(Answer::Never, Answer::Never, Answer::Never);
                let judged = judge(
                    literal,
                    443,
                    &lab.resolver,
                    Some(ms(5_000)),
                    IpFamilyPreference::Ipv4,
                    usable,
                )
                .await;
                match judged {
                    Judged::Prohibited(seen) => assert_eq!(
                        seen,
                        vec![at(literal)],
                        "{literal}, allow_private_networks = {allow_private_networks}"
                    ),
                    other => panic!(
                        "{literal}, allow_private_networks = {allow_private_networks}: {other:?}"
                    ),
                }
            }
        }
    }

    /// The destination policy with private space open, so the documentation addresses below pass
    /// it, and a probe that holds nothing and has no answer for an address ending in `66`, as a
    /// host out of descriptors has none.
    fn sift_without_an_answer_for_66(addresses: &[SocketAddr]) -> Usable {
        let policy = crate::policy::Policy::new(&crate::config::Security {
            allow_private_networks: true,
            ..crate::config::Security::default()
        });
        let unknown = [at("192.0.2.66").ip(), at("2001:db8::66").ip()];
        sift(&policy, addresses, |probe: SocketAddr| {
            if unknown.contains(&probe.ip()) {
                Err(rustix::io::Errno::MFILE.into())
            } else {
                Ok(false)
            }
        })
    }

    /// An address the own-address probe has no answer for is not dialled. With no address left,
    /// the answer is this host's fault ([`Judged::Unknown`], the 500 of `proxy_internal_error`),
    /// not a refusal of the target, whatever the other family's addresses were. With an address
    /// left, of either family, the tunnel goes on with it.
    #[tokio::test(start_paused = true)]
    async fn an_address_the_probe_has_no_answer_for_is_not_dialled() {
        let cases: [(Answer, Answer, Option<Vec<SocketAddr>>); 4] = [
            (
                Answer::Addresses(ms(10), vec!["192.0.2.66"]),
                Answer::NoData(ms(20)),
                None,
            ),
            (
                Answer::Addresses(ms(10), vec!["192.0.2.66"]),
                Answer::Addresses(ms(20), vec!["ff02::1"]),
                None,
            ),
            (
                Answer::Addresses(ms(10), vec!["192.0.2.66", "192.0.2.1"]),
                Answer::Never,
                Some(vec![at("192.0.2.1")]),
            ),
            (
                Answer::Addresses(ms(10), vec!["192.0.2.66"]),
                Answer::Addresses(ms(20), vec!["2001:db8::1"]),
                Some(vec![at("2001:db8::1")]),
            ),
        ];

        for (v4_answer, v6_answer, expected) in cases {
            let lab = Lab::new(v4_answer.clone(), v6_answer.clone(), Answer::Never);
            let judged = judge(
                "example.test",
                443,
                &lab.resolver,
                Some(ms(5_000)),
                IpFamilyPreference::Ipv4,
                sift_without_an_answer_for_66,
            )
            .await;

            let case = format!("{v4_answer:?} then {v6_answer:?}: {judged:?}");
            match (expected, judged) {
                (None, Judged::Unknown(_)) => {}
                (Some(addresses), Judged::Admitted(admitted)) => {
                    assert_eq!(admitted.addresses, addresses, "{case}");
                }
                _ => panic!("{case}"),
            }
        }
    }

    /// The other family's addresses meet the same rule when they join a walk: one the probe has no
    /// answer for is left out, and the walk goes on with the rest.
    #[tokio::test(start_paused = true)]
    async fn the_other_familys_address_the_probe_has_no_answer_for_is_not_dialled() {
        use crate::tunnel::lab::Dial;

        let lab = Lab::new(
            Answer::Addresses(ms(10), vec!["192.0.2.1"]),
            Answer::Addresses(ms(20), vec!["2001:db8::66", "2001:db8::1"]),
            Answer::Never,
        );
        let judged = judge(
            "example.test",
            443,
            &lab.resolver,
            Some(ms(5_000)),
            IpFamilyPreference::Ipv4,
            sift_without_an_answer_for_66,
        )
        .await;
        let Judged::Admitted(Admitted {
            addresses, later, ..
        }) = judged
        else {
            panic!("the target was not admitted: {judged:?}");
        };
        let later = later.map(|other| {
            crate::tunnel::later_addresses(other, &lab.resolver, |addresses| {
                sift_without_an_answer_for_66(addresses).addresses
            })
        });

        crate::tunnel::first_reachable_then(
            addresses,
            later,
            Some(ms(5_000)),
            lab.dialler(|_| Dial::Refuses(ms(1))),
            || Some(()),
            crate::tunnel::nothing_remembered,
            "test",
        )
        .await;

        let dialled: Vec<SocketAddr> = lab.dialled().into_iter().map(|(at, _)| at).collect();
        assert_eq!(dialled, vec![at("192.0.2.1"), at("2001:db8::1")]);
    }

    /// Both tunnel kinds dial an IPv4-mapped target as the IPv4 address it stands for, which is
    /// also the address the policy judged, and the policy's verdict is the same in both forms.
    #[test]
    fn a_mapped_address_is_dialled_as_ipv4() {
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
        for allow_private_networks in [true, false] {
            let policy = crate::policy::Policy::new(&crate::config::Security {
                allow_private_networks,
                ..crate::config::Security::default()
            });
            let usable = sift(&policy, &[mapped], |_| Ok(false));
            let expected = if allow_private_networks {
                vec![at("192.0.2.1")]
            } else {
                Vec::new()
            };
            assert_eq!(usable.addresses, expected, "{allow_private_networks}");
        }
    }

    /// An allowed IPv6 address comes out as it came, scope included, because the scope selects the
    /// interface a link-local address is reached on. Only a mapped one is rewritten, to IPv4.
    #[test]
    fn sift_keeps_the_scope_and_rewrites_only_a_mapped_address() {
        let policy = crate::policy::Policy::new(&crate::config::Security {
            allow_private_networks: true,
            ..crate::config::Security::default()
        });
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            443,
            0,
            7,
        ));
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();

        let usable = sift(&policy, &[scoped, mapped], |_| Ok(false));

        assert_eq!(usable.addresses, vec![scoped, at("192.0.2.1")]);
        let SocketAddr::V6(kept) = usable.addresses[0] else {
            panic!("an IPv6 address stays IPv6");
        };
        assert_eq!(kept.scope_id(), 7);
    }
}
