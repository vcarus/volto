//! Destination policy: which targets this proxy is willing to reach.
//!
//! RFC 9298 §7 and RFC 9114 §4.4 both warn about the same thing from different angles: a proxy that
//! will dial anything is a reflector, a port scanner, and a way to borrow the proxy's own source
//! address. That last one is the most serious: plenty of services trust `127.0.0.1` or a private
//! range without further authentication, and the proxy is *inside* that perimeter.
//!
//! So the defaults deny private address space, and the operator can open it with
//! `security.allow_private_networks` for the deployments where the point of the proxy is to reach a
//! private network.
//!
//! # Normalization comes first
//!
//! `::ffff:127.0.0.1` is loopback written as IPv6, so every check starts with `canonical`.
//!
//! # Two buckets
//!
//! * **Never allowed**: the unspecified address, the IPv4 broadcast address and all multicast.
//!   These are not unicast targets at all; sending to them is an amplification primitive, so
//!   `allow_private_networks` does not unlock them.
//! * **Private**: the special-purpose space this proxy might actually reach, drawn from the IANA
//!   registries that RFC 6890 set up, the IPv6 space the IANA address space registry reserves, and
//!   one cloud vendor's platform address. The list is one table, `PRIVATE_PREFIXES`: each row is a
//!   prefix with its name, its source and, in the comment above it, the reason it is refused.
//!   Denied by default, unlocked by `allow_private_networks`.
//!
//! # Transition addresses are judged as IPv4
//!
//! The well-known NAT64 prefix, 6to4 and Teredo addresses embed an IPv4 address at a fixed place,
//! and a host that routes them reaches exactly that address. `64:ff9b::7f00:1` therefore reaches
//! 127.0.0.1, and letting it past because it is syntactically a global IPv6 address would undo the
//! whole IPv4 half of this module. `embedded_ipv4` unwraps them before any rule is applied.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::config;

/// The destination rules in force for a connection.
pub struct Policy {
    /// Whether loopback and other private ranges may be dialled.
    allow_private_networks: bool,
    /// Target ports that are refused regardless of address.
    ///
    /// A `Vec` scanned linearly: realistic deny lists hold a handful of ports, so a set would cost
    /// more in hashing than it saves in comparisons.
    denied_ports: Vec<u16>,
}

impl Policy {
    /// Builds the policy described by the `[security]` section.
    pub fn new(security: &config::Security) -> Self {
        Self {
            allow_private_networks: security.allow_private_networks,
            denied_ports: security.denied_ports.clone(),
        }
    }

    /// Builds a policy with `allow_private_networks = true` and no denied ports for Kani proofs,
    /// avoiding `config::Security` heap initialization in symbolic harnesses (D169).
    #[cfg(kani)]
    pub(crate) fn allow_all_private_for_kani() -> Self {
        Self {
            allow_private_networks: true,
            denied_ports: Vec::new(),
        }
    }

    /// Builds a default-deny policy (`allow_private_networks = false`) with no denied ports for
    /// Kani proofs, avoiding `config::Security` heap initialization in symbolic harnesses (D169).
    #[cfg(kani)]
    pub(crate) fn deny_private_for_kani() -> Self {
        Self {
            allow_private_networks: false,
            denied_ports: Vec::new(),
        }
    }

    /// Whether a target port may be reached at all.
    ///
    /// Checked before name resolution: it needs no address, and refusing early means a denied port
    /// cannot be used to make the proxy run DNS lookups.
    pub(crate) fn allows_port(&self, port: u16) -> bool {
        !self.denied_ports.contains(&port)
    }

    /// Whether one resolved address may be dialled.
    pub fn allows_address(&self, ip: IpAddr) -> bool {
        // Judged in the routed form, before both rules, because an embedded address can fall in
        // either bucket.
        let ip = routed_form(ip);

        if is_never_allowed(ip) {
            return false;
        }
        if is_private(ip) {
            return self.allow_private_networks;
        }

        true
    }

    /// The subset of `addresses` this proxy may dial.
    ///
    /// A name that resolves to both a public and a private address keeps only the public ones,
    /// which is what makes DNS rebinding onto loopback pointless.
    #[cfg(test)]
    pub(crate) fn allowed_addresses(&self, addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        addresses
            .iter()
            .copied()
            .filter(|address| self.allows_address(address.ip()))
            .collect()
    }
}

/// Whether every resolved address is the unspecified address (`0.0.0.0` / `::`).
///
/// This is how a filtering resolver answers a blocked name. The callers give such a name its own
/// log line and a 200 whose stream closes at once, instead of the policy refusal's 403, because the
/// resolver upstream refused it and not this proxy (decision D49).
///
/// * **All**, because a name resolving to `0.0.0.0` *and* `10.0.0.1` is not a blackhole: the
///   private address is a real target the policy refused.
/// * **Unspecified only**, because loopback, RFC 1918 and the rest of the private space are what an
///   attacker aims at, and a probe of them must stay visible.
///
/// Judged in the routed form, so a NAT64, 6to4 or Teredo address carrying `0.0.0.0` is the same
/// blackhole: on a DNS64 network the resolver answers the A query with `0.0.0.0` and DNS64
/// synthesizes `64:ff9b::`. An empty list is not a blackhole.
pub(crate) fn is_dns_blackhole(addresses: &[SocketAddr]) -> bool {
    !addresses.is_empty()
        && addresses
            .iter()
            .all(|address| routed_form(address.ip()).is_unspecified())
}

/// The form the kernel routes for `ip`.
///
/// [`canonical`] first, then [`embedded_ipv4`]: a transition address is a route to the IPv4 address
/// it carries, so that is the address every rule and the own-address check must judge.
pub(crate) fn routed_form(ip: IpAddr) -> IpAddr {
    let ip = canonical(ip);
    embedded_ipv4(ip).map_or(ip, IpAddr::V4)
}

/// Normalizes an address into the form the kernel will actually route.
///
/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) becomes the IPv4 address it stands for.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_canonical(),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Addresses that are never a legitimate tunnel target.
///
/// Not affected by `allow_private_networks`: these are not unicast destinations, and a proxy that
/// forwards to them is an amplifier (RFC 9298 §7).
///
/// An IPv4-translated or IPv4-compatible address is judged here by the IPv4 address it carries as
/// well, so the switch cannot open one that carries a multicast, broadcast or unspecified address;
/// [`translated_ipv4`] and [`compatible_ipv4`] say why neither is unwrapped.
fn is_never_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_never_allowed_v4(v4),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || non_routed_ipv4(v6).is_some_and(is_never_allowed_v4)
        }
    }
}

/// The carried IPv4 address of an IPv6 transition form that [`routed_form`] does not unwrap:
/// RFC 2765 IPv4-translated (`::ffff:0:a.b.c.d`) or RFC 4291 IPv4-compatible (`::a.b.c.d`,
/// excluding `::` and `::1`). Shared by [`is_never_allowed`] and `admit::own_address_probes`.
pub(crate) fn non_routed_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    translated_ipv4(v6).or_else(|| {
        (!v6.is_unspecified() && !v6.is_loopback())
            .then(|| compatible_ipv4(v6))
            .flatten()
    })
}

/// The IPv4 half of [`is_never_allowed`].
fn is_never_allowed_v4(v4: Ipv4Addr) -> bool {
    v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()
}

/// The IPv4 address an IPv4-translated address (RFC 2765 §2.1) names, if `v6` is one.
///
/// The form is `::ffff:0:a.b.c.d`, segments `[0, 0, 0, 0, 0xffff, 0, hi, lo]`, one segment along
/// from the IPv4-mapped form that [`canonical`] unwraps. It is not unwrapped like the transition
/// forms in [`routed_form`], because its row in [`PRIVATE_PREFIXES`] refuses it whole by default, a
/// public address included, and judging it by the address it names would let that one through. Only
/// [`is_never_allowed`] reads it, which is the one verdict where the address it names is the
/// stricter judge.
fn translated_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    match v6.segments() {
        [0, 0, 0, 0, 0xffff, 0, hi, lo] => {
            Some(Ipv4Addr::from_bits((u32::from(hi) << 16) | u32::from(lo)))
        }
        _ => None,
    }
}

/// The IPv4 address an IPv4-compatible address (RFC 4291 §2.5.5.1) carries, if `v6` is one: the
/// last 32 bits when the first 96 are zero.
///
/// The form is deprecated, and a stack that still honours it reaches the IPv4 address. It is not
/// unwrapped in [`routed_form`], because `::1` would then be judged as `0.0.0.1` and lose its
/// loopback meaning (D14), so `::/96` stays whole in [`PRIVATE_PREFIXES`]. [`is_never_allowed`]
/// reads it, because the IPv4 addresses that bucket refuses do not include `0.0.0.1`, so `::1`
/// keeps its verdict there. `::` and `::1` are returned as `0.0.0.0` and `0.0.0.1`, so a caller
/// that must keep them as IPv6 tells them apart itself.
fn compatible_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    match v6.octets() {
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d] => Some(Ipv4Addr::new(a, b, c, d)),
        _ => None,
    }
}

/// Addresses only reachable when `allow_private_networks` is on: those inside a row of
/// [`PRIVATE_PREFIXES`].
///
/// [`Policy::allows_address`] calls this on the routed form ([`routed_form`]), after
/// [`is_never_allowed`], so a transition address meets these rows as the IPv4 address it carries.
/// The lookup runs over compile-time pre-masked tables derived from [`PRIVATE_PREFIXES`]: an IPv4
/// table of all IPv4 rows, and an IPv6 fast path that checks `2000::/3` against the four global
/// special-purpose rows after a compile-time proof that `PRIVATE_PREFIXES` covers 100% of
/// non-multicast space outside `2000::/3`.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let bits = v4.to_bits();
            PRIVATE_V4
                .iter()
                .any(|&(base, mask)| (bits ^ base) & mask == 0)
        }
        IpAddr::V6(v6) => {
            let bits = v6.to_bits();
            // Every non-multicast IPv6 address outside `2000::/3` is covered by a row in
            // `PRIVATE_PREFIXES` (proven at compile time below); `ff00::/8` is excluded here so
            // `is_private` matches `PRIVATE_PREFIXES` identically for every address.
            if (bits >> 125) != 0b001 {
                return (bits >> 120) != 0xff;
            }
            PRIVATE_V6_GLOBAL
                .iter()
                .any(|&(base, mask)| (bits ^ base) & mask == 0)
        }
    }
}

/// Exposes [`is_private`] for Kani proofs verifying bit-for-bit equivalence with
/// [`PRIVATE_PREFIXES`] (D169).
#[cfg(kani)]
pub(crate) fn is_private_for_kani(ip: IpAddr) -> bool {
    is_private(ip)
}

/// Reference linear scan over [`PRIVATE_PREFIXES`] using a plain scalar index loop with zero
/// iterator adapters so CBMC constant-folds every prefix mask (D169).
#[cfg(kani)]
pub(crate) fn is_private_reference_for_kani(ip: IpAddr) -> bool {
    // Keep the Kani proof's `#[kani::unwind(64)]` bound strictly above `PRIVATE_PREFIXES.len() + 1`.
    const _: () = assert!(PRIVATE_PREFIXES.len() + 2 <= 64);

    let mut i = 0;
    while i < PRIVATE_PREFIXES.len() {
        match (PRIVATE_PREFIXES[i].net, ip) {
            (Net::V4(base, len), IpAddr::V4(v4)) => {
                if (v4.to_bits() ^ base.to_bits()) & v4_mask(len) == 0 {
                    return true;
                }
            }
            (Net::V6(base, len), IpAddr::V6(v6)) => {
                if (v6.to_bits() ^ base.to_bits()) & v6_mask(len) == 0 {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Number of IPv4 rows in [`PRIVATE_PREFIXES`].
const PRIVATE_V4_COUNT: usize = {
    let mut count = 0;
    let mut index = 0;
    while index < PRIVATE_PREFIXES.len() {
        if matches!(PRIVATE_PREFIXES[index].net, Net::V4(_, _)) {
            count += 1;
        }
        index += 1;
    }
    count
};

/// Pre-masked `(base_bits, mask_bits)` table for every IPv4 row in [`PRIVATE_PREFIXES`].
const PRIVATE_V4: [(u32, u32); PRIVATE_V4_COUNT] = {
    let mut table = [(0u32, 0u32); PRIVATE_V4_COUNT];
    let mut out = 0;
    let mut index = 0;
    while index < PRIVATE_PREFIXES.len() {
        if let Net::V4(base, len) = PRIVATE_PREFIXES[index].net {
            table[out] = (base.to_bits(), v4_mask(len));
            out += 1;
        }
        index += 1;
    }
    table
};

/// Number of IPv6 rows in [`PRIVATE_PREFIXES`] that fall inside global unicast `2000::/3`.
const PRIVATE_V6_GLOBAL_COUNT: usize = {
    let mut count = 0;
    let mut index = 0;
    while index < PRIVATE_PREFIXES.len() {
        if let Net::V6(base, len) = PRIVATE_PREFIXES[index].net
            && len >= 3
            && (base.to_bits() >> 125) == 0b001
        {
            count += 1;
        }
        index += 1;
    }
    count
};

/// Pre-masked `(base_bits, mask_bits)` table for the IPv6 rows of [`PRIVATE_PREFIXES`] inside
/// `2000::/3`.
const PRIVATE_V6_GLOBAL: [(u128, u128); PRIVATE_V6_GLOBAL_COUNT] = {
    let mut table = [(0u128, 0u128); PRIVATE_V6_GLOBAL_COUNT];
    let mut out = 0;
    let mut index = 0;
    while index < PRIVATE_PREFIXES.len() {
        if let Net::V6(base, len) = PRIVATE_PREFIXES[index].net
            && len >= 3
            && (base.to_bits() >> 125) == 0b001
        {
            table[out] = (base.to_bits(), v6_mask(len));
            out += 1;
        }
        index += 1;
    }
    table
};

// Compile-time proof that `is_private`'s IPv6 fast path matches `PRIVATE_PREFIXES` identically
// across the entire 128-bit IPv6 space:
// 1. No IPv6 row has prefix length < 3 (which would straddle `2000::/3` and outside space).
// 2. Every `/10` block outside `2000::/3` and `ff00::/8` is wholly covered by a row (`len <= 10`).
// 3. No IPv6 row overlaps `ff00::/8`.
const _: () = {
    let mut index = 0;
    while index < PRIVATE_PREFIXES.len() {
        if let Net::V6(base, len) = PRIVATE_PREFIXES[index].net {
            assert!(
                len >= 3,
                "an IPv6 prefix shorter than /3 would straddle 2000::/3"
            );
            let overlap_mask = v6_mask(if len < 8 { len } else { 8 });
            assert!(
                ((base.to_bits() ^ (0xffu128 << 120)) & overlap_mask) != 0,
                "multicast ff00::/8 belongs in is_never_allowed, not PRIVATE_PREFIXES"
            );
        }
        index += 1;
    }

    let mut block: u128 = 0;
    while block < 1024 {
        let in_global = (block >> 7) == 0b001;
        let in_multicast = (block >> 2) == 0xff;
        if !in_global && !in_multicast {
            let addr = block << 118;
            let mut covered = false;
            let mut row = 0;
            while row < PRIVATE_PREFIXES.len() {
                if let Net::V6(base, len) = PRIVATE_PREFIXES[row].net
                    && len <= 10
                    && (addr ^ base.to_bits()) & v6_mask(len) == 0
                {
                    covered = true;
                    break;
                }
                row += 1;
            }
            assert!(
                covered,
                "every non-multicast /10 outside 2000::/3 must be covered by PRIVATE_PREFIXES"
            );
        }
        block += 1;
    }
};

/// One row of [`PRIVATE_PREFIXES`].
struct Prefix {
    /// The addresses the row covers.
    net: Net,
    /// The allocation's name, as the IANA registry or its RFC gives it.
    #[cfg_attr(not(test), expect(dead_code, reason = "read by the tests"))]
    name: &'static str,
    /// The RFC, registry or vendor document the allocation is defined in.
    #[cfg_attr(not(test), expect(dead_code, reason = "read by the tests"))]
    source: &'static str,
}

/// An address prefix: the network address and its length in bits.
#[derive(Clone, Copy, Debug)]
enum Net {
    V4(Ipv4Addr, u32),
    V6(Ipv6Addr, u32),
}

#[cfg(test)]
impl Net {
    /// Whether `ip` is inside the prefix. An address of the other family never is.
    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(base, len), IpAddr::V4(v4)) => {
                (v4.to_bits() ^ base.to_bits()) & v4_mask(len) == 0
            }
            (Self::V6(base, len), IpAddr::V6(v6)) => {
                (v6.to_bits() ^ base.to_bits()) & v6_mask(len) == 0
            }
            _ => false,
        }
    }
}

/// The network bits of an IPv4 prefix of length `len`, which is at most 32.
pub(crate) const fn v4_mask(len: u32) -> u32 {
    match u32::MAX.checked_shl(32 - len) {
        Some(mask) => mask,
        None => 0,
    }
}

/// The network bits of an IPv6 prefix of length `len`, which is at most 128.
pub(crate) const fn v6_mask(len: u32) -> u128 {
    match u128::MAX.checked_shl(128 - len) {
        Some(mask) => mask,
        None => 0,
    }
}

/// An IPv4 row. A length over 32 or a host bit set in `octets` fails the build.
const fn v4(octets: [u8; 4], len: u32, name: &'static str, source: &'static str) -> Prefix {
    assert!(len <= 32, "an IPv4 prefix is at most 32 bits long");
    let base = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
    assert!(
        base.to_bits() & !v4_mask(len) == 0,
        "a prefix row sets no host bits"
    );
    Prefix {
        net: Net::V4(base, len),
        name,
        source,
    }
}

/// An IPv6 row, written as its leading segments with the rest zero. A length over 128 or a host bit
/// set fails the build.
const fn v6(leading: &[u16], len: u32, name: &'static str, source: &'static str) -> Prefix {
    assert!(len <= 128, "an IPv6 prefix is at most 128 bits long");
    let mut segments = [0u16; 8];
    let mut index = 0;
    while index < leading.len() {
        segments[index] = leading[index];
        index += 1;
    }
    let [a, b, c, d, e, f, g, h] = segments;
    let base = Ipv6Addr::new(a, b, c, d, e, f, g, h);
    assert!(
        base.to_bits() & !v6_mask(len) == 0,
        "a prefix row sets no host bits"
    );
    Prefix {
        net: Net::V6(base, len),
        name,
        source,
    }
}

/// The special-purpose prefixes in the private bucket, in both families.
///
/// The list is drawn from the IANA special-purpose address registries that RFC 6890 set up, minus
/// the entries [`is_never_allowed`] has already claimed, and from the IPv6 address space registry's
/// "Reserved by IETF" blocks. One row comes from a cloud vendor instead. Everything on it is either
/// not globally reachable or not a destination an internet-facing proxy has any business
/// dialling, and a missing row is a way past `allow_private_networks = false`. Each row states its
/// own reason.
///
/// Where an allocation has an IPv4 and an IPv6 half, the two rows sit together under one comment.
/// `docs/configuration.md` and `script/config.example.toml` name every row; a unit test below holds
/// them to it.
///
/// What is not a row: [`is_never_allowed`] (unspecified, broadcast and multicast, which no switch
/// opens), and the transition forms [`routed_form`] unwraps before this table is consulted
/// (IPv4-mapped, the well-known NAT64 prefix, 6to4 and Teredo), since those are judged by the IPv4
/// address they carry rather than matched as a prefix. The order of the rows does not decide a
/// verdict, since every row gives the same one; the more specific rows come first so that a reader
/// meets the reason for an address before the `::/8` row that covers it as well.
const PRIVATE_PREFIXES: &[Prefix] = &[
    // 0.0.0.0/8, "This network" in the IANA registry (RFC 791). RFC 6890 Table 1 named the block
    // "This host on this network", the name the registry now gives 0.0.0.0/32 alone. Only the
    // all-zero address at the bottom of the block is `is_never_allowed`, and that check runs first;
    // the rest of it is a source address a host uses before it has one, never a destination.
    v4([0, 0, 0, 0], 8, "This network", "RFC 791"),
    // Loopback. `::1` also lies inside the `::/96` and `::/8` rows below.
    v4([127, 0, 0, 0], 8, "Loopback", "RFC 1122"),
    v6(
        &[0, 0, 0, 0, 0, 0, 0, 1],
        128,
        "Loopback Address",
        "RFC 4291",
    ),
    // Private-use space (RFC 1918) and its IPv6 counterpart, the unique local address range
    // `fc00::/7` (RFC 4193).
    v4([10, 0, 0, 0], 8, "Private-Use", "RFC 1918"),
    v4([172, 16, 0, 0], 12, "Private-Use", "RFC 1918"),
    v4([192, 168, 0, 0], 16, "Private-Use", "RFC 1918"),
    v6(&[0xfc00], 7, "Unique-Local", "RFC 4193"),
    // Link-local, `169.254.0.0/16` (RFC 3927) and `fe80::/10` (RFC 4291 §2.5.6). `169.254.169.254`
    // is the cloud metadata address.
    v4([169, 254, 0, 0], 16, "Link Local", "RFC 3927"),
    v6(&[0xfe80], 10, "Link-Local Unicast", "RFC 4291"),
    // `168.63.129.16`, which Azure gives every virtual machine for its platform services: DNS,
    // DHCP, the VM agent and the load balancer's health probes. It is public by its number, and no
    // registry lists it. The vendor's documentation calls it "a virtual IP of the host node", so
    // from inside an Azure machine it reaches that machine's host, as the link-local metadata
    // address does. A single address, because the documentation names no more.
    v4(
        [168, 63, 129, 16],
        32,
        "Azure platform services",
        "Microsoft Azure documentation",
    ),
    // `fec0::/10`, the IPv6 site-local prefix RFC 3879 deprecated. It is here despite having left
    // the registry. New stacks treat it as global unicast, which is exactly why it is worth
    // denying: a network that numbered its interior with it before 2004 still routes it, and
    // nothing on the public internet answers there, so a request for it is either a mistake or a
    // way in. Adjacent to link-local and, on a network old enough to still use it, just as
    // internal.
    v6(&[0xfec0], 10, "Site-Local (deprecated)", "RFC 3879"),
    // 100.64.0.0/10, shared address space (RFC 6598), the inside of a carrier-grade NAT.
    v4([100, 64, 0, 0], 10, "Shared Address Space", "RFC 6598"),
    // `192.0.0.0/24` and `2001::/23`, IETF Protocol Assignments (RFC 6890 for the IPv4 block,
    // RFC 2928 for the IPv6 one). Both are refused whole. The IPv4 block holds the DS-Lite
    // `192.0.0.0/29` link among its assignments.
    //
    // Every allocation inside the /23 is refused for a reason of its own: the anycast service
    // addresses, AMT and AS112 reach a service of the proxy's own network (below), Benchmarking is
    // lab space, and ORCHID and DET identifiers are not locators. Space between allocations has no
    // allocation to allow it (RFC 6890 Table 22, "False[1]").
    //
    // Teredo is the one allocation inside the /23 that this row does not decide. `routed_form`
    // unwraps a Teredo address before the table is consulted, so it is judged by the IPv4 address
    // it carries and never meets this row.
    //
    // Inside `192.0.0.0/24`, the PCP and TURN anycast addresses 192.0.0.9 and 192.0.0.10 are not
    // carved out. The IANA registry marks those two and the three IPv6 ones globally reachable. An
    // anycast address reaches the instance nearest the sender, and through this proxy the sender is
    // the proxy. The service a client reaches is therefore the one of the proxy's own network,
    // which acts on the proxy's address: a PCP server opens a mapping for the host that asked.
    v4([192, 0, 0, 0], 24, "IETF Protocol Assignments", "RFC 6890"),
    v6(&[0x2001], 23, "IETF Protocol Assignments", "RFC 2928"),
    // `192.52.193.0/24`, AMT relay discovery (RFC 7450). Its IPv6 half, `2001:3::/32`, lies inside
    // the `2001::/23` row.
    //
    // The IANA registry marks both globally reachable. RFC 7450 Section 4.1.4 says how they are
    // used: "a gateway sends a message to an anycast IP address within that prefix. This message is
    // routed to the topologically nearest relay that has advertised the prefix." So a client
    // reaches the relay of the proxy's own network, for the reason given above for the PCP and TURN
    // anycast addresses.
    v4([192, 52, 193, 0], 24, "AMT", "RFC 7450"),
    // The AS112 prefixes. `192.31.196.0/24` and `2001:4:112::/48` serve DNAME redirection (RFC
    // 7535), and `192.175.48.0/24` and `2620:4f:8000::/48` serve Direct Delegation (RFC 7534
    // Section 2.3). `2001:4:112::/48` lies inside the `2001::/23` row.
    //
    // The IANA registries mark all four globally reachable. RFC 7534 Section 1 says how they are
    // reached: "Each nameserver functions as a single node in an AS112 anycast cloud [RFC4786] and
    // is configured to answer authoritatively for a particular set of nominated zones." So a client
    // reaches the AS112 node nearest the proxy, the anycast rule above (D111).
    v4([192, 31, 196, 0], 24, "AS112-v4", "RFC 7535"),
    v4(
        [192, 175, 48, 0],
        24,
        "Direct Delegation AS112 Service",
        "RFC 7534",
    ),
    v6(
        &[0x2620, 0x4f, 0x8000],
        48,
        "Direct Delegation AS112 Service",
        "RFC 7534",
    ),
    // Benchmarking, `198.18.0.0/15` (RFC 2544). It is what a lab numbers a device under test with,
    // and some networks number their own infrastructure with it, so a request for it is either a
    // misconfiguration or an attempt to reach that lab. Its IPv6 half, `2001:2::/48`, lies inside
    // the `2001::/23` row.
    v4([198, 18, 0, 0], 15, "Benchmarking", "RFC 2544"),
    // The documentation ranges: three IPv4 blocks (RFC 5737), and `2001:db8::/32` (RFC 3849) and
    // `3fff::/20` for IPv6. `3fff::/20` is RFC 9637's.
    //
    // Reachable nowhere by definition, and the ranges examples and test fixtures are written with,
    // so a request for one is a misconfiguration rather than a destination, and it should not turn
    // into a connection attempt against whoever happens to announce them.
    v4([192, 0, 2, 0], 24, "Documentation (TEST-NET-1)", "RFC 5737"),
    v4(
        [198, 51, 100, 0],
        24,
        "Documentation (TEST-NET-2)",
        "RFC 5737",
    ),
    v4(
        [203, 0, 113, 0],
        24,
        "Documentation (TEST-NET-3)",
        "RFC 5737",
    ),
    v6(&[0x2001, 0xdb8], 32, "Documentation", "RFC 3849"),
    v6(&[0x3fff], 20, "Documentation", "RFC 9637"),
    // 192.88.99.0/24, 6to4 relay anycast (RFC 6890 Table 10, from RFC 3068). RFC 7526 deprecated
    // the relays and the registry kept the entry, so the prefix now reaches whoever still announces
    // it rather than any relay this proxy meant to use.
    v4(
        [192, 88, 99, 0],
        24,
        "6to4 Relay Anycast (deprecated)",
        "RFC 7526",
    ),
    // 240.0.0.0/4, reserved (RFC 1112 §4). More than one large private network routes it internally
    // in practice, so a host on such a network reaches whatever that network put there. The
    // broadcast address at the top of it is already `is_never_allowed`, which runs first.
    v4([240, 0, 0, 0], 4, "Reserved", "RFC 1112"),
    // `100::/64` is the discard-only prefix (RFC 6666). Traffic to it is meant to be black-holed,
    // which makes it a way to ask this proxy to open a tunnel that can only ever hold a slot.
    v6(&[0x0100], 64, "Discard-Only Address Block", "RFC 6666"),
    // `100:0:0:1::/64` is the Dummy IPv6 Prefix (RFC 9780). The IANA registry marks it not globally
    // reachable and not a destination. RFC 9780 Section 1 allocates it for the address written into
    // the IP/UDP encapsulation of management, control and OAM packets, where it is meant to raise
    // an exception and not to be delivered. Nothing answers there, so a tunnel to it can only hold
    // a slot.
    v6(&[0x0100, 0, 0, 1], 64, "Dummy IPv6 Prefix", "RFC 9780"),
    // `5f00::/16` is the Segment Routing (SRv6) SID block. The IANA registry marks the block not
    // globally reachable. A host with SRv6 routes can still deliver it to an internal SID, which is
    // the class `allow_private_networks` is meant to gate.
    v6(&[0x5f00], 16, "Segment Routing (SRv6) SIDs", "RFC 9602"),
    // `64:ff9b:1::/48`, the local-use NAT64 prefix (RFC 8215), is here because its contents cannot
    // be read: the operator chooses where the IPv4 address sits, and RFC 8215 §5 forbids a reader
    // guessing. So the whole prefix is private, and `allow_private_networks` decides whether it may
    // be dialled. `embedded_ipv4` quotes the section and says what reading a layout would cost.
    v6(
        &[0x64, 0xff9b, 1],
        48,
        "Local-Use IPv4/IPv6 Translation Prefix",
        "RFC 8215",
    ),
    // `::/96` is the deprecated IPv4-compatible range (RFC 4291 §2.5.5.1), and `::1` with it.
    // Refused rather than treated as ordinary IPv6: stacks that still honour the range route
    // `::127.0.0.1` to loopback, which would otherwise be a second way around the IPv4 rules. It is
    // not unwrapped like the transition forms, because that would turn `::1` into 0.0.0.1. The
    // unspecified address is in here too, but `is_never_allowed` has already claimed it.
    v6(&[], 96, "IPv4-compatible (deprecated)", "RFC 4291"),
    // `::ffff:0:0:0/96`, the IPv4-translated form, RFC 2765 §2.1: "An address of the form
    // 0::ffff:0:a.b.c.d which refers to an IPv6-enabled node." Segments
    // `[0, 0, 0, 0, 0xffff, 0, hi, lo]`, so `to_canonical`, which needs `0xffff` in segment 5,
    // leaves it as IPv6. Nothing routes it to IPv4 unless a translator is configured with that
    // prefix, so it is refused whole, whatever it carries; `translated_ipv4` says how the
    // never-allowed bucket still reads what it carries.
    v6(&[0, 0, 0, 0, 0xffff], 96, "IPv4-translated", "RFC 2765"),
    // `::/8`, which the IANA IPv6 address space registry lists as "Reserved by IETF" (RFC 4291).
    // Last, because everything in it that has a meaning is decided by a more specific rule: `::` by
    // `is_never_allowed`, `::1`, `::/96`, `::ffff:0:0:0/96` and `64:ff9b:1::/48` by their rows
    // above, and the IPv4-mapped `::ffff:0:0/96` and the well-known NAT64 `64:ff9b::/96` by
    // `routed_form`, which turns them into IPv4 before this table is read, so this row never meets
    // them. The rest is unallocated, and nothing routes it.
    v6(&[], 8, "Reserved by IETF", "RFC 4291"),
    // The other blocks the IANA IPv6 address space registry lists as "Reserved by IETF", one row
    // per registry entry. With `::/8` above and `fec0::/10` they are every such entry, so outside
    // global unicast `2000::/3` only `fc00::/7`, `fe80::/10` and multicast `ff00::/8` are not one
    // of these rows. Nothing on the public internet routes them. They are refused for the reason
    // `240.0.0.0/4` is: a host whose own network routes unallocated space reaches whatever that
    // network put there. `100::/8` holds the `100::/64` and `100:0:0:1::/64` rows and `4000::/3`
    // the `5f00::/16` row, which come first for that reason. `200::/7` was the OSI NSAP-mapped
    // prefix until RFC 4048 deprecated it.
    v6(&[0x0100], 8, "Reserved by IETF", "RFC 4291"),
    v6(&[0x0200], 7, "Reserved by IETF", "RFC 4048"),
    v6(&[0x0400], 6, "Reserved by IETF", "RFC 4291"),
    v6(&[0x0800], 5, "Reserved by IETF", "RFC 4291"),
    v6(&[0x1000], 4, "Reserved by IETF", "RFC 4291"),
    v6(&[0x4000], 3, "Reserved by IETF", "RFC 4291"),
    v6(&[0x6000], 3, "Reserved by IETF", "RFC 4291"),
    v6(&[0x8000], 3, "Reserved by IETF", "RFC 4291"),
    v6(&[0xa000], 3, "Reserved by IETF", "RFC 4291"),
    v6(&[0xc000], 3, "Reserved by IETF", "RFC 4291"),
    v6(&[0xe000], 4, "Reserved by IETF", "RFC 4291"),
    v6(&[0xf000], 5, "Reserved by IETF", "RFC 4291"),
    v6(&[0xf800], 6, "Reserved by IETF", "RFC 4291"),
    v6(&[0xfe00], 9, "Reserved by IETF", "RFC 4291"),
];

/// The IPv4 address an IPv6 transition address carries, if it carries one.
///
/// A host that routes any of these reaches the embedded IPv4 address, so this is what the IPv4
/// rules must be applied to. Otherwise `2002:0a00:0001::` is a route to 10.0.0.1 that
/// `allow_private_networks = false` never sees.
///
/// The three forms that matter here:
///
/// * `64:ff9b::/96`: the well-known NAT64 prefix (RFC 6052 §2.1), with the address in the last 32
///   bits;
/// * `2002::/16`: 6to4 (RFC 3056), with the address at bits 16-47;
/// * `2001::/32`: Teredo (RFC 4380 §4). The client's own IPv4 address is the last 32 bits with
///   every bit inverted, which is the one this proxy would reach.
///
/// The deprecated `::/96` IPv4-compatible range is deliberately **not** here; its row in
/// [`PRIVATE_PREFIXES`] claims it whole instead.
///
/// # The local-use prefix is refused whole rather than read
///
/// The well-known prefix is fixed at /96 by RFC 6052 §2.1, so there is one answer for it.
/// `64:ff9b:1::/48` is not like that. RFC 8215 §5: "64:ff9b:1::/48 is intended as a
/// technology-agnostic and generic reservation. A network operator may freely use it in combination
/// with any kind of IPv4/IPv6 translation mechanism deployed within their network." The same
/// section forbids reading one of these addresses: "By default, IPv6 nodes and applications must
/// not treat IPv6 addresses within 64:ff9b:1::/48 differently from other globally scoped IPv6
/// addresses. In particular, they must not make any assumptions regarding the syntax or properties
/// of those addresses (e.g., the existence and location of embedded IPv4 addresses)". RFC 6052 §2.2
/// allows prefix lengths of 32, 40, 48, 56, 64 and 96, and the four that are /48 or longer fit
/// inside this reservation, each with the address in a different place. Nothing in an address says
/// which of them produced it.
///
/// Picking one layout judges an address deployed at another by octets no translator will send to,
/// and the direction of that error is not always the refusing one: at the /64 layout the operator's
/// subnet octets are read as the first half of the address, so a subnet that spells a public IPv4
/// prefix hides a private target from `allow_private_networks = false`. So this function reads no
/// layout at all, and the whole /48 is a row of [`PRIVATE_PREFIXES`] instead.
fn embedded_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(v6) = ip else {
        return None;
    };
    let octets = v6.octets();

    // 64:ff9b::/96
    if octets[..4] == [0x00, 0x64, 0xff, 0x9b] && octets[4..12].iter().all(|byte| *byte == 0) {
        return Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }

    // 2002::/16
    if octets[..2] == [0x20, 0x02] {
        return Some(Ipv4Addr::new(octets[2], octets[3], octets[4], octets[5]));
    }

    // 2001::/32
    if octets[..4] == [0x20, 0x01, 0x00, 0x00] {
        return Some(Ipv4Addr::new(
            octets[12] ^ 0xff,
            octets[13] ^ 0xff,
            octets[14] ^ 0xff,
            octets[15] ^ 0xff,
        ));
    }

    None
}

#[cfg(test)]
mod tests;
