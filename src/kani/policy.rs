use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::policy::{Policy, is_dns_blackhole, routed_form, v4_mask, v6_mask};
use crate::tunnel::admit::own_address_probes_array;

/// Proves over symbolic IPv4/IPv6 addresses and prefix lengths that:
/// - `routed_form` is idempotent across all IPv4 and IPv6 addresses;
/// - every unspecified (`0.0.0.0`), broadcast (`255.255.255.255`), or multicast (`224.0.0.0/4`)
///   IPv4 address embedded in IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), 6to4
///   (`2002::/16`), Teredo (`2001::/32`), IPv4-translated (`::ffff:0:0:0/96`), or IPv4-compatible
///   (`::/96`) IPv6 is rejected even when `allow_private_networks = true`;
/// - `v4_mask` (`0..=32`) and `v6_mask` (`0..=128`) never panic or overflow and produce the exact
///   leading-ones network mask (D14, D169).
#[kani::proof]
#[kani::unwind(52)]
fn proof_policy_routed_form_and_never_allowed_bounds() {
    // 1. Idempotence of `routed_form` over arbitrary IPv4 and IPv6 addresses.
    let raw_v4 = IpAddr::V4(Ipv4Addr::from_bits(kani::any::<u32>()));
    assert_eq!(routed_form(routed_form(raw_v4)), routed_form(raw_v4));

    let raw_v6 = IpAddr::V6(Ipv6Addr::from_bits(kani::any::<u128>()));
    let routed_v6 = routed_form(raw_v6);
    assert_eq!(routed_form(routed_v6), routed_v6);

    // 2. Never-allowed IPv4 addresses embedded in all six IPv6 transition forms are always refused,
    // even by an `allow_private_networks = true` policy with an empty port deny list.
    let v4_bits: u32 = kani::any();
    let v4 = Ipv4Addr::from_bits(v4_bits);
    kani::assume(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast());
    let [a, b, c, d] = v4.octets();
    let policy = Policy::allow_all_private_for_kani();

    // (a) IPv4-mapped `::ffff:a.b.c.d`
    assert!(!policy.allows_address(IpAddr::V6(v4.to_ipv6_mapped())));

    // (b) NAT64 `64:ff9b::a.b.c.d`
    let nat64 = Ipv6Addr::from([0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d]);
    assert!(!policy.allows_address(IpAddr::V6(nat64)));

    // (c) 6to4 `2002:aabb:ccdd::...` with arbitrary trailing 80 bits
    let tail_6to4: [u8; 10] = kani::any();
    let six_to_four = Ipv6Addr::from([
        0x20,
        0x02,
        a,
        b,
        c,
        d,
        tail_6to4[0],
        tail_6to4[1],
        tail_6to4[2],
        tail_6to4[3],
        tail_6to4[4],
        tail_6to4[5],
        tail_6to4[6],
        tail_6to4[7],
        tail_6to4[8],
        tail_6to4[9],
    ]);
    assert!(!policy.allows_address(IpAddr::V6(six_to_four)));

    // (d) Teredo `2001:0000:...:(!a)(!b)(!c)(!d)` with arbitrary middle 64 bits
    let mid_teredo: [u8; 8] = kani::any();
    let teredo = Ipv6Addr::from([
        0x20,
        0x01,
        0x00,
        0x00,
        mid_teredo[0],
        mid_teredo[1],
        mid_teredo[2],
        mid_teredo[3],
        mid_teredo[4],
        mid_teredo[5],
        mid_teredo[6],
        mid_teredo[7],
        a ^ 0xff,
        b ^ 0xff,
        c ^ 0xff,
        d ^ 0xff,
    ]);
    assert!(!policy.allows_address(IpAddr::V6(teredo)));

    // (e) IPv4-translated `::ffff:0:a.b.c.d`
    let translated = Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, a, b, c, d]);
    assert!(!policy.allows_address(IpAddr::V6(translated)));

    // (f) IPv4-compatible `::a.b.c.d`
    let compatible = Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d]);
    assert!(!policy.allows_address(IpAddr::V6(compatible)));

    // 3. CIDR mask helpers never panic or overflow across all valid prefix lengths.
    let v4_len: u32 = kani::any();
    kani::assume(v4_len <= 32);
    let m4 = v4_mask(v4_len);
    assert_eq!(m4.count_ones(), v4_len);
    assert_eq!(m4.leading_ones(), v4_len);

    let v6_len: u32 = kani::any();
    kani::assume(v6_len <= 128);
    let m6 = v6_mask(v6_len);
    assert_eq!(m6.count_ones(), v6_len);
    assert_eq!(m6.leading_ones(), v6_len);
}

/// Proves over all symbolic IPv4 and IPv6 socket addresses (including arbitrary port, flowinfo,
/// and scope_id) that `tunnel::admit::own_address_probes_array` never panics, packs at most 2
/// non-loopback port-0 probes without duplicates, preserves `scope_id` on every IPv6 probe, and
/// includes the carried IPv4 probe whenever `routed_form` yields a non-loopback IPv4 address
/// (D14, D169).
#[kani::proof]
#[kani::unwind(12)]
fn proof_own_address_probes_invariants() {
    let is_v6: bool = kani::any();
    let port: u16 = kani::any();
    let flowinfo: u32 = kani::any();
    let scope_id: u32 = kani::any();
    let addr = if is_v6 {
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from_bits(kani::any()),
            port,
            flowinfo,
            scope_id,
        ))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from_bits(kani::any()), port))
    };

    let probes = own_address_probes_array(addr);
    if probes[0].is_none() {
        assert!(probes[1].is_none());
    }
    let len = usize::from(probes[0].is_some()) + usize::from(probes[1].is_some());
    assert!(len <= 2);

    for slot in probes.iter().take(len) {
        let probe = slot.expect("packed prefix slot must be Some");
        assert_eq!(probe.port(), 0);
        assert!(!probe.ip().is_loopback());
        if let SocketAddr::V6(v6) = probe {
            assert!(is_v6);
            assert_eq!(v6.scope_id(), scope_id);
        }
    }
    if len == 2 {
        assert_ne!(probes[0], probes[1]);
    }
    if let IpAddr::V4(carried_v4) = routed_form(addr.ip())
        && !carried_v4.is_loopback()
    {
        let expected = SocketAddr::V4(SocketAddrV4::new(carried_v4, 0));
        assert!(probes[0] == Some(expected) || probes[1] == Some(expected));
    }
}

/// Proves under default-deny (`allow_private_networks = false`) that symbolic private IPv4 ranges
/// (loopback, RFC 1918, link-local, CGNAT) are rejected directly and in every IPv6 transition form
/// (IPv4-mapped, well-known NAT64, local-use NAT64 `64:ff9b:1::/48`, 6to4, Teredo, IPv4-translated,
/// IPv4-compatible) alongside IPv6 loopback, ULA, and link-local, and that `is_dns_blackhole`
/// returns `false` on empty slices and `true` on 1- and 2-element slices iff every element's
/// `routed_form` is unspecified (D14, D49, D169).
#[kani::proof]
#[kani::unwind(52)]
fn proof_default_deny_private_and_blackhole() {
    let policy = Policy::deny_private_for_kani();

    // 1. Symbolic private IPv4 address (loopback, RFC 1918, link-local, CGNAT).
    let v4 = Ipv4Addr::from_bits(kani::any());
    let [a, b, c, d] = v4.octets();
    let is_cgnat = a == 100 && (b & 0xc0) == 64;
    kani::assume(v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat);

    assert!(!policy.allows_address(IpAddr::V4(v4)));

    // (a) IPv4-mapped `::ffff:a.b.c.d`
    assert!(!policy.allows_address(IpAddr::V6(v4.to_ipv6_mapped())));

    // (b) Well-known NAT64 `64:ff9b::a.b.c.d`
    let nat64 = Ipv6Addr::from([0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d]);
    assert!(!policy.allows_address(IpAddr::V6(nat64)));

    // (c) Local-use NAT64 `64:ff9b:1::/48` with arbitrary trailing 80 bits
    let tail_local_nat64: [u8; 10] = kani::any();
    let local_nat64 = Ipv6Addr::from([
        0x00,
        0x64,
        0xff,
        0x9b,
        0x00,
        0x01,
        tail_local_nat64[0],
        tail_local_nat64[1],
        tail_local_nat64[2],
        tail_local_nat64[3],
        tail_local_nat64[4],
        tail_local_nat64[5],
        tail_local_nat64[6],
        tail_local_nat64[7],
        tail_local_nat64[8],
        tail_local_nat64[9],
    ]);
    assert!(!policy.allows_address(IpAddr::V6(local_nat64)));

    // (d) 6to4 `2002:aabb:ccdd::...`
    let tail_6to4: [u8; 10] = kani::any();
    let six_to_four = Ipv6Addr::from([
        0x20,
        0x02,
        a,
        b,
        c,
        d,
        tail_6to4[0],
        tail_6to4[1],
        tail_6to4[2],
        tail_6to4[3],
        tail_6to4[4],
        tail_6to4[5],
        tail_6to4[6],
        tail_6to4[7],
        tail_6to4[8],
        tail_6to4[9],
    ]);
    assert!(!policy.allows_address(IpAddr::V6(six_to_four)));

    // (e) Teredo `2001:0000:...:(!a)(!b)(!c)(!d)`
    let mid_teredo: [u8; 8] = kani::any();
    let teredo = Ipv6Addr::from([
        0x20,
        0x01,
        0x00,
        0x00,
        mid_teredo[0],
        mid_teredo[1],
        mid_teredo[2],
        mid_teredo[3],
        mid_teredo[4],
        mid_teredo[5],
        mid_teredo[6],
        mid_teredo[7],
        a ^ 0xff,
        b ^ 0xff,
        c ^ 0xff,
        d ^ 0xff,
    ]);
    assert!(!policy.allows_address(IpAddr::V6(teredo)));

    // (f) IPv4-translated `::ffff:0:a.b.c.d`
    let translated = Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, a, b, c, d]);
    assert!(!policy.allows_address(IpAddr::V6(translated)));

    // (g) IPv4-compatible `::a.b.c.d`
    let compatible = Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d]);
    assert!(!policy.allows_address(IpAddr::V6(compatible)));

    // 2. Native IPv6 loopback `::1`, ULA `fc00::/7`, and link-local `fe80::/10`.
    assert!(!policy.allows_address(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    let ula_tail: [u8; 15] = kani::any();
    let ula_first = 0xfc | (kani::any::<u8>() & 0x01);
    let ula = Ipv6Addr::from([
        ula_first,
        ula_tail[0],
        ula_tail[1],
        ula_tail[2],
        ula_tail[3],
        ula_tail[4],
        ula_tail[5],
        ula_tail[6],
        ula_tail[7],
        ula_tail[8],
        ula_tail[9],
        ula_tail[10],
        ula_tail[11],
        ula_tail[12],
        ula_tail[13],
        ula_tail[14],
    ]);
    assert!(!policy.allows_address(IpAddr::V6(ula)));

    let ll_tail: [u8; 14] = kani::any();
    let ll_second = 0x80 | (kani::any::<u8>() & 0x3f);
    let link_local = Ipv6Addr::from([
        0xfe,
        ll_second,
        ll_tail[0],
        ll_tail[1],
        ll_tail[2],
        ll_tail[3],
        ll_tail[4],
        ll_tail[5],
        ll_tail[6],
        ll_tail[7],
        ll_tail[8],
        ll_tail[9],
        ll_tail[10],
        ll_tail[11],
        ll_tail[12],
        ll_tail[13],
    ]);
    assert!(!policy.allows_address(IpAddr::V6(link_local)));

    // 3. `is_dns_blackhole` over 0-, 1-, and 2-element stack slices.
    assert!(!is_dns_blackhole(&[]));
    let sa0 = if kani::any::<bool>() {
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from_bits(kani::any()),
            kani::any(),
            0,
            0,
        ))
    } else {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from_bits(kani::any()),
            kani::any(),
        ))
    };
    let sa1 = if kani::any::<bool>() {
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from_bits(kani::any()),
            kani::any(),
            0,
            0,
        ))
    } else {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from_bits(kani::any()),
            kani::any(),
        ))
    };
    let buf = [sa0, sa1];
    let u0 = routed_form(sa0.ip()).is_unspecified();
    let u1 = routed_form(sa1.ip()).is_unspecified();
    assert_eq!(is_dns_blackhole(&buf[..1]), u0);
    assert_eq!(is_dns_blackhole(&buf[..2]), u0 && u1);
}
