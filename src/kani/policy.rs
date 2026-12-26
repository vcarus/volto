use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::policy::{Policy, routed_form, v4_mask, v6_mask};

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
