use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::auth::{Denied, basic_token};
use crate::conn::request::{SessionBranch, session_branch};
use crate::h3api::{SettingsInlineSeen, Status};
use crate::policy::{
    Policy, is_dns_blackhole, is_private_for_kani, is_private_reference_for_kani, non_routed_ipv4,
    routed_form, v4_mask, v6_mask,
};
use crate::tunnel::ProxyError;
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
    let check_probe = |probe: SocketAddr| {
        assert_eq!(probe.port(), 0);
        assert!(!probe.ip().is_loopback());
        if let SocketAddr::V6(v6) = probe {
            assert!(is_v6);
            assert_eq!(v6.scope_id(), scope_id);
        }
    };
    match (probes[0], probes[1]) {
        (None, second) => assert!(second.is_none()),
        (Some(p0), None) => check_probe(p0),
        (Some(p0), Some(p1)) => {
            check_probe(p0);
            check_probe(p1);
            assert_ne!(p0, p1);
        }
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
    // Nondeterministic case selection universally quantifies over every branch and all symbolic
    // inputs without coupling 11 independent `PRIVATE_PREFIXES` scans into one SAT cross-product.
    let case: u8 = kani::any();
    kani::assume(case < 12);

    if case < 8 {
        let v4 = Ipv4Addr::from_bits(kani::any());
        let [a, b, c, d] = v4.octets();
        let is_cgnat = a == 100 && (b & 0xc0) == 64;
        kani::assume(v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat);

        let target = match case {
            0 => IpAddr::V4(v4),
            1 => IpAddr::V6(v4.to_ipv6_mapped()),
            2 => IpAddr::V6(Ipv6Addr::from([
                0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d,
            ])),
            3 => {
                let tail: [u8; 10] = kani::any();
                IpAddr::V6(Ipv6Addr::from([
                    0x00, 0x64, 0xff, 0x9b, 0x00, 0x01, tail[0], tail[1], tail[2], tail[3],
                    tail[4], tail[5], tail[6], tail[7], tail[8], tail[9],
                ]))
            }
            4 => {
                let tail: [u8; 10] = kani::any();
                IpAddr::V6(Ipv6Addr::from([
                    0x20, 0x02, a, b, c, d, tail[0], tail[1], tail[2], tail[3], tail[4], tail[5],
                    tail[6], tail[7], tail[8], tail[9],
                ]))
            }
            5 => {
                let mid: [u8; 8] = kani::any();
                IpAddr::V6(Ipv6Addr::from([
                    0x20,
                    0x01,
                    0x00,
                    0x00,
                    mid[0],
                    mid[1],
                    mid[2],
                    mid[3],
                    mid[4],
                    mid[5],
                    mid[6],
                    mid[7],
                    a ^ 0xff,
                    b ^ 0xff,
                    c ^ 0xff,
                    d ^ 0xff,
                ]))
            }
            6 => IpAddr::V6(Ipv6Addr::from([
                0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, a, b, c, d,
            ])),
            _ => IpAddr::V6(Ipv6Addr::from([
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d,
            ])),
        };
        assert!(!policy.allows_address(target));
    } else if case == 8 {
        assert!(!policy.allows_address(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    } else if case == 9 {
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
    } else if case == 10 {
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
    } else {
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
}

/// Proves over symbolic `0..=7`-byte ASCII strings (`< 8` bytes so `from_utf8` avoids 64-bit
/// `usize` pointer-alignment SWAR, with scalar byte checks avoiding symbolic-offset `memcmp`) that
/// `auth::basic_token` is total, accepts iff the input begins with case-insensitive `"Basic "`
/// (6-byte prefix), and strips leading spaces; and proves over 4 symbolic `u64` setting IDs that
/// `SettingsInlineSeen` returns `Some(false)` on the `k`-th ID iff `id_k` equals an earlier ID
/// (D3, D78, D169).
#[kani::proof]
#[kani::unwind(12)]
fn proof_auth_basic_token_and_h3_settings_inline_seen() {
    match kani::any::<u8>() & 1 {
        0 => {
            let raw: [u8; 7] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= raw.len());
            let mut i = 0;
            while i < len {
                kani::assume(raw[i] < 0x80);
                i += 1;
            }
            let text = std::str::from_utf8(&raw[..len]).expect("ASCII is valid UTF-8");
            let has_basic_prefix = len >= 6
                && (raw[0] | 0x20) == b'b'
                && (raw[1] | 0x20) == b'a'
                && (raw[2] | 0x20) == b's'
                && (raw[3] | 0x20) == b'i'
                && (raw[4] | 0x20) == b'c'
                && raw[5] == b' ';

            match basic_token(text) {
                Ok(token) => {
                    assert!(has_basic_prefix);
                    if len == 6 || raw[6] == b' ' {
                        assert!(token.is_empty());
                    } else {
                        assert_eq!(token.len(), 1);
                        assert_eq!(token.as_bytes()[0], raw[6]);
                    }
                }
                Err(Denied::Malformed(_)) => {
                    assert!(!has_basic_prefix);
                }
                Err(_) => unreachable!("basic_token only produces Denied::Malformed"),
            }

            let t1 = basic_token("Basic  a").expect("valid multi-space Basic");
            assert_eq!(t1.len(), 1);
            assert_eq!(t1.as_bytes()[0], b'a');
            let t2 = basic_token("BASIC xy").expect("case-insensitive BASIC");
            assert_eq!(t2.len(), 2);
            assert_eq!(t2.as_bytes()[0], b'x');
            assert!(basic_token("Bearer x").is_err());
        }
        _ => {
            let ids: [u64; 4] = kani::any();
            let mut seen = SettingsInlineSeen::new();

            assert_eq!(seen.try_insert(ids[0]), Some(true));
            assert_eq!(seen.try_insert(ids[1]), Some(ids[1] != ids[0]));
            assert_eq!(
                seen.try_insert(ids[2]),
                Some(ids[2] != ids[0] && ids[2] != ids[1])
            );
            assert_eq!(
                seen.try_insert(ids[3]),
                Some(ids[3] != ids[0] && ids[3] != ids[1] && ids[3] != ids[2])
            );
        }
    }
}

/// Proves over all 9 `ProxyError` variants that `recommended_status()` is always a 4xx/5xx error
/// status (`403`/`500`/`502`/`503`/`504`), `discloses_next_hop()` is strictly `false` for all 6
/// non-hop, policy, internal, and DNS variants (D89 SSRF / internal-DNS non-disclosure), and
/// `field_value()` starts with `"volto; error="` and contains printable ASCII only (D89, D169).
#[kani::proof]
#[kani::unwind(64)]
fn proof_proxy_error_status_and_next_hop_non_disclosure() {
    let idx: u8 = kani::any();
    kani::assume(idx < 9);
    let err = match idx {
        0 => ProxyError::DnsError,
        1 => ProxyError::DnsTimeout,
        2 => ProxyError::DestinationIpProhibited,
        3 => ProxyError::DestinationUnavailable,
        4 => ProxyError::ConnectionRefused,
        5 => ProxyError::ConnectionTimeout,
        6 => ProxyError::ProxyInternalError,
        7 => ProxyError::ConnectionLimitReached,
        _ => ProxyError::HttpRequestDenied,
    };

    let status = err.recommended_status();
    assert!(matches!(
        status,
        Status::FORBIDDEN
            | Status::INTERNAL_SERVER_ERROR
            | Status::BAD_GATEWAY
            | Status::SERVICE_UNAVAILABLE
            | Status::GATEWAY_TIMEOUT
    ));
    let status_bytes = status.as_str().as_bytes();
    assert!(status_bytes[0] == b'4' || status_bytes[0] == b'5');

    let discloses = err.discloses_next_hop();
    match err {
        ProxyError::DnsError
        | ProxyError::DnsTimeout
        | ProxyError::DestinationIpProhibited
        | ProxyError::ProxyInternalError
        | ProxyError::ConnectionLimitReached
        | ProxyError::HttpRequestDenied => {
            assert!(!discloses);
        }
        ProxyError::DestinationUnavailable
        | ProxyError::ConnectionRefused
        | ProxyError::ConnectionTimeout => {
            assert!(discloses);
        }
    }

    let value = err.field_value().as_bytes();
    let prefix = b"volto; error=";
    assert!(value.len() > prefix.len());
    assert_eq!(&value[..prefix.len()], prefix);
    let mut i = 0;
    while i < value.len() {
        assert!((0x20..=0x7e).contains(&value[i]));
        i += 1;
    }
}

/// Constructs a symbolic `SocketAddr` covering all unspecified transition forms (`0.0.0.0`, `::`,
/// `::ffff:0.0.0.0`, `64:ff9b::0.0.0.0`, `2002::`, `2001:0000::ffff:ffff`) as well as arbitrary
/// IPv4 and IPv6 addresses.
fn symbolic_blackhole_addr() -> SocketAddr {
    let kind: u8 = kani::any();
    kani::assume(kind < 8);
    let port: u16 = kani::any();
    match kind {
        0 => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)),
        1 => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0)),
        2 => SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::UNSPECIFIED.to_ipv6_mapped(),
            port,
            0,
            0,
        )),
        3 => SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from([0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            port,
            0,
            0,
        )),
        4 => {
            let tail: [u8; 10] = kani::any();
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from([
                    0x20, 0x02, 0, 0, 0, 0, tail[0], tail[1], tail[2], tail[3], tail[4], tail[5],
                    tail[6], tail[7], tail[8], tail[9],
                ]),
                port,
                0,
                0,
            ))
        }
        5 => {
            let mid: [u8; 8] = kani::any();
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from([
                    0x20, 0x01, 0x00, 0x00, mid[0], mid[1], mid[2], mid[3], mid[4], mid[5], mid[6],
                    mid[7], 0xff, 0xff, 0xff, 0xff,
                ]),
                port,
                0,
                0,
            ))
        }
        6 => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from_bits(kani::any()), port)),
        _ => SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from_bits(kani::any()),
            port,
            0,
            0,
        )),
    }
}

/// Proves over symbolic `0..=3`-element `[SocketAddr; 3]` slices covering every unspecified
/// transition form and arbitrary IPv4/IPv6 addresses that `is_dns_blackhole` returns `false` on
/// empty slices and `true` iff every element routes to unspecified, AND proves over all 64 boolean
/// inputs to `conn::request::session_branch` that `AdmitSession` and `Defer` are unreachable
/// unless `is_authenticated && session_auth_config && !has_credentials && !auth_disabled`, and
/// `AdmitSession` requires `peer_settings_read && peer_session_auth` (D49, D139, D167, D169).
#[kani::proof]
#[kani::unwind(12)]
fn proof_policy_is_dns_blackhole_and_session_branch_invariants() {
    // 1. `is_dns_blackhole` over 0..=3 symbolic addresses.
    assert!(!is_dns_blackhole(&[]));
    let addrs = [
        symbolic_blackhole_addr(),
        symbolic_blackhole_addr(),
        symbolic_blackhole_addr(),
    ];
    let len: usize = kani::any();
    kani::assume(len <= addrs.len());

    let mut all_unspecified = len > 0;
    let mut i = 0;
    while i < len {
        all_unspecified &= routed_form(addrs[i].ip()).is_unspecified();
        i += 1;
    }
    assert_eq!(is_dns_blackhole(&addrs[..len]), all_unspecified);

    // 2. `conn::request::session_branch` isolation across all 64 boolean combinations.
    let has_credentials: bool = kani::any();
    let auth_disabled: bool = kani::any();
    let session_auth_config: bool = kani::any();
    let is_authenticated: bool = kani::any();
    let peer_settings_read: bool = kani::any();
    let peer_session_auth: bool = kani::any();

    let eligible = is_authenticated && session_auth_config && !has_credentials && !auth_disabled;
    let branch = session_branch(
        has_credentials,
        auth_disabled,
        session_auth_config,
        is_authenticated,
        peer_settings_read,
        peer_session_auth,
    );

    match branch {
        SessionBranch::Authenticate => assert!(!eligible),
        SessionBranch::AdmitSession => {
            assert!(eligible);
            assert!(peer_settings_read && peer_session_auth);
        }
        SessionBranch::DenyMissing => {
            assert!(eligible);
            assert!(peer_settings_read && !peer_session_auth);
        }
        SessionBranch::Defer => {
            assert!(eligible);
            assert!(!peer_settings_read);
        }
    }
}

/// Proves over all 2^32 symbolic IPv4 addresses and all 2^128 symbolic IPv6 addresses that
/// `policy::is_private`'s compile-time pre-masked `PRIVATE_V4` / `PRIVATE_V6_GLOBAL` + `2000::/3`
/// fast path matches a direct scalar scan over `PRIVATE_PREFIXES` bit-for-bit, and that
/// `non_routed_ipv4` excludes `::` and `::1` (D14, D169).
#[kani::proof]
#[kani::unwind(64)]
fn proof_policy_is_private_fast_path_matches_rfc6890_table() {
    if kani::any::<bool>() {
        let ip = IpAddr::V4(Ipv4Addr::from_bits(kani::any::<u32>()));
        assert_eq!(is_private_for_kani(ip), is_private_reference_for_kani(ip));
    } else {
        let ip = IpAddr::V6(Ipv6Addr::from_bits(kani::any::<u128>()));
        assert_eq!(is_private_for_kani(ip), is_private_reference_for_kani(ip));
    }

    assert!(non_routed_ipv4(Ipv6Addr::UNSPECIFIED).is_none());
    assert!(non_routed_ipv4(Ipv6Addr::LOCALHOST).is_none());
}
