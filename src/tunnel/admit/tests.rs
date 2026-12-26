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
        "[::ffff:0:c000:22d]:22",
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
            skip("this host has no non-loopback IPv4 address to build the transition forms from");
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
            ("blackhole", Judged::Blackhole(seen)) | ("prohibited", Judged::Prohibited(seen)) => {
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
        let usable = |addresses: &[SocketAddr]| sift(&policy, addresses, crate::net::holds_address);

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
        crate::tunnel::later_addresses(other, &lab.resolver, None, |addresses| {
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

/// IP literals report `resolve == Duration::ZERO` even when time elapsed since `started`, while
/// hostname lookups anchor both their deadline and elapsed `resolve` duration on `started`.
#[tokio::test(start_paused = true)]
async fn judge_from_reports_zero_for_literals_and_anchors_hostnames_on_started() {
    let allow_all = |addresses: &[SocketAddr]| Usable {
        addresses: addresses.to_vec(),
        ..Usable::default()
    };

    let lab = Lab::new(
        Answer::Addresses(ms(25), vec!["192.0.2.1"]),
        Answer::Never,
        Answer::Never,
    );
    let started = tokio::time::Instant::now();
    tokio::time::advance(ms(15)).await;

    let literal = judge_from(
        "192.0.2.1",
        443,
        &lab.resolver,
        started,
        Some(ms(100)),
        IpFamilyPreference::Ipv4,
        allow_all,
    )
    .await;
    let Judged::Admitted(literal) = literal else {
        panic!("expected admitted literal, got {literal:?}");
    };
    assert_eq!(literal.resolve, Duration::ZERO);
    assert!(literal.deadline.is_none());

    let host = judge_from(
        "example.test",
        443,
        &lab.resolver,
        started,
        Some(ms(100)),
        IpFamilyPreference::Ipv4,
        allow_all,
    )
    .await;
    let Judged::Admitted(host) = host else {
        panic!("expected admitted host, got {host:?}");
    };
    assert_eq!(host.deadline, Some(started + ms(100)));
    assert_eq!(host.resolve, ms(40));
}

/// All-denied target sets allocate zero capacity in `Usable::addresses`, while multi-address
/// admission reserves the input length once so `Vec` never grows through `0 -> 4 -> 8`.
#[test]
fn sift_reserves_lazily_zero_when_denied_and_exact_on_multi_address() {
    let closed = crate::policy::Policy::new(&crate::config::Security {
        allow_private_networks: false,
        ..crate::config::Security::default()
    });
    let denied = sift(
        &closed,
        &[at("127.0.0.1"), at("10.0.0.1"), at("224.0.0.1")],
        |_| Ok(false),
    );
    assert!(denied.addresses.is_empty());
    assert_eq!(denied.addresses.capacity(), 0);

    let open = crate::policy::Policy::new(&crate::config::Security {
        allow_private_networks: true,
        ..crate::config::Security::default()
    });
    let own_only = sift(&open, &[at("192.0.2.1"), at("192.0.2.2")], |_| Ok(true));
    assert!(own_only.addresses.is_empty());
    assert_eq!(own_only.addresses.capacity(), 0);
    assert_eq!(own_only.own, 2);

    let six = [
        at("192.0.2.1"),
        at("192.0.2.2"),
        at("192.0.2.3"),
        at("192.0.2.4"),
        at("192.0.2.5"),
        at("192.0.2.6"),
    ];
    let admitted = sift(&open, &six, |_| Ok(false));
    assert_eq!(admitted.addresses.len(), 6);
    assert_eq!(admitted.addresses.capacity(), 6);
}
