use super::*;

fn policy(allow_private: bool, denied_ports: &[u16]) -> Policy {
    Policy::new(&config::Security {
        allow_private_networks: allow_private,
        denied_ports: denied_ports.to_vec(),
        ..Default::default()
    })
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("address literal")
}

/// The first and last address of a prefix.
fn edges(net: Net) -> (IpAddr, IpAddr) {
    match net {
        Net::V4(base, len) => {
            let first = base.to_bits();
            let last = first | !v4_mask(len);
            (
                IpAddr::V4(Ipv4Addr::from_bits(first)),
                IpAddr::V4(Ipv4Addr::from_bits(last)),
            )
        }
        Net::V6(base, len) => {
            let first = base.to_bits();
            let last = first | !v6_mask(len);
            (
                IpAddr::V6(Ipv6Addr::from_bits(first)),
                IpAddr::V6(Ipv6Addr::from_bits(last)),
            )
        }
    }
}

/// The address one below `ip`, if there is one.
fn below(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) => v4
            .to_bits()
            .checked_sub(1)
            .map(|bits| Ipv4Addr::from_bits(bits).into()),
        IpAddr::V6(v6) => v6
            .to_bits()
            .checked_sub(1)
            .map(|bits| Ipv6Addr::from_bits(bits).into()),
    }
}

/// The address one above `ip`, if there is one.
fn above(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) => v4
            .to_bits()
            .checked_add(1)
            .map(|bits| Ipv4Addr::from_bits(bits).into()),
        IpAddr::V6(v6) => v6
            .to_bits()
            .checked_add(1)
            .map(|bits| Ipv6Addr::from_bits(bits).into()),
    }
}

/// The verdicts of the default and the permissive policy, in that order.
fn verdicts(address: IpAddr) -> (bool, bool) {
    (
        policy(false, &[]).allows_address(address),
        policy(true, &[]).allows_address(address),
    )
}

/// Every row of the table, at both of its edges and at the address just outside each edge.
///
/// Inside a row: refused by default and allowed once private networks are, unless the address is
/// one [`is_never_allowed`] claims first (`0.0.0.0` at the bottom of `0.0.0.0/8`, `::` at the
/// bottom of `::/96`, the broadcast address at the top of `240.0.0.0/4`), in which case it is
/// refused by both and the next address inward is held to the row instead. An address that carries
/// an IPv4 address (Teredo, 6to4, NAT64) is judged as that address, so for it the row is not the
/// rule and the test asserts that instead.
///
/// Just outside a row: outside the row itself, and then judged by what does cover it, if anything:
/// another row, `is_never_allowed`, an embedded IPv4 address, or nothing, in which case both
/// policies allow it. That last case is what catches a check outside the table that claims more
/// than the table says.
#[test]
fn every_row_is_refused_to_its_edges_and_no_further() {
    let covered = |address: IpAddr| PRIVATE_PREFIXES.iter().any(|row| row.net.contains(address));

    for row in PRIVATE_PREFIXES {
        let (first, last) = edges(row.net);
        let label = format!("{} ({}, {:?})", row.name, row.source, row.net);

        for (edge, inward) in [(first, above(first)), (last, below(last))] {
            assert!(row.net.contains(edge), "{edge} is an edge of {label}");
            let routed = routed_form(edge);
            if routed != edge {
                assert_eq!(
                    verdicts(edge),
                    verdicts(routed),
                    "{edge} in {label} carries {routed} and is judged as it"
                );
                continue;
            }
            let held = if is_never_allowed(edge) {
                assert_eq!(verdicts(edge), (false, false), "{edge} is never allowed");
                inward.expect("a row of more than one address")
            } else {
                edge
            };
            assert!(row.net.contains(held), "{held} is inside {label}");
            assert_eq!(
                verdicts(held),
                (false, true),
                "{held} is inside {label}: refused by default, allowed once private networks are"
            );
        }

        for neighbour in [below(first), above(last)].into_iter().flatten() {
            assert!(
                !row.net.contains(neighbour),
                "{neighbour} is outside {label}"
            );
            let routed = routed_form(neighbour);
            let expected = if is_never_allowed(routed) {
                (false, false)
            } else if routed != neighbour {
                verdicts(routed)
            } else if covered(neighbour) {
                (false, true)
            } else {
                (true, true)
            };
            assert_eq!(
                verdicts(neighbour),
                expected,
                "{neighbour} is just outside {label}"
            );
        }
    }
}

/// How `docs/configuration.md` and `script/config.example.toml` write a row: a bare address for a
/// single-address row, `address/length` otherwise.
fn written(net: Net) -> String {
    match net {
        Net::V4(base, 32) => base.to_string(),
        Net::V6(base, 128) => base.to_string(),
        Net::V4(base, len) => format!("{base}/{len}"),
        Net::V6(base, len) => format!("{base}/{len}"),
    }
}

/// Whether `text` names `token` as a whole address or prefix.
///
/// A match inside a longer literal does not count: `::1` inside `::127.0.0.1`, or `::/96` inside
/// `64:ff9b::/96`. A full stop after the token ends a sentence unless a digit follows it.
fn names(text: &str, token: &str) -> bool {
    let literal = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '/';
    text.match_indices(token).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let mut after = text[at + token.len()..].chars();
        let next = after.next();
        let continues = match next {
            Some('.') => after.next().is_some_and(|c| c.is_ascii_digit()),
            Some(c) => literal(c),
            None => false,
        };
        !before.is_some_and(|c| literal(c) || c == '.') && !continues
    })
}

/// The heading in `docs/configuration.md` above the table of refused ranges.
const RANGES_HEADING: &str = "### Ranges refused unless `allow_private_networks` is on";

/// The text that lists the refused ranges, in both places.
///
/// In `docs/configuration.md` that is the section under [`RANGES_HEADING`], up to the next heading.
/// In `script/config.example.toml` it is the comment block between `[security]` and the commented
/// key.
fn private_networks_documentation() -> [(&'static str, String); 2] {
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/configuration.md"
    ))
    .expect("docs/configuration.md must exist");
    let section: Vec<&str> = page
        .lines()
        .skip_while(|line| !line.starts_with(RANGES_HEADING))
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .collect();
    assert!(
        section.iter().any(|line| line.starts_with("| `")),
        "docs/configuration.md lists the refused ranges in a table under {RANGES_HEADING:?}"
    );
    let section = section.join("\n");

    let example = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/script/config.example.toml"
    ))
    .expect("script/config.example.toml must exist");
    let block: Vec<&str> = example
        .lines()
        .skip_while(|line| *line != "[security]")
        .take_while(|line| !line.starts_with("#allow_private_networks"))
        .collect();
    assert!(
        block.len() > 1,
        "script/config.example.toml has a [security] comment block above allow_private_networks"
    );

    [
        ("docs/configuration.md", section),
        ("script/config.example.toml", block.join("\n")),
    ]
}

/// Both places that list the refused ranges for the operator name every row of the table.
#[test]
fn the_docs_name_every_refused_prefix() {
    for (file, text) in private_networks_documentation() {
        let missing: Vec<String> = PRIVATE_PREFIXES
            .iter()
            .map(|row| (written(row.net), row.name))
            .filter(|(token, _)| !names(&text, token))
            .map(|(token, name)| format!("{token} ({name})"))
            .collect();
        assert!(
            missing.is_empty(),
            "{file} does not name these refused prefixes where it documents \
                 allow_private_networks: {missing:?}"
        );
    }
}

/// The matcher [`the_docs_name_every_refused_prefix`] relies on.
#[test]
fn a_prefix_is_named_only_as_a_whole_literal() {
    assert!(names("loopback (`::1`)", "::1"));
    assert!(names("ends with 10.0.0.0/8.", "10.0.0.0/8"));
    assert!(names("# 2001:db8::/32, 100::/64", "100::/64"));
    assert!(!names("`::127.0.0.1`", "::1"));
    assert!(!names("`64:ff9b::/96`", "::/96"));
    assert!(!names("`2100::/64`", "100::/64"));
    assert!(!names("`10.0.0.0/80`", "10.0.0.0/8"));
    assert!(!names("`110.0.0.0/8`", "10.0.0.0/8"));
}

/// Ordinary public addresses, and the stated neighbours the table test does not reach.
const PUBLIC: &[&str] = &[
    "1.1.1.1",
    "8.8.8.8",
    "93.184.216.34",
    // 224/4 through 239/8 is multicast and sits in NEVER, so the last public address below the
    // reserved block 240.0.0.0/4 is the one at the top of 223/8. The table test sees only the
    // multicast address just below it.
    "223.255.255.255",
    "2001:4860:4860::8888",
    "2606:4700::1111",
];

const NEVER: &[&str] = &[
    "0.0.0.0",
    "255.255.255.255",
    "224.0.0.1",
    "239.255.255.255",
    "::",
    "ff02::1",
    "ff05::1:3",
];

#[test]
fn public_addresses_are_allowed() {
    for allow_private in [false, true] {
        let policy = policy(allow_private, &[]);
        for address in PUBLIC {
            assert!(
                policy.allows_address(ip(address)),
                "{address} must be allowed (allow_private={allow_private})"
            );
        }
    }
}

/// Multicast, broadcast and the unspecified address are amplification primitives, not destinations:
/// no switch opens them.
#[test]
fn unroutable_and_multicast_addresses_are_never_allowed() {
    for allow_private in [false, true] {
        let policy = policy(allow_private, &[]);
        for address in NEVER {
            assert!(
                !policy.allows_address(ip(address)),
                "{address} must never be allowed (allow_private={allow_private})"
            );
        }
    }
}

/// The classic bypass: an IPv4 address in IPv6 clothing.
#[test]
fn ipv4_mapped_addresses_are_matched_as_ipv4() {
    let strict = policy(false, &[]);

    for address in [
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:169.254.169.254",
        // The same addresses written the way a resolver hands them over.
        "::ffff:7f00:1",
        "::ffff:a00:1",
    ] {
        assert!(
            !strict.allows_address(ip(address)),
            "{address} is loopback/private in disguise and must be denied"
        );
    }

    // A mapped *public* address is still allowed: normalization must not turn into a blanket ban on
    // the mapped form.
    assert!(strict.allows_address(ip("::ffff:8.8.8.8")));

    // And the mapped form follows the switch exactly like the bare form.
    let permissive = policy(true, &[]);
    assert!(permissive.allows_address(ip("::ffff:127.0.0.1")));
}

/// Azure's platform address is private in each form a target can write it, and its neighbours stay
/// public.
#[test]
fn the_azure_platform_address_is_private_and_its_neighbours_are_not() {
    for address in [
        "168.63.129.16",
        "::ffff:168.63.129.16",
        "64:ff9b::a83f:8110",
    ] {
        assert_eq!(verdicts(ip(address)), (false, true), "{address}");
    }
    for address in ["168.63.129.15", "168.63.129.17"] {
        assert_eq!(verdicts(ip(address)), (true, true), "{address}");
    }
}

/// `192.0.0.0/24` is refused whole, its two anycast service addresses (`192.0.0.9`, `192.0.0.10`)
/// and the NAT64 discovery addresses included, and all of them still follow the switch. The row
/// says why.
#[test]
fn the_protocol_anycast_addresses_stay_inside_the_ietf_block() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);
    for address in [
        "192.0.0.8",
        "192.0.0.9",
        "192.0.0.10",
        "192.0.0.11",
        "192.0.0.170",
        "192.0.0.171",
    ] {
        assert!(
            !strict.allows_address(ip(address)),
            "{address} is in 192.0.0.0/24 and must be denied by default"
        );
        assert!(
            permissive.allows_address(ip(address)),
            "{address} must follow allow_private_networks"
        );
    }
}

/// NAT64, 6to4 and Teredo addresses are routes to an IPv4 address, so they are judged as that
/// address and not as the global-looking IPv6 they are written as.
#[test]
fn transition_addresses_are_judged_by_the_ipv4_they_carry() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);

    // Embedding something private: denied by default, reachable once private space is opened,
    // exactly like the bare IPv4 address would be.
    for address in [
        "64:ff9b::7f00:1",          // NAT64 well-known prefix, 127.0.0.1
        "64:ff9b::a00:1",           // 10.0.0.1
        "64:ff9b::a9fe:a9fe",       // 169.254.169.254, the metadata address
        "2002:a00:1::",             // 6to4, 10.0.0.1
        "2002:7f00:1::",            // 6to4, 127.0.0.1
        "2001:0:0:0:0:0:f5ff:fffe", // Teredo, 10.0.0.1 inverted
    ] {
        assert!(
            !strict.allows_address(ip(address)),
            "{address} carries a private IPv4 address and must be denied"
        );
        assert!(
            permissive.allows_address(ip(address)),
            "{address} must follow the switch like the address it carries"
        );
    }

    // Embedding something public stays public: unwrapping must not become a blanket ban on the
    // transition forms.
    for address in [
        "64:ff9b::808:808",         // NAT64, 8.8.8.8
        "2002:808:808::",           // 6to4, 8.8.8.8
        "2001:0:0:0:0:0:f7f7:f7f7", // Teredo, 8.8.8.8 inverted
    ] {
        assert!(
            strict.allows_address(ip(address)),
            "{address} carries a public IPv4 address and must be reachable"
        );
    }

    // And an embedded address that is never allowed stays never allowed, so the switch cannot open
    // it.
    for address in ["64:ff9b::", "2002::", "64:ff9b::e000:1"] {
        for policy in [&strict, &permissive] {
            assert!(
                !policy.allows_address(ip(address)),
                "{address} carries an address that is never a destination"
            );
        }
    }
}

/// The local-use NAT64 prefix is private as a whole, at every layout.
///
/// RFC 8215 §5 forbids assuming where the IPv4 address sits inside `64:ff9b:1::/48`, so this proxy
/// does not look for one. Each address below is a translation of 10.0.0.1 at one of the RFC 6052
/// §2.2 layouts that fit inside that /48, and in each of them the four octets a /48 reader takes
/// spell a public address instead. Reading the layout would therefore let a private target past
/// `allow_private_networks = false`.
#[test]
fn the_local_use_nat64_prefix_is_private_at_every_layout() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);

    for (address, layout, misread) in [
        ("64:ff9b:1:80a:0:1::", "/56", "8.10.0.0"),
        ("64:ff9b:1:808:a:0:100:0", "/64", "8.8.10.0"),
        ("64:ff9b:1:808:8:800:a00:1", "/96", "8.8.8.8"),
    ] {
        assert!(
            !strict.allows_address(ip(address)),
            "{address} translates 10.0.0.1 at the {layout} layout \
                 and must be denied rather than read as {misread}"
        );
        assert!(
            permissive.allows_address(ip(address)),
            "{address} is private and must follow the switch"
        );
    }
}

/// The extraction itself, address by address.
///
/// The bucket assertions above would pass on a near-miss: 169.254.0.169 is as link-local as
/// 169.254.169.254, so the exact value is asserted here.
#[test]
fn the_embedded_ipv4_is_extracted_exactly() {
    for (address, expected) in [
        // RFC 6052 §2.1: the well-known prefix, address in the last 32 bits.
        ("64:ff9b::7f00:1", "127.0.0.1"),
        ("64:ff9b::808:808", "8.8.8.8"),
        ("64:ff9b::", "0.0.0.0"),
        // 6to4: bits 16-47.
        ("2002:a00:1::", "10.0.0.1"),
        ("2002:808:808::1", "8.8.8.8"),
        // Teredo: the last 32 bits, every bit inverted.
        ("2001:0:0:0:0:0:f5ff:fffe", "10.0.0.1"),
        ("2001:0:808:808:0:0:f7f7:f7f7", "8.8.8.8"),
    ] {
        assert_eq!(
            embedded_ipv4(ip(address)).map(IpAddr::V4),
            Some(ip(expected)),
            "{address} carries {expected}"
        );
    }

    // Everything else carries nothing: the local-use prefix whose layout must not be guessed, the
    // ranges that merely look adjacent, and the deprecated `::/96` form that must stay whole.
    for address in [
        "64:ff9b:1::1",              // the local-use prefix, read at no layout
        "64:ff9b:1:a9fe:a9:fe00::",  // the /48 layout, once read as 169.254.169.254
        "64:ff9b:1:808:8:800:a00:1", // the /96 layout, once read as 8.8.8.8
        "2001:db8::1",               // documentation, not Teredo
        "2003::1",                   // not 6to4
        "64:ff9c::1",                // not the NAT64 prefix
        "64:ff9b:2::1",              // outside the local-use prefix
        "::1",
        "::127.0.0.1",
        "2606:4700::1111",
        "8.8.8.8",
    ] {
        assert_eq!(embedded_ipv4(ip(address)), None, "{address}");
    }
}

/// A Teredo address's *client* IPv4 is the inverted last 32 bits, and the bits in between are a
/// server address this proxy never dials, so the verdict must come from the right half of the
/// address.
#[test]
fn a_teredo_address_is_read_from_its_client_field() {
    // 2001:0:<server>:<flags+port>:<client>. The server field here is a public address and the
    // client field a private one; the verdict follows the client field.
    let strict = policy(false, &[]);
    assert!(!strict.allows_address(ip("2001:0:808:808:0:0:f5ff:fffe")));

    // The mirror image: private-looking server field, public client field.
    assert!(strict.allows_address(ip("2001:0:a00:1:0:0:f7f7:f7f7")));
}

/// `2001::/23` is refused whole, the space between its allocations included, and the address on
/// each side of it is not.
///
/// Every address below lies in the /23 outside Teredo and outside every allocation the registry
/// lists there, so the /23 row is the only rule that refuses it. `2001:db8::/32` sits above the /23
/// and is refused by its own row.
#[test]
fn the_whole_ietf_protocol_assignments_block_is_refused() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);

    for address in [
        "2001:1::",                               // below the PCP anycast address
        "2001:1::4",                              // above the DNS-SD SRP anycast address
        "2001:1:0:0:1::1",                        // elsewhere in 2001:1::/32
        "2001:1:ffff:ffff:ffff:ffff:ffff:ffff",   // just below 2001:2::/48
        "2001:2:1::",                             // just above it
        "2001:4::1",                              // above the AMT prefix 2001:3::/32
        "2001:4:113::",                           // just above AS112-v6
        "2001:f:ffff:ffff:ffff:ffff:ffff:ffff",   // just below ORCHID
        "2001:40::",                              // just above DETs
        "2001:100::1",                            // unallocated
        "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", // the last address of the /23
    ] {
        assert!(
            !strict.allows_address(ip(address)),
            "{address} is inside 2001::/23 and must be refused by default"
        );
        assert!(
            permissive.allows_address(ip(address)),
            "{address} must follow allow_private_networks"
        );
    }

    for address in ["2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:200::"] {
        assert!(
            strict.allows_address(ip(address)),
            "{address} is just outside 2001::/23 and stays public"
        );
    }

    assert!(
        !strict.allows_address(ip("2001:db8::")),
        "2001:db8::/32 is refused by its own row"
    );
}

/// Teredo, `2001::/32`, is judged by the IPv4 address it carries under both policies, although it
/// lies inside the `2001::/23` row.
#[test]
fn teredo_follows_its_embedded_address_inside_the_ietf_block() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);

    for (address, carried) in [
        ("2001:0:0:0:0:0:f7f7:f7f7", "8.8.8.8"),
        ("2001:0:808:808:8000:f227:fefe:fefe", "1.1.1.1"),
        // Near the top of the /32.
        ("2001:0:ffff:ffff:ffff:ffff:f7f7:f7f7", "8.8.8.8"),
        ("2001:0:a00:1:0:0:a247:27dd", "93.184.216.34"),
    ] {
        assert_eq!(
            embedded_ipv4(ip(address)).map(IpAddr::V4),
            Some(ip(carried))
        );
        assert!(
            strict.allows_address(ip(address)),
            "{address} carries the public {carried} and must be reachable"
        );
        assert!(permissive.allows_address(ip(address)), "{address}");
    }

    for (address, carried) in [
        ("2001:0:0:0:0:0:f5ff:fffe", "10.0.0.1"),
        ("2001:0:808:808:0:0:80ff:fffe", "127.0.0.1"),
        ("2001:0:ffff:ffff:ffff:ffff:5601:5601", "169.254.169.254"),
    ] {
        assert_eq!(
            embedded_ipv4(ip(address)).map(IpAddr::V4),
            Some(ip(carried))
        );
        assert!(
            !strict.allows_address(ip(address)),
            "{address} carries the private {carried} and must be refused"
        );
        assert!(
            permissive.allows_address(ip(address)),
            "{address} must follow the switch like {carried}"
        );
    }
}

/// The deprecated sibling of the mapped form, `::a.b.c.d`.
#[test]
fn ipv4_compatible_addresses_are_denied_by_default() {
    let policy = policy(false, &[]);
    for address in ["::127.0.0.1", "::10.0.0.1", "::8.8.8.8", "::0.0.0.1"] {
        assert!(
            !policy.allows_address(ip(address)),
            "{address} is deprecated IPv4-compatible space and must be denied"
        );
    }
}

/// The IPv4-translated form of RFC 2765 §2.1, `::ffff:0:a.b.c.d`, and the rest of `::/8` are
/// private.
///
/// The translated form is segments `[0, 0, 0, 0, 0xffff, 0, hi, lo]`: `to_canonical` leaves it
/// alone because segment 4, not segment 5, is `0xffff`. It is refused whatever it carries, a public
/// address included, and under the switch an address it carries that is never a destination stays
/// refused, as for the forms `routed_form` unwraps.
#[test]
fn the_translated_form_and_the_rest_of_the_reserved_block_are_private() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);

    for address in [
        "::ffff:0:7f00:1",                       // translated 127.0.0.1
        "::ffff:0:127.0.0.1",                    // the same, dotted
        "::ffff:0:a00:1",                        // translated 10.0.0.1
        "::ffff:0:5db8:d822",                    // translated 93.184.216.34
        "::1:0:0:0",                             // outside ::/96, inside ::/8
        "64:ff9b:2::1",                          // outside both NAT64 prefixes
        "ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", // the last address of ::/8
    ] {
        assert!(
            !strict.allows_address(ip(address)),
            "{address} is inside ::/8 and must be refused by default"
        );
        assert!(
            permissive.allows_address(ip(address)),
            "{address} must follow allow_private_networks"
        );
    }

    for address in [
        "::ffff:0:0:0",       // translated 0.0.0.0
        "::ffff:0:e000:1",    // translated 224.0.0.1
        "::ffff:0:ffff:ffff", // translated 255.255.255.255
    ] {
        for policy in [&strict, &permissive] {
            assert!(
                !policy.allows_address(ip(address)),
                "{address} carries an address that is never a destination"
            );
        }
    }
}

/// An IPv4-compatible address (`::a.b.c.d`) is judged by the IPv4 address it carries for the
/// never-allowed bucket, as the translated form is, and the rest of `::/96` keeps following the
/// switch. `::1` stays loopback and is not read as `0.0.0.1` (D14), and `::` stays unspecified.
#[test]
fn the_compatible_form_carrying_a_never_allowed_address_is_refused() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);

    for address in [
        "::224.0.0.1",
        "::239.255.255.250",
        "::255.255.255.255",
        "::",
    ] {
        for policy in [&strict, &permissive] {
            assert!(
                !policy.allows_address(ip(address)),
                "{address} carries an address that is never a destination"
            );
        }
    }

    for address in ["::8.8.8.8", "::10.0.0.1", "::1"] {
        assert!(
            !strict.allows_address(ip(address)),
            "{address} is inside ::/96 and must be refused by default"
        );
        assert!(
            permissive.allows_address(ip(address)),
            "{address} must follow allow_private_networks"
        );
    }
}

/// Every block the IANA IPv6 address space registry lists as "Reserved by IETF" is private, and
/// global unicast `2000::/3` outside the special rows is not.
///
/// One address per reserved block, chosen outside every more specific row, so the block's own row
/// is the only rule that refuses it.
#[test]
fn the_ipv6_space_reserved_by_ietf_is_private() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);

    for (address, block) in [
        ("180::1", "100::/8"),
        ("200::1", "200::/7"),
        ("400::1", "400::/6"),
        ("800::1", "800::/5"),
        ("1000::1", "1000::/4"),
        ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "1000::/4"),
        ("4000::1", "4000::/3"),
        ("6000::1", "6000::/3"),
        ("8000::1", "8000::/3"),
        ("a000::1", "a000::/3"),
        ("c000::1", "c000::/3"),
        ("e000::1", "e000::/4"),
        ("f000::1", "f000::/5"),
        ("f800::1", "f800::/6"),
        ("fe00::1", "fe00::/9"),
        ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::/9"),
    ] {
        assert!(
            !strict.allows_address(ip(address)),
            "{address} is inside {block}, reserved by IETF, and must be refused by default"
        );
        assert!(
            permissive.allows_address(ip(address)),
            "{address} must follow allow_private_networks"
        );
    }

    for address in [
        "2000::1",
        "2001:4860:4860::8888",
        "3fff:1000::1",
        "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(
            strict.allows_address(ip(address)),
            "{address} is global unicast and stays public"
        );
    }
}

/// These rows shadow neither the mapped form nor the well-known NAT64 prefix, which both lie inside
/// `::/8` and are judged by the IPv4 address they carry before the table is read.
#[test]
fn the_reserved_block_shadows_neither_the_mapped_form_nor_nat64() {
    let strict = policy(false, &[]);
    let permissive = policy(true, &[]);

    for (address, carried) in [
        ("::ffff:93.184.216.34", "93.184.216.34"),
        ("::ffff:5db8:d822", "93.184.216.34"),
        ("64:ff9b::5db8:d822", "93.184.216.34"),
        ("64:ff9b::808:808", "8.8.8.8"),
    ] {
        assert_eq!(routed_form(ip(address)), ip(carried), "{address}");
        assert!(
            strict.allows_address(ip(address)),
            "{address} carries the public {carried} and must stay reachable"
        );
    }
    for address in ["::ffff:127.0.0.1", "64:ff9b::7f00:1"] {
        assert!(!strict.allows_address(ip(address)), "{address}");
        assert!(permissive.allows_address(ip(address)), "{address}");
    }
}

#[test]
fn canonicalization_unwraps_only_the_mapped_form() {
    assert_eq!(canonical(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
    assert_eq!(canonical(ip("127.0.0.1")), ip("127.0.0.1"));
    assert_eq!(canonical(ip("2001:db8::1")), ip("2001:db8::1"));
    // `::1` must keep its loopback meaning rather than becoming 0.0.0.1.
    assert_eq!(canonical(ip("::1")), ip("::1"));
}

#[test]
fn denied_ports_are_refused() {
    let policy = policy(false, &[25]);
    assert!(!policy.allows_port(25));
    assert!(policy.allows_port(443));
    assert!(policy.allows_port(80));
}

/// A device that sends all of its traffic through the tunnel sets its clock with an NTP query to
/// port 123, so 123 has to work with a stock configuration. 53 has to work too: a client that
/// resolves names through the tunnel sends its DNS queries there, and Surge's UDP relay test is
/// one.
#[test]
fn ports_53_and_123_are_allowed_with_the_default_deny_list() {
    let policy = Policy::new(&config::Security::default());
    assert!(
        policy.allows_port(123),
        "a device's time sync is an NTP query"
    );
    assert!(
        policy.allows_port(53),
        "DNS through the tunnel needs port 53"
    );
    assert!(!policy.allows_port(25));
}

/// A name that resolves to a mix keeps only what may be dialled: the reason resolution is explicit
/// rather than left to `TcpStream::connect`.
#[test]
fn filtering_keeps_the_dialable_addresses() {
    let policy = policy(false, &[]);
    let addresses = addresses(&[
        "127.0.0.1:443",
        "8.8.8.8:443",
        "[::1]:443",
        "[2606:4700::1111]:443",
        "[::ffff:10.0.0.1]:443",
    ]);

    let allowed = policy.allowed_addresses(&addresses);
    assert_eq!(
        allowed,
        vec![
            "8.8.8.8:443".parse().unwrap(),
            "[2606:4700::1111]:443".parse().unwrap()
        ]
    );
}

fn addresses(literals: &[&str]) -> Vec<SocketAddr> {
    literals
        .iter()
        .map(|a| a.parse().expect("socket address"))
        .collect()
}

/// The answer a filtering resolver gives, in every spelling it gives it in.
#[test]
fn an_all_unspecified_answer_is_a_blackhole() {
    for literals in [
        &["0.0.0.0:443"][..],
        &["0.0.0.0:53", "0.0.0.0:53"][..],
        &["[::]:443"][..],
        // IPv4-mapped: unspecified once canonicalized, like everywhere else.
        &["[::ffff:0.0.0.0]:443"][..],
        &["0.0.0.0:443", "[::]:443", "[::ffff:0.0.0.0]:443"][..],
        // Transition forms of the unspecified address: the routed form is 0.0.0.0, so a DNS64
        // network's blocked answer arrives as an IPv6 address that looks global and still routes to
        // 0.0.0.0.
        &["[64:ff9b::]:443"][..],
        &["[2002::]:443"][..],
        // Teredo: the last 32 bits are the client address with every bit inverted, so all-ones
        // there decodes to 0.0.0.0.
        &["[2001::ffff:ffff]:443"][..],
    ] {
        assert!(
            is_dns_blackhole(&addresses(literals)),
            "{literals:?} is a filtered answer and must be recognised as one"
        );
    }
}

/// The half of the rule that keeps SSRF probes on the policy-refusal line: anything that is not
/// *only* the unspecified address stays an ordinary policy refusal.
#[test]
fn private_and_mixed_answers_are_not_blackholes() {
    for literals in [
        // A private address alongside the blackhole is still a private address, and reaching for it
        // is the thing worth reporting.
        &["0.0.0.0:443", "10.0.0.1:443"][..],
        &["[::]:443", "[::1]:443"][..],
        // Pure loopback / RFC 1918 / link-local: refused, never quietly.
        &["127.0.0.1:443"][..],
        &["10.0.0.1:443", "192.168.1.1:443"][..],
        &["169.254.169.254:80"][..],
        &["[::1]:443"][..],
        // Broadcast and multicast are refused for their own reasons.
        &["255.255.255.255:443"][..],
        &["224.0.0.1:443"][..],
        // A public address is not a blackhole either, mixed in or alone.
        &["0.0.0.0:443", "8.8.8.8:443"][..],
    ] {
        assert!(
            !is_dns_blackhole(&addresses(literals)),
            "{literals:?} must stay an ordinary policy refusal"
        );
    }
}

/// Unreachable on the calling paths, but "nothing resolved" is not evidence of filtering, so it
/// takes the loud branch.
#[test]
fn no_addresses_is_not_a_blackhole() {
    assert!(!is_dns_blackhole(&[]));
}

#[test]
fn filtering_everything_out_yields_an_empty_list() {
    let policy = policy(false, &[]);
    let addresses = addresses(&["127.0.0.1:443", "[::ffff:127.0.0.1]:443"]);

    assert!(policy.allowed_addresses(&addresses).is_empty());
}

/// The partitioned compile-time mask tables in `is_private` match a direct scan of
/// `PRIVATE_PREFIXES` bit-for-bit across every row's boundaries, every IPv4 `/8`, every IPv6 `/8`,
/// and every `/23` boundary inside `2000::/3`.
#[test]
fn partitioned_is_private_matches_table_scan_on_all_boundaries() {
    let reference = |ip: IpAddr| PRIVATE_PREFIXES.iter().any(|row| row.net.contains(ip));

    for row in PRIVATE_PREFIXES {
        match row.net {
            Net::V4(base, len) => {
                let bits = base.to_bits();
                let host_mask = !v4_mask(len);
                let end = bits | host_mask;
                for candidate in [bits, end, bits.saturating_sub(1), end.saturating_add(1)] {
                    let ip = IpAddr::V4(Ipv4Addr::from_bits(candidate));
                    assert_eq!(is_private(ip), reference(ip), "{ip}");
                }
            }
            Net::V6(base, len) => {
                let bits = base.to_bits();
                let host_mask = !v6_mask(len);
                let end = bits | host_mask;
                for candidate in [bits, end, bits.saturating_sub(1), end.saturating_add(1)] {
                    let ip = IpAddr::V6(Ipv6Addr::from_bits(candidate));
                    assert_eq!(is_private(ip), reference(ip), "{ip}");
                }
            }
        }
    }

    for octet in 0u8..=255 {
        for candidate in [
            Ipv4Addr::new(octet, 0, 0, 0),
            Ipv4Addr::new(octet, 255, 255, 255),
        ] {
            let ip = IpAddr::V4(candidate);
            assert_eq!(is_private(ip), reference(ip), "{ip}");
        }
        let v6_base = u128::from(octet) << 120;
        let v6_end = v6_base | ((1u128 << 120) - 1);
        for candidate in [v6_base, v6_end] {
            let ip = IpAddr::V6(Ipv6Addr::from_bits(candidate));
            assert_eq!(is_private(ip), reference(ip), "{ip}");
        }
    }

    // Check `/23` boundaries around `2001::/23` and `2000::/3` edges.
    for second in [0x0000u16, 0x0001, 0x01ff, 0x0200, 0x0db8, 0x0db9, 0xffff] {
        for first in [
            0x1fffu16, 0x2000, 0x2001, 0x2002, 0x2620, 0x3ffe, 0x3fff, 0x4000,
        ] {
            let ip = IpAddr::V6(Ipv6Addr::new(first, second, 0, 0, 0, 0, 0, 1));
            assert_eq!(is_private(ip), reference(ip), "{ip}");
        }
    }
}
