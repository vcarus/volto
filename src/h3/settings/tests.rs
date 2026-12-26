use super::*;

fn settings(pairs: &[(u64, u64)]) -> Vec<u8> {
    let mut payload = BytesMut::new();
    for (identifier, value) in pairs {
        put_varint(&mut payload, *identifier);
        put_varint(&mut payload, *value);
    }
    payload.to_vec()
}

#[test]
fn the_advertised_settings_are_the_ones_surge_checks_for() {
    let payload = settings_payload(Role::Server, Extensions::default());
    let mut rest = &payload[..];
    let mut found = std::collections::HashMap::new();

    while !rest.is_empty() {
        let (identifier, value, used) = peek_two(rest).expect("a whole pair");
        rest = &rest[used..];
        assert!(found.insert(identifier, value).is_none(), "duplicate");
    }

    assert_eq!(found.get(&SETTING_ENABLE_CONNECT_PROTOCOL), Some(&1));
    assert_eq!(found.get(&SETTING_H3_DATAGRAM), Some(&1));
    assert_eq!(
        found.get(&SETTING_MAX_FIELD_SECTION_SIZE),
        Some(&MAX_FIELD_SECTION_SIZE)
    );
    assert_eq!(found.get(&SETTING_QPACK_MAX_TABLE_CAPACITY), Some(&0));
    assert_eq!(found.get(&SETTING_QPACK_BLOCKED_STREAMS), Some(&0));
}

/// What this server sends must survive its own parser, reserved-identifier and duplicate rules
/// included.
#[test]
fn our_own_settings_parse() {
    for fec in [false, true] {
        for session in [false, true] {
            let extensions = Extensions { fec, session };
            let parsed = parse_settings(Role::Server, &settings_payload(Role::Server, extensions))
                .expect("parses");
            assert!(parsed.datagrams);
            assert_eq!(parsed.fec, fec);
            assert_eq!(parsed.session, session);
        }
    }
}

/// Each role's payload, byte for byte. Private settings are appended in order (`fec`, then
/// `session`), and the bytes before them are those without either.
#[test]
fn each_payload_is_these_bytes() {
    const SERVER: &[u8] = &[
        0x01, 0x00, 0x07, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x08, 0x01, 0x33, 0x01, 0x41, 0x19,
        0x00,
    ];
    const CLIENT: &[u8] = &[
        0x01, 0x00, 0x07, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x33, 0x01, 0x41, 0x19, 0x00,
    ];
    const FEC: &[u8] = &[0xa0, 0x8b, 0x74, 0xdd, 0x01];
    const SESSION: &[u8] = &[0xa7, 0xc4, 0x91, 0xe3, 0x01];
    for (role, bytes) in [(Role::Server, SERVER), (Role::Client, CLIENT)] {
        assert_eq!(
            &settings_payload(role, Extensions::default())[..],
            bytes,
            "{role:?}"
        );
        assert_eq!(
            &settings_payload(
                role,
                Extensions {
                    fec: true,
                    session: false,
                }
            )[..],
            [bytes, FEC].concat(),
            "{role:?}"
        );
        assert_eq!(
            &settings_payload(
                role,
                Extensions {
                    fec: false,
                    session: true,
                }
            )[..],
            [bytes, SESSION].concat(),
            "{role:?}"
        );
        assert_eq!(
            &settings_payload(
                role,
                Extensions {
                    fec: true,
                    session: true,
                }
            )[..],
            [bytes, FEC, SESSION].concat(),
            "{role:?}"
        );
    }
}

/// The private settings are read as 1 or as absent; a value other than 1 asks for nothing, and a
/// repeat is refused as any repeated identifier is.
#[test]
fn the_fec_setting_is_one_or_absent() {
    for (value, fec) in [(0, false), (1, true), (2, false)] {
        for role in [Role::Server, Role::Client] {
            let parsed =
                parse_settings(role, &settings(&[(SETTING_VOLTO_FEC, value)])).expect("parses");
            assert_eq!(parsed.fec, fec, "{role:?} {value}");
        }
    }
    assert!(!parse_settings(Role::Server, &[]).expect("parses").fec);
    let error = parse_settings(
        Role::Server,
        &settings(&[(SETTING_VOLTO_FEC, 1), (SETTING_VOLTO_FEC, 1)]),
    )
    .expect_err("refused");
    assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
}

/// `SETTING_VOLTO_SESSION` is read as 1 or as absent, and a repeat is refused with
/// `H3_SETTINGS_ERROR`.
#[test]
fn the_session_setting_is_one_or_absent() {
    for (value, session) in [(0, false), (1, true), (2, false)] {
        for role in [Role::Server, Role::Client] {
            let parsed =
                parse_settings(role, &settings(&[(SETTING_VOLTO_SESSION, value)])).expect("parses");
            assert_eq!(parsed.session, session, "{role:?} {value}");
        }
    }
    assert!(!parse_settings(Role::Server, &[]).expect("parses").session);
    let error = parse_settings(
        Role::Server,
        &settings(&[(SETTING_VOLTO_SESSION, 1), (SETTING_VOLTO_SESSION, 1)]),
    )
    .expect_err("refused");
    assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
}

/// The private identifiers are not of the reserved form RFC 9114 §7.2.4.1 gives grease.
#[test]
fn the_fec_setting_is_not_grease() {
    assert_ne!((SETTING_VOLTO_FEC - 0x21) % 0x1f, 0);
    assert_ne!((SETTING_VOLTO_SESSION - 0x21) % 0x1f, 0);
}

#[test]
fn a_peer_that_enables_datagrams_is_recognised() {
    assert!(
        parse_settings(Role::Server, &settings(&[(SETTING_H3_DATAGRAM, 1)]))
            .expect("parses")
            .datagrams
    );
    assert!(
        !parse_settings(Role::Server, &settings(&[(SETTING_H3_DATAGRAM, 0)]))
            .expect("parses")
            .datagrams
    );
    // Absent means absent: RFC 9297 §2.1.1 defaults it to off.
    assert!(!parse_settings(Role::Server, &[]).expect("parses").datagrams);
}

#[test]
fn unknown_and_grease_settings_are_ignored() {
    let parsed = parse_settings(
        Role::Server,
        &settings(&[(0x1f * 3 + 0x21, 0), (0x4242, 99), (SETTING_H3_DATAGRAM, 1)]),
    )
    .expect("parses");
    assert!(parsed.datagrams);
}

/// RFC 9114 §11.2.2 lists 0x00 as Reserved, but HTTP/2 never defined it, so §7.2.4.1's MUST does
/// not reach it and §7.2.4's MUST to ignore an identifier not understood does. The client half
/// reads a server's SETTINGS with the same parser and ignores it too.
#[test]
fn setting_identifier_zero_is_ignored() {
    for role in [Role::Server, Role::Client] {
        let parsed = parse_settings(role, &settings(&[(0x00, 7), (SETTING_H3_DATAGRAM, 1)]))
            .unwrap_or_else(|error| panic!("{role:?}: {error}"));
        assert!(parsed.datagrams, "{role:?}");
    }
}

#[test]
fn reserved_http2_setting_identifiers_are_refused() {
    for identifier in RESERVED_HTTP2_SETTINGS {
        let error =
            parse_settings(Role::Server, &settings(&[(identifier, 0)])).expect_err("refused");
        assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
        assert!(error.is_connection_error());
    }
}

#[test]
fn a_repeated_setting_identifier_is_refused() {
    let error = parse_settings(
        Role::Server,
        &settings(&[(SETTING_H3_DATAGRAM, 1), (SETTING_H3_DATAGRAM, 1)]),
    )
    .expect_err("refused");
    assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
}

/// Duplicate tracking stays inline through `SEEN_INLINE_CAP` distinct identifiers, promotes to
/// `Seen::Overflow` on the next distinct identifier, and still catches duplicates inserted before
/// or after promotion.
#[test]
fn seen_promotes_past_inline_cap_and_catches_duplicates_across_boundary() {
    let base: u64 = 0x1000;
    let mut seen = Seen::new();
    for offset in 0..u64::try_from(SEEN_INLINE_CAP).expect("small") {
        assert!(seen.insert(base + offset));
    }
    assert!(matches!(
        seen,
        Seen::Inline {
            len: SEEN_INLINE_CAP,
            ..
        }
    ));
    // Duplicate while still inline must fail without promoting.
    assert!(!seen.insert(base));
    assert!(matches!(
        seen,
        Seen::Inline {
            len: SEEN_INLINE_CAP,
            ..
        }
    ));

    // The 17th distinct identifier promotes to `Overflow`.
    let overflow_id = base + u64::try_from(SEEN_INLINE_CAP).expect("small");
    assert!(seen.insert(overflow_id));
    assert!(matches!(seen, Seen::Overflow(_)));
    // Duplicates from both the inline prefix and the overflow suffix are caught.
    assert!(!seen.insert(base));
    assert!(!seen.insert(overflow_id - 1));
    assert!(!seen.insert(overflow_id));

    // End-to-end through `parse_settings`: 17 distinct pairs succeed, including a known setting
    // past the inline boundary.
    let mut pairs: Vec<(u64, u64)> = (0..u64::try_from(SEEN_INLINE_CAP).expect("small"))
        .map(|offset| (base + offset, offset))
        .collect();
    pairs.push((SETTING_H3_DATAGRAM, 1));
    let parsed = parse_settings(Role::Server, &settings(&pairs)).expect("parses");
    assert!(parsed.datagrams);

    // Repeating an inline-inserted identifier after promotion is refused.
    let mut repeat_inline = pairs.clone();
    repeat_inline.push((base, 99));
    let error = parse_settings(Role::Server, &settings(&repeat_inline)).expect_err("refused");
    assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);

    // Repeating an overflow-inserted identifier is refused.
    let mut repeat_overflow = pairs;
    repeat_overflow.push((SETTING_H3_DATAGRAM, 0));
    let error = parse_settings(Role::Server, &settings(&repeat_overflow)).expect_err("refused");
    assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
}

/// RFC 9297 §2.1.1 states the H3_DATAGRAM rule as a MUST on the receiver, so a value outside
/// {0, 1} ends the connection.
#[test]
fn a_datagram_setting_with_another_value_is_refused() {
    let error =
        parse_settings(Role::Server, &settings(&[(SETTING_H3_DATAGRAM, 2)])).expect_err("refused");
    assert_eq!(error.code(), Code::H3_SETTINGS_ERROR);
    assert!(error.is_connection_error());

    // A setting whose value this server does not constrain is untouched.
    assert!(
        parse_settings(
            Role::Server,
            &settings(&[(SETTING_MAX_FIELD_SECTION_SIZE, 1 << 40)])
        )
        .is_ok()
    );
}

/// RFC 8441 §3: "Receipt of this parameter by a server does not have any impact." A value it never
/// defined is ignored with the rest of it, rather than costing the peer its tunnels.
#[test]
fn enable_connect_protocol_is_ignored_whatever_its_value_is() {
    for value in [0, 1, 2, crate::varint::VARINT_MAX] {
        let parsed = parse_settings(
            Role::Server,
            &settings(&[
                (SETTING_ENABLE_CONNECT_PROTOCOL, value),
                (SETTING_H3_DATAGRAM, 1),
            ]),
        )
        .unwrap_or_else(|error| panic!("value {value} must be ignored, got {error}"));
        assert!(parsed.datagrams, "the rest of the frame must still apply");
    }
}

/// A server logs a value other than 0 or 1 under this module's target as the parser reads it, so
/// the line is written even when a later pair gets the frame refused. A client writes no such
/// line.
#[test]
fn a_server_logs_an_enable_connect_protocol_outside_0_and_1_as_it_parses() {
    const LINE: &str = "ignoring SETTINGS_ENABLE_CONNECT_PROTOCOL";
    let payload = settings(&[
        (SETTING_ENABLE_CONNECT_PROTOCOL, 2),
        (SETTING_H3_DATAGRAM, 1),
        (SETTING_H3_DATAGRAM, 1),
    ]);

    let mut refused = None;
    let logged = crate::logfmt::captured("volto::h3::settings=debug", || {
        refused = Some(parse_settings(Role::Server, &payload));
    });
    assert!(refused.expect("parsed").is_err(), "the repeated pair");
    assert!(logged.contains(LINE), "{logged}");
    assert!(logged.contains("value=2"), "{logged}");

    let logged = crate::logfmt::captured("volto::h3::settings=debug", || {
        let _ = parse_settings(Role::Client, &payload);
    });
    assert!(!logged.contains(LINE), "{logged}");
}

/// RFC 9114 §7.1 answers a payload that ends before its fields do, whatever the frame type;
/// §7.2.4's H3_SETTINGS_ERROR is for what the settings say, not for a frame that was cut short.
#[test]
fn a_settings_payload_that_ends_mid_pair_is_a_frame_error() {
    let mut payload = settings(&[(SETTING_H3_DATAGRAM, 1)]);
    payload.pop();
    let error = parse_settings(Role::Server, &payload).expect_err("refused");
    assert_eq!(error.code(), Code::H3_FRAME_ERROR);
    assert!(error.is_connection_error());

    // An identifier with no value at all is the same fault.
    let error = parse_settings(Role::Server, &[0x33]).expect_err("refused");
    assert_eq!(error.code(), Code::H3_FRAME_ERROR);
}

/// The parser is fed bytes from an unauthenticated peer, so it may reject anything but must never
/// panic.
#[test]
fn arbitrary_bytes_never_panic_the_settings_parser() {
    proptest::proptest!(|(payload: Vec<u8>)| {
        let _ = parse_settings(Role::Server, &payload);
    });
}

/// Reference oracle for `parse_settings` backed directly by a `HashSet`, used to verify that
/// `Seen`'s inline-to-overflow promotion and every RFC 9114 §7.2.4 / RFC 9297 §2.1.1 / RFC 8441 /
/// D139 rule match across arbitrary pair sequences.
fn reference_parse_settings(pairs: &[(u64, u64)]) -> Result<Settings, Code> {
    let mut settings = Settings::default();
    let mut seen = HashSet::new();
    for &(id, value) in pairs {
        if RESERVED_HTTP2_SETTINGS.contains(&id) {
            return Err(Code::H3_SETTINGS_ERROR);
        }
        if !seen.insert(id) {
            return Err(Code::H3_SETTINGS_ERROR);
        }
        match id {
            SETTING_H3_DATAGRAM => match value {
                0 => settings.datagrams = false,
                1 => settings.datagrams = true,
                _ => return Err(Code::H3_SETTINGS_ERROR),
            },
            SETTING_ENABLE_CONNECT_PROTOCOL => settings.connect_protocol = value,
            SETTING_VOLTO_FEC => settings.fec = value == 1,
            SETTING_VOLTO_SESSION => settings.session = value == 1,
            _ => {}
        }
    }
    Ok(settings)
}

/// Structured SETTINGS payloads spanning known, reserved, grease, unknown, and duplicate
/// identifiers across both sides of `SEEN_INLINE_CAP` must agree with the `HashSet` reference
/// oracle for both roles.
#[test]
fn structured_settings_match_hashset_oracle_across_seen_overflow() {
    use proptest::prelude::*;

    let non_reserved_id = prop_oneof![
        3 => prop::sample::select(vec![
            SETTING_H3_DATAGRAM,
            SETTING_ENABLE_CONNECT_PROTOCOL,
            SETTING_VOLTO_FEC,
            SETTING_VOLTO_SESSION,
            SETTING_QPACK_MAX_TABLE_CAPACITY,
            SETTING_QPACK_BLOCKED_STREAMS,
            SETTING_MAX_FIELD_SECTION_SIZE,
            0x00,
        ]),
        3 => (0u64..256).prop_map(|n| 0x1f * n + 0x21),
        4 => 0x1000u64..0x2000,
        2 => 0x2000u64..=crate::varint::VARINT_MAX,
    ];
    let any_id = prop_oneof![
        11 => non_reserved_id.clone(),
        1 => prop::sample::select(vec![0x02u64, 0x03, 0x04, 0x05]),
    ];
    let value_strategy = prop_oneof![
        3 => prop::sample::select(vec![0u64, 1, 2, crate::varint::VARINT_MAX]),
        1 => 0u64..=crate::varint::VARINT_MAX,
    ];

    let unconstrained = (
        prop::collection::vec((any_id, value_strategy.clone()), 0..=39),
        prop::option::of((any::<usize>(), any::<usize>(), value_strategy.clone())),
    )
        .prop_map(|(mut pairs, dup)| {
            if let Some((src_idx, dst_idx, dup_value)) = dup
                && !pairs.is_empty()
            {
                let dup_id = pairs[src_idx % pairs.len()].0;
                let insert_at = dst_idx % (pairs.len() + 1);
                pairs.insert(insert_at, (dup_id, dup_value));
            }
            pairs
        });

    // Dedicated overflow-guaranteed branch: 17..=40 distinct non-reserved IDs with valid values up
    // through promotion to `Seen::Overflow`, followed by either clean completion or a targeted
    // post-promotion duplicate / reserved-ID / invalid-value fault.
    let overflow_guaranteed = (
        prop::collection::btree_set(non_reserved_id, (SEEN_INLINE_CAP + 1)..=40),
        prop::collection::vec(value_strategy.clone(), 40),
        any::<u64>(),
        0u8..5,
        any::<usize>(),
        any::<usize>(),
        value_strategy,
    )
        .prop_map(|(id_set, vals, perm, fault, idx_a, idx_b, extra_val)| {
            let mut ids: Vec<u64> = id_set.into_iter().collect();
            // Deterministic Fisher-Yates shuffle driven by `perm` so known settings land on both
            // sides of `SEEN_INLINE_CAP`.
            let mut state = perm;
            for i in (1..ids.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let j = usize::try_from(state >> 32).unwrap_or(0) % (i + 1);
                ids.swap(i, j);
            }
            let mut pairs: Vec<(u64, u64)> = ids
                .into_iter()
                .zip(vals)
                .map(|(id, val)| {
                    let valid_val = if id == SETTING_H3_DATAGRAM {
                        val & 1
                    } else {
                        val
                    };
                    (id, valid_val)
                })
                .collect();
            let tail_span = pairs.len() - SEEN_INLINE_CAP;
            match fault {
                0 | 1 => {}
                2 => {
                    // Duplicate an inline-prefix ID after `Seen::Overflow` promotion.
                    let dup_id = pairs[idx_a % SEEN_INLINE_CAP].0;
                    let at = SEEN_INLINE_CAP + 1 + (idx_b % tail_span);
                    pairs.insert(at, (dup_id, extra_val));
                }
                3 => {
                    // Duplicate an overflow-suffix ID after `Seen::Overflow` promotion.
                    let src = SEEN_INLINE_CAP + (idx_a % tail_span);
                    let dup_id = pairs[src].0;
                    let after = pairs.len() - src;
                    let at = src + 1 + (idx_b % after);
                    pairs.insert(at, (dup_id, extra_val));
                }
                _ => {
                    // Inject a reserved HTTP/2 ID or invalid H3_DATAGRAM value post-promotion.
                    let bad = match idx_a % 5 {
                        0 => (0x02, extra_val),
                        1 => (0x03, extra_val),
                        2 => (0x04, extra_val),
                        3 => (0x05, extra_val),
                        _ => (SETTING_H3_DATAGRAM, 2 + (extra_val % 100)),
                    };
                    let at = SEEN_INLINE_CAP + 1 + (idx_b % tail_span);
                    pairs.insert(at, bad);
                }
            }
            pairs
        });

    let role_strategy = prop::sample::select(vec![Role::Server, Role::Client]);
    let scenario = prop_oneof![1 => unconstrained, 1 => overflow_guaranteed];

    proptest!(|(role in role_strategy, pairs in scenario)| {
        let payload = settings(&pairs);
        let actual = parse_settings(role, &payload);
        let expected = reference_parse_settings(&pairs);
        match (actual, expected) {
            (Ok(got), Ok(want)) => prop_assert_eq!(got, want),
            (Err(violation), Err(want_code)) => {
                prop_assert_eq!(violation.code(), want_code);
                prop_assert!(violation.is_connection_error());
            }
            (got, want) => {
                prop_assert!(false, "role={role:?} mismatch: got {got:?}, expected {want:?}");
            }
        }
    });
}

/// Pure `BTreeSet<u64>` reference model for `parse_settings` used by the exhaustive BFS check
/// (D78, D169).
fn btreeset_reference_parse(pairs: &[(u64, u64)]) -> Result<Settings, Code> {
    let mut settings = Settings::default();
    let mut seen = std::collections::BTreeSet::new();
    for &(id, value) in pairs {
        if RESERVED_HTTP2_SETTINGS.contains(&id) {
            return Err(Code::H3_SETTINGS_ERROR);
        }
        if !seen.insert(id) {
            return Err(Code::H3_SETTINGS_ERROR);
        }
        match id {
            SETTING_H3_DATAGRAM => match value {
                0 => settings.datagrams = false,
                1 => settings.datagrams = true,
                _ => return Err(Code::H3_SETTINGS_ERROR),
            },
            SETTING_ENABLE_CONNECT_PROTOCOL => settings.connect_protocol = value,
            SETTING_VOLTO_FEC => settings.fec = value == 1,
            SETTING_VOLTO_SESSION => settings.session = value == 1,
            _ => {}
        }
    }
    Ok(settings)
}

/// Exhaustively BFS-explores `Seen` across `0..=18` distinct identifiers (crossing the 16-slot
/// `Inline` -> `Overflow` spill boundary, with duplicate rejections tested at every slot index
/// before and after spill) and `parse_settings` frame-payload sequences covering HTTP/2 reserved
/// IDs (`0x02..=0x05`), `SETTINGS_H3_DATAGRAM` (`0`, `1`, `2`), private `volto` extensions (`fec`,
/// `session`), `SETTINGS_ENABLE_CONNECT_PROTOCOL`, grease/unknown IDs, and duplicate IDs
/// (`H3_SETTINGS_ERROR`), proving exact equivalence with a pure `BTreeSet<u64>` reference model
/// (D78, D169).
#[test]
fn model_check_settings_seen_inline_spill_and_parse_rules() {
    use std::collections::{BTreeSet, VecDeque};

    // 1. Exhaustive `Seen` inline -> overflow spill boundary check across `0..=18` distinct IDs,
    // verifying duplicate rejection at every slot index before and after spill without mutating
    // the storage variant or triggering premature spill.
    const BASE: u64 = 0x2000;
    let mut seen = Seen::new();
    let mut ref_set = BTreeSet::new();
    let mut seen_transitions = 0usize;
    for count in 0..=18u64 {
        let count_usize = usize::try_from(count).expect("small");
        if count_usize <= SEEN_INLINE_CAP {
            assert!(matches!(seen, Seen::Inline { len, .. } if len == count_usize));
        } else {
            assert!(matches!(seen, Seen::Overflow(ref set) if set.len() == count_usize));
        }
        for existing in 0..count {
            let dup = BASE + existing;
            assert!(!seen.insert(dup));
            assert!(!ref_set.insert(dup));
            seen_transitions += 1;
            if count_usize <= SEEN_INLINE_CAP {
                assert!(matches!(seen, Seen::Inline { len, .. } if len == count_usize));
            } else {
                assert!(matches!(seen, Seen::Overflow(ref set) if set.len() == count_usize));
            }
        }
        if count < 18 {
            let next_id = BASE + count;
            assert!(seen.insert(next_id));
            assert!(ref_set.insert(next_id));
            seen_transitions += 1;
        }
    }
    assert_eq!(ref_set.len(), 18);
    assert!(seen_transitions >= 180);

    // 2. Exhaustive BFS over `parse_settings` frame-payload sequences across both inline (`0`
    // prefix IDs) and spill-crossing (`15` unknown prefix IDs, crossing `SEEN_INLINE_CAP = 16`
    // into `Overflow`) regimes.
    const GREASE_ID: u64 = 0x1f * 5 + 0x21;
    const ALPHABET: [(u64, u64); 14] = [
        (SETTING_H3_DATAGRAM, 0),
        (SETTING_H3_DATAGRAM, 1),
        (SETTING_H3_DATAGRAM, 2),
        (SETTING_VOLTO_FEC, 0),
        (SETTING_VOLTO_FEC, 1),
        (SETTING_VOLTO_SESSION, 0),
        (SETTING_VOLTO_SESSION, 1),
        (SETTING_ENABLE_CONNECT_PROTOCOL, 2),
        (GREASE_ID, 0),
        (0x00, 7),
        (0x02, 0),
        (0x03, 0),
        (0x04, 0),
        (0x05, 0),
    ];

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct ParseState {
        overflow_prefix: bool,
        /// Bitmask of seen known/grease/zero IDs (`0..6`).
        seen_mask: u8,
        datagrams: bool,
        fec: bool,
        session: bool,
        connect_protocol_two: bool,
    }

    let id_bit = |id: u64| -> Option<u8> {
        match id {
            SETTING_H3_DATAGRAM => Some(1 << 0),
            SETTING_VOLTO_FEC => Some(1 << 1),
            SETTING_VOLTO_SESSION => Some(1 << 2),
            SETTING_ENABLE_CONNECT_PROTOCOL => Some(1 << 3),
            GREASE_ID => Some(1 << 4),
            0x00 => Some(1 << 5),
            _ => None,
        }
    };

    let prefix_pairs: Vec<(u64, u64)> = (0..15u64).map(|i| (0x3000 + i, i)).collect();

    let mut visited: BTreeSet<ParseState> = BTreeSet::new();
    let mut queue: VecDeque<(ParseState, Vec<(u64, u64)>)> = VecDeque::new();
    for overflow_prefix in [false, true] {
        let init = ParseState {
            overflow_prefix,
            seen_mask: 0,
            datagrams: false,
            fec: false,
            session: false,
            connect_protocol_two: false,
        };
        let trace = if overflow_prefix {
            prefix_pairs.clone()
        } else {
            Vec::new()
        };
        visited.insert(init);
        queue.push_back((init, trace));
    }

    let mut parse_transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        for &(id, value) in &ALPHABET {
            let mut next_trace = trace.clone();
            next_trace.push((id, value));
            let payload = settings(&next_trace);
            let expected = btreeset_reference_parse(&next_trace);

            for role in [Role::Server, Role::Client] {
                let actual = parse_settings(role, &payload);
                match (&actual, &expected) {
                    (Ok(got), Ok(want)) => assert_eq!(got, want, "role={role:?}"),
                    (Err(violation), Err(want_code)) => {
                        assert_eq!(violation.code(), *want_code, "role={role:?}");
                        assert!(violation.is_connection_error(), "role={role:?}");
                    }
                    _ => panic!("role={role:?} mismatch: actual={actual:?}, expected={expected:?}"),
                }
            }
            parse_transitions += 1;

            if let Ok(parsed) = expected {
                let bit = id_bit(id).expect("non-reserved valid ID has a bit");
                assert_eq!(state.seen_mask & bit, 0);
                let next_state = ParseState {
                    overflow_prefix: state.overflow_prefix,
                    seen_mask: state.seen_mask | bit,
                    datagrams: parsed.datagrams,
                    fec: parsed.fec,
                    session: parsed.session,
                    connect_protocol_two: parsed.connect_protocol == 2,
                };
                if visited.insert(next_state) {
                    queue.push_back((next_state, next_trace));
                }
            }
        }
    }

    // 2 prefixes x (3 datagram x 3 fec x 3 session x 2 connect_protocol x 2 grease x 2 zero) = 432.
    assert_eq!(visited.len(), 432);
    assert_eq!(parse_transitions, 432 * ALPHABET.len());
}
