//! The hold, driven through `Screening` without a socket: section (e).

use super::*;

/// The gate's policy with `key` alone, the name list `names` and
/// `require_ech`.
fn hold_policy(key: &Arc<EchKey>, names: &[&str], require_ech: bool) -> Policy {
    keys_policy(EchKeySet::new(key.clone()), names, require_ech)
}

/// The gate's policy with the key set `keys`, the name list `names` and
/// `require_ech`.
fn keys_policy(keys: EchKeySet, names: &[&str], require_ech: bool) -> Policy {
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    Policy::new(Names::new(&names), Some(Arc::new(keys)), require_ech)
}

/// The key set of a rotation: `current`, with `previous` still accepted.
fn rotation(current: &Arc<EchKey>, previous: &Arc<EchKey>) -> EchKeySet {
    EchKeySet::new(current.clone())
        .with_previous(previous.clone())
        .expect("the two keys have different config_ids")
}

/// Feeds `datagrams` to `screening` from `peer`, all at `after`, and returns
/// what became of each and every drop on the way.
///
/// After every datagram the hold's byte count is checked against the bytes it
/// holds, summed again from its contents, so every test that feeds the hold
/// also checks that the count has not drifted.
#[track_caller]
fn feed(
    screening: &mut Screening,
    after: Duration,
    peer: SocketAddr,
    datagrams: &[Vec<u8>],
) -> (Vec<Screened>, Vec<(SocketAddr, Dropped)>) {
    let mut screened = Vec::new();
    let mut drops = Vec::new();
    for datagram in datagrams {
        let (verdict, dropped) = screening.receive(after, peer, datagram);
        assert_eq!(
            screening.recounted_bytes(),
            screening.held_bytes(),
            "the byte count is what the hold holds"
        );
        screened.push(verdict);
        drops.extend(dropped);
    }
    (screened, drops)
}

/// Asserts that feeding `datagrams` holds every one but the last, which
/// releases them all, in arrival order, with nothing dropped and nothing left
/// held.
#[track_caller]
fn released_whole(screening: &mut Screening, peer: SocketAddr, datagrams: &[Vec<u8>], what: &str) {
    let (screened, drops) = feed(screening, Duration::ZERO, peer, datagrams);
    let mut expected = vec![Screened::Held; datagrams.len() - 1];
    expected.push(Screened::Released);
    assert_eq!(screened, expected, "{what}");
    assert!(drops.is_empty(), "{what}: {drops:?}");
    let released: Vec<Vec<u8>> = screening
        .released()
        .into_iter()
        .map(|(source, bytes)| {
            assert_eq!(source, peer, "{what}: released for its own address");
            bytes
        })
        .collect();
    assert_eq!(
        released, datagrams,
        "{what}: every datagram, in arrival order"
    );
    assert_eq!(screening.flights(), 0, "{what}: nothing left held");
    assert_eq!(screening.held_bytes(), 0, "{what}: no byte left held");
}

/// Asserts that feeding `datagrams` drops their flight for `why` and releases
/// nothing.
#[track_caller]
fn dropped_whole(
    screening: &mut Screening,
    peer: SocketAddr,
    datagrams: &[Vec<u8>],
    why: &Dropped,
    what: &str,
) {
    let (screened, drops) = feed(screening, Duration::ZERO, peer, datagrams);
    assert_eq!(
        screened.last(),
        Some(&Screened::Dropped),
        "{what}: {screened:?}"
    );
    assert_eq!(drops, vec![(peer, why.clone())], "{what}");
    assert!(screening.released().is_empty(), "{what}: nothing released");
    assert_eq!(screening.flights(), 0, "{what}: nothing left held");
}

/// An ECH first flight is held until its ClientHello is whole and then
/// released in the order it arrived, however it is laid out: in one packet,
/// two, three, in order or not, with a duplicate, or with both of its packets
/// in one datagram. The outer name, the public name, is off the list and is
/// not looked at; `require_ech` is on and changes nothing for a flight whose
/// ECH opens.
#[test]
fn an_ech_flight_is_held_until_its_client_hello_is_whole_and_released_in_order() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let offer = Offer::Ech(key.config_list());
    let small = rustls_hello(&offer, &small_groups(), "localhost");
    let large = rustls_hello(&offer, &surge_groups(), "localhost");
    assert!(
        small.len() < 1100 && large.len() > 1300,
        "one ClientHello fits a packet and one does not: {} and {}",
        small.len(),
        large.len()
    );

    let one = hold_flight(&*crypto, &CLIENT_CID, &[], &small, 1);
    let two = hold_flight(&*crypto, &CLIENT_CID, &[], &large, 2);
    let three = hold_flight(&*crypto, &CLIENT_CID, &[], &large, 3);
    let reversed: Vec<Vec<u8>> = two.iter().rev().cloned().collect();
    let middle_first = vec![three[1].clone(), three[2].clone(), three[0].clone()];
    let duplicate = vec![two[0].clone(), two[0].clone(), two[1].clone()];
    let coalesced = {
        let small_packets: Vec<Vec<u8>> = large
            .chunks(large.len().div_ceil(2))
            .enumerate()
            .map(|(index, part)| {
                let shape = Shape {
                    number: u8::try_from(index).expect("two"),
                    packet_length: part.len() + 64,
                    ..Shape::default()
                };
                shaped_initial(
                    &*crypto,
                    &shape,
                    &crypto_frame_at(index * large.len().div_ceil(2), part),
                )
            })
            .collect();
        vec![small_packets.concat()]
    };
    assert!(coalesced[0].len() >= MIN_INITIAL_DATAGRAM);

    for (what, datagrams) in [
        ("one packet", &one),
        ("two packets in order", &two),
        ("three packets in order", &three),
        ("two packets reversed", &reversed),
        ("three packets, middle first", &middle_first),
        ("a duplicate of the first packet", &duplicate),
        ("both packets coalesced in one datagram", &coalesced),
    ] {
        let mut screening = Screening::new(hold_policy(&key, &["localhost"], true));
        released_whole(&mut screening, from(1), datagrams, what);
        assert_eq!(screening.replay_entries(), 1, "{what}: its enc is recorded");
    }
}

// What the hold reads behind a datagram's first packet is what quinn-proto
// 0.11.19 reads there. `Connection::handle_coalesced` decodes every packet
// left in the datagram, with no connection ID check, and opens every Initial
// among them under the connection's Initial keys; a packet it cannot open is
// skipped and the next one read. Its CRYPTO bytes reach libssl like the first
// packet's. So a ClientHello in such a packet that the hold did not read is
// one libssl parses without the gate having judged it (D115 item 4).

/// A first Initial of PING and PADDING, `length` bytes long, addressed to and
/// keyed by [`CLIENT_CID`]: the packet a datagram opens with when it hides
/// its ClientHello behind it.
fn ping_initial(crypto: &dyn quicapi::crypto::ServerConfig, length: usize) -> Vec<u8> {
    let shape = Shape {
        packet_length: length,
        ..Shape::default()
    };
    shaped_initial(crypto, &shape, &[0x01])
}

/// A version 1 long-header packet whose first byte is `first`, addressed to
/// [`CLIENT_CID`] from the default Source Connection ID, with a Length field
/// that covers `length` bytes of a payload nobody sealed. For a Handshake or
/// a 0-RTT packet, which carry no token.
fn unkeyed_long_packet(first: u8, length: usize) -> Vec<u8> {
    let shape = Shape::default();
    let mut packet = vec![first];
    packet.extend_from_slice(&QUIC_V1.to_be_bytes());
    packet.push(u8::try_from(shape.dcid.len()).expect("a legal connection id"));
    packet.extend_from_slice(&shape.dcid);
    packet.push(u8::try_from(shape.scid.len()).expect("a legal connection id"));
    packet.extend_from_slice(&shape.scid);
    packet.extend_from_slice(&varint(length));
    packet.resize(packet.len() + length, 0x5a);
    packet
}

/// An ECH first flight for [`CLIENT_CID`] that opens under `key`, in two
/// datagrams numbered from 2, so that it follows a datagram whose packets
/// were numbered 0 and 1 the way a client numbers its packets.
fn ech_flight_after(crypto: &dyn quicapi::crypto::ServerConfig, key: &EchKey) -> Vec<Vec<u8>> {
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let run = hello.len().div_ceil(2);
    hello
        .chunks(run)
        .enumerate()
        .map(|(index, part)| {
            let shape = Shape {
                number: 2 + u8::try_from(index).expect("two"),
                ..Shape::default()
            };
            shaped_initial(crypto, &shape, &crypto_frame_at(index * run, part))
        })
        .collect()
}

/// What became of each datagram fed, every drop, and what was released.
type Fed = (Vec<Screened>, Vec<(SocketAddr, Dropped)>, Vec<Vec<u8>>);

/// Feeds `datagrams` from one address under `require_ech` and returns what
/// became of each, every drop, and what was released.
fn screened_with_require_ech(key: &Arc<EchKey>, datagrams: &[Vec<u8>]) -> Fed {
    let mut screening = Screening::new(hold_policy(key, &["localhost"], true));
    let (screened, drops) = feed(&mut screening, Duration::ZERO, from(1), datagrams);
    let released = screening
        .released()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    (screened, drops, released)
}

/// An Initial coalesced behind a first flight's first packet with another
/// Destination Connection ID, but sealed under the first packet's keys, drops
/// its datagram and the flight that datagram began.
///
/// quinn-proto reads that packet under the connection's keys, so its
/// ClientHello, which carries no ECH, would be the first one libssl parses,
/// and the ECH flight that completes the hold later would only be released
/// with it. RFC 9000 §12.2: "Senders MUST NOT coalesce QUIC packets with
/// different connection IDs into a single UDP datagram." So no client sends
/// this datagram, and dropping it costs nothing.
#[test]
fn an_initial_of_another_connection_id_coalesced_into_a_first_flight_drops_it() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hidden = rustls_hello(&Offer::Plain, &small_groups(), UNLISTED);
    let other = Shape {
        dcid: vec![0x5d; 8],
        keyed_by: Some(CLIENT_CID.to_vec()),
        number: 1,
        packet_length: 1000,
        ..Shape::default()
    };
    let first = [
        ping_initial(&*crypto, 300),
        shaped_initial(&*crypto, &other, &crypto_frame_at(0, &hidden)),
    ]
    .concat();
    let mut datagrams = vec![first.clone()];
    datagrams.extend(ech_flight_after(&*crypto, &key));

    let (screened, drops, released) = screened_with_require_ech(&key, &datagrams);
    assert!(
        !released.contains(&first),
        "the datagram with a ClientHello the hold did not read is released to quinn"
    );
    assert_eq!(screened[0], Screened::Dropped, "{screened:?}");
    assert_eq!(drops, vec![(from(1), Dropped::Unmatched)]);
    assert_eq!(
        released,
        datagrams[1..],
        "the ECH flight is released on its own"
    );
    assert_eq!(held_fragments(&first), None);
}

/// An Initial coalesced behind a Handshake or a 0-RTT packet, which itself is
/// behind the first packet, is read by the hold.
///
/// quinn-proto skips a Handshake or 0-RTT packet it has no keys for by its
/// Length field and reads the Initial after it, so the ClientHello there,
/// which carries no ECH, is what the flight is judged by: under `require_ech`
/// the datagram is dropped at once, and the ECH flight that would have
/// completed the hold is released on its own.
#[test]
fn an_initial_coalesced_behind_a_handshake_or_0rtt_packet_is_read() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hidden = rustls_hello(&Offer::Plain, &small_groups(), UNLISTED);
    let behind = Shape {
        number: 1,
        packet_length: 800,
        ..Shape::default()
    };
    for (what, kind) in [("a Handshake packet", 0xe0), ("a 0-RTT packet", 0xd0)] {
        let first = [
            ping_initial(&*crypto, 300),
            unkeyed_long_packet(kind, 100),
            shaped_initial(&*crypto, &behind, &crypto_frame_at(0, &hidden)),
        ]
        .concat();
        let mut datagrams = vec![first.clone()];
        datagrams.extend(ech_flight_after(&*crypto, &key));

        let (screened, drops, released) = screened_with_require_ech(&key, &datagrams);
        assert!(
            !released.contains(&first),
            "{what}: the datagram with a ClientHello the hold did not read is released to quinn"
        );
        assert_eq!(
            held_fragments(&first),
            Some(vec![(0, hidden.clone())]),
            "{what}: the hold reads the Initial behind it"
        );
        assert_eq!(screened[0], Screened::Dropped, "{what}: {screened:?}");
        assert_eq!(drops, vec![(from(1), Dropped::EchRequired)], "{what}");
        assert_eq!(released, datagrams[1..], "{what}");
    }
}

/// An Initial behind the first packet, with the first packet's connection ID,
/// that does not open under the number its Packet Number field holds but
/// does open under the number quinn-proto expands that field to, drops its
/// datagram and the flight that datagram began.
///
/// The gate takes the truncated packet number as the whole one. quinn-proto
/// expands a later packet's number from the largest it has received
/// (`decrypt_packet_body`, `expand(rx_packet + 1)`), so after a first packet
/// numbered 200 a one-byte field of 10 is packet 266, which is the number
/// this packet is sealed under. quinn opens it and reads its ClientHello,
/// which carries no ECH.
#[test]
fn a_coalesced_initial_sealed_under_an_expanded_packet_number_drops_it() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hidden = rustls_hello(&Offer::Plain, &small_groups(), UNLISTED);
    let head = Shape {
        number: 200,
        packet_length: 300,
        ..Shape::default()
    };
    let expanded = Shape {
        number: 10,
        sealed_as: Some(266),
        packet_length: 1000,
        ..Shape::default()
    };
    let first = [
        shaped_initial(&*crypto, &head, &[0x01]),
        shaped_initial(&*crypto, &expanded, &crypto_frame_at(0, &hidden)),
    ]
    .concat();
    let mut datagrams = vec![first.clone()];
    datagrams.extend(ech_flight_after(&*crypto, &key));

    let (screened, drops, released) = screened_with_require_ech(&key, &datagrams);
    assert!(
        !released.contains(&first),
        "the datagram with a ClientHello the hold did not read is released to quinn"
    );
    assert_eq!(screened[0], Screened::Dropped, "{screened:?}");
    assert_eq!(drops, vec![(from(1), Dropped::Unmatched)]);
    assert_eq!(held_fragments(&first), None);
}

/// The hold stops reading a datagram where quinn-proto stops decoding it, so
/// an Initial behind any of these is not read by either: a short header, a
/// Retry and a Version Negotiation packet have no Length field and run to the
/// end of the datagram, a long header of another version is a decode error,
/// and so is an Initial whose Length runs past the datagram.
#[test]
fn the_hold_stops_reading_a_datagram_where_quinn_stops() {
    let crypto = nameless_crypto();
    let hidden = rustls_hello(&Offer::Plain, &small_groups(), UNLISTED);
    let behind = Shape {
        number: 1,
        packet_length: 800,
        ..Shape::default()
    };
    let initial_behind = shaped_initial(&*crypto, &behind, &crypto_frame_at(0, &hidden));
    let mut version_2 = unkeyed_long_packet(0xe0, 100);
    version_2[1..5].copy_from_slice(&2u32.to_be_bytes());
    let mut version_negotiation = unkeyed_long_packet(0xc0, 100);
    version_negotiation[1..5].copy_from_slice(&0u32.to_be_bytes());
    let stops: [(&str, Vec<u8>); 4] = [
        ("a short header", vec![0x40; 100]),
        ("a Retry", unkeyed_long_packet(0xf0, 100)),
        ("a long header of version 2", version_2),
        ("a Version Negotiation packet", version_negotiation),
    ];
    for (what, stop) in stops {
        let datagram = [ping_initial(&*crypto, 300), stop, initial_behind.clone()].concat();
        assert_eq!(held_fragments(&datagram), Some(Vec::new()), "{what}");
    }

    let cut = initial_behind.len() - 1;
    let datagram = [ping_initial(&*crypto, 402), initial_behind[..cut].to_vec()].concat();
    assert_eq!(
        held_fragments(&datagram),
        Some(Vec::new()),
        "an Initial whose Length runs past the datagram"
    );
}

/// One way to make a packet of a three-piece flight one that quinn-proto
/// does not read as the hold reads it.
#[derive(Clone, Copy)]
struct Unlike {
    what: &'static str,
    /// The pieces it applies to.
    pieces: &'static [usize],
    /// Changes the shapes so that the packet of the piece given is the one
    /// quinn reads otherwise.
    edit: fn(&mut [Shape; 3], usize),
}

/// Source Connection IDs: `process_decrypted_packet` discards an Initial
/// whose Source Connection ID is not the first packet's, so its CRYPTO bytes,
/// which the hold read, never reach libssl. The changed packet opens a later
/// datagram or is coalesced behind another packet, by layout.
const ANOTHER_SOURCE_ID: [Unlike; 1] = [Unlike {
    what: "another Source Connection ID",
    pieces: &[1, 2],
    edit: |shapes, piece| shapes[piece].scid = vec![0xdd; 8],
}];

/// Tokens: `handle_packet` discards an Initial whose token is not the first
/// packet's, in either direction. RFC 9000 §8.1.3: "The client MUST include
/// the token in all Initial packets it sends, unless a Retry replaces the
/// token with a newer one."
const ANOTHER_TOKEN: [Unlike; 2] = [
    Unlike {
        what: "a token the first packet did not carry",
        pieces: &[1, 2],
        edit: |shapes, piece| shapes[piece].token = b"another token".to_vec(),
    },
    Unlike {
        what: "no token where the first packet carried one",
        pieces: &[1, 2],
        edit: |shapes, piece| {
            for (index, shape) in shapes.iter_mut().enumerate() {
                if index != piece {
                    shape.token = b"a token".to_vec();
                }
            }
        },
    },
];

/// Packet numbers. quinn discards a number its duplicate window has recorded
/// and one more than 128 below the largest it recorded, and opens a packet
/// under the number it expands from the largest one read, so a packet sealed
/// under the truncated number does not open for it. A repeat of the first
/// packet's number quinn reads again, because it never records that one; the
/// hold drops it too, by a rule of its own. RFC 9000 §12.3: "A QUIC endpoint
/// MUST NOT reuse a packet number within the same packet number space in one
/// connection."
const BAD_NUMBERS: [Unlike; 3] = [
    Unlike {
        what: "the number of the packet before it",
        pieces: &[1, 2],
        edit: |shapes, piece| shapes[piece].number = shapes[piece - 1].number,
    },
    Unlike {
        what: "a number more than 128 below one quinn recorded",
        pieces: &[2],
        edit: |shapes, piece| {
            for shape in shapes.iter_mut() {
                shape.number_length = 2;
            }
            shapes[piece - 1].number = 200;
            shapes[piece].number = 5;
        },
    },
    Unlike {
        what: "a one-byte number quinn expands to another",
        pieces: &[1, 2],
        edit: |shapes, piece| {
            shapes[piece - 1].number = 200;
            shapes[piece].number = 5;
        },
    },
];

/// Reserved Bits: quinn's endpoint drops a first datagram whose first packet
/// has them set, and a connection closes over any later packet that has.
/// RFC 9000 §17.2: "An endpoint MUST treat receipt of a packet that has a
/// non-zero value for these bits after removing both packet and header
/// protection as a connection error of type PROTOCOL_VIOLATION."
const RESERVED_BITS: [Unlike; 1] = [Unlike {
    what: "Reserved Bits set",
    pieces: &[0, 1, 2],
    edit: |shapes, piece| shapes[piece].reserved = 0x08,
}];

/// Asserts that, in every layout, an ECH flight with one packet changed by
/// each of `cases` is dropped for `Dropped::Unmatched` and releases nothing.
#[track_caller]
fn unlike_flights_are_dropped(cases: &[Unlike]) {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    for layout in LAYOUTS {
        for case in cases {
            for &piece in case.pieces {
                let mut shapes = three_shapes();
                (case.edit)(&mut shapes, piece);
                let flight = three_piece_flight(&*crypto, &hello, &shapes, layout);
                let what = format!("{} on packet {piece}, datagrams {layout:?}", case.what);
                let (screened, drops, released) = screened_with_require_ech(&key, &flight);
                assert!(
                    released.is_empty(),
                    "{what}: released although quinn does not read that packet as the hold does"
                );
                assert_eq!(
                    drops,
                    vec![(from(1), Dropped::Unmatched)],
                    "{what}: {screened:?}"
                );
            }
        }
    }
}

/// No flight is released whose ClientHello the hold assembled from a packet
/// quinn-proto would not read as the hold reads it, whichever packet it is
/// and however the packets are put into datagrams. The same flights with
/// nothing changed are released, so each drop is the changed packet's doing.
/// The changes are the four rules of `read_alike`, one list each: another
/// Source Connection ID, another token, a packet number quinn would not
/// accept, and Reserved Bits set. A failure names the change, the packet and
/// the layout.
#[test]
fn no_flight_is_released_with_a_packet_quinn_reads_otherwise() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    for layout in LAYOUTS {
        let flight = three_piece_flight(&*crypto, &hello, &three_shapes(), layout);
        let mut screening = Screening::new(hold_policy(&key, &["localhost"], true));
        released_whole(
            &mut screening,
            from(1),
            &flight,
            &format!("nothing changed, datagrams {layout:?}"),
        );
    }
    let every: Vec<Unlike> = [
        &ANOTHER_SOURCE_ID[..],
        &ANOTHER_TOKEN,
        &BAD_NUMBERS,
        &RESERVED_BITS,
    ]
    .into_iter()
    .flatten()
    .copied()
    .collect();
    unlike_flights_are_dropped(&every);
}

/// A datagram of a held flight that arrives again, byte for byte, as a
/// network may duplicate it, is read again with the same result: it is held
/// beside the first copy and released with the flight, and the flight is not
/// dropped for the packet numbers the copy repeats. That holds for a copy
/// right behind the first and for one that arrives after a later datagram of
/// the flight, since the hold compares an arrival with every datagram it
/// holds.
///
/// quinn-proto discards the copy's packets as duplicates, or reads one of
/// them again, the first packet's, whose number it does not record; either
/// way the bytes it reads are those it read from the first copy.
#[test]
fn a_datagram_that_arrives_twice_is_read_with_the_same_result() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    for layout in LAYOUTS {
        let flight = three_piece_flight(&*crypto, &hello, &three_shapes(), layout);
        let (last, earlier) = flight.split_last().expect("a datagram");
        if earlier.is_empty() {
            continue;
        }
        let mut doubled: Vec<Vec<u8>> = Vec::new();
        for datagram in earlier {
            doubled.push(datagram.clone());
            doubled.push(datagram.clone());
        }
        doubled.push(last.clone());
        let mut screening = Screening::new(hold_policy(&key, &["localhost"], true));
        released_whole(
            &mut screening,
            from(1),
            &doubled,
            &format!("every datagram but the last twice, datagrams {layout:?}"),
        );
    }

    let flight = three_piece_flight(&*crypto, &hello, &three_shapes(), LAYOUTS[0]);
    let mut screening = Screening::new(hold_policy(&key, &["localhost"], true));
    released_whole(
        &mut screening,
        from(1),
        &[
            flight[0].clone(),
            flight[1].clone(),
            flight[0].clone(),
            flight[2].clone(),
        ],
        "the first datagram again after the second",
    );
}

/// Asserts that a three-piece ECH flight whose packets have `shapes` is held
/// and released whole in every layout, with `edit` applied to each datagram
/// after it is built.
#[track_caller]
fn released_in_every_layout(shapes: &[Shape; 3], edit: fn(&mut Vec<u8>), what: &str) {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    for layout in LAYOUTS {
        let mut flight = three_piece_flight(&*crypto, &hello, shapes, layout);
        flight.iter_mut().for_each(edit);
        let mut screening = Screening::new(hold_policy(&key, &["localhost"], true));
        released_whole(
            &mut screening,
            from(1),
            &flight,
            &format!("{what}, datagrams {layout:?}"),
        );
    }
}

/// A later packet numbered below the flight's first is read as quinn reads
/// it. After a first packet numbered 255, quinn expands a one-byte field of
/// 200 from 256, and the number closest to 256 that ends in that byte is 200
/// itself, which is what the packet is sealed under; 201 after it the same.
/// So quinn reads every packet, and the flight is released.
#[test]
fn a_later_packet_numbered_below_the_first_is_read_as_quinn_expands_it() {
    let mut shapes = three_shapes();
    for (shape, number) in shapes.iter_mut().zip([255, 200, 201]) {
        shape.number = number;
    }
    released_in_every_layout(&shapes, |_| {}, "packets numbered 255, 200 and 201");
}

/// Zero bytes after the last packet of each datagram, as aioquic pads its
/// datagrams, leave a held flight as it was: quinn-proto reads them as a
/// short header and stops there, and so does the hold.
#[test]
fn zero_bytes_after_the_last_packet_of_a_held_flight_change_nothing() {
    released_in_every_layout(
        &three_shapes(),
        |datagram| datagram.resize(datagram.len() + 64, 0),
        "64 zero bytes after the last packet",
    );
}

/// The later packets of a held flight may carry their numbers in three or
/// four bytes, as the first one may. With numbers 200, 5 and 6 the length
/// decides what quinn reads: a one-byte 5 after 200 expands to 261, and a
/// longer field holds 5 itself, which is what the packet is sealed under.
#[test]
fn packet_numbers_of_three_and_four_bytes_are_read_as_quinn_reads_them() {
    for number_length in [3, 4] {
        for numbers in [[0, 1, 2], [200, 5, 6]] {
            let mut shapes = three_shapes();
            for (shape, number) in shapes.iter_mut().zip(numbers) {
                shape.number = number;
                shape.number_length = number_length;
            }
            released_in_every_layout(
                &shapes,
                |_| {},
                &format!("{number_length}-byte packet numbers {numbers:?}"),
            );
        }
    }
}

/// The flight after a Retry: the same ClientHello, so the same `enc`, from
/// the same address, but addressed to the connection ID the Retry chose,
/// carrying its token, and keyed by that connection ID (RFC 9001 §5.2), so
/// every byte of every packet differs from the first flight's.
#[test]
fn the_flight_after_a_retry_is_admitted() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let first = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let after_retry = hold_flight(&*crypto, &SERVER_CID, &[0x7e; 40], &hello, 2);
    assert_ne!(first, after_retry);

    let mut screening = Screening::new(hold_policy(&key, &[], true));
    released_whole(&mut screening, from(1), &first, "the first flight");
    released_whole(
        &mut screening,
        from(1),
        &after_retry,
        "the flight after a Retry",
    );
    assert_eq!(screening.replay_entries(), 1, "one ClientHello, one entry");
}

/// The same flight from another address is a copy of somebody else's, and is
/// dropped; the copy cannot be told from the original by anything but where
/// it came from. A client that sends its first flight again, after a loss or
/// because the server's answer was lost, keeps its ClientHello and so its HPKE
/// `enc`, from the same address, and is admitted again, with one entry in the
/// replay record for both.
#[test]
fn the_same_ech_from_another_address_is_a_replay() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let rewrapped = hold_flight(&*crypto, &[0x5c; 8], &[], &hello, 2);

    for require_ech in [false, true] {
        let mut screening = Screening::new(hold_policy(&key, &[], require_ech));
        released_whole(&mut screening, from(1), &flight, "the original");
        dropped_whole(
            &mut screening,
            from(2),
            &flight,
            &Dropped::Replayed,
            "the copy from another port",
        );
        dropped_whole(
            &mut screening,
            from(2),
            &rewrapped,
            &Dropped::Replayed,
            "its ClientHello under a new connection ID from another port",
        );
        // The original's address is still admitted.
        released_whole(&mut screening, from(1), &flight, "the original again");
        assert_eq!(screening.replay_entries(), 1, "one ClientHello, one entry");
    }
}

/// One ClientHello of a given kind, two packets of it.
struct Row {
    what: &'static str,
    hello: Vec<u8>,
    /// The name list, and what becomes of the flight with `require_ech` off
    /// and on: `None` admitted, `Some` dropped for that reason.
    names: &'static [&'static str],
    off: Option<Dropped>,
    on: Option<Dropped>,
}

/// Every row of the rule table, with `require_ech` off and on. A dropped
/// flight releases nothing, which on the socket is a flight quinn never sees.
#[test]
fn every_row_of_the_rule_table_is_what_the_hold_does() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let copied_id = ech_key(7);
    let other = ech_key(9);
    let groups = surge_groups();
    let ours = rustls_hello(&Offer::Ech(key.config_list()), &groups, "localhost");
    let inner_only = client_hello(&extension(0xfe0d, &[0x01]));

    let rows = [
        Row {
            what: "no ECH, a name on the list",
            hello: rustls_hello(&Offer::Plain, &groups, "localhost"),
            names: &["localhost"],
            off: None,
            on: Some(Dropped::EchRequired),
        },
        Row {
            what: "no ECH, a name off the list",
            hello: rustls_hello(&Offer::Plain, &groups, UNLISTED),
            names: &["localhost"],
            off: Some(Dropped::OtherName(UNLISTED.as_bytes().to_vec())),
            on: Some(Dropped::EchRequired),
        },
        Row {
            what: "no ECH, no list",
            hello: rustls_hello(&Offer::Plain, &groups, UNLISTED),
            names: &[],
            off: None,
            on: Some(Dropped::EchRequired),
        },
        Row {
            what: "no ECH, no server_name, the list on",
            hello: client_hello(&[]),
            names: &["localhost"],
            off: Some(Dropped::Anonymous),
            on: Some(Dropped::EchRequired),
        },
        Row {
            what: "ECH the key opens, the public name off the list",
            hello: ours.clone(),
            names: &["localhost"],
            off: None,
            on: None,
        },
        Row {
            what: "GREASE ECH",
            hello: rustls_hello(&Offer::Grease, &groups, "localhost"),
            names: &["localhost"],
            off: Some(Dropped::EchNotOpened),
            on: Some(Dropped::EchNotOpened),
        },
        Row {
            what: "ECH under another key with our config_id",
            hello: rustls_hello(&Offer::Ech(copied_id.config_list()), &groups, "localhost"),
            names: &["localhost"],
            off: Some(Dropped::EchNotOpened),
            on: Some(Dropped::EchNotOpened),
        },
        Row {
            what: "ECH under another key and config_id",
            hello: rustls_hello(&Offer::Ech(other.config_list()), &groups, "localhost"),
            names: &[],
            off: Some(Dropped::EchNotOpened),
            on: Some(Dropped::EchNotOpened),
        },
        Row {
            what: "ECH under our key with a damaged payload",
            hello: damaged_ech(&ours),
            names: &[],
            off: Some(Dropped::EchNotOpened),
            on: Some(Dropped::EchNotOpened),
        },
        Row {
            what: "an ECH extension of the inner type",
            hello: inner_only,
            names: &[],
            off: Some(Dropped::EchNotOpened),
            on: Some(Dropped::EchNotOpened),
        },
        Row {
            what: "a first message that is not a ClientHello",
            hello: vec![0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00],
            names: &[],
            off: Some(Dropped::NotClientHello),
            on: Some(Dropped::NotClientHello),
        },
    ];

    for row in rows {
        let pieces = if row.hello.len() > 1000 { 2 } else { 1 };
        let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &row.hello, pieces);
        for (require_ech, expected) in [(false, &row.off), (true, &row.on)] {
            let what = format!("{}, require_ech = {require_ech}", row.what);
            let mut screening = Screening::new(hold_policy(&key, row.names, require_ech));
            match expected {
                None => released_whole(&mut screening, from(1), &flight, &what),
                Some(why) => dropped_whole(&mut screening, from(1), &flight, why, &what),
            }
        }
    }
}

/// The two drops of the hold that are outside the rule table, each beside the
/// same flight without its defect, which is released.
///
/// A packet carrying a frame no Initial may carry: a STREAM frame, which
/// RFC 9000 §12.4 Table 3 marks `__01`, 0-RTT and 1-RTT only, beside the
/// CRYPTO frame of a whole ClientHello. And a whole ClientHello whose
/// extension block's length runs one byte past the end of the message.
#[test]
fn a_frame_no_initial_may_carry_or_an_unreadable_extension_block_drops_the_flight() {
    let crypto = nameless_crypto();
    let key = ech_key(7);

    let ech = rustls_hello(&Offer::Ech(key.config_list()), &small_groups(), "localhost");
    let mut with_stream = crypto_frame_at(0, &ech);
    // STREAM with its LEN bit (0x0a): stream 0, one byte of data.
    with_stream.extend_from_slice(&[0x0a, 0x00, 0x01, 0x5a]);
    let mut screening = Screening::new(hold_policy(&key, &[], false));
    released_whole(
        &mut screening,
        from(1),
        &[initial(&*crypto, &CLIENT_CID, &crypto_frame_at(0, &ech))],
        "the CRYPTO frame alone",
    );
    let mut screening = Screening::new(hold_policy(&key, &[], false));
    dropped_whole(
        &mut screening,
        from(1),
        &[initial(&*crypto, &CLIENT_CID, &with_stream)],
        &Dropped::Frames,
        "a STREAM frame beside it",
    );

    let extensions = sni_extension("localhost");
    let named = client_hello(&extensions);
    let mut overrun = named.clone();
    let at = named.len() - extensions.len() - 2;
    let length = u16::from_be_bytes([named[at], named[at + 1]]);
    overrun[at..at + 2].copy_from_slice(&(length + 1).to_be_bytes());
    let mut screening = Screening::new(hold_policy(&key, &["localhost"], false));
    released_whole(
        &mut screening,
        from(1),
        &[initial(&*crypto, &CLIENT_CID, &crypto_frame_at(0, &named))],
        "the extension block as written",
    );
    let mut screening = Screening::new(hold_policy(&key, &["localhost"], false));
    dropped_whole(
        &mut screening,
        from(1),
        &[initial(
            &*crypto,
            &CLIENT_CID,
            &crypto_frame_at(0, &overrun),
        )],
        &Dropped::UnreadableExtensions,
        "an extension block one byte longer than the message",
    );
}

/// A flight whose ClientHello never completes is held for its lifetime and
/// then dropped, and nothing of it is ever released. That covers the first
/// packet of a flight whose second is lost, and the three shapes that draw an
/// acknowledgement from the stateless gate (an Initial with a PING alone, half
/// a ClientHello, a CRYPTO frame past offset 0), which with a key are silent.
#[test]
fn a_flight_that_never_completes_is_dropped_when_its_time_is_up() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let named = named_hello("localhost");

    for (what, datagram) in [
        ("the first packet of two", flight[0].clone()),
        (
            "a PING and nothing else",
            initial(&*crypto, &CLIENT_CID, &[0x01]),
        ),
        (
            "half a ClientHello",
            initial(
                &*crypto,
                &CLIENT_CID,
                &crypto_frame_at(0, &named[..named.len() / 2]),
            ),
        ),
        (
            "a CRYPTO frame at offset 64",
            initial(&*crypto, &CLIENT_CID, &crypto_frame_at(64, &named)),
        ),
    ] {
        let mut screening = Screening::new(hold_policy(&key, &[], false));
        let (screened, drops) = feed(&mut screening, Duration::ZERO, from(1), &[datagram]);
        assert_eq!(screened, vec![Screened::Held], "{what}");
        assert!(drops.is_empty(), "{what}");

        // Just inside the lifetime, another flight's packet changes nothing
        // for this one.
        let inside = HOLD_LIFETIME - Duration::from_millis(1);
        let other = initial(&*crypto, &[0x99; 8], &[0x01]);
        let (_, drops) = feed(
            &mut screening,
            inside,
            from(2),
            std::slice::from_ref(&other),
        );
        assert!(drops.is_empty(), "{what}: still within its lifetime");
        assert_eq!(screening.flights(), 2, "{what}");

        // At the lifetime, the next packet that reaches the hold frees it.
        let (_, drops) = feed(&mut screening, HOLD_LIFETIME, from(3), &[other]);
        assert_eq!(drops, vec![(from(1), Dropped::Expired)], "{what}");
        assert!(screening.released().is_empty(), "{what}: nothing released");
    }

    // The missing second packet, arriving after its flight was dropped, starts
    // a flight of its own that has no beginning and is never released.
    let mut screening = Screening::new(hold_policy(&key, &[], false));
    feed(&mut screening, Duration::ZERO, from(1), &flight[..1]);
    let (screened, _) = feed(&mut screening, HOLD_LIFETIME, from(1), &flight[1..]);
    assert_eq!(screened, vec![Screened::Held]);
    assert!(screening.released().is_empty());
}

/// With the table full, a new flight evicts the oldest one, which is dropped,
/// and the new flight completes as it would have.
#[test]
fn a_full_hold_evicts_its_oldest_flight() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let mut screening = Screening::new(hold_policy(&key, &[], true));

    let stuck: Vec<Vec<Vec<u8>>> = (0..HOLD_FLIGHTS)
        .map(|index| {
            let mut dcid = [0x10u8; 8];
            dcid[..2].copy_from_slice(&u16::try_from(index).expect("small").to_be_bytes());
            hold_flight(&*crypto, &dcid, &[], &hello, 2)
        })
        .collect();
    for flight in &stuck {
        let (screened, drops) = feed(&mut screening, Duration::ZERO, from(1), &flight[..1]);
        assert_eq!(screened, vec![Screened::Held]);
        assert!(drops.is_empty());
    }
    assert_eq!(screening.flights(), HOLD_FLIGHTS);

    let newcomer = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let (screened, drops) = feed(&mut screening, Duration::ZERO, from(2), &newcomer);
    assert_eq!(screened, vec![Screened::Held, Screened::Released]);
    assert_eq!(
        drops,
        vec![(from(1), Dropped::Evicted)],
        "the oldest made way"
    );
    assert_eq!(screening.released().len(), 2);
    assert_eq!(screening.flights(), HOLD_FLIGHTS - 1);

    // The evicted flight's second packet finds no flight to complete.
    let (screened, _) = feed(&mut screening, Duration::ZERO, from(1), &stuck[0][1..]);
    assert_eq!(screened, vec![Screened::Held]);
    assert!(screening.released().is_empty());
}

/// Two packets of one flight that carry different bytes at one offset drop
/// the flight: the ClientHello judged has to be the one quinn would hand
/// libssl, and with two versions of a byte there is no such ClientHello.
#[test]
fn fragments_that_disagree_drop_the_flight() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let mut changed = hello.clone();
    changed[10] ^= 0x01;
    // Numbered 1, after the flight's packet 0, so that only its bytes differ.
    let liar_shape = Shape {
        number: 1,
        ..Shape::default()
    };
    let liar = shaped_initial(&*crypto, &liar_shape, &crypto_frame_at(0, &changed[..64]));

    let mut screening = Screening::new(hold_policy(&key, &[], false));
    feed(&mut screening, Duration::ZERO, from(1), &flight[..1]);
    dropped_whole(
        &mut screening,
        from(1),
        &[liar],
        &Dropped::Conflict,
        "a second version of a byte",
    );
}

/// One packet whose own fragments cannot all join the stream drops its flight,
/// and the hold's byte count ends where it started.
///
/// Two shapes, each sent once into an empty hold and once beside a held flight
/// from another address. Two CRYPTO frames at offset 0 that disagree reach
/// `Hold::write`, where the first fragment has grown the stream before the
/// second is refused, so the count has to give that growth back. An
/// underflow of the count in the empty hold would panic under `poll_recv`. A
/// fragment that fits followed by an empty CRYPTO frame at an offset past
/// `HOLD_HELLO_BYTES` is dropped before anything is written, because the
/// limit is checked on every fragment ahead of the write; it is kept as a
/// check that this early drop leaves the count alone too.
#[test]
fn a_packet_whose_own_fragments_disagree_drops_its_flight_and_every_byte_of_it() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let other = hold_flight(&*crypto, &[0x61; 8], &[], &hello, 2);

    let mut disagree = crypto_frame_at(0, b"abcd");
    disagree.extend_from_slice(&crypto_frame_at(0, b"Xbcd"));
    let mut past_the_limit = crypto_frame_at(15_000, &[0x5a; 64]);
    past_the_limit.push(0x06);
    past_the_limit.extend_from_slice(&varint(HOLD_HELLO_BYTES + 1));
    past_the_limit.extend_from_slice(&varint(0));

    for (what, frames, why) in [
        (
            "two CRYPTO frames at offset 0 that disagree",
            disagree,
            Dropped::Conflict,
        ),
        (
            "a fragment, then an empty CRYPTO frame past the limit",
            past_the_limit,
            Dropped::TooLong,
        ),
    ] {
        let datagram = initial(&*crypto, &CLIENT_CID, &frames);

        let mut screening = Screening::new(hold_policy(&key, &[], false));
        dropped_whole(
            &mut screening,
            from(1),
            std::slice::from_ref(&datagram),
            &why,
            what,
        );
        assert_eq!(screening.held_bytes(), 0, "{what}: an empty hold");

        let mut screening = Screening::new(hold_policy(&key, &[], false));
        feed(&mut screening, Duration::ZERO, from(2), &other[..1]);
        let before = screening.held_bytes();
        assert!(before > 0);
        let (screened, drops) = feed(&mut screening, Duration::ZERO, from(1), &[datagram]);
        assert_eq!(screened, vec![Screened::Dropped], "{what}");
        assert_eq!(drops, vec![(from(1), why.clone())], "{what}");
        assert_eq!(
            screening.held_bytes(),
            before,
            "{what}: beside another flight"
        );
        // The other flight is untouched and still completes.
        let (screened, drops) = feed(&mut screening, Duration::ZERO, from(2), &other[1..]);
        assert_eq!(screened, vec![Screened::Released], "{what}");
        assert!(drops.is_empty(), "{what}");
        assert_eq!(screening.released().len(), 2, "{what}");
        assert_eq!(screening.held_bytes(), 0, "{what}");
    }
}

/// The hold's bounds, by value.
///
/// Every other hold test reads these constants from the code they bound, so
/// they stay green whatever the values are. These are what an unauthenticated
/// peer can make the server keep, in time, in flights and in bytes, so a change
/// to any of them has to be a deliberate edit of this test, with its reason in
/// the commit.
#[test]
fn the_hold_bounds_are_the_values_they_are_documented_as() {
    assert_eq!(HOLD_LIFETIME, Duration::from_secs(8));
    assert_eq!(HOLD_FLIGHTS, 64);
    assert_eq!(HOLD_HELLO_BYTES, 16 * 1024);
    assert_eq!(HOLD_FLIGHT_BYTES, 64 * 1024);
    assert_eq!(HOLD_TOTAL_BYTES, 4 << 20);
    assert_eq!(REPLAY_ENTRIES, 1 << 20);
}

/// Whatever is sent, the hold stays inside its bounds: no more flights than
/// the table holds, a flight that grows past its own budget dropped, and a
/// ClientHello longer than libssl reads dropped as soon as its length says
/// so.
///
/// Nothing here completes, so no released datagram waits, and the held flights
/// alone cannot pass `HOLD_TOTAL_BYTES`, which is `HOLD_FLIGHTS` flights of
/// `HOLD_FLIGHT_BYTES`. The byte bound is reached in
/// `released_datagrams_that_wait_make_the_hold_evict_its_oldest_flights`.
#[test]
fn the_hold_stays_inside_its_bounds_under_a_flood() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let mut screening = Screening::new(hold_policy(&key, &[], false));

    // A ClientHello header claiming just under 16 KiB, so the flight waits
    // for the rest of it, and then runs of its body.
    let mut header = vec![CLIENT_HELLO, 0x00, 0x3f, 0xf0];
    header.extend_from_slice(&[0x03, 0x03]);
    let body = vec![0x5a; 1400];
    let packet = |dcid: &[u8], number: usize, frames: &[u8]| {
        let shape = Shape {
            dcid: dcid.to_vec(),
            packet_length: 1500,
            number: u8::try_from(number % 200).expect("small"),
            ..Shape::default()
        };
        shaped_initial(&*crypto, &shape, frames)
    };
    let bounded = |screening: &Screening| {
        assert!(screening.flights() <= HOLD_FLIGHTS, "the table bound");
        assert!(screening.held_bytes() <= HOLD_TOTAL_BYTES, "the byte bound");
        assert_eq!(
            screening.recounted_bytes(),
            screening.held_bytes(),
            "the byte bound is checked against what is held"
        );
    };

    // One flight sent its header and then the same run again and again:
    // nothing new for the stream, 1500 more bytes of datagram each time.
    let opening = packet(&[0x21; 8], 0, &crypto_frame_at(0, &header));
    let again = packet(&[0x21; 8], 1, &crypto_frame_at(header.len(), &body));
    feed(&mut screening, Duration::ZERO, from(1), &[opening]);
    let mut outgrown = None;
    for round in 0..(HOLD_FLIGHT_BYTES / 1500 + 2) {
        let (_, drops) = screening.receive(Duration::ZERO, from(1), &again);
        bounded(&screening);
        if drops.contains(&(from(1), Dropped::TooBig)) {
            outgrown = Some(round);
            break;
        }
    }
    // Round `r` would make the flight count its opening datagram, `r + 1`
    // runs and the stream up to the end of the run, which counts its length
    // and a bitmap of one bit per byte in 64-bit words. The drop comes at the
    // first round past the budget.
    let end = header.len() + body.len();
    let stream = end + end.div_ceil(64) * 8;
    let expected = (HOLD_FLIGHT_BYTES - stream) / again.len() - 1;
    assert_eq!(
        outgrown.expect("the flight outgrew HOLD_FLIGHT_BYTES"),
        expected,
        "dropped at the first datagram past the budget"
    );

    // Twice as many flights as the table holds, each sending runs of its body.
    for round in 0..12usize {
        for flight in 0..(2 * HOLD_FLIGHTS) {
            let mut dcid = [0x20u8; 8];
            dcid[..2].copy_from_slice(&u16::try_from(flight).expect("small").to_be_bytes());
            let frames = if round == 0 {
                crypto_frame_at(0, &header)
            } else {
                crypto_frame_at(header.len() + (round - 1) * body.len(), &body)
            };
            screening.receive(Duration::ZERO, from(2), &packet(&dcid, round, &frames));
            bounded(&screening);
        }
    }
    assert_eq!(
        screening.flights(),
        HOLD_FLIGHTS,
        "the table is full and no fuller"
    );
    assert!(
        screening.released().is_empty(),
        "nothing in it was a ClientHello"
    );

    // A ClientHello whose length is past what libssl reads is dropped at once,
    // and so is a CRYPTO frame that reaches past it.
    let mut screening = Screening::new(hold_policy(&key, &[], false));
    let long = [CLIENT_HELLO, 0x00, 0x40, 0x00];
    const { assert!(HOLD_HELLO_BYTES < 0x4000 + 4) };
    let datagram = initial(&*crypto, &[0x33; 8], &crypto_frame_at(0, &long));
    dropped_whole(
        &mut screening,
        from(9),
        &[datagram],
        &Dropped::TooLong,
        "a length past libssl's",
    );
    let mut frame = vec![0x06];
    frame.extend_from_slice(&varint(HOLD_HELLO_BYTES));
    frame.extend_from_slice(&varint(1));
    frame.push(0x00);
    let datagram = initial(&*crypto, &[0x34; 8], &frame);
    dropped_whole(
        &mut screening,
        from(9),
        &[datagram],
        &Dropped::TooLong,
        "an offset past libssl's",
    );
}

/// Released datagrams count against `HOLD_TOTAL_BYTES` until the next receive
/// call hands them to quinn. With the bound nearly spent by them, a flight that
/// grows evicts the oldest flights ahead of it, one at a time, until it fits,
/// and a flight with none ahead of it left to evict is dropped itself. The
/// released datagrams are never evicted, and the count never passes the
/// bound.
///
/// On the socket the released queue fills within one receive batch, since
/// `screen_one` runs for every datagram of the batch before `deliver` takes
/// the queue.
#[test]
fn released_datagrams_that_wait_make_the_hold_evict_its_oldest_flights() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    // No list and no `require_ech`, so a whole ClientHello without ECH is
    // admitted and released at once.
    let mut screening = Screening::new(hold_policy(&key, &[], false));
    let admitted = initial(
        &*crypto,
        &CLIENT_CID,
        &crypto_frame_at(0, &named_hello("localhost")),
    );
    // A flight that never completes, one datagram at a time.
    let ping = |dcid: u8| initial(&*crypto, &[dcid; 8], &[0x01]);
    let step = MIN_INITIAL_DATAGRAM;
    let receive = |screening: &mut Screening, from: SocketAddr, datagram: &[u8]| {
        let outcome = screening.receive(Duration::ZERO, from, datagram);
        assert!(
            screening.held_bytes() <= HOLD_TOTAL_BYTES,
            "the byte bound: {} counted",
            screening.held_bytes()
        );
        assert_eq!(screening.recounted_bytes(), screening.held_bytes());
        outcome
    };

    // Admitted flights nobody takes, until less than three datagrams of room
    // is left.
    let mut waiting = 0;
    while screening.held_bytes() + 3 * step <= HOLD_TOTAL_BYTES {
        assert_eq!(
            receive(&mut screening, from(1), &admitted),
            (Screened::Released, Vec::new())
        );
        waiting += 1;
    }
    let room = HOLD_TOTAL_BYTES - screening.held_bytes();
    assert!((2 * step..3 * step).contains(&room), "{room} bytes of room");
    assert_eq!(screening.flights(), 0);

    // Two flights fit, oldest first.
    for (port, dcid) in [(2, 0x61), (3, 0x62)] {
        assert_eq!(
            receive(&mut screening, from(port), &ping(dcid)),
            (Screened::Held, Vec::new())
        );
    }
    // A third flight has no room, and the oldest makes way for it, though the
    // table has room for sixty-one more.
    assert_eq!(
        receive(&mut screening, from(4), &ping(0x63)),
        (Screened::Held, vec![(from(2), Dropped::Evicted)])
    );
    assert_eq!(screening.flights(), 2);
    // Its next datagram has none either, and the next oldest makes way.
    assert_eq!(
        receive(&mut screening, from(4), &ping(0x63)),
        (Screened::Held, vec![(from(3), Dropped::Evicted)])
    );
    assert_eq!(screening.flights(), 1);
    // With no flight ahead of it, it is the one dropped.
    assert_eq!(
        receive(&mut screening, from(4), &ping(0x63)),
        (Screened::Dropped, vec![(from(4), Dropped::Evicted)])
    );
    assert_eq!(screening.flights(), 0);

    // Every released datagram is still there, in order, and taking them
    // empties the hold.
    let released = screening.released();
    assert_eq!(released.len(), waiting);
    assert!(
        released
            .iter()
            .all(|(source, bytes)| *source == from(1) && *bytes == admitted)
    );
    assert_eq!(screening.held_bytes(), 0);
}

/// No reload empties the replay record: not one that keeps the key, not one
/// to a key that was not accepted before, and not one that brings a removed
/// key back, after which a flight recorded under it is still a replay. A
/// policy without a key empties the hold. `a_rotation_keeps_the_replay_record`
/// covers a reload that keeps the old key as the previous one.
#[test]
fn no_reload_empties_the_replay_record_and_no_key_empties_the_hold() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);

    let mut screening = Screening::new(hold_policy(&key, &[], false));
    released_whole(&mut screening, from(1), &flight, "admitted");
    assert_eq!(screening.replay_entries(), 1);

    // The same key read again, as a reload of an unchanged file does.
    let same = Arc::new(EchKey::from_pem(key.to_pem().as_bytes()).expect("the same key"));
    screening.set(hold_policy(&same, &[], false));
    assert_eq!(
        screening.replay_entries(),
        1,
        "the same key keeps its record"
    );
    dropped_whole(
        &mut screening,
        from(2),
        &flight,
        &Dropped::Replayed,
        "still a replay",
    );

    screening.set(hold_policy(&ech_key(7), &[], false));
    assert_eq!(
        screening.replay_entries(),
        1,
        "a new key keeps the record of the old one"
    );
    dropped_whole(
        &mut screening,
        from(2),
        &flight,
        &Dropped::EchNotOpened,
        "a flight under the removed key",
    );
    screening.set(hold_policy(&same, &[], false));
    dropped_whole(
        &mut screening,
        from(2),
        &flight,
        &Dropped::Replayed,
        "the removed key is back, and its recorded flight is still a replay",
    );

    let mut screening = Screening::new(hold_policy(&key, &[], false));
    feed(&mut screening, Duration::ZERO, from(1), &flight[..1]);
    assert_eq!(screening.flights(), 1);
    screening.set(Names::new(&[]));
    assert_eq!(screening.flights(), 0, "no key, nothing held");
    assert_eq!(screening.held_bytes(), 0);
}

/// During a rotation the gate opens an ECH extension with the key whose
/// config_id it names. A flight under the previous key is admitted, as is one
/// under the current key. A flight that names the previous key's config_id and
/// was sealed to another key is dropped, and so is one that names neither
/// config_id. With `require_ech` off and on.
#[test]
fn during_a_rotation_ech_is_opened_with_the_key_its_config_id_names() {
    let crypto = nameless_crypto();
    let previous = ech_key(7);
    let current = ech_key(9);
    let groups = surge_groups();
    let flight = |list: Vec<u8>| {
        let hello = rustls_hello(&Offer::Ech(list), &groups, "localhost");
        hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2)
    };
    let under_previous = flight(previous.config_list());
    let under_current = flight(current.config_list());
    let previous_id_other_key = flight(ech_key(7).config_list());
    let neither_id = flight(ech_key(8).config_list());

    for require_ech in [false, true] {
        let policy = || keys_policy(rotation(&current, &previous), &["localhost"], require_ech);
        let what = |what: &str| format!("{what}, require_ech = {require_ech}");

        let mut screening = Screening::new(policy());
        released_whole(
            &mut screening,
            from(1),
            &under_previous,
            &what("ECH under the previous key"),
        );
        assert_eq!(screening.replay_entries(), 1, "its enc is recorded");

        let mut screening = Screening::new(policy());
        released_whole(
            &mut screening,
            from(1),
            &under_current,
            &what("ECH under the current key"),
        );

        for (shape, datagrams) in [
            (
                "ECH that names the previous config_id, sealed to another key",
                &previous_id_other_key,
            ),
            ("ECH that names neither config_id", &neither_id),
        ] {
            let mut screening = Screening::new(policy());
            dropped_whole(
                &mut screening,
                from(1),
                datagrams,
                &Dropped::EchNotOpened,
                &what(shape),
            );
            assert_eq!(screening.replay_entries(), 0, "{}", what(shape));
        }
    }
}

/// A flight under the previous key, sent again from another address, is a
/// replay and is dropped, as it is under the current key; from its own
/// address it is admitted again.
#[test]
fn the_same_ech_under_the_previous_key_from_another_address_is_a_replay() {
    let crypto = nameless_crypto();
    let previous = ech_key(7);
    let current = ech_key(9);
    let hello = rustls_hello(
        &Offer::Ech(previous.config_list()),
        &surge_groups(),
        "localhost",
    );
    let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let rewrapped = hold_flight(&*crypto, &[0x5c; 8], &[], &hello, 2);

    let mut screening = Screening::new(keys_policy(rotation(&current, &previous), &[], false));
    released_whole(&mut screening, from(1), &flight, "the original");
    dropped_whole(
        &mut screening,
        from(2),
        &flight,
        &Dropped::Replayed,
        "the copy from another port",
    );
    dropped_whole(
        &mut screening,
        from(2),
        &rewrapped,
        &Dropped::Replayed,
        "its ClientHello under a new connection ID from another port",
    );
    released_whole(&mut screening, from(1), &flight, "the original again");
    assert_eq!(screening.replay_entries(), 1, "one ClientHello, one entry");
}

/// The usual rotation, where the old current key becomes the previous key,
/// keeps the replay record: an `enc` recorded under the old key before the
/// reload is still a replay from another address after it, and its own
/// address is still admitted. The reload reads the old key from its file
/// again, as a real reload does. A reload that then removes the previous key
/// keeps the record too.
#[test]
fn a_rotation_keeps_the_replay_record() {
    let crypto = nameless_crypto();
    let old = ech_key(7);
    let new = ech_key(9);
    let hello = rustls_hello(&Offer::Ech(old.config_list()), &surge_groups(), "localhost");
    let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let rewrapped = hold_flight(&*crypto, &[0x5c; 8], &[], &hello, 2);
    let new_hello = rustls_hello(&Offer::Ech(new.config_list()), &surge_groups(), "localhost");
    let new_flight = hold_flight(&*crypto, &[0x5d; 8], &[], &new_hello, 2);

    let mut screening = Screening::new(hold_policy(&old, &[], false));
    released_whole(
        &mut screening,
        from(1),
        &flight,
        "admitted under the old key",
    );
    assert_eq!(screening.replay_entries(), 1);

    let reread = Arc::new(EchKey::from_pem(old.to_pem().as_bytes()).expect("the old key"));
    screening.set(keys_policy(rotation(&new, &reread), &[], false));
    assert_eq!(
        screening.replay_entries(),
        1,
        "the rotation keeps the record"
    );
    dropped_whole(
        &mut screening,
        from(2),
        &rewrapped,
        &Dropped::Replayed,
        "the recorded enc from another address after the rotation",
    );
    released_whole(
        &mut screening,
        from(1),
        &flight,
        "the recorded flight from its own address after the rotation",
    );
    released_whole(
        &mut screening,
        from(3),
        &new_flight,
        "a flight under the new key",
    );
    assert_eq!(screening.replay_entries(), 2);

    screening.set(hold_policy(&new, &[], false));
    assert_eq!(
        screening.replay_entries(),
        2,
        "removing the previous key keeps the record of the current one"
    );
    dropped_whole(
        &mut screening,
        from(4),
        &new_flight,
        &Dropped::Replayed,
        "the new key's recorded enc from another address",
    );
}

/// After a reload that removes the previous key, its list gets silence: a
/// flight under it is dropped, including one whose first packet was held
/// before the reload and whose second arrived after it, because the hold
/// judges a flight under the policy in force when it completes.
#[test]
fn after_a_reload_that_removes_the_previous_key_its_list_gets_silence() {
    let crypto = nameless_crypto();
    let previous = ech_key(7);
    let current = ech_key(9);
    let hello = rustls_hello(
        &Offer::Ech(previous.config_list()),
        &surge_groups(),
        "localhost",
    );
    let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let straddling = hold_flight(&*crypto, &[0x5e; 8], &[], &hello, 2);

    let mut screening = Screening::new(keys_policy(rotation(&current, &previous), &[], false));
    let (screened, drops) = feed(&mut screening, Duration::ZERO, from(2), &straddling[..1]);
    assert_eq!(screened, vec![Screened::Held]);
    assert!(drops.is_empty());

    screening.set(hold_policy(&current, &[], false));
    dropped_whole(
        &mut screening,
        from(2),
        &straddling[1..],
        &Dropped::EchNotOpened,
        "a flight that was held under the previous key and completed after the reload",
    );
    dropped_whole(
        &mut screening,
        from(1),
        &flight,
        &Dropped::EchNotOpened,
        "a flight under the removed key",
    );
}

/// Without an ECH key the gate keeps no state: a first packet is judged on its
/// own and passed or refused, exactly as `judgement` judges it.
#[test]
fn without_an_ech_key_the_gate_holds_nothing() {
    let crypto = nameless_crypto();
    let (first, _) = large_first_flight(&*crypto, UNLISTED, 0..0);
    let names = Names::new(&[LISTED.to_owned()]);
    let mut screening = Screening::new(Names::new(&[LISTED.to_owned()]));
    let (screened, drops) = feed(
        &mut screening,
        Duration::ZERO,
        from(1),
        std::slice::from_ref(&first),
    );
    assert_eq!(screened, vec![Screened::Passed]);
    assert_eq!(judgement(&first, &names), Verdict::Pass);
    assert!(drops.is_empty());
    let named = initial(
        &*crypto,
        &CLIENT_CID,
        &crypto_frame_at(0, &named_hello(UNLISTED)),
    );
    let (screened, _) = feed(&mut screening, Duration::ZERO, from(1), &[named]);
    assert_eq!(
        screened,
        vec![Screened::Refused(Refusal::OtherName(
            UNLISTED.as_bytes().to_vec()
        ))]
    );
    assert_eq!(screening.flights(), 0);
    assert_eq!(screening.held_bytes(), 0);
}
