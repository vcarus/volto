//! The seed corpora of the fuzz targets `gate` and `hold`, sections (c) and
//! (f), written with the verdicts and outcomes they were built for.

use super::*;

// ---------------------------------------------------------------------------
// (c) The fuzz target's seed corpus
// ---------------------------------------------------------------------------

/// Writes the seed corpus for `fuzz/fuzz_targets/gate.rs`, and pins it.
///
/// A fuzzer cannot spell an Initial packet that authenticates, so without seeds
/// the target would explore the header parser and nothing behind it. These are
/// whole datagrams, covering every branch the judgement can end on and the
/// first-flight shapes a ClientHello split across packets takes, and bare
/// CRYPTO bytes for the ClientHello reader, written where `cargo fuzz run gate`
/// looks for them.
/// `fuzz/corpus/` is machine-local and gitignored (D83), so this runs with
/// every `cargo test` rather than leaving the corpus to a step somebody has to
/// remember; each file carries the target's mode byte in front of the bytes
/// under test.
///
/// The assertions are the other half of it. They pin what each seed is a seed
/// *for*, so a verdict that moves is a red test rather than a corpus that
/// quietly stops covering anything.
#[test]
fn the_fuzz_seed_corpus_is_written_with_the_verdicts_it_was_built_for() {
    /// The target's mode byte for a whole datagram.
    const AS_A_DATAGRAM: u8 = 0x00;
    /// The target's mode byte for bare CRYPTO bytes.
    const AS_CRYPTO_BYTES: u8 = 0x01;

    let crypto = nameless_crypto();
    // The list the target configures for mode byte `AS_A_DATAGRAM`.
    let names = Names::new(&["localhost".to_owned()]);

    let ours = named_hello("localhost");
    let stranger = named_hello("other.example");
    let anonymous = client_hello(&[]);
    let cut = ours[..ours.len() - 4].to_vec();
    // An acknowledgement of the server's Initial, keyed by the client's first
    // packet, which the gate passes.
    let ack = [0x02, 0x00, 0x00, 0x00, 0x00];
    let later = Shape {
        dcid: SERVER_CID.to_vec(),
        keyed_by: Some(CLIENT_CID.to_vec()),
        ..Shape::default()
    };

    let datagrams = [
        (
            "a-name-we-answer-to",
            initial(&*crypto, &CLIENT_CID, &crypto_frame_at(0, &ours)),
            Verdict::Pass,
        ),
        (
            "a-name-we-do-not",
            initial(&*crypto, &CLIENT_CID, &crypto_frame_at(0, &stranger)),
            Verdict::Refuse(Refusal::OtherName(b"other.example".to_vec())),
        ),
        (
            "no-server-name",
            initial(&*crypto, &CLIENT_CID, &crypto_frame_at(0, &anonymous)),
            Verdict::Refuse(Refusal::Anonymous),
        ),
        (
            "a-client-hello-cut-short",
            initial(&*crypto, &CLIENT_CID, &crypto_frame_at(0, &cut)),
            Verdict::Pass,
        ),
        (
            "a-second-flight-initial",
            shaped_initial(&*crypto, &later, &ack),
            Verdict::Pass,
        ),
        (
            "a-first-flight-over-two-packets",
            {
                let (mut first, second) = large_first_flight(&*crypto, "localhost", 0..0);
                first.extend_from_slice(&second);
                first
            },
            Verdict::Pass,
        ),
        (
            "a-first-flight-over-two-packets-for-another-name",
            large_first_flight(&*crypto, "other.example", 64..86).0,
            Verdict::Pass,
        ),
        (
            "many-shuffled-pieces-of-a-name-we-do-not",
            {
                let hello = hello_of_length("other.example", 1200);
                let shape = Shape {
                    packet_length: LARGE_FLIGHT_PACKET,
                    ..Shape::default()
                };
                let pieces = fragments(&hello, &LARGE_FLIGHT_CUTS);
                shaped_initial(&*crypto, &shape, &shuffled_frames(&pieces))
            },
            Verdict::Refuse(Refusal::OtherName(b"other.example".to_vec())),
        ),
    ];

    let crypto_bytes = [
        (
            "crypto-a-whole-client-hello",
            ours,
            FirstFlight::Named(b"localhost"),
        ),
        (
            "crypto-a-client-hello-cut-short",
            cut,
            FirstFlight::Truncated,
        ),
        (
            "crypto-the-first-packet-of-a-large-client-hello",
            hello_of_length("localhost", LARGE_HELLO)[..SECOND_PACKET_FROM].to_vec(),
            FirstFlight::Truncated,
        ),
    ];

    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/gate");
    std::fs::create_dir_all(&directory).expect("a corpus directory to write seeds into");
    let seed = |name: &str, mode: u8, body: &[u8]| {
        let mut file = Vec::with_capacity(1 + body.len());
        file.push(mode);
        file.extend_from_slice(body);
        std::fs::write(directory.join(name), file).expect("a seed file");
    };

    for (name, datagram, verdict) in datagrams {
        assert_eq!(judgement(&datagram, &names), verdict, "the seed {name}");
        seed(name, AS_A_DATAGRAM, &datagram);
    }
    for (name, bytes, flight) in crypto_bytes {
        assert_eq!(first_flight(&bytes), flight, "the seed {name}");
        seed(name, AS_CRYPTO_BYTES, &bytes);
    }
}

// ---------------------------------------------------------------------------
// (f) The seed corpus of `fuzz/fuzz_targets/hold.rs`
// ---------------------------------------------------------------------------

/// The record header bit that makes a record's body frames to seal, in the
/// format `volto::gate::HoldInput` reads. Written out here rather than taken
/// from the reader, so that the seeds below are written by a second
/// implementation of the format and read by the one the target uses.
const HOLD_FUZZ_SEALED: u8 = 0x04;

/// What one record of a hold fuzz input carries.
enum Body {
    /// A datagram, as it arrived.
    Raw(Vec<u8>),
    /// A reload to the policy this byte selects: a raw body of one byte.
    Reload(u8),
    /// Frames to seal into a first Initial, addressed to the connection ID
    /// `selector & 3` picks (0 is [`CLIENT_CID`]) with packet number
    /// `selector >> 2`, and with the Source Connection ID, the token and the
    /// Reserved Bits `shape` picks (0 is none of each, as
    /// `volto::gate::sealed_initial` seals).
    Sealed {
        selector: u8,
        shape: u8,
        frames: Vec<u8>,
    },
}

/// One record of a hold fuzz input: the source address index, the time that
/// passes before it in 100 ms steps, and its body.
struct Record {
    source: u8,
    steps: u8,
    body: Body,
}

/// Encodes `records` under the policy byte `policy` in the target's format.
fn hold_input(policy: u8, records: &[Record]) -> Vec<u8> {
    let mut input = vec![policy];
    for record in records {
        assert!(record.steps < 32, "five bits of time");
        let (sealed, body) = match &record.body {
            Body::Raw(datagram) => {
                assert_ne!(datagram.len(), 1, "a one-byte body is a reload");
                (0, datagram.clone())
            }
            Body::Reload(policy) => (0, vec![*policy]),
            Body::Sealed {
                selector,
                shape,
                frames,
            } => {
                let mut body = vec![*selector, *shape];
                body.extend_from_slice(frames);
                (HOLD_FUZZ_SEALED, body)
            }
        };
        input.push((record.steps << 3) | sealed | (record.source & 0x03));
        let length = u16::try_from(body.len()).expect("a body under 64 KiB");
        input.extend_from_slice(&length.to_be_bytes());
        input.extend_from_slice(&body);
    }
    input
}

/// Runs a hold fuzz input through `volto::gate::HoldInput`, the reader the
/// target uses, with the target's current key `key` and previous key
/// `previous`, and returns what became of its last datagram and the flights
/// it dropped, checking the byte count against the hold's contents and the
/// byte bound after every step as the target does.
fn run_hold_input(
    key: &Arc<EchKey>,
    previous: &Arc<EchKey>,
    input: &[u8],
) -> (Screened, Vec<(SocketAddr, Dropped)>) {
    let input = HoldInput::new(input).expect("a policy byte");
    let keep_released = input.keep_released;
    let mut screening = Screening::new(input.policy.policy(key, previous));
    let mut last = (Screened::Passed, Vec::new());
    for step in input {
        match step {
            HoldStep::Datagram(record) => {
                last = screening.receive(record.after, record.from, &record.datagram);
            }
            HoldStep::Reload(policy) => screening.set(policy.policy(key, previous)),
        }
        assert_eq!(screening.recounted_bytes(), screening.held_bytes());
        assert!(screening.held_bytes() <= HOLD_TOTAL_BYTES, "the byte bound");
        if !keep_released {
            screening.released();
        }
    }
    last
}

/// Writes the seed corpus for `fuzz/fuzz_targets/hold.rs`, and pins what each
/// seed was built to reach.
///
/// The target cannot spell an ECH extension that opens, so without these it
/// would never reach the HPKE check, the replay record or a release. Each seed
/// is a whole input, read here by `volto::gate::HoldInput` under
/// `volto::gate::hold_input_key` and `volto::gate::hold_input_previous_key`,
/// the reader and the keys the target uses; the assertion is the outcome of
/// its last record. Bit 2 of the policy byte puts the previous key beside the
/// current one, and the `previous-` seeds carry ECH under it, with and without
/// that bit. The `sealed-` seeds carry the
/// same flights as frames for the target to seal, which is how the fuzzer
/// edits what the hold reads rather than ciphertext. The `unlike-` and
/// `sealed-unlike-` seeds carry flights that break one rule of the hold's
/// `read_alike` each, as raw and as sealed records. The `coalesced-` seeds carry, behind a first Initial,
/// a long header that neither the gate nor quinn reads. Every seed also runs
/// through the target's own body, so
/// its oracles hold for each. It runs with every `cargo test`, as the gate
/// corpus does.
#[test]
fn the_hold_fuzz_seed_corpus_is_written_with_the_outcomes_it_was_built_for() {
    let crypto = nameless_crypto();
    let key = Arc::new(hold_input_key());
    let previous = Arc::new(hold_input_previous_key());
    let groups = surge_groups();
    let ours = rustls_hello(&Offer::Ech(key.config_list()), &groups, "localhost");
    let older = rustls_hello(&Offer::Ech(previous.config_list()), &groups, "localhost");
    let older_two = hold_flight(&*crypto, &CLIENT_CID, &[], &older, 2);
    let small = rustls_hello(&Offer::Ech(key.config_list()), &small_groups(), "localhost");
    let plain_hello = rustls_hello(&Offer::Plain, &groups, "localhost");
    let two = hold_flight(&*crypto, &CLIENT_CID, &[], &ours, 2);
    let three = hold_flight(&*crypto, &CLIENT_CID, &[], &ours, 3);
    let plain = hold_flight(&*crypto, &CLIENT_CID, &[], &plain_hello, 2);
    let grease = hold_flight(
        &*crypto,
        &CLIENT_CID,
        &[],
        &rustls_hello(&Offer::Grease, &groups, "localhost"),
        2,
    );
    let record = |source: u8, steps: u8, datagram: &Vec<u8>| Record {
        source,
        steps,
        body: Body::Raw(datagram.clone()),
    };
    let reload = |policy: u8| Record {
        source: 0,
        steps: 0,
        body: Body::Reload(policy),
    };
    // An empty datagram, which never reaches the hold: a record that only
    // moves the clock, 100 ms a step.
    let pause = |steps: u8| Record {
        source: 0,
        steps,
        body: Body::Raw(Vec::new()),
    };
    // `hello` in two packets of one CRYPTO frame each, as frames to seal, to
    // the first connection ID with packet numbers 0 and 1.
    let sealed_two = |source: u8, hello: &[u8]| -> Vec<Record> {
        let run = hello.len().div_ceil(2);
        hello
            .chunks(run)
            .enumerate()
            .map(|(index, part)| Record {
                source,
                steps: 0,
                body: Body::Sealed {
                    selector: u8::try_from(index << 2).expect("two packets"),
                    shape: 0,
                    frames: crypto_frame_at(index * run, part),
                },
            })
            .collect()
    };
    // A ClientHello that fits one packet, as two CRYPTO frames of that one
    // packet: the layout a disagreement inside one packet is made from.
    let mut two_frames = crypto_frame_at(0, &small[..small.len() / 2]);
    two_frames.extend_from_slice(&crypto_frame_at(small.len() / 2, &small[small.len() / 2..]));
    let mut replayed = sealed_two(0, &ours);
    replayed.extend(sealed_two(1, &ours));
    let mut older_replayed = sealed_two(0, &older);
    older_replayed.extend(sealed_two(1, &older));

    let mut seeds: Vec<(&str, Vec<u8>, Screened)> = vec![
        (
            "ech-in-two-packets",
            hold_input(0x01, &[record(0, 0, &two[0]), record(0, 0, &two[1])]),
            Screened::Released,
        ),
        (
            "ech-in-three-packets-reversed",
            hold_input(
                0x01,
                &[
                    record(0, 0, &three[2]),
                    record(0, 0, &three[1]),
                    record(0, 0, &three[0]),
                ],
            ),
            Screened::Released,
        ),
        (
            "ech-replayed-from-another-address",
            hold_input(
                0x00,
                &[
                    record(0, 0, &two[0]),
                    record(0, 0, &two[1]),
                    record(1, 1, &two[0]),
                    record(1, 0, &two[1]),
                ],
            ),
            Screened::Dropped,
        ),
        (
            "ech-retransmitted-from-its-own-address",
            hold_input(
                0x01,
                &[
                    record(0, 0, &two[0]),
                    record(0, 0, &two[1]),
                    record(0, 5, &two[0]),
                    record(0, 0, &two[1]),
                ],
            ),
            Screened::Released,
        ),
        (
            "plain-with-the-name-listed",
            hold_input(0x02, &[record(0, 0, &plain[0]), record(0, 0, &plain[1])]),
            Screened::Released,
        ),
        (
            "plain-under-require-ech",
            hold_input(0x03, &[record(0, 0, &plain[0]), record(0, 0, &plain[1])]),
            Screened::Dropped,
        ),
        (
            "grease",
            hold_input(0x00, &[record(0, 0, &grease[0]), record(0, 0, &grease[1])]),
            Screened::Dropped,
        ),
        (
            "a-first-packet-that-expires",
            hold_input(
                0x00,
                &[
                    record(0, 0, &two[0]),
                    pause(31),
                    pause(31),
                    record(0, 31, &two[1]),
                ],
            ),
            Screened::Held,
        ),
        (
            "sealed-ech-in-two-packets",
            hold_input(0x01, &sealed_two(0, &ours)),
            Screened::Released,
        ),
        (
            "sealed-ech-in-two-frames-of-one-packet",
            hold_input(
                0x01,
                &[Record {
                    source: 0,
                    steps: 0,
                    body: Body::Sealed {
                        selector: 0,
                        shape: 0,
                        frames: two_frames,
                    },
                }],
            ),
            Screened::Released,
        ),
        (
            "sealed-ech-replayed-from-another-address",
            hold_input(0x00, &replayed),
            Screened::Dropped,
        ),
        (
            "sealed-plain-with-the-name-listed",
            hold_input(0x02, &sealed_two(0, &plain_hello)),
            Screened::Released,
        ),
        (
            "previous-ech-with-the-previous-key",
            hold_input(
                0x04,
                &[record(0, 0, &older_two[0]), record(0, 0, &older_two[1])],
            ),
            Screened::Released,
        ),
        (
            "previous-ech-without-the-previous-key",
            hold_input(
                0x00,
                &[record(0, 0, &older_two[0]), record(0, 0, &older_two[1])],
            ),
            Screened::Dropped,
        ),
        (
            "previous-sealed-ech-under-require-ech",
            hold_input(0x05, &sealed_two(0, &older)),
            Screened::Released,
        ),
        (
            "previous-sealed-ech-replayed-from-another-address",
            hold_input(0x04, &older_replayed),
            Screened::Dropped,
        ),
        // Reloads. 0x0c is the rotation: the previous key becomes the
        // current one and the old current one stays beside it. 0x08 then
        // removes the old current key, and 0x10 removes every key.
        (
            "reload-rotation-between-two-packets",
            hold_input(
                0x00,
                &[record(0, 0, &two[0]), reload(0x0c), record(0, 0, &two[1])],
            ),
            Screened::Released,
        ),
        (
            "reload-removes-the-key-between-two-packets",
            hold_input(
                0x04,
                &[record(0, 0, &two[0]), reload(0x08), record(0, 0, &two[1])],
            ),
            Screened::Dropped,
        ),
        (
            "reload-replay-after-the-rotation",
            hold_input(
                0x00,
                &[
                    record(0, 0, &two[0]),
                    record(0, 0, &two[1]),
                    reload(0x0c),
                    record(1, 0, &two[0]),
                    record(1, 0, &two[1]),
                ],
            ),
            Screened::Dropped,
        ),
        (
            "reload-replay-after-the-key-comes-back",
            hold_input(
                0x00,
                &[
                    record(0, 0, &two[0]),
                    record(0, 0, &two[1]),
                    reload(0x08),
                    reload(0x0c),
                    record(1, 0, &two[0]),
                    record(1, 0, &two[1]),
                ],
            ),
            Screened::Dropped,
        ),
        (
            "reload-to-no-key-passes-the-second-packet",
            hold_input(
                0x00,
                &[record(0, 0, &two[0]), reload(0x10), record(0, 0, &two[1])],
            ),
            Screened::Passed,
        ),
        (
            "sealed-a-ping",
            hold_input(
                0x00,
                &[Record {
                    source: 0,
                    steps: 0,
                    body: Body::Sealed {
                        selector: 0,
                        shape: 0,
                        frames: vec![0x01],
                    },
                }],
            ),
            Screened::Held,
        ),
    ];
    // Flights that break one rule of the hold's `read_alike` each, as raw
    // records, under `require_ech` with the current key, which the fuzzer can
    // splice into others.
    let unlike = |edit: fn(&mut [Shape; 3])| {
        let mut shapes = three_shapes();
        edit(&mut shapes);
        let flight = three_piece_flight(&*crypto, &ours, &shapes, LAYOUTS[0]);
        let records: Vec<Record> = flight
            .iter()
            .map(|datagram| record(0, 0, datagram))
            .collect();
        hold_input(0x01, &records)
    };
    seeds.extend([
        (
            "unlike-another-source-connection-id",
            unlike(|shapes| shapes[2].scid = vec![0xdd; 8]),
            Screened::Dropped,
        ),
        (
            "unlike-another-token",
            unlike(|shapes| shapes[2].token = b"another token".to_vec()),
            Screened::Dropped,
        ),
        (
            "unlike-reserved-bits",
            unlike(|shapes| shapes[2].reserved = 0x08),
            Screened::Dropped,
        ),
        (
            "unlike-a-repeated-packet-number",
            unlike(|shapes| shapes[2].number = shapes[1].number),
            Screened::Dropped,
        ),
    ]);
    // The same rules as sealed records, under `require_ech` with the current
    // key: `ours` in two packets whose shape bytes are `first` and `second`.
    // The shape byte picks the Source Connection ID (bits 0 and 1), the token
    // (bits 2 and 3) and the Reserved Bits (bits 4 and 5), as
    // `volto::gate::HoldInput` reads it; written out here, as the record
    // format is. A flight whose packets share a Source Connection ID and a
    // token is released; one whose second packet changes either, or sets a
    // Reserved Bit, is dropped.
    let sealed_shapes = |first: u8, second: u8| {
        let mut records = sealed_two(0, &ours);
        for (record, shape) in records.iter_mut().zip([first, second]) {
            if let Body::Sealed { shape: field, .. } = &mut record.body {
                *field = shape;
            }
        }
        hold_input(0x01, &records)
    };
    seeds.extend([
        (
            "sealed-ech-with-a-source-connection-id-and-a-token",
            sealed_shapes(0x05, 0x05),
            Screened::Released,
        ),
        (
            "sealed-unlike-another-source-connection-id",
            sealed_shapes(0x05, 0x06),
            Screened::Dropped,
        ),
        (
            "sealed-unlike-another-token",
            sealed_shapes(0x05, 0x09),
            Screened::Dropped,
        ),
        (
            "sealed-unlike-reserved-bits",
            sealed_shapes(0x00, 0x20),
            Screened::Dropped,
        ),
    ]);
    // Flights whose first datagram carries, behind its Initial, a long header
    // with a connection ID one byte longer than the 20 QUIC version 1 allows.
    // The gate's walk stops at that header, as quinn-proto's decode does, so
    // the flights are released, and the oracle must read nothing behind it
    // either. In the second, an Initial of another connection ID follows a
    // Handshake packet with such a Source Connection ID.
    let wide = [0xcc; MAX_CONNECTION_ID + 1];
    let long_header = |first: u8, dcid: &[u8], scid: &[u8]| {
        let mut packet = vec![first];
        packet.extend_from_slice(&QUIC_V1.to_be_bytes());
        for id in [dcid, scid] {
            packet.push(u8::try_from(id.len()).expect("a length byte"));
            packet.extend_from_slice(id);
        }
        if first == 0xc0 {
            // An empty token.
            packet.push(0x00);
        }
        // A Length of one, and that one byte.
        packet.extend_from_slice(&[0x01, 0x00]);
        packet
    };
    let behind_the_first = |trailer: Vec<u8>| {
        let mut first = two[0].clone();
        first.extend_from_slice(&trailer);
        hold_input(0x01, &[record(0, 0, &first), record(0, 0, &two[1])])
    };
    seeds.extend([
        (
            "coalesced-initial-with-a-21-byte-destination-connection-id",
            behind_the_first(long_header(0xc0, &wide, &[])),
            Screened::Released,
        ),
        (
            "coalesced-handshake-with-a-21-byte-source-connection-id",
            behind_the_first(
                [
                    long_header(0xe0, &CLIENT_CID, &wide),
                    long_header(0xc0, &[0xdd; 8], &[]),
                ]
                .concat(),
            ),
            Screened::Released,
        ),
    ]);

    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/hold");
    std::fs::create_dir_all(&directory).expect("a corpus directory to write seeds into");
    for (name, input, outcome) in seeds {
        // The target's own body first, so that an oracle it holds is what
        // fails for a seed the hold mishandles.
        hold_target::run(&input);
        assert_eq!(
            run_hold_input(&key, &previous, &input).0,
            outcome,
            "the seed {name}"
        );
        std::fs::write(directory.join(name), &input).expect("a seed file");
    }

    // Released datagrams that wait (bit 5 of the policy byte) until the hold
    // has to evict for its byte bound. A sealed PING is six bytes of input
    // and a datagram of 1200, which is what lets an input of about 26 KB fill
    // 4 MiB. Each admitted flight is fifty PINGs and a whole ClientHello
    // without ECH, which the empty list of policy 0x20 admits; then flight A
    // sends two PINGs and flight B sends PINGs until one more does not fit.
    let sealed = |source: u8, frames: Vec<u8>| Record {
        source,
        steps: 0,
        body: Body::Sealed {
            selector: 0,
            shape: 0,
            frames,
        },
    };
    let ping = |source: u8| sealed(source, vec![0x01]);
    let per_flight = 51 * MIN_INITIAL_DATAGRAM;
    let flights = HOLD_TOTAL_BYTES / per_flight;
    let room = HOLD_TOTAL_BYTES - flights * per_flight;
    let b_fits = room / MIN_INITIAL_DATAGRAM - 2;
    let mut records = Vec::new();
    // The fifty PINGs are one datagram, packet 0, sent fifty times, which the
    // hold reads again each time with the same result. The ClientHello is
    // packet 1: under packet 0, with other bytes, it would be a packet quinn
    // discards as a duplicate.
    for _ in 0..flights {
        records.extend((0..50).map(|_| ping(0)));
        records.push(Record {
            source: 0,
            steps: 0,
            body: Body::Sealed {
                selector: 1 << 2,
                shape: 0,
                frames: crypto_frame_at(0, &named_hello("localhost")),
            },
        });
    }
    records.extend([ping(1), ping(1)]);
    records.extend((0..=b_fits).map(|_| ping(2)));
    let input = hold_input(0x20, &records);
    hold_target::run(&input);
    let source = |index: u16| SocketAddr::from(([127, 0, 0, 1], 40_000 + index));
    assert_eq!(
        run_hold_input(&key, &previous, &input),
        (Screened::Held, vec![(source(1), Dropped::Evicted)]),
        "the seed released-datagrams-wait-at-the-byte-bound"
    );
    std::fs::write(
        directory.join("released-datagrams-wait-at-the-byte-bound"),
        &input,
    )
    .expect("a seed file");
}
