//! The body of the fuzz target `obfuscation`, run on stable, and its seeds.

// ---------------------------------------------------------------------------
// The fuzz target `obfuscation`
// ---------------------------------------------------------------------------
//
// The body of `fuzz/fuzz_targets/obfuscation.rs` is a file of its own, which
// this binary compiles as a module, so the target's reader and oracles run
// here on stable: on the seeds written below, on short inputs, and on inputs
// drawn from a fixed seed. An oracle that is wrong for an
// ordinary input fails here rather than in the scheduled fuzz run.

#[path = "../../fuzz/fuzz_targets/obfuscation/body.rs"]
mod obfuscation_target;

use obfuscation_target::Outcomes;
use volto::quic::Unmasking;

/// The record kinds of an `obfuscation` input, in the low two bits of a
/// record's header byte. Written out here rather than taken from the body,
/// so that the seeds are written by a second implementation of the format and
/// read by the one the target uses.
const OBFUSCATION_RAW: u8 = 0;
const OBFUSCATION_BUILT: u8 = 1;
const OBFUSCATION_BURST: u8 = 2;
const OBFUSCATION_BATCH: u8 = 3;

/// The first packet of a built record, in the low two bits of its selector.
const FIRST_INITIAL: u8 = 0;
const LATER_INITIAL: u8 = 1;
const SHORT_HEADER: u8 = 2;
const HANDSHAKE_PACKET: u8 = 3;

/// The damage of a built record, bits 4 to 6 of its selector.
const FLIPPED: u8 = 1 << 4;
const CUT_SHORT: u8 = 2 << 4;
const FLIPPED_BEFORE_THE_MASK: u8 = 3 << 4;
const SENT_AGAIN: u8 = 4 << 4;
const RETIMED: u8 = 5 << 4;

/// Bit 7 of a built record's selector: one second more on the time.
const ODD_SECOND: u8 = 0x80;

/// One record of an `obfuscation` input.
enum Masked {
    /// A datagram as it arrived.
    Raw(Vec<u8>),
    /// A datagram the target builds, masks and damages: `selector` picks the
    /// first packet, the server's connection ID and the damage, `offset` is
    /// the time from the clock in steps of 2 seconds, `position` and `xor`
    /// say where and how the damage lands.
    Built {
        selector: u8,
        offset: i8,
        nonce: u8,
        position: u16,
        xor: u8,
        payload: usize,
    },
    /// First Initials under one first connection ID, 17 for each byte of
    /// `body`, whose tails carry that byte.
    Burst {
        offset: i8,
        nonce: u8,
        body: Vec<u8>,
    },
    /// The datagrams of one receive call, `stride` bytes apart.
    Batch { stride: u16, buffer: Vec<u8> },
}

/// A built record with no damage. The payload is shorter by `nonce` bytes,
/// so that records with other nonces end in other tails, and records with
/// the same arguments build the same datagram.
fn built(selector: u8, offset: i8, nonce: u8) -> Masked {
    Masked::Built {
        selector,
        offset,
        nonce,
        position: 0,
        xor: 0,
        payload: 1178 - usize::from(nonce),
    }
}

/// Encodes `records` in the target's format with the clock byte `clock`.
/// Each record comes with how the clock moves before it: `forward` steps of
/// 8 seconds, or `back` steps of 16.
fn obfuscation_input(clock: u8, records: &[(Clock, Masked)]) -> Vec<u8> {
    let mut input = vec![clock];
    for (moves, record) in records {
        let moves = match *moves {
            Clock::Forward(steps) => {
                assert!(steps < 32, "five bits of steps");
                steps << 2
            }
            Clock::Back(steps) => {
                assert!(steps < 32, "five bits of steps");
                0x80 | (steps << 2)
            }
        };
        match record {
            Masked::Raw(datagram) => {
                input.push(moves | OBFUSCATION_RAW);
                input.extend_from_slice(&u16::try_from(datagram.len()).unwrap().to_be_bytes());
                input.extend_from_slice(datagram);
            }
            Masked::Built {
                selector,
                offset,
                nonce,
                position,
                xor,
                payload,
            } => {
                input.push(moves | OBFUSCATION_BUILT);
                input.extend_from_slice(&[*selector, offset.to_be_bytes()[0], *nonce]);
                input.extend_from_slice(&position.to_be_bytes());
                input.push(*xor);
                input.extend_from_slice(&u16::try_from(*payload).unwrap().to_be_bytes());
                input.extend((0..*payload).map(|index| (index % 251) as u8));
            }
            Masked::Burst {
                offset,
                nonce,
                body,
            } => {
                input.push(moves | OBFUSCATION_BURST);
                input.extend_from_slice(&[
                    offset.to_be_bytes()[0],
                    *nonce,
                    u8::try_from(body.len()).unwrap(),
                ]);
                input.extend_from_slice(body);
            }
            Masked::Batch { stride, buffer } => {
                input.push(moves | OBFUSCATION_BATCH);
                input.extend_from_slice(&stride.to_be_bytes());
                input.extend_from_slice(&u16::try_from(buffer.len()).unwrap().to_be_bytes());
                input.extend_from_slice(buffer);
            }
        }
    }
    input
}

/// How the clock moves before a record.
#[derive(Clone, Copy)]
enum Clock {
    Forward(u8),
    Back(u8),
}

/// The clock does not move.
const STILL: Clock = Clock::Forward(0);

/// Two hundred and forty-eight seconds forward, past the window of 120.
const PAST_THE_WINDOW: Clock = Clock::Forward(31);

/// A clock in 2027.
const IN_2027: u8 = 0x6b;

/// `length` bytes whose first packet is a version 1 long header with the
/// first byte `first`, addressed to `id`.
fn long_packet(first: u8, id: &[u8], length: usize) -> Vec<u8> {
    let mut datagram = vec![first, 0, 0, 0, 1, u8::try_from(id.len()).unwrap()];
    datagram.extend_from_slice(id);
    datagram.resize(length, 0x5a);
    datagram
}

/// `length` bytes whose first packet is a short header addressed to `id`.
fn short_packet(id: &[u8], length: usize) -> Vec<u8> {
    let mut datagram = vec![0x41];
    datagram.extend_from_slice(id);
    datagram.resize(length, 0xa5);
    datagram
}

/// `datagram` masked under the target's key.
fn masked(datagram: Vec<u8>) -> Vec<u8> {
    let mut datagram = datagram;
    Unmasking::new().mask(&mut datagram);
    datagram
}

/// The seeds of the `obfuscation` target, each with the outcomes its input
/// was built for.
fn obfuscation_seeds() -> Vec<(&'static str, Vec<u8>, Outcomes)> {
    let server = Unmasking::SERVER_IDS;
    let noise = {
        let mut noise: Vec<u8> = (0..1200).map(|index| (index % 251) as u8).collect();
        noise[..5].copy_from_slice(&[0xc3, 0xff, 0xff, 0xff, 0xff]);
        noise
    };
    let none = Outcomes::default();
    vec![
        (
            "plain-initial",
            obfuscation_input(
                IN_2027,
                &[(STILL, Masked::Raw(long_packet(0xc0, &[9; 8], 1200)))],
            ),
            Outcomes {
                plain: 1,
                ..none.clone()
            },
        ),
        (
            "plain-short-header-for-the-server",
            obfuscation_input(
                IN_2027,
                &[(STILL, Masked::Raw(short_packet(&server[0], 60)))],
            ),
            Outcomes {
                plain: 1,
                ..none.clone()
            },
        ),
        (
            "noise",
            obfuscation_input(IN_2027, &[(STILL, Masked::Raw(noise.clone()))]),
            Outcomes {
                unidentified: 1,
                ..none.clone()
            },
        ),
        (
            "a-first-initial",
            obfuscation_input(IN_2027, &[(STILL, built(FIRST_INITIAL, 0, 1))]),
            Outcomes {
                admitted: 1,
                ..none.clone()
            },
        ),
        (
            "a-first-initial-sent-again",
            obfuscation_input(
                IN_2027,
                &[
                    (STILL, built(FIRST_INITIAL, 0, 1)),
                    (STILL, built(FIRST_INITIAL | SENT_AGAIN, 0, 1)),
                ],
            ),
            Outcomes {
                admitted: 1,
                refused_replay: 1,
                ..none.clone()
            },
        ),
        (
            "first-initials-at-both-edges-of-the-window",
            obfuscation_input(
                IN_2027,
                &[
                    (STILL, built(FIRST_INITIAL, 60, 1)),
                    (STILL, built(FIRST_INITIAL, -60, 2)),
                    (STILL, built(FIRST_INITIAL | ODD_SECOND, 60, 3)),
                    (STILL, built(FIRST_INITIAL | ODD_SECOND, -61, 4)),
                ],
            ),
            Outcomes {
                admitted: 2,
                refused_time: 2,
                ..none.clone()
            },
        ),
        (
            "a-first-initial-with-its-time-changed",
            obfuscation_input(
                IN_2027,
                &[(
                    STILL,
                    Masked::Built {
                        selector: FIRST_INITIAL | RETIMED,
                        offset: 0,
                        nonce: 1,
                        position: 3,
                        xor: 1,
                        payload: 1178,
                    },
                )],
            ),
            Outcomes {
                refused_hmac: 1,
                ..none.clone()
            },
        ),
        (
            // The length byte 16 XOR 0x18 is 8.
            "a-first-initial-whose-connection-id-is-eight-bytes",
            obfuscation_input(
                IN_2027,
                &[(
                    STILL,
                    Masked::Built {
                        selector: FIRST_INITIAL | FLIPPED_BEFORE_THE_MASK,
                        offset: 0,
                        nonce: 1,
                        position: 5,
                        xor: 0x18,
                        payload: 1178,
                    },
                )],
            ),
            Outcomes {
                refused_length: 1,
                ..none.clone()
            },
        ),
        (
            "an-initial-for-the-server",
            obfuscation_input(IN_2027, &[(STILL, built(LATER_INITIAL | (1 << 2), 0, 0))]),
            Outcomes {
                unmasked: 1,
                ..none.clone()
            },
        ),
        (
            "a-short-header-for-the-server",
            obfuscation_input(IN_2027, &[(STILL, built(SHORT_HEADER | (2 << 2), 0, 0))]),
            Outcomes {
                unmasked: 1,
                ..none.clone()
            },
        ),
        (
            "a-handshake-packet-for-the-server",
            obfuscation_input(
                IN_2027,
                &[(STILL, built(HANDSHAKE_PACKET | (3 << 2), 0, 0))],
            ),
            Outcomes {
                unmasked: 1,
                ..none.clone()
            },
        ),
        (
            "a-first-initial-with-its-tail-changed",
            obfuscation_input(
                IN_2027,
                &[(
                    STILL,
                    Masked::Built {
                        selector: FIRST_INITIAL | FLIPPED,
                        offset: 0,
                        nonce: 1,
                        position: 1199,
                        xor: 1,
                        payload: 1178,
                    },
                )],
            ),
            Outcomes {
                unidentified: 1,
                ..none.clone()
            },
        ),
        (
            "a-first-initial-cut-short",
            obfuscation_input(
                IN_2027,
                &[(
                    STILL,
                    Masked::Built {
                        selector: FIRST_INITIAL | CUT_SHORT,
                        offset: 0,
                        nonce: 1,
                        position: 600,
                        xor: 0,
                        payload: 1178,
                    },
                )],
            ),
            Outcomes {
                unidentified: 1,
                ..none.clone()
            },
        ),
        (
            "the-set-of-tails-filled-and-refused-past-its-bound",
            obfuscation_input(
                IN_2027,
                &[(
                    STILL,
                    // 241 bytes of 17 datagrams are 4097.
                    Masked::Burst {
                        offset: 0,
                        nonce: 7,
                        body: (0..=240).collect(),
                    },
                )],
            ),
            Outcomes {
                admitted: Unmasking::MAX_TAILS,
                refused_full: 1,
                ..none.clone()
            },
        ),
        (
            // The second burst ends in the same tails as the first, which
            // have left the set by then.
            "the-set-of-tails-let-go-past-the-window",
            obfuscation_input(
                IN_2027,
                &[
                    (
                        STILL,
                        Masked::Burst {
                            offset: 0,
                            nonce: 7,
                            body: vec![1],
                        },
                    ),
                    (
                        PAST_THE_WINDOW,
                        Masked::Burst {
                            offset: 0,
                            nonce: 7,
                            body: vec![1],
                        },
                    ),
                ],
            ),
            Outcomes {
                admitted: 34,
                evicted: 17,
                ..none.clone()
            },
        ),
        (
            // The time of a short header's connection ID is its bytes 1 to
            // 4, in a datagram of 9 bytes when the payload is empty.
            "a-short-header-whose-connection-id-changed",
            obfuscation_input(
                IN_2027,
                &[(
                    STILL,
                    Masked::Built {
                        selector: SHORT_HEADER | RETIMED,
                        offset: 0,
                        nonce: 0,
                        position: 3,
                        xor: 1,
                        payload: 0,
                    },
                )],
            ),
            Outcomes {
                unidentified: 1,
                ..none.clone()
            },
        ),
        (
            // Two equal bytes of a burst send the same datagrams twice.
            "a-burst-that-sends-its-datagrams-twice",
            obfuscation_input(
                IN_2027,
                &[(
                    STILL,
                    Masked::Burst {
                        offset: 0,
                        nonce: 7,
                        body: vec![5, 5],
                    },
                )],
            ),
            Outcomes {
                admitted: 17,
                refused_replay: 17,
                ..none.clone()
            },
        ),
        (
            // After the clock moves back, the first datagram is admitted a
            // second time, which D142 accepts.
            "a-first-initial-again-after-the-clock-moved-back",
            obfuscation_input(
                IN_2027,
                &[
                    (STILL, built(FIRST_INITIAL, 0, 1)),
                    (PAST_THE_WINDOW, built(FIRST_INITIAL, 0, 2)),
                    (Clock::Back(16), built(FIRST_INITIAL, 4, 1)),
                ],
            ),
            Outcomes {
                admitted: 3,
                evicted: 1,
                ..none.clone()
            },
        ),
        (
            "first-initials-across-the-wrap-of-the-clock",
            obfuscation_input(
                0xff,
                &[
                    (STILL, built(FIRST_INITIAL, 0, 1)),
                    (PAST_THE_WINDOW, built(FIRST_INITIAL, 60, 2)),
                    (PAST_THE_WINDOW, built(FIRST_INITIAL, 0, 3)),
                ],
            ),
            Outcomes {
                admitted: 3,
                evicted: 2,
                ..none.clone()
            },
        ),
        (
            "a-gro-batch",
            obfuscation_input(
                IN_2027,
                &[(
                    STILL,
                    Masked::Batch {
                        stride: 100,
                        buffer: [
                            masked(short_packet(&server[0], 100)),
                            masked(long_packet(0xc0, &server[1], 100)),
                            noise[..100].to_vec(),
                            masked(short_packet(&server[2], 60)),
                        ]
                        .concat(),
                    },
                )],
            ),
            Outcomes {
                unmasked: 3,
                unidentified: 1,
                ..none
            },
        ),
    ]
}

/// Writes the seed corpus of `fuzz/fuzz_targets/obfuscation.rs`, and pins
/// what each seed was built to reach.
///
/// The target builds valid masked datagrams from its own input, so a run
/// reaches the layer's paths without seeds; these give a local run a corpus
/// that covers each path from the start. Each seed is run through the
/// target's body, oracles included, and its outcomes asserted. `fuzz/corpus/`
/// is gitignored, so this runs with every `cargo test`, as the seeds of the
/// `gate` and `hold` targets do.
#[test]
fn the_obfuscation_fuzz_seed_corpus_is_written_with_the_outcomes_it_was_built_for() {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/obfuscation");
    std::fs::create_dir_all(&directory).expect("a corpus directory to write seeds into");
    for (name, input, outcomes) in obfuscation_seeds() {
        assert_eq!(obfuscation_target::run(&input), outcomes, "the seed {name}");
        std::fs::write(directory.join(name), &input).expect("a seed file");
    }
}

/// A record of an `obfuscation` input with every field drawn by `draw`, and
/// the clock move before it. A burst is drawn short, as the random bytes
/// below draw it.
fn drawn_record(draw: &mut impl FnMut() -> u64) -> (Clock, Masked) {
    let steps = (draw() % 32) as u8;
    let moves = if draw().is_multiple_of(4) {
        Clock::Back(steps)
    } else {
        Clock::Forward(steps)
    };
    let bytes = |draw: &mut dyn FnMut() -> u64, length: usize| -> Vec<u8> {
        (0..length).map(|_| draw() as u8).collect()
    };
    let record = match draw() % 4 {
        0 => {
            let length = (draw() % 80) as usize;
            Masked::Raw(bytes(draw, length))
        }
        1 => Masked::Built {
            selector: draw() as u8,
            offset: ((draw() % 140) as i16 - 70) as i8,
            nonce: (draw() % 4) as u8,
            position: draw() as u16,
            xor: draw() as u8,
            payload: (draw() % 80) as usize,
        },
        2 => Masked::Burst {
            offset: ((draw() % 140) as i16 - 70) as i8,
            nonce: (draw() % 4) as u8,
            // Few values, so that a byte repeats and replays its datagrams.
            body: (0..draw() % 4).map(|_| (draw() % 6) as u8).collect(),
        },
        _ => {
            let length = (draw() % 200) as usize;
            Masked::Batch {
                stride: (draw() % 70) as u16,
                buffer: bytes(draw, length),
            }
        }
    };
    (moves, record)
}

/// The target's body holds on the empty input, on every input of one byte
/// and every second byte after three clock bytes, and on inputs drawn from a
/// fixed seed: random bytes, records with random fields, and the seeds with
/// bytes changed, which is how a fuzzer starts from them.
#[test]
fn the_obfuscation_fuzz_target_holds_on_short_and_drawn_inputs() {
    assert_eq!(obfuscation_target::run(&[]), Outcomes::default());
    for first in 0..=u8::MAX {
        assert_eq!(obfuscation_target::run(&[first]), Outcomes::default());
        for clock in [0, IN_2027, 0xff] {
            obfuscation_target::run(&[clock, first]);
        }
    }

    // xorshift64, so the draw is the same on every run.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut draw = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..200 {
        let length = (draw() % 600) as usize;
        let input: Vec<u8> = (0..length).map(|_| draw() as u8).collect();
        obfuscation_target::run(&input);
    }
    let mut reached = Outcomes::default();
    for _ in 0..1500 {
        let records: Vec<(Clock, Masked)> =
            (0..=draw() % 8).map(|_| drawn_record(&mut draw)).collect();
        let outcomes = obfuscation_target::run(&obfuscation_input(draw() as u8, &records));
        reached.plain += outcomes.plain;
        reached.unidentified += outcomes.unidentified;
        reached.unmasked += outcomes.unmasked;
        reached.admitted += outcomes.admitted;
        reached.refused_length += outcomes.refused_length;
        reached.refused_hmac += outcomes.refused_hmac;
        reached.refused_time += outcomes.refused_time;
        reached.refused_replay += outcomes.refused_replay;
        reached.evicted += outcomes.evicted;
    }
    // The drawn records reach every outcome but a full set, which the seed
    // that fills it reaches.
    for (outcome, count) in [
        ("plain", reached.plain),
        ("unidentified", reached.unidentified),
        ("unmasked", reached.unmasked),
        ("admitted", reached.admitted),
        ("refused for its length", reached.refused_length),
        ("refused for its tag", reached.refused_hmac),
        ("refused for its time", reached.refused_time),
        ("refused as a replay", reached.refused_replay),
        ("evicted", reached.evicted),
    ] {
        assert!(count > 0, "no drawn datagram was {outcome}: {reached:?}");
    }
    // Not the seed that fills the set: each of its runs is four thousand
    // datagrams, and the seed test runs it once.
    let seeds: Vec<Vec<u8>> = obfuscation_seeds()
        .into_iter()
        .filter(|(name, _, _)| !name.contains("filled"))
        .map(|(_, input, _)| input)
        .collect();
    for round in 0..1000 {
        let mut input = seeds[round % seeds.len()].clone();
        for _ in 0..=draw() % 4 {
            let at = (draw() % input.len() as u64) as usize;
            input[at] ^= (draw() as u8).max(1);
        }
        obfuscation_target::run(&input);
    }
}
