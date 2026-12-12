use std::collections::HashSet;

use super::super::code::coefficient;
use super::super::encoder::Encoder;
use super::super::gf::mul;
use super::super::tests::Rng;
use super::*;

/// Encodes `sent` as one block that plans `planned` repairs, and returns them as index and symbol.
fn encode(sent: &[Vec<u8>], planned: u8) -> Vec<(u8, Vec<u8>)> {
    let mut encoder = Encoder::default();
    encoder.open(planned);
    for datagram in sent {
        encoder.push(datagram);
    }
    encoder
        .close()
        .map(|repair| (repair.index, repair.symbol.to_vec()))
        .collect()
}

/// What a call recovered, each datagram with its sequence number.
type Recovered = Vec<(u32, Vec<u8>)>;

fn owned<'a>(recovered: impl Iterator<Item = (u32, &'a [u8])>) -> Recovered {
    recovered
        .map(|(seq, datagram)| (seq, datagram.to_vec()))
        .collect()
}

/// The bytes the decoder has allocated for symbols and results.
fn footprint(decoder: &Decoder) -> usize {
    let ring: usize = decoder.ring.slots.iter().map(|s| s.symbol.capacity()).sum();
    let held: usize = decoder.held.iter().map(|h| h.symbol.capacity()).sum();
    ring + held + decoder.recovered.capacity()
}

fn held(decoder: &Decoder) -> usize {
    decoder.held.iter().filter(|h| !h.symbol.is_empty()).count()
}

#[test]
fn malformed_input_is_ignored_without_growth() {
    let sent = [b"first".to_vec(), b"second".to_vec()];
    let repairs = encode(&sent, 32);
    let mut decoder = Decoder::default();
    assert!(decoder.source(10, &sent[0]).next().is_none());
    let (before, newest) = (footprint(&decoder), decoder.ring.newest);

    let symbol = &repairs[0].1;
    let long = vec![0; MAX_SYMBOL + 1];
    let malformed: [(&str, Recovered); 9] = [
        (
            "source past the space",
            owned(decoder.source(SEQ_MASK + 1, b"x")),
        ),
        ("empty source", owned(decoder.source(12, &[]))),
        (
            "long source",
            owned(decoder.source(12, &[0; MAX_DATAGRAM + 1])),
        ),
        (
            "repair past the space",
            owned(decoder.repair(SEQ_MASK + 1, 2, 0, symbol)),
        ),
        ("k of 0", owned(decoder.repair(10, 0, 0, symbol))),
        ("k of 33", owned(decoder.repair(10, 33, 0, symbol))),
        ("index of 32", owned(decoder.repair(10, 2, 32, symbol))),
        ("short symbol", owned(decoder.repair(10, 2, 0, &[1, 2]))),
        ("long symbol", owned(decoder.repair(10, 2, 0, &long))),
    ];
    for (name, recovered) in malformed {
        assert!(recovered.is_empty(), "{name}");
    }
    assert_eq!(footprint(&decoder), before);
    assert_eq!(decoder.ring.newest, newest);
    assert_eq!(held(&decoder), 0);

    let recovered = owned(decoder.repair(10, 2, 0, symbol));
    assert_eq!(recovered, [(11, sent[1].clone())]);
}

/// A one-source block, whose repair `coefficient(0, 0)` times `symbol` recovers `symbol`.
fn recover_one(symbol: &[u8]) -> Recovered {
    let repair: Vec<u8> = symbol.iter().map(|&b| mul(coefficient(0, 0), b)).collect();
    let mut decoder = Decoder::default();
    let recovered = owned(decoder.repair(5, 1, 0, &repair));
    assert_eq!(held(&decoder), 0, "a decoding drops its repairs");
    recovered
}

#[test]
fn a_recovered_length_field_must_fit_its_symbol() {
    assert_eq!(recover_one(&[0, 3, 7, 8, 9]), [(5, vec![7, 8, 9])]);
    assert_eq!(recover_one(&[0, 1, 7, 0, 0]), [(5, vec![7])]);
    assert!(recover_one(&[0, 4, 7, 8, 9]).is_empty());
    assert!(recover_one(&[0x05, 0xdc, 7, 8, 9]).is_empty());
    assert!(recover_one(&[0, 0, 7, 8, 9]).is_empty());
}

#[test]
fn a_repair_for_a_complete_block_is_not_kept() {
    let sent = [b"a".to_vec(), b"bc".to_vec()];
    let repairs = encode(&sent, 32);
    let mut decoder = Decoder::default();
    assert!(decoder.source(0, &sent[0]).next().is_none());
    assert!(decoder.source(1, &sent[1]).next().is_none());
    let before = footprint(&decoder);
    assert!(decoder.repair(0, 2, 0, &repairs[0].1).next().is_none());
    assert_eq!((held(&decoder), footprint(&decoder)), (0, before));
}

#[test]
fn a_recovered_datagram_is_handed_out_once() {
    let sent = [b"lost".to_vec(), b"kept".to_vec()];
    let repairs = encode(&sent, 32);
    let mut decoder = Decoder::default();
    assert!(decoder.source(1, &sent[1]).next().is_none());
    assert_eq!(
        owned(decoder.repair(0, 2, 0, &repairs[0].1)),
        [(0, sent[0].clone())]
    );
    assert!(decoder.repair(0, 2, 1, &repairs[1].1).next().is_none());
    assert!(decoder.source(0, &sent[0]).next().is_none());
    assert_eq!(held(&decoder), 0);
}

#[test]
fn duplicates_count_once() {
    let mut rng = Rng::new(2);
    let sent: Vec<Vec<u8>> = (0..3).map(|_| rng.datagram()).collect();
    let repairs = encode(&sent, 32);
    let mut decoder = Decoder::default();
    assert!(decoder.source(2, &sent[2]).next().is_none());
    assert!(decoder.source(2, &sent[2]).next().is_none());
    assert!(decoder.repair(0, 3, 0, &repairs[0].1).next().is_none());
    assert!(decoder.repair(0, 3, 0, &repairs[0].1).next().is_none());
    assert_eq!(held(&decoder), 1);
    let recovered = owned(decoder.repair(0, 3, 1, &repairs[1].1));
    assert_eq!(recovered, [(0, sent[0].clone()), (1, sent[1].clone())]);
}

#[test]
fn the_sequence_space_wraps_at_its_width() {
    assert_eq!(SEQ_MASK, (1 << 25) - 1);
    assert!(is_after(0, SEQ_MASK) && !is_after(SEQ_MASK, 0));
    assert!(is_after((1 << 24) - 1, 0) && !is_after(1 << 24, 0));

    let mut rng = Rng::new(3);
    let sent: Vec<Vec<u8>> = (0..4).map(|_| rng.datagram()).collect();
    let repairs = encode(&sent, 32);
    let first = SEQ_MASK - 1;
    let mut decoder = Decoder::default();
    assert!(decoder.source(first, &sent[0]).next().is_none());
    assert!(decoder.source(1, &sent[3]).next().is_none());
    assert_eq!(decoder.ring.newest, Some(1));
    let mut recovered = owned(decoder.repair(first, 4, 0, &repairs[0].1));
    recovered.extend(owned(decoder.repair(first, 4, 2, &repairs[2].1)));
    assert_eq!(
        recovered,
        [(SEQ_MASK, sent[1].clone()), (0, sent[2].clone())]
    );
}

#[test]
fn reordered_symbols_recover_each_lost_source_once() {
    for seed in 0..50 {
        let mut rng = Rng::new(seed);
        let sent: Vec<Vec<u8>> = (0..8).map(|_| rng.datagram()).collect();
        let repairs = encode(&sent, 32);
        let mut order: Vec<usize> = (0..16).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, rng.within(0..=i));
        }
        let first = 1000;
        let mut decoder = Decoder::default();
        let mut got = HashSet::new();
        for &symbol in &order[..8] {
            let recovered = match symbol {
                i @ 0..8 => {
                    let seq = first + u32::try_from(i).expect("below 8");
                    got.insert(seq);
                    owned(decoder.source(seq, &sent[i]))
                }
                i => owned(decoder.repair(first, 8, repairs[i - 8].0, &repairs[i - 8].1)),
            };
            for (seq, datagram) in recovered {
                assert!(got.insert(seq), "seed {seed}: {seq} twice");
                let i = usize::try_from(seq - first).expect("in the block");
                assert_eq!(datagram, sent[i], "seed {seed}");
            }
        }
        assert_eq!(got.len(), 8, "seed {seed}");
    }
}

#[test]
fn repairs_before_their_sources() {
    let mut rng = Rng::new(4);
    let sent: Vec<Vec<u8>> = (0..4).map(|_| rng.datagram()).collect();
    let repairs = encode(&sent, 16);
    assert_eq!(repairs.len(), 2);
    let mut decoder = Decoder::default();
    assert!(decoder.repair(40, 4, 1, &repairs[1].1).next().is_none());
    assert_eq!(decoder.ring.newest, Some(43));
    assert!(decoder.source(40, &sent[0]).next().is_none());
    assert!(decoder.source(42, &sent[2]).next().is_none());
    assert_eq!(owned(decoder.source(43, &sent[3])), [(41, sent[1].clone())]);
}

#[test]
fn a_block_that_left_the_ring_is_dropped() {
    let sent = [b"one".to_vec(), b"two".to_vec()];
    let repairs = encode(&sent, 32);
    let mut decoder = Decoder::default();
    assert!(decoder.repair(0, 2, 0, &repairs[0].1).next().is_none());
    assert!(
        decoder
            .source(u32::from(RING) + 1, b"later")
            .next()
            .is_none()
    );
    assert!(decoder.source(1, &sent[1]).next().is_none());
    assert!(decoder.repair(0, 2, 1, &repairs[1].1).next().is_none());
}

#[test]
fn a_full_store_of_repairs_lets_the_oldest_block_go() {
    let mut decoder = Decoder::default();
    for first in (0..64).rev() {
        for len in [3, 4] {
            assert!(decoder.repair(first, 2, 0, &vec![0; len]).next().is_none());
        }
    }
    let from = |decoder: &Decoder, first| {
        decoder
            .held
            .iter()
            .filter(|h| {
                h.of(Block {
                    first,
                    k: 2,
                    len: 3,
                }) || h.of(Block {
                    first,
                    k: 2,
                    len: 4,
                })
            })
            .count()
    };
    assert_eq!((held(&decoder), from(&decoder, 0)), (HELD, 2));
    assert!(decoder.repair(64, 2, 0, &[0; 5]).next().is_none());
    assert_eq!((held(&decoder), from(&decoder, 0)), (HELD, 1));
}

/// A million inputs from a window that drifts across the wrap: the bounds hold after each, and no
/// sequence number that arrived or was recovered is recovered again.
#[test]
fn memory_stays_bounded_over_a_million_random_inputs() {
    let mut rng = Rng::new(5);
    let mut decoder = Decoder::default();
    let mut seen = HashSet::new();
    let start = SEQ_MASK - 50_000;
    for n in 0..1_000_000u32 {
        let drift = add(start, n / 8);
        let seq = add(drift, u32::try_from(rng.within(0..=300)).expect("small"));
        let len = if rng.next().is_multiple_of(16) {
            rng.within(0..=MAX_SYMBOL + 1)
        } else {
            rng.within(0..=40)
        };
        let bytes: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
        let recovered = if rng.next().is_multiple_of(2) {
            if (1..=MAX_DATAGRAM).contains(&len) {
                seen.insert(seq);
            }
            owned(decoder.source(seq, &bytes))
        } else {
            let k = u8::try_from(rng.within(0..=4)).expect("small");
            let index = u8::try_from(rng.within(0..=33)).expect("small");
            owned(decoder.repair(seq, k, index, &bytes))
        };
        for (seq, datagram) in recovered {
            assert!(
                seen.insert(seq),
                "input {n}: {seq} recovered after it arrived"
            );
            assert!((1..=MAX_DATAGRAM).contains(&datagram.len()));
        }
        assert_eq!(decoder.ring.slots.len(), usize::from(RING));
        assert_eq!(decoder.held.len(), HELD);
        assert_eq!(decoder.recovered.capacity(), usize::from(RING));
        assert!(
            decoder
                .ring
                .slots
                .iter()
                .all(|s| s.symbol.capacity() <= MAX_SYMBOL)
        );
        assert!(
            decoder
                .held
                .iter()
                .all(|h| h.symbol.capacity() <= MAX_SYMBOL)
        );
    }
}
