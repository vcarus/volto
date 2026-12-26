use std::collections::HashSet;

use super::super::gf::add_mul;
use super::super::tests::{Rng, symbol_of};
use super::*;

/// The symbol of repair `index` over the window of `sources` from `first`, built here from the
/// code's coefficients, as any sender's would be.
fn repair_of(first: u32, sources: &[&[u8]], index: u8) -> Vec<u8> {
    let size = u32::try_from(sources.len()).expect("at most 64");
    let mut drawn = vec![0; sources.len()];
    coefficients(key(add(first, size - 1), index), &mut drawn);
    let len = sources
        .iter()
        .map(|s| s.len() + 2)
        .max()
        .unwrap_or_default();
    let mut repair = vec![0; len];
    for (source, c) in sources.iter().zip(drawn) {
        let symbol = symbol_of(source);
        add_mul(&mut repair[..symbol.len()], c, &symbol);
    }
    repair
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
    let ring: usize = decoder.slots.iter().map(|s| s.symbol.capacity()).sum();
    let held: usize = decoder.equations.iter().map(|e| e.symbol.capacity()).sum();
    ring + held + decoder.recovered.capacity()
}

#[test]
fn malformed_input_is_ignored_without_growth() {
    let sent: [&[u8]; 2] = [b"first", b"second"];
    let symbol = repair_of(10, &sent, 0);
    let mut decoder = Decoder::default();
    assert!(decoder.source(10, sent[0]).next().is_none());
    let (before, newest) = (footprint(&decoder), decoder.newest);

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
            owned(decoder.repair(SEQ_MASK + 1, 2, 0, &symbol)),
        ),
        ("size of 0", owned(decoder.repair(10, 0, 0, &symbol))),
        ("size of 65", owned(decoder.repair(10, 65, 0, &symbol))),
        ("index of 32", owned(decoder.repair(10, 64, 32, &symbol))),
        ("short symbol", owned(decoder.repair(10, 2, 0, &[1, 2]))),
        ("long symbol", owned(decoder.repair(10, 2, 0, &long))),
    ];
    for (name, recovered) in malformed {
        assert!(recovered.is_empty(), "{name}");
    }
    assert_eq!(footprint(&decoder), before);
    assert_eq!(decoder.newest, newest);
    assert_eq!(decoder.held, 0);

    let recovered = owned(decoder.repair(10, 2, 0, &symbol));
    assert_eq!(recovered, [(11, sent[1].to_vec())]);
}

/// A repair index may pass the window's size up to `MAX_BURST - 1`, as the repairs of a burst alone
/// in its window do: a lone source comes back from its repair of index 2. An index of `MAX_BURST`
/// or more is still refused before any arithmetic, though the trailer cannot carry one.
#[test]
fn a_repair_index_past_the_window_is_taken_below_max_burst() {
    let lone: [&[u8]; 1] = [b"lone"];
    let mut decoder = Decoder::default();
    let recovered = owned(decoder.repair(40, 1, 2, &repair_of(40, &lone, 2)));
    assert_eq!(recovered, [(40, lone[0].to_vec())]);
    let recovered = owned(decoder.repair(41, 1, 31, &repair_of(41, &lone, 31)));
    assert_eq!(recovered, [(41, lone[0].to_vec())]);

    let (before, newest) = (footprint(&decoder), decoder.newest);
    for index in [32, 33, u8::MAX] {
        let symbol = repair_of(42, &lone, index);
        assert!(
            decoder.repair(42, 1, index, &symbol).next().is_none(),
            "{index}"
        );
    }
    assert_eq!((footprint(&decoder), decoder.newest), (before, newest));
    assert_eq!(decoder.held, 0);
}

/// A window of one source at 5, whose repair is its coefficient times `symbol`.
fn recover_one(symbol: &[u8]) -> Recovered {
    let mut c = [0];
    coefficients(key(5, 0), &mut c);
    let repair: Vec<u8> = symbol.iter().map(|&b| mul(c[0], b)).collect();
    let mut decoder = Decoder::default();
    let recovered = owned(decoder.repair(5, 1, 0, &repair));
    assert_eq!(decoder.held, 0, "a solved equation is not held");
    recovered
}

#[test]
fn a_recovered_symbol_must_carry_a_length_that_fits_and_zero_padding() {
    assert_eq!(recover_one(&[0, 3, 7, 8, 9]), [(5, vec![7, 8, 9])]);
    assert_eq!(recover_one(&[0, 1, 7, 0, 0]), [(5, vec![7])]);
    assert!(recover_one(&[0, 4, 7, 8, 9]).is_empty(), "too long");
    assert!(
        recover_one(&[0x05, 0xdc, 7, 8, 9]).is_empty(),
        "far too long"
    );
    assert!(recover_one(&[0, 0, 7, 8, 9]).is_empty(), "empty");
    assert!(recover_one(&[0, 1, 7, 8, 0]).is_empty(), "padding not zero");
}

/// A symbol that fails the check drops every held equation, which may rest on the same input.
#[test]
fn a_failed_recovery_drops_every_equation() {
    let sent: [&[u8]; 2] = [b"one", b"two"];
    let mut decoder = Decoder::default();
    assert!(
        decoder
            .repair(10, 2, 0, &repair_of(10, &sent, 0))
            .next()
            .is_none()
    );
    assert_eq!(decoder.held, 1);
    let mut garbage = repair_of(20, &[b"three"], 0);
    garbage.push(1);
    assert!(decoder.repair(20, 1, 0, &garbage).next().is_none());
    assert_eq!(decoder.held, 0);
    assert!(
        decoder
            .repair(10, 2, 1, &repair_of(10, &sent, 1))
            .next()
            .is_none()
    );
    assert_eq!(decoder.held, 1, "the first equation went");
}

#[test]
fn a_repair_with_no_missing_source_is_not_kept() {
    let sent: [&[u8]; 2] = [b"a", b"bc"];
    let mut decoder = Decoder::default();
    assert!(decoder.source(0, sent[0]).next().is_none());
    assert!(decoder.source(1, sent[1]).next().is_none());
    let before = footprint(&decoder);
    assert!(
        decoder
            .repair(0, 2, 0, &repair_of(0, &sent, 0))
            .next()
            .is_none()
    );
    assert_eq!((decoder.held, footprint(&decoder)), (0, before));
}

#[test]
fn a_recovered_datagram_is_handed_out_once() {
    let sent: [&[u8]; 2] = [b"lost", b"kept"];
    let mut decoder = Decoder::default();
    assert!(decoder.source(1, sent[1]).next().is_none());
    assert_eq!(
        owned(decoder.repair(0, 2, 0, &repair_of(0, &sent, 0))),
        [(0, sent[0].to_vec())]
    );
    assert!(
        decoder
            .repair(0, 2, 1, &repair_of(0, &sent, 1))
            .next()
            .is_none()
    );
    assert!(decoder.source(0, sent[0]).next().is_none());
    assert_eq!(decoder.held, 0);
}

/// A second copy of a repair or a source adds nothing: the repair reduces to no equation.
#[test]
fn duplicates_count_once() {
    let mut rng = Rng::new(2);
    let sent: Vec<Vec<u8>> = (0..3).map(|_| rng.datagram()).collect();
    let sent: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
    let mut decoder = Decoder::default();
    assert!(decoder.source(2, sent[2]).next().is_none());
    assert!(decoder.source(2, sent[2]).next().is_none());
    let first = repair_of(0, &sent, 0);
    assert!(decoder.repair(0, 3, 0, &first).next().is_none());
    assert!(decoder.repair(0, 3, 0, &first).next().is_none());
    assert_eq!(decoder.held, 1);
    let recovered = owned(decoder.repair(0, 3, 1, &repair_of(0, &sent, 1)));
    assert_eq!(recovered, [(0, sent[0].to_vec()), (1, sent[1].to_vec())]);
}

#[test]
fn the_sequence_space_wraps_at_its_width() {
    assert_eq!(SEQ_MASK, (1 << 25) - 1);
    assert!(is_after(0, SEQ_MASK) && !is_after(SEQ_MASK, 0));
    assert!(is_after((1 << 24) - 1, 0) && !is_after(1 << 24, 0));

    let mut rng = Rng::new(3);
    let sent: Vec<Vec<u8>> = (0..4).map(|_| rng.datagram()).collect();
    let sent: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
    let first = SEQ_MASK - 1;
    let mut decoder = Decoder::default();
    assert!(decoder.source(first, sent[0]).next().is_none());
    assert!(decoder.source(1, sent[3]).next().is_none());
    assert_eq!(decoder.newest, Some(1));
    let mut recovered = owned(decoder.repair(first, 4, 0, &repair_of(first, &sent, 0)));
    recovered.extend(owned(decoder.repair(
        first,
        4,
        2,
        &repair_of(first, &sent, 2),
    )));
    recovered.sort();
    assert_eq!(
        recovered,
        [(0, sent[2].to_vec()), (SEQ_MASK, sent[1].to_vec())]
    );
}

#[test]
fn repairs_before_their_sources() {
    let mut rng = Rng::new(4);
    let sent: Vec<Vec<u8>> = (0..4).map(|_| rng.datagram()).collect();
    let sent: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
    let mut decoder = Decoder::default();
    assert!(
        decoder
            .repair(40, 4, 1, &repair_of(40, &sent, 1))
            .next()
            .is_none()
    );
    assert_eq!(decoder.newest, Some(43));
    assert!(decoder.source(40, sent[0]).next().is_none());
    assert!(decoder.source(42, sent[2]).next().is_none());
    assert_eq!(owned(decoder.source(43, sent[3])), [(41, sent[1].to_vec())]);
}

#[test]
fn a_window_that_left_the_ring_is_dropped() {
    let sent: [&[u8]; 2] = [b"one", b"two"];
    let mut decoder = Decoder::default();
    assert!(
        decoder
            .repair(0, 2, 0, &repair_of(0, &sent, 0))
            .next()
            .is_none()
    );
    assert!(decoder.source(129, b"later").next().is_none());
    assert_eq!(decoder.held, 0, "source 0 left, and its equation with it");
    assert!(decoder.source(1, sent[1]).next().is_none());
    assert!(
        decoder
            .repair(0, 2, 1, &repair_of(0, &sent, 1))
            .next()
            .is_none()
    );
}

/// Two equations over sources 127 to 129, all missing, whose pivots are 128 and 129, so both name
/// 127. Source 127 leaves the ring; what the two say about 128 and 129 together stays, so source
/// 129 arriving recovers 128.
#[test]
fn a_source_that_leaves_the_ring_takes_only_what_is_said_of_it() {
    let sent: [&[u8]; 3] = [b"one hundred twenty-seven", b"128", b"129"];
    let mut decoder = Decoder::default();
    for index in 0..2 {
        let symbol = repair_of(127, &sent, index);
        assert!(decoder.repair(127, 3, index, &symbol).next().is_none());
    }
    assert_eq!(decoder.held, 2);
    assert!(decoder.source(255, b"later").next().is_none());
    assert_eq!(decoder.held, 1);
    assert_eq!(
        owned(decoder.source(129, sent[2])),
        [(128, sent[1].to_vec())]
    );
}

/// A million inputs from a window that drifts across the wrap, with random fields, lengths and
/// bytes: the bounds hold after each, no sequence number that arrived or was recovered is
/// recovered again, and every datagram handed out is 1 to `MAX_DATAGRAM` bytes.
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
            let size = if rng.next().is_multiple_of(8) {
                rng.within(0..=MAX_WINDOW + 1)
            } else {
                rng.within(0..=4)
            };
            let size = u8::try_from(size).expect("small");
            let index = u8::try_from(rng.within(0..=33)).expect("small");
            owned(decoder.repair(seq, size, index, &bytes))
        };
        for (seq, datagram) in recovered {
            assert!(
                seen.insert(seq),
                "input {n}: {seq} recovered after it arrived"
            );
            assert!((1..=MAX_DATAGRAM).contains(&datagram.len()));
        }
        assert_eq!(decoder.slots.len(), RING);
        assert_eq!(decoder.equations.len(), RING);
        assert!(decoder.held < RING);
        assert_eq!(decoder.recovered.capacity(), RING);
        assert!(
            decoder
                .slots
                .iter()
                .all(|s| s.symbol.capacity() <= MAX_SYMBOL)
        );
        assert!(
            decoder
                .equations
                .iter()
                .all(|e| e.symbol.capacity() <= MAX_SYMBOL)
        );
    }
}

#[test]
fn repair_with_skips_fill_when_redundant_or_out_of_window_and_fills_once_when_missing() {
    let sent: [&[u8]; 3] = [b"alpha", b"beta", b"gamma"];
    let symbol = repair_of(10, &sent, 0);
    let mut decoder = Decoder::default();

    // All sources present: redundant repair must not invoke `fill`.
    for (offset, datagram) in sent.iter().enumerate() {
        let seq = 10 + u32::try_from(offset).expect("small");
        assert!(decoder.source(seq, datagram).next().is_none());
    }
    let mut calls = 0;
    let recovered = owned(decoder.repair_with(10, 3, 0, symbol.len(), |dst| {
        calls += 1;
        dst.copy_from_slice(&symbol);
    }));
    assert!(recovered.is_empty());
    assert_eq!(calls, 0, "redundant repair must skip fill");

    // Advance the ring past seq 10 so the window is no longer covered: must not invoke `fill`.
    assert!(decoder.source(10 + 200, b"later").next().is_none());
    let recovered = owned(decoder.repair_with(10, 3, 0, symbol.len(), |dst| {
        calls += 1;
        dst.copy_from_slice(&symbol);
    }));
    assert!(recovered.is_empty());
    assert_eq!(calls, 0, "out-of-window repair must skip fill");

    // Missing source in window: `fill` runs exactly once and recovers the absent datagram.
    let mut decoder = Decoder::default();
    assert!(decoder.source(10, sent[0]).next().is_none());
    assert!(decoder.source(12, sent[2]).next().is_none());
    let recovered = owned(decoder.repair_with(10, 3, 0, symbol.len(), |dst| {
        calls += 1;
        dst.copy_from_slice(&symbol);
    }));
    assert_eq!(calls, 1, "useful repair must invoke fill once");
    assert_eq!(recovered, [(11, sent[1].to_vec())]);
}
