//! The encoder and the decoder together: the code's recovery from any k survivors, and a long run
//! under the loss of recorded lines. Also the helpers the other test modules of `fec` share.

use std::collections::HashSet;

use proptest::prelude::*;

use super::encoder::Encoder;
use super::{Decoder, MAX_DATAGRAM, MAX_K, add, distance};

/// A splitmix64 generator, so a test's inputs follow from its seed.
pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(super) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `range`.
    pub(super) fn within(&mut self, range: std::ops::RangeInclusive<usize>) -> usize {
        let span = u64::try_from(range.end() - range.start() + 1).expect("a usize fits a u64");
        range.start() + usize::try_from(self.next() % span).expect("below a usize")
    }

    /// A datagram of mixed length: the shortest, the longest, or anything between.
    pub(super) fn datagram(&mut self) -> Vec<u8> {
        let len = match self.next() % 4 {
            0 => 1,
            1 => MAX_DATAGRAM,
            _ => self.within(1..=MAX_DATAGRAM),
        };
        (0..len).map(|_| self.next().to_le_bytes()[0]).collect()
    }
}

/// The fates of a fixture file, `1` arrived and `0` lost.
pub(super) fn fixture(name: &str) -> Vec<bool> {
    let path = format!("{}/tests/fixtures/fec/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path}: {error}"))
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| match byte {
            b'1' => true,
            b'0' => false,
            other => panic!("{path}: byte {other}"),
        })
        .collect()
}

/// A receiver that checks what the decoder hands out against what was sent.
struct Receiver<'a> {
    decoder: Decoder,
    sent: &'a [Vec<u8>],
    start: u32,
    /// Whether each datagram arrived or was recovered.
    got: Vec<bool>,
}

impl<'a> Receiver<'a> {
    fn new(sent: &'a [Vec<u8>], start: u32) -> Self {
        Self {
            decoder: Decoder::default(),
            sent,
            start,
            got: vec![false; sent.len()],
        }
    }

    fn position(&self, seq: u32) -> usize {
        usize::try_from(distance(self.start, seq)).expect("a u32 fits a usize")
    }

    fn source(&mut self, seq: u32) {
        let n = self.position(seq);
        self.got[n] = true;
        let recovered: Vec<(u32, Vec<u8>)> = self
            .decoder
            .source(seq, &self.sent[n])
            .map(|(seq, datagram)| (seq, datagram.to_vec()))
            .collect();
        self.check(recovered);
    }

    fn repair(&mut self, first: u32, k: u8, index: u8, symbol: &[u8]) {
        let recovered: Vec<(u32, Vec<u8>)> = self
            .decoder
            .repair(first, k, index, symbol)
            .map(|(seq, datagram)| (seq, datagram.to_vec()))
            .collect();
        self.check(recovered);
    }

    fn check(&mut self, recovered: Vec<(u32, Vec<u8>)>) {
        for (seq, datagram) in recovered {
            let n = self.position(seq);
            assert!(n < self.sent.len(), "recovered {seq}, which was never sent");
            assert!(
                !self.got[n],
                "recovered {seq}, which arrived or was recovered before"
            );
            assert_eq!(datagram, self.sent[n], "recovered {seq} wrong");
            self.got[n] = true;
        }
    }

    fn missing(&self) -> usize {
        self.got.iter().filter(|got| !**got).count()
    }
}

/// Sends `sent` from sequence number `start` in blocks of the sizes `size` draws, each planning
/// `repairs` when full, through a line on which the n-th datagram arrives when `fates` says so.
/// Returns the sources neither arrived nor recovered.
fn carry(
    sent: &[Vec<u8>],
    start: u32,
    repairs: u8,
    mut size: impl FnMut() -> usize,
    mut fates: impl Iterator<Item = bool>,
) -> usize {
    let mut receiver = Receiver::new(sent, start);
    let mut encoder = Encoder::default();
    let (mut first, mut target) = (start, size());
    for (seq, datagram) in (0..).map(|n| add(start, n)).zip(sent) {
        if encoder.sources() == 0 {
            encoder.open(repairs);
        }
        encoder.push(datagram);
        if fates.next().expect("enough fates") {
            receiver.source(seq);
        }
        if usize::from(encoder.sources()) == target {
            for repair in encoder.close() {
                if fates.next().expect("enough fates") {
                    receiver.repair(first, repair.k, repair.index, repair.symbol);
                }
            }
            (first, target) = (add(seq, 1), size());
        }
    }
    receiver.missing()
}

#[test]
fn every_choice_of_k_survivors_recovers_the_block_for_k_up_to_6() {
    let mut rng = Rng::new(1);
    for k in 1..=6u8 {
        for r in 1..=k {
            let symbols = k + r;
            for survivors in (0u32..1 << symbols).filter(|mask| mask.count_ones() == u32::from(k)) {
                let sent: Vec<Vec<u8>> = (0..k).map(|_| rng.datagram()).collect();
                block(&sent, r, |i| survivors >> i & 1 == 1);
            }
        }
    }
}

proptest! {
    #[test]
    fn any_k_survivors_recover_the_block(k in 1..=32u8, seed: u64) {
        let mut rng = Rng::new(seed);
        let r = u8::try_from(rng.within(1..=usize::from(k))).expect("at most 32");
        let sent: Vec<Vec<u8>> = (0..k).map(|_| rng.datagram()).collect();
        let mut order: Vec<u8> = (0..k + r).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, rng.within(0..=i));
        }
        let survivors: HashSet<u8> = order[..usize::from(k)].iter().copied().collect();
        block(&sent, r, |i| survivors.contains(&i));
    }
}

/// Encodes one block of `sent` with `r` repairs and gives the decoder the symbols `survives` keeps,
/// sources first, then asserts that every lost source came back.
fn block(sent: &[Vec<u8>], r: u8, survives: impl Fn(u8) -> bool) {
    let k = u8::try_from(sent.len()).expect("at most 32");
    let planned = u8::try_from(usize::from(r) * MAX_K / usize::from(k)).expect("at most 32");
    let mut encoder = Encoder::default();
    encoder.open(planned);
    for datagram in sent {
        encoder.push(datagram);
    }
    let repairs: Vec<(u8, Vec<u8>)> = encoder
        .close()
        .map(|repair| {
            assert_eq!(repair.k, k);
            (repair.index, repair.symbol.to_vec())
        })
        .collect();
    assert_eq!(
        repairs.len(),
        usize::from(r),
        "repairs for k = {k}, planned {planned}"
    );

    let start = super::SEQ_MASK - 3;
    let mut receiver = Receiver::new(sent, start);
    for (i, seq) in (0..k).map(|i| (i, add(start, u32::from(i)))) {
        if survives(i) {
            receiver.source(seq);
        }
    }
    for (index, symbol) in &repairs {
        if survives(k + index) {
            receiver.repair(start, k, *index, symbol);
        }
    }
    assert_eq!(receiver.missing(), 0, "k = {k}, r = {r}");
}

/// The fixtures as the line, with full blocks and every repair planned. The oracles are in
/// [`Receiver::check`]; the share still missing is bounded on the independent line alone.
#[test]
fn the_recorded_lines_with_full_blocks() {
    let fates = fixture("independent-27-percent.txt");
    let sent = datagrams(fates.len() / 2, 7);
    let missing = carry(
        &sent,
        super::SEQ_MASK - 999,
        32,
        || MAX_K,
        fates.into_iter(),
    );
    assert!(
        missing * 100 < sent.len(),
        "{missing} of {} missing",
        sent.len()
    );

    let fates = fixture("runs-33-percent.txt");
    carry(
        &datagrams(fates.len() / 2, 8),
        0,
        32,
        || MAX_K,
        fates.into_iter(),
    );
}

/// The fixtures as the line, with blocks closed at random sizes.
#[test]
fn the_recorded_lines_with_blocks_of_random_size() {
    for name in ["independent-27-percent.txt", "runs-33-percent.txt"] {
        let fates = fixture(name);
        let mut rng = Rng::new(9);
        carry(
            &datagrams(fates.len() / 2, 10),
            5,
            32,
            || rng.within(1..=MAX_K),
            fates.into_iter(),
        );
    }
}

/// `count` datagrams of lengths up to 400, so a long run stays quick in a debug build.
fn datagrams(count: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut rng = Rng::new(seed);
    (0..count)
        .map(|_| {
            let len = rng.within(1..=400);
            (0..len).map(|_| rng.next().to_le_bytes()[0]).collect()
        })
        .collect()
}

/// Release mode: `cargo test --release --lib fec::tests::encode_speed -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn encode_speed() {
    let datagram = vec![0x5a; 1400];
    let mut encoder = Encoder::default();
    let blocks = 2000;
    let begin = std::time::Instant::now();
    for _ in 0..blocks {
        encoder.open(32);
        for _ in 0..MAX_K {
            encoder.push(&datagram);
        }
        std::hint::black_box(encoder.close().count());
    }
    let seconds = begin.elapsed().as_secs_f64();
    let megabytes = f64::from(blocks * 32 * 1400) / 1e6;
    println!("{:.0} MB of source per second", megabytes / seconds);
}
