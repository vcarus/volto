//! The encoder and the decoder together: against an oracle of their own over random traffic and
//! over every loss pattern of small bursts, the reach of the window, the keys, the recorded lines
//! and the speed of both. Also the helpers the other test modules of the crate share.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use super::code::key;
use super::encoder::Encoder;
use super::encoder::Repair;
use super::gf::{inverse, mul};
use super::rule::need;
use super::{Decoder, MAX_BURST, MAX_DATAGRAM, MAX_WINDOW, SEQ_MASK, Window, add, distance};

/// A splitmix64 generator, so a test's inputs follow from its seed.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `range`.
    pub(crate) fn within(&mut self, range: std::ops::RangeInclusive<usize>) -> usize {
        let span = u64::try_from(range.end() - range.start() + 1).expect("a usize fits a u64");
        range.start() + usize::try_from(self.next() % span).expect("below a usize")
    }

    /// Whether an event of `per_mille` per mille happens.
    fn chance(&mut self, per_mille: u64) -> bool {
        self.next() % 1000 < per_mille
    }

    /// A datagram of mixed length: the shortest, the longest, or anything between.
    pub(super) fn datagram(&mut self) -> Vec<u8> {
        let len = match self.next() % 4 {
            0 => 1,
            1 => MAX_DATAGRAM,
            _ => self.within(1..=MAX_DATAGRAM),
        };
        self.bytes(len)
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next().to_le_bytes()[0]).collect()
    }
}

/// The symbol of `datagram` without padding, written here rather than taken from the code.
pub(super) fn symbol_of(datagram: &[u8]) -> Vec<u8> {
    let len = u16::try_from(datagram.len()).expect("at most MAX_DATAGRAM");
    [&len.to_be_bytes(), datagram].concat()
}

/// The fates of a fixture file, `1` arrived and `0` lost.
pub(crate) fn fixture(name: &str) -> Vec<bool> {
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

/// A datagram the sender sent: a source by its position from the first, or a repair with the
/// position of its window's first source.
#[derive(Clone)]
enum Sent {
    Source(usize),
    Repair {
        first: usize,
        size: u8,
        index: u8,
        symbol: Vec<u8>,
    },
}

/// A sender: the encoder under a clock the test moves, from sequence number `start`.
struct Sender<'a> {
    encoder: Encoder,
    datagrams: &'a [Vec<u8>],
    start: u32,
    /// The position of the next source.
    next: usize,
    now: Instant,
    age: Duration,
    sent: Vec<Sent>,
    /// The repairs the last close left for the flow going quiet.
    quiet: Option<Window>,
}

impl<'a> Sender<'a> {
    fn new(datagrams: &'a [Vec<u8>], start: u32, age: Duration) -> Self {
        Self {
            encoder: Encoder::default(),
            datagrams,
            start,
            next: 0,
            now: Instant::now(),
            age,
            sent: Vec::new(),
            quiet: None,
        }
    }

    fn seq(&self, position: usize) -> u32 {
        add(self.start, u32::try_from(position).expect("small"))
    }

    /// Sends the next source outside any burst.
    fn unprotected(&mut self) {
        self.sent.push(Sent::Source(self.next));
        self.next += 1;
    }

    /// Sends the next `count` sources as one burst that plans `planned`, `spacing` apart, and
    /// closes it after the last.
    fn burst(&mut self, count: usize, planned: u8, spacing: impl FnMut() -> Duration) {
        self.push(count, planned, spacing);
        self.close_after(Duration::ZERO);
    }

    /// Opens a burst that plans `planned` and sends the next `count` sources into it, `spacing`
    /// apart.
    fn push(&mut self, count: usize, planned: u8, mut spacing: impl FnMut() -> Duration) {
        self.encoder.open(planned);
        for _ in 0..count {
            let n = self.next;
            self.encoder.push(self.seq(n), &self.datagrams[n], self.now);
            self.sent.push(Sent::Source(n));
            self.next += 1;
            self.now += spacing();
        }
    }

    /// Closes the open burst `late` after the clock and sends its repairs.
    fn close_after(&mut self, late: Duration) {
        let (window, quiet) = self.encoder.close(self.now + late, self.age);
        self.quiet = quiet;
        self.send(&window);
    }

    /// Sends the repairs the last close left for the flow going quiet.
    fn quiet(&mut self) {
        if let Some(window) = self.quiet.take() {
            self.send(&window);
        }
    }

    fn send(&mut self, window: &Window) {
        let start = self.start;
        let repairs = self.encoder.repairs(window);
        self.sent
            .extend(repairs.map(|repair| Sent::repair(start, &repair)));
    }
}

impl Sent {
    /// `repair` of a sender from sequence number `start`.
    fn repair(start: u32, repair: &Repair<'_>) -> Self {
        Self::Repair {
            first: usize::try_from(distance(start, repair.first)).expect("small"),
            size: repair.size,
            index: repair.index,
            symbol: repair.symbol.to_vec(),
        }
    }
}

/// What the decoder must have recovered, computed apart from it: the span over GF(2^8) of the
/// sources that arrived, each a row naming its own position, and of the repairs, each a row of
/// its coefficients, by elimination over positions counted from the first source.
///
/// It applies the decoder's reach as the decoder documents it: the newest position seen, the 128
/// up to it, a source taken only within them, a repair only when its window is. A source is
/// determined when its own row is in the span while it is within them.
#[derive(Default)]
struct Oracle {
    newest: Option<usize>,
    /// The rows of the span in echelon form, each under its lowest position.
    rows: BTreeMap<usize, BTreeMap<usize, u8>>,
    arrived: HashSet<usize>,
    determined: HashSet<usize>,
}

impl Oracle {
    const REACH: usize = 128;

    fn source(&mut self, n: usize) {
        self.advance(n);
        if self.reaches(n) && self.arrived.insert(n) {
            self.insert(BTreeMap::from([(n, 1)]));
        }
        self.settle();
    }

    /// Takes repair `index` of the window of `size` sources from `first`, whose newest is `last`.
    fn repair(&mut self, first: usize, size: u8, index: u8, start: u32) {
        let size = usize::from(size);
        let last = first + size - 1;
        self.advance(last);
        if self.reaches(first) {
            let seq = add(start, u32::try_from(last).expect("small"));
            let mut drawn = vec![0; size];
            super::code::coefficients(key(seq, index), &mut drawn);
            self.insert((first..).zip(drawn).collect());
        }
        self.settle();
    }

    fn advance(&mut self, n: usize) {
        self.newest = Some(self.newest.map_or(n, |newest| newest.max(n)));
    }

    fn reaches(&self, n: usize) -> bool {
        self.newest
            .is_some_and(|newest| n <= newest && newest - n < Self::REACH)
    }

    /// Adds `row` to the span.
    fn insert(&mut self, mut row: BTreeMap<usize, u8>) {
        if let Some(lead) = self.reduce(&mut row) {
            self.rows.insert(lead, row);
        }
    }

    /// Whether the row of position `n` alone is in the span.
    fn spans(&self, n: usize) -> bool {
        self.reduce(&mut BTreeMap::from([(n, 1)])).is_none()
    }

    /// Reduces `row` against the rows of the span until its lead is under none of them: that
    /// lead, or `None` when the row reduces to nothing and so is in the span.
    fn reduce(&self, row: &mut BTreeMap<usize, u8>) -> Option<usize> {
        while let Some((&lead, &c)) = row.first_key_value() {
            let Some(under) = self.rows.get(&lead) else {
                return Some(lead);
            };
            let factor = mul(c, inverse(under[&lead]));
            for (&n, &v) in under {
                let entry = row.entry(n).or_insert(0);
                *entry ^= mul(factor, v);
                if *entry == 0 {
                    row.remove(&n);
                }
            }
        }
        None
    }

    fn settle(&mut self) {
        let Some(newest) = self.newest else {
            return;
        };
        for n in newest.saturating_sub(Self::REACH - 1)..=newest {
            if !self.arrived.contains(&n) && !self.determined.contains(&n) && self.spans(n) {
                self.determined.insert(n);
            }
        }
    }
}

/// A receiver that checks what the decoder hands out against what was sent and, if it has one,
/// against the oracle.
struct Receiver<'a> {
    decoder: Decoder,
    oracle: Option<Oracle>,
    sent: &'a [Vec<u8>],
    start: u32,
    /// Whether each datagram arrived or was recovered.
    got: Vec<bool>,
    recovered: HashSet<usize>,
}

impl<'a> Receiver<'a> {
    fn new(sent: &'a [Vec<u8>], start: u32, oracle: bool) -> Self {
        Self {
            decoder: Decoder::default(),
            oracle: oracle.then(Oracle::default),
            sent,
            start,
            got: vec![false; sent.len()],
            recovered: HashSet::new(),
        }
    }

    fn take(&mut self, datagram: &Sent) {
        let recovered: Vec<(u32, Vec<u8>)> = match datagram {
            &Sent::Source(n) => {
                self.got[n] = true;
                if let Some(oracle) = &mut self.oracle {
                    oracle.source(n);
                }
                let seq = self.seq(n);
                self.decoder
                    .source(seq, &self.sent[n])
                    .map(|(seq, datagram)| (seq, datagram.to_vec()))
                    .collect()
            }
            Sent::Repair {
                first,
                size,
                index,
                symbol,
            } => {
                if let Some(oracle) = &mut self.oracle {
                    oracle.repair(*first, *size, *index, self.start);
                }
                let first = self.seq(*first);
                self.decoder
                    .repair(first, *size, *index, symbol)
                    .map(|(seq, datagram)| (seq, datagram.to_vec()))
                    .collect()
            }
        };
        for (seq, datagram) in recovered {
            let n = usize::try_from(distance(self.start, seq)).expect("small");
            assert!(n < self.sent.len(), "recovered {seq}, which was never sent");
            assert!(
                !self.got[n],
                "recovered {seq}, which arrived or was recovered"
            );
            assert_eq!(datagram, self.sent[n], "recovered {seq} wrong");
            self.got[n] = true;
            self.recovered.insert(n);
        }
        if let Some(oracle) = &self.oracle {
            assert_eq!(
                self.recovered, oracle.determined,
                "the decoder and the oracle"
            );
        }
    }

    fn seq(&self, n: usize) -> u32 {
        add(self.start, u32::try_from(n).expect("small"))
    }

    fn missing(&self) -> usize {
        self.got.iter().filter(|got| !**got).count()
    }
}

/// Random traffic over a lossy line that reorders: bursts of 1 to 32 sources, R from 1 to 32,
/// after some closes the repairs left for the flow going quiet, sources outside any burst now and
/// then, ages that cut the window, the sequence numbers across the wrap. After every delivery the
/// decoder has handed out exactly what the oracle determines.
#[test]
fn the_decoder_recovers_exactly_what_the_oracle_determines() {
    let ages = [0, 2, 10, 40, 1000].map(Duration::from_millis);
    let mut quiet_sent = 0;
    for seed in 0..9 {
        let mut rng = Rng::new(seed);
        let count = 2500;
        let datagrams: Vec<Vec<u8>> = (0..count)
            .map(|_| {
                let len = rng.within(1..=120);
                rng.bytes(len)
            })
            .collect();
        let start = SEQ_MASK - u32::try_from(rng.within(0..=count)).expect("small");
        let age = ages[rng.within(0..=ages.len() - 1)];
        let mut sender = Sender::new(&datagrams, start, age);
        let mut quiet = 0;
        while sender.next < count {
            if rng.chance(30) {
                sender.unprotected();
                continue;
            }
            let size = rng.within(1..=MAX_BURST).min(count - sender.next);
            let planned = u8::try_from(rng.within(1..=MAX_BURST)).expect("at most 32");
            let spacing = || Duration::from_micros(500 * (seed % 5));
            sender.burst(size, planned, spacing);
            if rng.chance(300) {
                let before = sender.sent.len();
                sender.quiet();
                quiet += sender.sent.len() - before;
            }
        }
        // Each datagram is lost at the seed's rate, and delayed by up to 24 places.
        let loss = [50, 150, 300][usize::try_from(seed % 3).expect("small")];
        let mut line: Vec<(usize, Sent)> = sender
            .sent
            .into_iter()
            .enumerate()
            .filter_map(|(place, sent)| {
                (!rng.chance(loss)).then(|| (place + rng.within(0..=24), sent))
            })
            .collect();
        line.sort_by_key(|(place, _)| *place);
        let mut receiver = Receiver::new(&datagrams, start, true);
        for (_, datagram) in &line {
            receiver.take(datagram);
        }
        println!(
            "seed {seed}: {} of {count} missing at {loss} per mille lost, age {age:?}, {quiet} \
             repairs after the close",
            receiver.missing()
        );
        quiet_sent += quiet;
    }
    assert!(quiet_sent > 0);
}

/// A burst alone in its window, k sources and r repairs for k up to 6, under every loss pattern:
/// the decoder recovers what the oracle says. The close yields need(k, R) repairs, of which the
/// first r are sent. Of the patterns that keep at least k of the k + r datagrams, the share left
/// short of a source is printed and bounded.
///
/// The bound is ours. Random coefficients are not MDS: a pattern with m lost sources and at least
/// m repairs is short only if the coefficients of the lost sources in the repairs that arrived
/// have rank below m. With one lost source that never happens, since every coefficient is nonzero.
/// For two, the 2 by 2 matrix of four coefficients drawn from the 255 nonzero elements is singular
/// with probability 1/255, and a larger square matrix about as often; an extra repair only lowers
/// it. So about 0.4 percent of the patterns are short. The draws follow from the keys and repeat
/// across the patterns of one burst, so the test allows 1 percent.
#[test]
fn a_burst_alone_recovers_what_the_oracle_says_under_every_loss_pattern() {
    let (mut patterns, mut short) = (0_u32, 0_u32);
    let mut rng = Rng::new(1);
    for k in 1..=6_usize {
        for r in 1..=k {
            for start in [0, SEQ_MASK - 2, 4321] {
                let datagrams: Vec<Vec<u8>> = (0..k)
                    .map(|_| {
                        let len = rng.within(1..=40);
                        rng.bytes(len)
                    })
                    .collect();
                let planned = u8::try_from(r * MAX_BURST / k).expect("at most 32");
                let mut sender = Sender::new(&datagrams, start, Duration::ZERO);
                sender.burst(k, planned, || Duration::ZERO);
                assert_eq!(sender.sent.len(), k + need(k, planned), "k = {k}, r = {r}");
                sender.sent.truncate(k + r);
                for mask in 0_u32..1 << (k + r) {
                    let mut receiver = Receiver::new(&datagrams, start, true);
                    for (i, datagram) in sender.sent.iter().enumerate() {
                        if mask >> i & 1 == 1 {
                            receiver.take(datagram);
                        }
                    }
                    if mask.count_ones() >= u32::try_from(k).expect("small") {
                        patterns += 1;
                        short += u32::from(receiver.missing() > 0);
                    }
                }
            }
        }
    }
    let share = 100.0 * f64::from(short) / f64::from(patterns);
    println!(
        "{short} of {patterns} patterns with at least k arrived are short: {share:.2} percent"
    );
    assert!(share <= 1.0, "{share:.2} percent short");
}

/// Sends two full bursts at one instant from sequence number 0, then bursts of four 1 ms apart,
/// the first at that instant, with `between` sources outside any burst before the second, which
/// closes `late` after its last source. A receiver gets the full bursts, the first burst of four
/// without its second source and without its repairs, then the second burst and its repairs.
/// Returns whether that source came back.
///
/// The full bursts leave every slot of the encoder's history young, so a window that reached over
/// a source sent outside a burst would take the stale symbol in that source's slot, and the
/// decoder would not agree with the oracle.
fn second_burst_recovers(between: usize, late: Duration) -> bool {
    const LEAD: usize = 2 * MAX_BURST;
    let datagrams: Vec<Vec<u8>> = (0..LEAD + 9)
        .map(|i| vec![i.to_le_bytes()[0]; 30])
        .collect();
    let mut sender = Sender::new(&datagrams, 0, Duration::from_millis(25));
    let millisecond = || Duration::from_millis(1);
    for _ in 0..2 {
        sender.burst(MAX_BURST, 32, || Duration::ZERO);
    }
    sender.burst(4, 32, millisecond);
    let first = sender.sent.len();
    for _ in 0..between {
        sender.unprotected();
    }
    sender.push(4, 8, || Duration::ZERO);
    let pushed = sender.sent.len();
    sender.close_after(late);
    let repairs = sender.sent.split_off(pushed);
    // A source between, or an age that has passed, leaves the burst alone in its window.
    let alone = between > 0 || !late.is_zero();
    assert_eq!(repairs.len(), if alone { need(4, 8) } else { 1 });
    let mut sizes = repairs.iter().map(|repair| match repair {
        Sent::Repair { size, .. } => usize::from(*size),
        Sent::Source(_) => 0,
    });
    assert!(sizes.all(|size| (size == 4) == alone));
    let mut receiver = Receiver::new(&datagrams, 0, true);
    let wanted = |d: &&Sent| matches!(d, Sent::Source(n) if *n != LEAD + 1);
    for datagram in sender.sent[..first].iter().filter(wanted) {
        receiver.take(datagram);
    }
    for datagram in sender.sent[first..].iter().chain(&repairs) {
        receiver.take(datagram);
    }
    receiver.got[LEAD + 1]
}

#[test]
fn a_loss_is_recovered_by_the_next_burst_within_the_age_and_the_run() {
    assert!(second_burst_recovers(0, Duration::ZERO), "within both");
    assert!(
        !second_burst_recovers(0, Duration::from_millis(25)),
        "older than the age at the close"
    );
    assert!(
        !second_burst_recovers(1, Duration::ZERO),
        "a source between was sent outside a burst"
    );
}

/// Over random schedules of an honest sender, no two repairs of closes whose windows share a source
/// have the same key, and every window ends with the last source of its burst.
///
/// A repair a close leaves for the flow going quiet ([`Encoder::close`]) can have the key of a
/// repair of the burst before, whose window meets its own, so it is not sent here. Its equation is
/// still true over its own window: both ends draw its coefficients from that window's last source
/// and its index. So a shared key gives at most an equation that depends on the others, never a
/// wrong datagram, which [`the_decoder_recovers_exactly_what_the_oracle_determines`] holds with
/// such repairs.
#[test]
fn the_repairs_of_closes_whose_windows_meet_have_distinct_keys() {
    for seed in 0..20 {
        let mut rng = Rng::new(seed);
        let datagrams: Vec<Vec<u8>> = (0..3000).map(|_| vec![1; 8]).collect();
        let start = SEQ_MASK - 1500;
        let age = Duration::from_millis(u64::try_from(rng.within(0..=100)).expect("small"));
        let mut sender = Sender::new(&datagrams, start, age);
        while sender.next < datagrams.len() - MAX_BURST {
            if rng.chance(50) {
                sender.unprotected();
                continue;
            }
            let size = rng.within(1..=MAX_BURST);
            let planned = u8::try_from(rng.within(1..=MAX_BURST)).expect("at most 32");
            let spacing = || Duration::from_millis(1);
            sender.burst(size, planned, spacing);
        }
        let mut last_source = 0;
        let mut windows: Vec<(usize, usize, u16)> = Vec::new();
        for sent in &sender.sent {
            match *sent {
                Sent::Source(n) => last_source = n,
                Sent::Repair {
                    first, size, index, ..
                } => {
                    let last = first + usize::from(size) - 1;
                    assert_eq!(last, last_source, "seed {seed}");
                    windows.push((first, last, key(sender.seq(last), index)));
                }
            }
        }
        for (i, &(first, last, key)) in windows.iter().enumerate() {
            for &(other_first, other_last, other_key) in &windows[..i] {
                if other_last >= first && other_first <= last {
                    assert_ne!(
                        key, other_key,
                        "seed {seed}: windows from {first} and {other_first}"
                    );
                }
            }
        }
    }
}

/// A repair as (first, size, index, extra).
type Listed = (u32, u8, u8, bool);

/// The repairs of `window`, listed.
fn listed(encoder: &mut Encoder, window: &Window) -> Vec<Listed> {
    encoder
        .repairs(window)
        .map(|repair| (repair.first, repair.size, repair.index, repair.extra))
        .collect()
}

/// The repairs of a close of `encoder` at `now` under `age`, listed, and the window of those it
/// leaves for the flow going quiet.
fn closed(encoder: &mut Encoder, now: Instant, age: Duration) -> (Vec<Listed>, Option<Window>) {
    let (window, quiet) = encoder.close(now, age);
    (listed(encoder, &window), quiet)
}

/// Opens a burst of `encoder` that plans `planned`, and pushes `count` sources from `seq` at `now`.
fn pushed(encoder: &mut Encoder, planned: u8, seq: u32, count: u32, now: Instant) {
    encoder.open(planned);
    for seq in seq..seq + count {
        encoder.push(seq, &[seq.to_le_bytes()[0]; 20], now);
    }
}

/// A burst whose window holds only its own sources sends need(k, R): 3 for one source at R = 24, 6
/// for four, those past `ceil(R * k / 32)` marked extra. A burst whose window reaches back sends
/// `ceil(R * k / 32)`. An R that is no candidate reads the column of the next candidate up.
#[test]
fn a_burst_alone_in_its_window_sends_need_and_one_that_reaches_back_its_share() {
    let (now, age) = (Instant::now(), Duration::from_millis(25));
    let mut encoder = Encoder::default();
    pushed(&mut encoder, 24, 0, 1, now);
    let (repairs, _) = closed(&mut encoder, now, age);
    assert_eq!(
        repairs,
        [(0, 1, 0, false), (0, 1, 1, true), (0, 1, 2, true)]
    );

    // Older than the age at the close: the burst of four is alone in its window.
    let later = now + age + Duration::from_millis(1);
    pushed(&mut encoder, 24, 1, 4, later);
    let (repairs, _) = closed(&mut encoder, later, age);
    let expected: Vec<_> = (0..6).map(|index| (1, 4, index, index >= 3)).collect();
    assert_eq!(repairs, expected);

    // Within the age: the window reaches back over the four, and the share is ceil(24 * 2 / 32).
    pushed(&mut encoder, 24, 5, 2, later);
    assert_eq!(
        closed(&mut encoder, later, age).0,
        [(1, 6, 0, false), (1, 6, 1, false)]
    );

    let mut encoder = Encoder::default();
    pushed(&mut encoder, 20, 0, 1, now);
    assert_eq!(closed(&mut encoder, now, age).0.len(), need(1, 24));
    assert_eq!(need(1, 24), 3);
}

/// After a close whose window reaches back, the close leaves the window of up to two more repairs
/// with the next indexes. A burst alone in its window and a full burst leave none. A push after the
/// close may overwrite the window's sources, and the window then yields no repair.
#[test]
fn a_close_whose_window_reaches_back_leaves_repairs_for_the_flow_going_quiet() {
    let (now, age) = (Instant::now(), Duration::from_millis(25));
    let mut encoder = Encoder::default();
    pushed(&mut encoder, 32, 0, 32, now);
    let (repairs, quiet) = closed(&mut encoder, now, age);
    assert_eq!(repairs.len(), 32);
    assert!(quiet.is_none(), "a full burst alone sent need(32, 32)");
    pushed(&mut encoder, 32, 32, 3, now);
    let (repairs, quiet) = closed(&mut encoder, now, age);
    assert_eq!(repairs.len(), 3);
    let quiet = quiet.expect("quiet repairs");
    assert_eq!(
        listed(&mut encoder, &quiet),
        [(0, 35, 3, true), (0, 35, 4, true)]
    );

    // A quiet repair is an equation the decoder takes: with the close's repair lost, the first
    // quiet repair recovers the burst's source.
    pushed(&mut encoder, 32, 35, 1, now);
    let (repairs, quiet) = closed(&mut encoder, now, age);
    assert_eq!(repairs.len(), 1);
    let quiet = quiet.expect("quiet repairs");
    let (first, size, index, symbol) = encoder
        .repairs(&quiet)
        .map(|r| (r.first, r.size, r.index, r.symbol.to_vec()))
        .next()
        .expect("a quiet repair");
    assert_eq!((first, size, index), (0, 36, 1));
    let mut decoder = Decoder::default();
    for seq in 0..35 {
        assert!(
            decoder
                .source(seq, &[seq.to_le_bytes()[0]; 20])
                .next()
                .is_none()
        );
    }
    let recovered: Vec<(u32, Vec<u8>)> = decoder
        .repair(first, size, index, &symbol)
        .map(|(seq, datagram)| (seq, datagram.to_vec()))
        .collect();
    assert_eq!(recovered, [(35, vec![35; 20])]);
    pushed(&mut encoder, 32, 36, 1, now);
    assert!(listed(&mut encoder, &quiet).is_empty(), "a push after it");

    let mut encoder = Encoder::default();
    pushed(&mut encoder, 24, 0, 1, now);
    let (repairs, quiet) = closed(&mut encoder, now, age);
    assert_eq!(repairs.len(), 3);
    assert!(quiet.is_none(), "a burst alone sent need(1, 24)");
}

/// A burst sends at most the R the peer asked, at its close and when the flow goes quiet together,
/// at least `ceil(R * k / 32)`, and each index once and below 32: for every R from 1 to 32 and
/// every burst size, alone in its window from the flow's start or after the age, and reaching back
/// over 1 to 63 older sources. So a full burst at R = 20, which no candidate is, sends 20 and
/// leaves no quiet repair.
#[test]
fn a_burst_sends_at_most_r_repairs_at_its_close_and_after_it() {
    let (now, age) = (Instant::now(), Duration::from_millis(25));
    let older = |encoder: &mut Encoder, planned: u8, count: u32, at: Instant| {
        for start in (0..count).step_by(MAX_BURST) {
            pushed(encoder, planned, start, (count - start).min(32), at);
            let _ = closed(encoder, at, age);
        }
    };
    for planned in 1..=32_u8 {
        for k in 1..=32_u32 {
            for (before, at) in [
                (0, now),
                (5, now - age * 2),
                (1, now),
                (5, now),
                (31, now),
                (63, now),
            ] {
                let mut encoder = Encoder::default();
                older(&mut encoder, planned, before, at);
                pushed(&mut encoder, planned, before, k, now);
                let (mut repairs, quiet) = closed(&mut encoder, now, age);
                if let Some(quiet) = quiet {
                    repairs.extend(listed(&mut encoder, &quiet));
                }
                let mut indexes: Vec<u8> = repairs.iter().map(|&(_, _, index, _)| index).collect();
                let sent = indexes.len();
                let share =
                    (usize::from(planned) * usize::try_from(k).expect("small")).div_ceil(MAX_BURST);
                let r = usize::from(planned);
                let case = format!("R = {planned}, k = {k} after {before} older: {indexes:?}");
                assert!((share..=r).contains(&sent), "{case}");
                indexes.sort_unstable();
                indexes.dedup();
                assert_eq!(indexes.len(), sent, "distinct: {case}");
                assert!(
                    indexes.iter().all(|&index| usize::from(index) < MAX_BURST),
                    "{case}"
                );
            }
        }
    }
    let mut encoder = Encoder::default();
    older(&mut encoder, 20, 32, now);
    pushed(&mut encoder, 20, 32, 32, now);
    let (repairs, quiet) = closed(&mut encoder, now, age);
    assert_eq!(repairs.len(), 20);
    assert!(quiet.is_none());
}

/// Isolated bursts of four through independent loss of 27 percent at R = 24: with need(4, 24) = 6
/// repairs under 1.5 percent of the sources stay lost, where the simulation of D150 reads 0.42.
/// With the first `ceil(24 * 4 / 32)` = 3 alone, the count of a burst whose window reaches back,
/// about 5.5 percent do. Seeded, so the figures are the same on every run.
#[test]
fn isolated_bursts_of_four_at_27_percent_lose_under_one_and_a_half_percent() {
    const BURSTS: usize = 20_000;
    let datagrams = datagrams(4 * BURSTS, 14);
    let mut sender = Sender::new(&datagrams, SEQ_MASK - 999, Duration::ZERO);
    while sender.next < datagrams.len() {
        sender.burst(4, 24, || Duration::from_millis(1));
    }
    assert_eq!(sender.sent.len(), BURSTS * (4 + need(4, 24)));
    let missing = |keep: &dyn Fn(&Sent) -> bool| {
        let mut rng = Rng::new(15);
        let mut receiver = Receiver::new(&datagrams, sender.start, false);
        for datagram in sender.sent.iter().filter(|sent| keep(sent)) {
            if !rng.chance(270) {
                receiver.take(datagram);
            }
        }
        100.0 * f64::from(u32::try_from(receiver.missing()).expect("fits"))
            / f64::from(u32::try_from(datagrams.len()).expect("fits"))
    };
    let all = missing(&|_| true);
    let share = missing(&|sent| !matches!(sent, Sent::Repair { index, .. } if *index >= 3));
    println!("{all:.2} percent missing with need(4, 24), {share:.2} with ceil(24 * 4 / 32)");
    assert!(all < 1.5, "{all:.2} percent missing");
    assert!(
        share > 4.0,
        "{share:.2} percent missing with the share alone"
    );
}

/// Sends `sent` from sequence number `start` in bursts of the sizes `size` draws, 200 us apart
/// with an age of 25 ms, each planning `repairs` when full, through a line on which the n-th
/// datagram arrives when `fates` says so. Returns the sources neither arrived nor recovered.
fn carry(
    sent: &[Vec<u8>],
    start: u32,
    repairs: u8,
    mut size: impl FnMut() -> usize,
    mut fates: impl Iterator<Item = bool>,
) -> usize {
    let mut sender = Sender::new(sent, start, Duration::from_millis(25));
    while sender.next < sent.len() {
        let count = size().min(sent.len() - sender.next);
        sender.burst(count, repairs, || Duration::from_micros(200));
    }
    let mut receiver = Receiver::new(sent, start, false);
    for datagram in &sender.sent {
        if fates.next().expect("enough fates") {
            receiver.take(datagram);
        }
    }
    receiver.missing()
}

/// The fixtures as the line, with full bursts and every repair planned. What is handed out is
/// checked in [`Receiver::take`], without the oracle, which is too slow for runs this long; the
/// share still missing is bounded on the independent line alone.
#[test]
fn the_recorded_lines_with_full_bursts() {
    let fates = fixture("independent-27-percent.txt");
    let sent = datagrams(fates.len() / 2, 7);
    let missing = carry(&sent, SEQ_MASK - 999, 32, || MAX_BURST, fates.into_iter());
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
        || MAX_BURST,
        fates.into_iter(),
    );
}

/// The fixtures as the line, with bursts closed at random sizes. The first burst is alone in its
/// window and sends need(k, 32) repairs, up to 4 more than its k sources, so the sources leave a
/// burst's worth of fates unused.
#[test]
fn the_recorded_lines_with_bursts_of_random_size() {
    for name in ["independent-27-percent.txt", "runs-33-percent.txt"] {
        let fates = fixture(name);
        let mut rng = Rng::new(9);
        carry(
            &datagrams(fates.len() / 2 - MAX_BURST, 10),
            5,
            32,
            || rng.within(1..=MAX_BURST),
            fates.into_iter(),
        );
    }
}

/// Datagrams of 1490 to 1500 bytes, the longest the code takes, through the encoder and the
/// decoder in full bursts that plan 16 repairs, with one datagram in five lost, sources and repairs
/// alike: every lost source comes back byte for byte, as the oracle says.
#[test]
fn full_size_datagrams_are_recovered_byte_for_byte() {
    let mut rng = Rng::new(12);
    let datagrams: Vec<Vec<u8>> = (0..4 * MAX_BURST)
        .map(|i| rng.bytes(MAX_DATAGRAM - 10 + i % 11))
        .collect();
    let start = SEQ_MASK - 40;
    let mut sender = Sender::new(&datagrams, start, Duration::ZERO);
    for _ in 0..4 {
        sender.burst(MAX_BURST, 16, || Duration::ZERO);
    }
    let mut receiver = Receiver::new(&datagrams, start, true);
    for (place, datagram) in sender.sent.iter().enumerate() {
        if place % 5 != 2 {
            receiver.take(datagram);
        }
    }
    assert_eq!(receiver.missing(), 0);
    assert!(
        receiver.recovered.len() > 20,
        "{}",
        receiver.recovered.len()
    );
}

/// `count` datagrams of lengths up to 400, so a long run stays quick in a debug build.
fn datagrams(count: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut rng = Rng::new(seed);
    (0..count)
        .map(|_| {
            let len = rng.within(1..=400);
            rng.bytes(len)
        })
        .collect()
}

/// Megabytes of source a second the sender encodes at R = 32 with full windows of 64. Release
/// mode: `cargo test --release --lib fec::tests::encode_speed -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn encode_speed() {
    let datagram = vec![0x5a; 1400];
    let mut encoder = Encoder::default();
    let (bursts, now) = (2000, Instant::now());
    let mut seq = 0;
    let begin = Instant::now();
    for _ in 0..bursts {
        encoder.open(32);
        for _ in 0..MAX_BURST {
            encoder.push(seq, &datagram, now);
            seq += 1;
        }
        let (window, _) = encoder.close(now, Duration::from_secs(1));
        assert!(
            encoder
                .repairs(&window)
                .all(|repair| usize::from(repair.size) == MAX_WINDOW || seq == 32)
        );
    }
    let seconds = begin.elapsed().as_secs_f64();
    let megabytes = f64::from(bursts * 32 * 1400) / 1e6;
    println!("{:.0} MB of source per second", megabytes / seconds);
}

/// A garbage repair of [`decode_worst_case`]: the first source of its window, the window's size and
/// its index.
type Garbage = (u32, u8, u8);

/// The longest single call of the decoder under the worst inputs we could build: garbage repairs
/// of the longest symbol over windows of missing sources, which the decoder holds as equations and
/// reduces against each other, then a source 128 past the last window, which expires every slot and
/// pivots each held equation over the others. The windows are three: 63 repairs over one window of
/// 64 (32 keys, so half reduce to nothing), 126 repairs over windows of 64 sliding by one, and 64
/// over two windows of 64 that meet in one source. Each runs from sequence number 0 and again from
/// 100, where its windows cross the ring's end: the pivot is the lowest slot, so from 0 every pivot
/// is the oldest source and the far source's expiries combine nothing, and from 100 the oldest
/// sources are not pivots and each expiry combines every equation that names its slot. The median
/// and the largest of every call, then of the far source's call alone. Release mode: `cargo test
/// --release --lib fec::tests::decode_worst_case -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn decode_worst_case() {
    let schedules: [(&str, Vec<Garbage>); 3] = [
        ("one window", (0..63_u8).map(|n| (0, 64, n % 32)).collect()),
        (
            "sliding windows",
            (0..=64)
                .flat_map(|first| [(first, 64, 0), (first, 64, 1)])
                .take(126)
                .collect(),
        ),
        (
            "two windows meeting in one",
            (0..32).flat_map(|i| [(0, 64, i), (63, 64, i)]).collect(),
        ),
    ];
    let mut rng = Rng::new(13);
    let micros = |d: Duration| d.as_secs_f64() * 1e6;
    for ((name, repairs), base) in schedules.iter().flat_map(|s| [(s, 0), (s, 100)]) {
        let (mut calls, mut far) = (Vec::new(), Vec::new());
        for _ in 0..50 {
            let mut decoder = Decoder::default();
            let mut last = 0;
            for &(first, size, index) in repairs {
                let symbol = rng.bytes(MAX_DATAGRAM + 2);
                let begin = Instant::now();
                std::hint::black_box(decoder.repair(base + first, size, index, &symbol).count());
                calls.push(begin.elapsed());
                last = last.max(base + first + u32::from(size) - 1);
            }
            let source = rng.bytes(MAX_DATAGRAM);
            let begin = Instant::now();
            std::hint::black_box(decoder.source(last + 128, &source).count());
            far.push(begin.elapsed());
        }
        calls.extend(&far);
        calls.sort_unstable();
        far.sort_unstable();
        println!(
            "{name} from {base}: every call median {:.1} us, largest {:.1} us; the far source \
             median {:.1} us, largest {:.1} us",
            micros(calls[calls.len() / 2]),
            micros(calls[calls.len() - 1]),
            micros(far[far.len() / 2]),
            micros(far[far.len() - 1]),
        );
    }
}

/// The receiver's cost per repair at R = 32 with full windows and 27 percent of the sources
/// missing. Release mode: `cargo test --release --lib fec::tests::decode_cost -- --ignored
/// --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn decode_cost() {
    let mut rng = Rng::new(11);
    let datagrams: Vec<Vec<u8>> = (0..64_000).map(|_| rng.bytes(1400)).collect();
    let mut sender = Sender::new(&datagrams, 0, Duration::from_secs(1));
    while sender.next < datagrams.len() {
        sender.burst(MAX_BURST, 32, || Duration::ZERO);
    }
    let line: Vec<&Sent> = sender
        .sent
        .iter()
        .filter(|sent| !matches!(sent, Sent::Source(_)) || !rng.chance(270))
        .collect();
    let repairs = line
        .iter()
        .filter(|sent| matches!(sent, Sent::Repair { .. }))
        .count();
    let mut decoder = Decoder::default();
    let mut recovered = 0;
    let begin = Instant::now();
    for sent in line {
        recovered += match sent {
            &Sent::Source(n) => decoder.source(sender.seq(n), &datagrams[n]).count(),
            Sent::Repair {
                first,
                size,
                index,
                symbol,
            } => decoder
                .repair(sender.seq(*first), *size, *index, symbol)
                .count(),
        };
    }
    let micros =
        begin.elapsed().as_secs_f64() * 1e6 / f64::from(u32::try_from(repairs).expect("fits"));
    println!("{micros:.1} us per repair, {recovered} recovered");
}

/// `Fates::reset_window` clears the sliding window and reorder state while preserving cumulative
/// settled counts and queue capacities.
#[test]
fn fates_reset_window_preserves_settled_and_capacities() {
    use super::rule::{Fates, repairs};

    let now = Instant::now();
    let mut fates = Fates::new();
    for seq in 0..700 {
        if seq % 10 != 0 {
            fates.arrived(seq, now);
        }
    }
    assert!(repairs(fates.recent(now)).is_some());
    let settled_before = fates.settled();
    let room_before = fates.room();
    assert!(settled_before.0 > 0 && settled_before.1 > 0);

    fates.reset_window();
    assert_eq!(fates.settled(), settled_before);
    assert_eq!(fates.room(), room_before);
    assert_eq!(fates.highest(), None);
    assert_eq!(repairs(fates.recent(now)), None);

    // Fresh fates from a higher sequence number settle cleanly and accumulate into `settled`.
    for seq in 5000..5700 {
        fates.arrived(seq, now);
    }
    assert_eq!(repairs(fates.recent(now)), Some(0));
    let settled_after = fates.settled();
    assert_eq!(settled_after.0, settled_before.0 + (700 - 64));
    assert_eq!(settled_after.1, settled_before.1);
}

/// `Decoder::reset` clears the ring, held equations, and recovered list while preserving buffer
/// capacities so post-wakeup bursts decode cleanly from an arbitrary sequence number.
#[test]
fn decoder_reset_clears_state_and_preserves_capacity() {
    let mut rng = Rng::new(99);
    let datagrams: Vec<Vec<u8>> = (0..64).map(|_| rng.bytes(400)).collect();
    let mut sender = Sender::new(&datagrams, 0, Duration::ZERO);
    sender.burst(32, 8, || Duration::ZERO);
    let mut decoder = Decoder::default();
    for sent in &sender.sent {
        match sent {
            &Sent::Source(n) if n % 4 != 0 => {
                let _ = decoder.source(sender.seq(n), &datagrams[n]).count();
            }
            Sent::Repair {
                first,
                size,
                index,
                symbol,
            } => {
                let _ = decoder
                    .repair(sender.seq(*first), *size, *index, symbol)
                    .count();
            }
            Sent::Source(_) => {}
        }
    }
    let room_before = decoder.symbol_room();
    assert!(room_before.0 > 0 && room_before.1 > 0);

    decoder.reset();
    assert_eq!(decoder.symbol_room(), room_before);

    // A fresh burst starting at a higher sequence number recovers a lost source after reset.
    let mut post_sender = Sender::new(&datagrams[32..], 10_000, Duration::ZERO);
    post_sender.burst(4, 32, || Duration::ZERO);
    let mut recovered = Vec::new();
    for sent in &post_sender.sent {
        match sent {
            &Sent::Source(n) if n != 2 => {
                recovered.extend(
                    decoder
                        .source(post_sender.seq(n), &datagrams[32 + n])
                        .map(|(seq, bytes)| (seq, bytes.to_vec())),
                );
            }
            Sent::Repair {
                first,
                size,
                index,
                symbol,
            } => {
                recovered.extend(
                    decoder
                        .repair(post_sender.seq(*first), *size, *index, symbol)
                        .map(|(seq, bytes)| (seq, bytes.to_vec())),
                );
            }
            Sent::Source(_) => {}
        }
    }
    assert_eq!(recovered, vec![(10_002, datagrams[34].clone())]);
}
