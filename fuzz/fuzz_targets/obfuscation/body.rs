//! The body of the fuzz target `obfuscation`: the reader of an input, the run
//! of its datagrams through `volto::quic::Unmasking`, and the oracles. The
//! format and the oracles are in the module documentation of
//! `fuzz_targets/obfuscation.rs`, which runs [`run`] under libFuzzer.
//! `tests/it_fuzz/obfuscation.rs` runs this same file on stable, on the seeds
//! it writes and on inputs drawn from a fixed seed, so an oracle that is wrong
//! for ordinary inputs fails there before it fails in CI.

use std::collections::{HashMap, HashSet, VecDeque};

use volto::quic::Unmasking;

/// The Header Form bit of a first byte: set on a long header (RFC 9000
/// section 17.2).
const LONG_HEADER_FORM: u8 = 0x80;

/// The Long Packet Type bits of a first byte. They are zero for an Initial
/// and 0x20 for a Handshake packet (RFC 9000 section 17.2).
const LONG_PACKET_TYPE: u8 = 0x30;

/// The first byte of a version 1 Initial, of a Handshake packet, and of a
/// short header, each with the Fixed Bit set.
const INITIAL: u8 = 0xc0;
const HANDSHAKE: u8 = 0xe0;
const SHORT: u8 = 0x40;

/// The version field of QUIC version 1.
const QUIC_V1: [u8; 4] = [0, 0, 0, 1];

/// The offset of a long header's Destination Connection ID Length byte.
const DCID_LENGTH_OFFSET: usize = 5;

/// The length of the server's connection IDs.
const SERVER_ID_LEN: usize = 8;

/// What byte 0 of an input sets the server's clock to, beside the byte
/// itself in the top 8 bits: 0xff gives a clock 256 seconds before the count
/// of seconds wraps, and 0x6b a clock in 2027.
const CLOCK_LOW_BITS: u32 = 0x00ff_ff00;

/// The kind of a record, in the low two bits of its header byte.
const RAW: u8 = 0;
const BUILT: u8 = 1;
const BURST: u8 = 2;

/// The damage done to a built datagram, in bits 4 to 6 of its selector byte.
const FLIP: u8 = 1;
const CUT: u8 = 2;
const FLIP_PLAIN: u8 = 3;
const REPLAY: u8 = 4;
const RETIME: u8 = 5;

/// The datagrams a burst record sends for each byte of its body. A body of
/// 241 distinct bytes is 4097 datagrams, one more than the server's set of
/// tails holds, and a datagram costs about 4 microseconds in a release build,
/// so the work of a burst grows with the bytes of input that ask for it.
const BURST_PER_BYTE: u32 = 17;

/// What became of the datagrams of one input, counted. Every datagram has
/// exactly one outcome; `evicted` counts the tails the server let go.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcomes {
    /// Plain QUIC, passed as it arrived.
    pub plain: usize,
    /// Not identified, passed as it arrived.
    pub unidentified: usize,
    /// Unmasked, and not a first Initial.
    pub unmasked: usize,
    /// A first Initial, unmasked and admitted.
    pub admitted: usize,
    /// A first Initial refused for the length of its connection ID.
    pub refused_length: usize,
    /// A first Initial refused for its tag.
    pub refused_hmac: usize,
    /// A first Initial refused for its time.
    pub refused_time: usize,
    /// A first Initial refused as a replay.
    pub refused_replay: usize,
    /// A first Initial refused at a full set.
    pub refused_full: usize,
    /// Tails the server let go.
    pub evicted: usize,
}

impl Outcomes {
    /// How many datagrams were counted.
    fn datagrams(&self) -> usize {
        self.plain
            + self.unidentified
            + self.unmasked
            + self.admitted
            + self.refused_length
            + self.refused_hmac
            + self.refused_time
            + self.refused_replay
            + self.refused_full
    }
}

/// Runs one input and returns what became of its datagrams. Panics when the
/// layer breaks a promise.
pub fn run(data: &[u8]) -> Outcomes {
    let Some((&clock, records)) = data.split_first() else {
        return Outcomes::default();
    };
    let mut run = Run::new((u32::from(clock) << 24) | CLOCK_LOW_BITS);
    let mut input = Reader(records);
    while let Some(header) = input.next() {
        run.step(header);
        match header & 0x03 {
            RAW => {
                let length = input.u16();
                let datagram = input.bytes(usize::from(length)).to_vec();
                run.deliver(&datagram, datagram.len());
            }
            BUILT => run.built(&mut input),
            BURST => run.burst(&mut input),
            // BATCH.
            _ => {
                let stride = usize::from(input.u16());
                let length = input.u16();
                let buffer = input.bytes(usize::from(length)).to_vec();
                run.deliver(&buffer, stride);
            }
        }
    }
    // Once per run: it reads every held tail, so after every record it
    // would make a run of small records after a full set cost the set's size
    // each time. The count of held tails is checked after every buffer.
    assert!(
        run.layers.tails_agree(),
        "the server's two records of its tails differ"
    );
    assert_eq!(
        run.outcomes.datagrams(),
        run.datagrams,
        "a datagram without exactly one outcome"
    );
    run.outcomes
}

/// The bytes of an input not read yet. A field cut off by the end of the
/// input reads as zeros, and a body as the bytes that are left.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The next record's header byte, or `None` at the end of the input.
    fn next(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn byte(&mut self) -> u8 {
        self.next().unwrap_or(0)
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.byte(), self.byte()])
    }

    fn bytes(&mut self, length: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(length.min(self.0.len()));
        self.0 = rest;
        taken
    }
}

/// Why the server refuses a masked first Initial, as the module
/// documentation of `quic::obfuscation` gives the rule, in the order it
/// checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Length,
    Hmac,
    Time,
    Replay,
    Full,
}

/// What the server's layer must do with one datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Plain,
    Unidentified,
    Unmasked,
    Admitted,
    Refused(Refusal),
}

/// The set of tails as `first::Tails` documents it, written again here: a
/// tail leaves, in the order tails came, once the server's clock is more than
/// the window ahead of its time; a tail held is a replay; a full set refuses.
#[derive(Default)]
struct Tails {
    order: VecDeque<(u32, [u8; 16])>,
    held: HashSet<[u8; 16]>,
}

impl Tails {
    /// Admits `tail` of a datagram whose time is `time` at the clock `now`,
    /// and returns how many tails left first.
    fn admit(&mut self, time: u32, tail: [u8; 16], now: u32) -> Result<usize, Refusal> {
        let mut evicted = 0;
        while let Some(&(oldest, gone)) = self.order.front()
            && ahead(now, oldest) > window()
        {
            self.order.pop_front();
            self.held.remove(&gone);
            evicted += 1;
        }
        if self.held.contains(&tail) {
            return Err(Refusal::Replay);
        }
        if self.order.len() >= Unmasking::MAX_TAILS {
            return Err(Refusal::Full);
        }
        self.order.push_back((time, tail));
        self.held.insert(tail);
        Ok(evicted)
    }
}

/// How far the clock `now` is ahead of `time`, read modulo 2^32.
fn ahead(now: u32, time: u32) -> i32 {
    now.wrapping_sub(time).cast_signed()
}

/// [`Unmasking::WINDOW`] as a signed count.
fn window() -> i32 {
    Unmasking::WINDOW.cast_signed()
}

/// One input on its way through the layers.
struct Run {
    layers: Unmasking,
    /// The server's clock, in Unix seconds.
    now: u32,
    /// How often the clock has moved back so far.
    steps_back: usize,
    /// The model of the server's tails.
    tails: Tails,
    /// Each tail the server ever admitted, with the time in its datagram and
    /// [`Run::steps_back`] when it was admitted.
    admitted: HashMap<[u8; 16], (u32, usize)>,
    /// The buffer that arrived last, for a replay.
    last: Vec<u8>,
    outcomes: Outcomes,
    datagrams: usize,
}

impl Run {
    fn new(now: u32) -> Self {
        Self {
            layers: Unmasking::new(),
            now,
            steps_back: 0,
            tails: Tails::default(),
            admitted: HashMap::new(),
            last: Vec::new(),
            outcomes: Outcomes::default(),
            datagrams: 0,
        }
    }

    /// Moves the clock as the header byte of a record says: bits 2 to 6 are
    /// a count, bit 7 the direction, forward in steps of 8 seconds and back
    /// in steps of 16.
    fn step(&mut self, header: u8) {
        let count = u32::from((header >> 2) & 0x1f);
        if header & 0x80 == 0 {
            self.now = self.now.wrapping_add(count * 8);
        } else if count > 0 {
            self.now = self.now.wrapping_sub(count * 16);
            self.steps_back += 1;
        }
    }

    /// The time `offset`, a signed byte, counts from the clock, in steps of 2
    /// seconds, plus `odd`.
    fn time(&self, offset: u8, odd: u8) -> u32 {
        let offset = i32::from(i8::from_be_bytes([offset]));
        self.now
            .wrapping_add_signed(2 * offset + i32::from(odd & 1))
    }

    /// A built record: a datagram as `bauta` or the server sends it, masked
    /// under the fixed key, then damaged.
    fn built(&mut self, input: &mut Reader<'_>) {
        let selector = input.byte();
        let offset = input.byte();
        let nonce = input.byte();
        let position = usize::from(input.u16());
        let xor = input.byte().max(1);
        let length = input.u16();
        let payload = input.bytes(usize::from(length));

        let id = Unmasking::SERVER_IDS[usize::from((selector >> 2) & 0x03)];
        let form = selector & 0x03;
        let mut plain = match form {
            0 => long_header(
                INITIAL,
                &self
                    .layers
                    .first_id(self.time(offset, selector >> 7), [nonce; 4]),
            ),
            1 => long_header(INITIAL, &id),
            2 => [&[SHORT][..], &id].concat(),
            _ => long_header(HANDSHAKE, &id),
        };
        plain.extend_from_slice(payload);
        let damage = (selector >> 4) & 0x07;
        if damage == FLIP_PLAIN {
            let at = position % plain.len();
            plain[at] ^= xor;
        }
        if damage == RETIME {
            // The first four bytes of the connection ID, which are the time
            // in a first connection ID. A short header's ID starts at byte 1.
            let id_start = if form == 2 { 1 } else { DCID_LENGTH_OFFSET + 1 };
            plain[id_start + position % 4] ^= xor;
        }
        let mut masked = self.sent(&plain);
        match damage {
            FLIP => {
                let at = position % masked.len();
                masked[at] ^= xor;
            }
            CUT => masked.truncate(position % masked.len()),
            REPLAY => masked = self.last.clone(),
            _ => {}
        }
        self.deliver(&masked, masked.len());
    }

    /// A burst record: first Initials under one first connection ID, all at
    /// one clock reading, [`BURST_PER_BYTE`] for each byte of the body. The
    /// tail of each is the nonce, the body's byte and the datagram's index
    /// within that byte's group, so two equal bytes send the same datagrams
    /// again and distinct bytes send distinct tails.
    fn burst(&mut self, input: &mut Reader<'_>) {
        let offset = input.byte();
        let nonce = input.byte();
        let length = input.byte();
        let body = input.bytes(usize::from(length));
        let first = long_header(
            INITIAL,
            &self.layers.first_id(self.time(offset, 0), [nonce; 4]),
        );
        for (group, &byte) in body.iter().enumerate() {
            for index in 0..BURST_PER_BYTE {
                let mut plain = first.clone();
                plain.resize(first.len() + 11, nonce);
                plain.push(byte);
                plain.extend_from_slice(&index.to_be_bytes());
                let masked = if group == 0 && index == 0 {
                    self.sent(&plain)
                } else {
                    let mut masked = plain;
                    self.layers.mask(&mut masked);
                    masked
                };
                self.deliver(&masked, masked.len());
            }
        }
    }

    /// `plain` masked by its sender, after the sender's oracles: the length
    /// and the tail stay, the receiver gets `plain` back, a short header is
    /// masked in its head alone, and a body of 16 bytes or more changes,
    /// but for a chance of 2^-128.
    fn sent(&self, plain: &[u8]) -> Vec<u8> {
        let mut masked = plain.to_vec();
        self.layers.mask(&mut masked);
        assert_eq!(masked.len(), plain.len(), "the mask changed a length");
        let length = plain.len();
        if length <= Unmasking::IV_LEN {
            assert_eq!(masked, plain, "the mask changed 16 bytes or fewer");
            return masked;
        }
        let tail = length - Unmasking::IV_LEN;
        assert_eq!(masked[tail..], plain[tail..], "the mask changed the tail");
        if plain[0] & LONG_HEADER_FORM == 0 {
            let head = Unmasking::HEAD_LEN.min(length);
            assert_eq!(
                masked[head..],
                plain[head..],
                "the mask went past the head of a short header"
            );
        }
        if length >= 2 * Unmasking::IV_LEN {
            assert_ne!(masked, plain, "the mask left a body of 16 bytes unchanged");
        }
        let mut back = masked.clone();
        self.layers.client_receives(&mut back, length);
        assert_eq!(
            back, plain,
            "the receiver did not get the sent datagram back"
        );
        masked
    }

    /// The datagrams of `buffer`, `stride` bytes apart, received by the
    /// server's layer and by `bauta`'s, each checked against what the module
    /// documentation says.
    fn deliver(&mut self, buffer: &[u8], stride: usize) {
        self.last = buffer.to_vec();
        let arrived: Vec<&[u8]> = buffer.chunks(stride.max(1)).collect();
        let unmasked: Vec<Vec<u8>> = arrived
            .iter()
            .map(|datagram| self.unmasked(datagram))
            .collect();
        let expected: Vec<(Expected, Option<u32>)> = arrived
            .iter()
            .zip(&unmasked)
            .map(|(arrived, unmasked)| self.expect(arrived, unmasked))
            .collect();

        // A buffer of one datagram was unmasked whole above already.
        if arrived.len() > 1 {
            let mut client = buffer.to_vec();
            self.layers.client_receives(&mut client, stride);
            assert_eq!(
                client,
                unmasked.concat(),
                "bauta unmasked a datagram of a batch otherwise than alone"
            );
        }
        let mut server = buffer.to_vec();
        self.layers.server_receives(&mut server, stride, self.now);
        assert_eq!(server.len(), buffer.len(), "the server changed a length");

        for (((after, arrived), unmasked), (expected, time)) in server
            .chunks(stride.max(1))
            .zip(arrived)
            .zip(&unmasked)
            .zip(expected)
        {
            self.datagrams += 1;
            let want = match expected {
                Expected::Plain | Expected::Unidentified | Expected::Refused(_) => arrived,
                Expected::Unmasked | Expected::Admitted => unmasked.as_slice(),
            };
            assert!(
                after == want,
                "the server's layer did not do what its documentation says: {expected:?}"
            );
            match expected {
                Expected::Plain => self.outcomes.plain += 1,
                Expected::Unidentified => self.outcomes.unidentified += 1,
                Expected::Unmasked => self.outcomes.unmasked += 1,
                Expected::Admitted => {
                    self.outcomes.admitted += 1;
                    self.never_twice(arrived, time.expect("an admitted datagram has a time"));
                }
                Expected::Refused(Refusal::Length) => self.outcomes.refused_length += 1,
                Expected::Refused(Refusal::Hmac) => self.outcomes.refused_hmac += 1,
                Expected::Refused(Refusal::Time) => self.outcomes.refused_time += 1,
                Expected::Refused(Refusal::Replay) => self.outcomes.refused_replay += 1,
                Expected::Refused(Refusal::Full) => self.outcomes.refused_full += 1,
            }
        }
        let held = self.layers.held_tails();
        assert!(
            held <= Unmasking::MAX_TAILS,
            "the server holds too many tails"
        );
        assert_eq!(held, self.tails.order.len(), "the server holds other tails");
    }

    /// `datagram` as `bauta` unmasks it, after the receiver's oracles: the
    /// length and the tail stay, 16 bytes or fewer are not changed, the
    /// sender's mask gives `datagram` back, and a short header is unmasked in
    /// its head alone.
    fn unmasked(&self, datagram: &[u8]) -> Vec<u8> {
        let mut unmasked = datagram.to_vec();
        self.layers.client_receives(&mut unmasked, datagram.len());
        let length = datagram.len();
        assert_eq!(unmasked.len(), length, "bauta changed a length");
        if length <= Unmasking::IV_LEN {
            assert_eq!(unmasked, datagram, "bauta changed 16 bytes or fewer");
            return unmasked;
        }
        let tail = length - Unmasking::IV_LEN;
        assert_eq!(unmasked[tail..], datagram[tail..], "bauta changed the tail");
        if unmasked[0] & LONG_HEADER_FORM == 0 {
            let head = Unmasking::HEAD_LEN.min(length);
            assert_eq!(
                unmasked[head..],
                datagram[head..],
                "bauta went past the head of a short header"
            );
        }
        let mut again = unmasked.clone();
        self.layers.mask(&mut again);
        assert_eq!(again, datagram, "the sender's mask did not undo bauta's");
        unmasked
    }

    /// What the server must do with `arrived`, which `bauta` unmasks into
    /// `unmasked`, with the time of its first connection ID when it gets that
    /// far. Updates the model of the tails.
    fn expect(&mut self, arrived: &[u8], unmasked: &[u8]) -> (Expected, Option<u32>) {
        if self.plain(arrived) {
            return (Expected::Plain, None);
        }
        // A datagram of 16 bytes or fewer is not masked, so a server that
        // judged the copy would judge the datagram as it arrived.
        if arrived.len() <= Unmasking::IV_LEN || !self.plain(unmasked) {
            return (Expected::Unidentified, None);
        }
        if !self.first_initial(unmasked) {
            return (Expected::Unmasked, None);
        }
        let start = DCID_LENGTH_OFFSET + 1;
        let id = unmasked
            .get(start..start + Unmasking::FIRST_ID_LEN)
            .filter(|_| unmasked[DCID_LENGTH_OFFSET] == 16);
        let Some(id) = id else {
            return (Expected::Refused(Refusal::Length), None);
        };
        let time = u32::from_be_bytes([id[0], id[1], id[2], id[3]]);
        if self.layers.first_id(time, [id[4], id[5], id[6], id[7]])[..] != *id {
            return (Expected::Refused(Refusal::Hmac), None);
        }
        if ahead(self.now, time).unsigned_abs() > Unmasking::WINDOW {
            return (Expected::Refused(Refusal::Time), Some(time));
        }
        let tail = tail(arrived);
        match self.tails.admit(time, tail, self.now) {
            Ok(evicted) => {
                self.outcomes.evicted += evicted;
                (Expected::Admitted, Some(time))
            }
            Err(refusal) => (Expected::Refused(refusal), Some(time)),
        }
    }

    /// The promise the set of tails exists for, stated without the set: a
    /// tail the server admitted is not admitted again while the clock has not
    /// moved back since and the time of its first datagram is still within
    /// the window.
    fn never_twice(&mut self, arrived: &[u8], time: u32) {
        let tail = tail(arrived);
        if let Some(&(before, steps_back)) = self.admitted.get(&tail) {
            assert!(
                steps_back != self.steps_back
                    || ahead(self.now, before).unsigned_abs() > Unmasking::WINDOW,
                "a first datagram admitted twice under a steady clock"
            );
        }
        self.admitted.insert(tail, (time, self.steps_back));
    }

    /// Whether the server reads `datagram` as plain QUIC: a version 1 long
    /// header, or a short header addressed to one of its connection IDs.
    fn plain(&self, datagram: &[u8]) -> bool {
        let Some(&first) = datagram.first() else {
            return false;
        };
        if first & LONG_HEADER_FORM == 0 {
            return self.addressed_to_the_server(datagram, 1);
        }
        datagram.get(1..DCID_LENGTH_OFFSET) == Some(&QUIC_V1[..])
    }

    /// Whether `datagram`, plain, is a version 1 Initial addressed to a
    /// connection ID the server did not make.
    fn first_initial(&self, datagram: &[u8]) -> bool {
        datagram[0] & LONG_HEADER_FORM != 0
            && datagram[0] & LONG_PACKET_TYPE == 0
            && !(datagram.get(DCID_LENGTH_OFFSET) == Some(&8)
                && self.addressed_to_the_server(datagram, DCID_LENGTH_OFFSET + 1))
    }

    /// Whether the 8 bytes of `datagram` from `start` are one of the server's
    /// connection IDs.
    fn addressed_to_the_server(&self, datagram: &[u8], start: usize) -> bool {
        datagram
            .get(start..start + SERVER_ID_LEN)
            .and_then(|id| <[u8; SERVER_ID_LEN]>::try_from(id).ok())
            .is_some_and(|id| self.layers.is_server_id(&id))
    }
}

/// A version 1 long header with the first byte `first`, addressed to `id`,
/// with no Source Connection ID: as far as the layer reads.
fn long_header(first: u8, id: &[u8]) -> Vec<u8> {
    let length = u8::try_from(id.len()).expect("a connection ID of 20 bytes or fewer");
    [&[first][..], &QUIC_V1, &[length], id].concat()
}

/// The last 16 bytes of a datagram longer than that.
fn tail(datagram: &[u8]) -> [u8; 16] {
    datagram[datagram.len() - Unmasking::IV_LEN..]
        .try_into()
        .expect("16 bytes")
}
