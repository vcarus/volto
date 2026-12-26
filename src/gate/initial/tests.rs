use super::*;

/// The CRYPTO frames of `payload` as the walk finds them.
fn fragments(payload: &[u8]) -> Vec<(u64, &[u8])> {
    crypto_frames(payload).expect("the frames parse, and an Initial may carry each")
}

#[test]
fn padding_and_ping_do_not_hide_the_crypto_frame() {
    let mut payload = vec![0x00; 16]; // PADDING
    payload.push(0x01); // PING
    payload.extend_from_slice(&[0x06, 0x00, 0x02, b'h', b'i']);
    payload.extend_from_slice(&[0x00; 8]); // trailing PADDING

    assert_eq!(fragments(&payload), vec![(0, &b"hi"[..])]);
}

#[test]
fn an_ack_frame_is_skipped_by_its_own_shape() {
    // ACK: largest 1, delay 0, range count 1, first range 0, then one range pair (gap 0, length 0);
    // followed by the CRYPTO frame that matters.
    let mut payload = vec![0x02, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00];
    payload.extend_from_slice(&[0x06, 0x00, 0x01, b'x']);

    assert_eq!(fragments(&payload), vec![(0, &b"x"[..])]);
}

#[test]
fn a_stream_is_joined_from_fragments_in_any_order() {
    let mut stream = Stream::default();
    assert!(stream.insert(4, b"efgh").is_ok());
    assert_eq!(stream.contiguous(), b"");
    assert!(stream.insert(0, b"abcd").is_ok());
    assert_eq!(stream.contiguous(), b"abcdefgh");
    // A duplicate is welcome, a gap ends the prefix.
    assert!(stream.insert(2, b"cdef").is_ok());
    assert!(stream.insert(100, b"z").is_ok());
    assert_eq!(stream.contiguous(), b"abcdefgh");
    assert_eq!(stream.data.len(), 101);
}

/// A byte sent twice with two values is refused, and refusing it changes nothing that was there.
#[test]
fn a_fragment_that_disagrees_with_the_stream_is_refused_whole() {
    let mut stream = Stream::default();
    assert!(stream.insert(0, b"abcd").is_ok());
    assert!(matches!(stream.insert(2, b"cX"), Err(Refused::Conflict)));
    assert!(matches!(stream.insert(3, b"dZZ"), Ok(())));
    assert!(matches!(stream.insert(1, b"bc!"), Err(Refused::Conflict)));
    assert_eq!(stream.contiguous(), b"abcdZZ");
}

#[test]
fn a_fragment_past_the_hello_limit_is_refused() {
    let mut stream = Stream::default();
    let limit = u64::try_from(MAX_INITIAL_FLIGHT).expect("small");
    assert!(stream.insert(limit - 1, b"a").is_ok());
    assert!(matches!(stream.insert(limit, b"b"), Err(Refused::TooLong)));
    assert!(matches!(
        stream.insert(u64::MAX, b"c"),
        Err(Refused::TooLong)
    ));
    assert_eq!(stream.data.len(), MAX_INITIAL_FLIGHT);
    assert_eq!(
        stream.footprint(),
        MAX_INITIAL_FLIGHT + MAX_INITIAL_FLIGHT / 8
    );
}

/// The header reader is total: no input makes it panic, and none of the lengths in it can be
/// trusted into an overflow.
#[test]
fn the_initial_header_reader_is_total() {
    for byte in 0u16..=255 {
        let datagram = vec![u8::try_from(byte).unwrap(); 64];
        let _ = InitialHeader::parse(&datagram);
    }

    // A token length that claims the whole varint space.
    let mut datagram = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
    datagram.extend_from_slice(&[0xff; 8]); // token length varint, huge
    datagram.extend_from_slice(&[0x00; 32]);
    assert!(InitialHeader::parse(&datagram).is_none());
}

#[test]
fn a_frame_walk_is_total_over_arbitrary_bytes() {
    for seed in 0u16..=255 {
        let payload: Vec<u8> = (0..64u16)
            .map(|i| u8::try_from((i.wrapping_mul(31).wrapping_add(seed)) & 0xff).unwrap())
            .collect();
        let _ = crypto_frames(&payload);
    }
}

/// A PADDING type written in more than one byte is read as PADDING, as `peek_varint` reads any
/// varint, and a zero run after it is still skipped. One cut short ends the walk with `None`.
#[test]
fn a_non_minimal_padding_type_is_read_as_padding() {
    let mut payload = vec![0x40, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00];
    payload.extend_from_slice(&[0x40, 0x01]); // PING in two bytes
    payload.extend_from_slice(&[0x06, 0x00, 0x01, b'x']);
    payload.extend_from_slice(&[0x00; 9]);
    assert_eq!(fragments(&payload), vec![(0, &b"x"[..])]);

    payload.push(0xc0);
    assert_eq!(crypto_frames(&payload), None);
}

fn filled(length: usize, seed: u8) -> Vec<u8> {
    (0..length)
        .map(|at| at.to_le_bytes()[0].wrapping_mul(7) ^ seed | 1)
        .collect()
}

#[test]
fn a_fragment_ending_on_a_word_boundary_sets_that_word_alone() {
    let bytes = filled(128, 3);
    let mut stream = Stream::default();
    assert!(stream.insert(10, &bytes[10..64]).is_ok());
    assert_eq!(stream.have, vec![u64::MAX << 10]);
    assert_eq!(stream.prefix, 0);
    assert!(stream.insert(0, &bytes[..10]).is_ok());
    assert_eq!(stream.prefix, 64);
    assert!(stream.insert(64, &bytes[64..65]).is_ok());
    assert_eq!(stream.have, vec![u64::MAX, 1]);
    assert_eq!(stream.prefix, 65);
    assert_eq!(stream.contiguous(), &bytes[..65]);
}

#[test]
fn a_fragment_covering_several_whole_words_sets_each_of_them() {
    let bytes = filled(232, 5);
    let mut stream = Stream::default();
    assert!(stream.insert(32, &bytes[32..]).is_ok());
    assert_eq!(
        stream.have,
        vec![u64::MAX << 32, u64::MAX, u64::MAX, (1 << 40) - 1]
    );
    assert_eq!(stream.prefix, 0);
    assert!(stream.insert(0, &bytes[..32]).is_ok());
    assert_eq!(stream.contiguous(), &bytes[..]);
}

/// Copies of what a refused insert must leave alone.
fn snapshot(stream: &Stream) -> (Vec<u8>, Vec<u64>, usize) {
    (stream.data.clone(), stream.have.clone(), stream.prefix)
}

#[test]
fn one_differing_byte_inside_a_wholly_present_range_is_a_conflict() {
    let bytes = filled(300, 9);
    let mut stream = Stream::default();
    assert!(stream.insert(0, &bytes).is_ok());
    let before = snapshot(&stream);
    let mut changed = bytes[5..295].to_vec();
    changed[150] ^= 0x80;
    assert!(matches!(stream.insert(5, &changed), Err(Refused::Conflict)));
    assert_eq!(snapshot(&stream), before);
    assert!(stream.insert(5, &bytes[5..295]).is_ok());
    assert_eq!(snapshot(&stream), before);
}

/// The buffer holds a zero in place of a byte that has not arrived, and a fragment that brings a
/// different value there is not in conflict with it.
#[test]
fn the_conflict_check_ignores_bytes_not_yet_arrived() {
    let bytes = filled(201, 11);
    let mut stream = Stream::default();
    assert!(stream.insert(0, &bytes[..1]).is_ok());
    assert!(stream.insert(70, &bytes[70..71]).is_ok());
    assert!(stream.insert(200, &bytes[200..]).is_ok());
    assert!(stream.data[1..70].iter().all(|byte| *byte == 0));
    assert!(stream.insert(1, &bytes[1..200]).is_ok());
    assert_eq!(stream.contiguous(), &bytes[..]);
}

/// A conflicting fragment that spans arrived bytes, missing ones and bytes past the end of the
/// buffer grows nothing and sets nothing.
#[test]
fn a_refused_conflict_leaves_data_bitmap_and_prefix_unchanged() {
    let bytes = filled(400, 13);
    let mut stream = Stream::default();
    assert!(stream.insert(0, &bytes[..100]).is_ok());
    assert!(stream.insert(150, &bytes[150..200]).is_ok());
    let before = snapshot(&stream);
    let mut changed = bytes[60..400].to_vec();
    changed[130] ^= 1; // offset 190, which has arrived
    assert!(matches!(
        stream.insert(60, &changed),
        Err(Refused::Conflict)
    ));
    assert_eq!(snapshot(&stream), before);
    assert_eq!(stream.footprint(), 200 + 4 * 8);
}

#[test]
fn the_prefix_advances_across_whole_words_into_a_partial_one() {
    let bytes = filled(300, 17);
    let mut stream = Stream::default();
    assert!(stream.insert(1, &bytes[1..250]).is_ok());
    assert!(stream.insert(251, &bytes[251..]).is_ok());
    assert_eq!(stream.prefix, 0);
    assert!(stream.insert(0, &bytes[..1]).is_ok());
    assert_eq!(stream.prefix, 250);
    assert!(stream.insert(250, &bytes[250..251]).is_ok());
    assert_eq!(stream.prefix, 300);
    assert_eq!(stream.contiguous(), &bytes[..]);
}

/// The frame walk and the reassembly as they were written before they read whole words, one byte
/// per step, kept as the reference the differential tests below compare the module's code with.
mod model {
    use crate::hello::MAX_INITIAL_FLIGHT;
    use crate::varint::peek_varint;

    use super::super::{
        FRAME_ACK, FRAME_ACK_ECN, FRAME_CONNECTION_CLOSE, FRAME_CRYPTO, FRAME_PADDING, FRAME_PING,
        skip_varints,
    };

    pub(super) fn crypto_frames(payload: &[u8]) -> Option<Vec<(u64, &[u8])>> {
        let mut fragments: Vec<(u64, &[u8])> = Vec::new();
        let mut at = 0usize;

        while at < payload.len() {
            let (frame, read) = peek_varint(&payload[at..])?;
            at += read;

            match frame {
                FRAME_PADDING | FRAME_PING => {}
                FRAME_ACK | FRAME_ACK_ECN => {
                    at = skip_varints(payload, at, 2)?;
                    let (ranges, read) = peek_varint(payload.get(at..)?)?;
                    at += read;
                    at = skip_varints(payload, at, 1)?;
                    let ranges = usize::try_from(ranges).ok()?.checked_mul(2)?;
                    at = skip_varints(payload, at, ranges)?;
                    if frame == FRAME_ACK_ECN {
                        at = skip_varints(payload, at, 3)?;
                    }
                }
                FRAME_CRYPTO => {
                    let (offset, read) = peek_varint(payload.get(at..)?)?;
                    at += read;
                    let (length, read) = peek_varint(payload.get(at..)?)?;
                    at += read;
                    let end = at.checked_add(usize::try_from(length).ok()?)?;
                    fragments.push((offset, payload.get(at..end)?));
                    at = end;
                }
                FRAME_CONNECTION_CLOSE => {
                    at = skip_varints(payload, at, 2)?;
                    let (reason, read) = peek_varint(payload.get(at..)?)?;
                    at += read;
                    at = at.checked_add(usize::try_from(reason).ok()?)?;
                    if at > payload.len() {
                        return None;
                    }
                }
                _ => return None,
            }
        }

        Some(fragments)
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub(super) enum Outcome {
        Joined,
        TooLong,
        Conflict,
    }

    #[derive(Default)]
    pub(super) struct Stream {
        pub(super) data: Vec<u8>,
        pub(super) have: Vec<u64>,
        pub(super) prefix: usize,
    }

    impl Stream {
        fn has(&self, at: usize) -> bool {
            self.have[at / 64] & (1 << (at % 64)) != 0
        }

        pub(super) fn insert(&mut self, offset: u64, bytes: &[u8]) -> Outcome {
            let Ok(start) = usize::try_from(offset) else {
                return Outcome::TooLong;
            };
            let Some(end) = start.checked_add(bytes.len()) else {
                return Outcome::TooLong;
            };
            if end > MAX_INITIAL_FLIGHT {
                return Outcome::TooLong;
            }
            if bytes.is_empty() {
                return Outcome::Joined;
            }
            for (index, byte) in bytes.iter().enumerate() {
                let at = start + index;
                if at < self.data.len() && self.has(at) && self.data[at] != *byte {
                    return Outcome::Conflict;
                }
            }
            if end > self.data.len() {
                self.data.resize(end, 0);
                self.have.resize(end.div_ceil(64), 0);
            }
            self.data[start..end].copy_from_slice(bytes);
            for at in start..end {
                self.have[at / 64] |= 1 << (at % 64);
            }
            while self.prefix < self.data.len() && self.has(self.prefix) {
                self.prefix += 1;
            }
            Outcome::Joined
        }
    }
}

fn outcome(result: Result<(), Refused>) -> model::Outcome {
    match result {
        Ok(()) => model::Outcome::Joined,
        Err(Refused::TooLong) => model::Outcome::TooLong,
        Err(Refused::Conflict) => model::Outcome::Conflict,
    }
}

/// xorshift64, seeded with a constant, so every run draws the same cases.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn one_in(&mut self, odds: usize) -> bool {
        self.below(odds) == 0
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    fn pick<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }
}

/// The byte a consistent sender puts at `at`. About one in five is zero, the value the buffer holds
/// where a byte has not arrived.
fn truth(at: usize, seed: u8) -> u8 {
    let [low, high, ..] = at.to_le_bytes();
    let byte = low.wrapping_mul(0x9d) ^ high.rotate_left(3) ^ seed;
    if byte.is_multiple_of(5) { 0 } else { byte }
}

const EDGES: [usize; 14] = [0, 1, 2, 62, 63, 64, 65, 127, 128, 129, 191, 192, 255, 256];

/// One fragment for the stream differential: its offset and its bytes.
fn fragment(rng: &mut Rng, base: usize, seed: u8) -> (u64, Vec<u8>) {
    let limit = MAX_INITIAL_FLIGHT;
    let start = match rng.below(16) {
        0 | 1 => 0,
        2..=4 => base + rng.pick(&EDGES),
        5..=10 => base + rng.below(330),
        11 | 12 => limit - rng.pick(&EDGES[..10]),
        13 | 14 => limit + rng.below(3),
        _ => {
            let offset = rng.pick(&[u64::MAX, 1 << 62, u64::MAX - 1]);
            let length = rng.below(3);
            return (offset, (0..length).map(|_| rng.byte()).collect());
        }
    };
    let length = match rng.below(10) {
        0 => 0,
        1..=3 => rng.pick(&EDGES),
        4 => (limit + rng.below(2)).saturating_sub(start),
        _ => rng.below(200) + 1,
    };
    let mut bytes: Vec<u8> = (start..start + length).map(|at| truth(at, seed)).collect();
    if !bytes.is_empty() {
        match rng.below(12) {
            0 | 1 => {
                let at = rng.below(bytes.len());
                bytes[at] ^= u8::try_from(rng.below(255) + 1).unwrap();
            }
            2 => bytes.iter_mut().for_each(|byte| *byte = rng.byte()),
            _ => {}
        }
    }
    (u64::try_from(start).unwrap(), bytes)
}

/// The word-wise reassembly ends every insert in the state the per-byte one ends it in, for
/// overlapping, duplicate, conflicting, empty and oversized fragments at word edges and at the
/// flight limit.
#[test]
fn stream_insert_matches_the_per_byte_model() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for case in 0..6000 {
        let seed = rng.byte();
        let base = if rng.one_in(6) {
            MAX_INITIAL_FLIGHT - 330
        } else {
            0
        };
        let mut real = Stream::default();
        let mut model = model::Stream::default();
        for step in 0..=rng.below(24) {
            let (offset, bytes) = fragment(&mut rng, base, seed);
            let got = outcome(real.insert(offset, &bytes));
            let want = model.insert(offset, &bytes);
            let at = format!("case {case} step {step}: {} bytes at {offset}", bytes.len());
            assert_eq!(got, want, "{at}");
            assert_eq!(real.data, model.data, "{at}");
            assert_eq!(real.have, model.have, "{at}");
            assert_eq!(real.prefix, model.prefix, "{at}");
            assert_eq!(real.contiguous(), &model.data[..model.prefix], "{at}");
            assert_eq!(
                real.footprint(),
                model.data.len() + model.have.len() * 8,
                "{at}"
            );
        }
    }
}

/// Writes `value` as a varint of `length` bytes, which must hold it.
fn put_varint(payload: &mut Vec<u8>, value: u64, length: usize) {
    let tag: u64 = match length {
        1 => 0,
        2 => 1,
        4 => 2,
        _ => 3,
    };
    let wide = value | tag << (8 * length - 2);
    payload.extend_from_slice(&wide.to_be_bytes()[8 - length..]);
}

/// Writes `value` as a varint of its shortest length or a longer one.
fn put_any_varint(rng: &mut Rng, payload: &mut Vec<u8>, value: u64) {
    let shortest = match value {
        0..=0x3f => 0,
        0x40..=0x3fff => 1,
        0x4000..=0x3fff_ffff => 2,
        _ => 3,
    };
    let lengths = [1, 2, 4, 8];
    let length = if rng.one_in(4) {
        rng.pick(&lengths[shortest..])
    } else {
        lengths[shortest]
    };
    put_varint(payload, value, length);
}

fn small(rng: &mut Rng) -> u64 {
    match rng.below(8) {
        0 => rng.next() >> 2,
        1 => 0x3fff,
        _ => u64::try_from(rng.below(70)).unwrap(),
    }
}

fn put_small(rng: &mut Rng, payload: &mut Vec<u8>) {
    let value = small(rng);
    put_any_varint(rng, payload, value);
}

/// One payload for the frame walk differential, built from frames an Initial may carry and from the
/// bytes that end a walk.
fn frames_payload(rng: &mut Rng) -> Vec<u8> {
    let mut payload = Vec::new();
    for _ in 0..=rng.below(8) {
        match rng.below(13) {
            0..=2 => {
                let run = match rng.below(4) {
                    0 => rng.below(1301),
                    _ => rng.pick(&[0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65]),
                };
                payload.resize(payload.len() + run, 0);
            }
            3 => payload.push(0x01),
            4 => {
                let value = rng.below(2);
                put_varint(
                    &mut payload,
                    u64::try_from(value).unwrap(),
                    rng.pick(&[2, 4, 8]),
                );
            }
            5 | 6 => {
                let ecn = rng.one_in(2);
                put_any_varint(rng, &mut payload, if ecn { 0x03 } else { 0x02 });
                let ranges = if rng.one_in(10) {
                    small(rng)
                } else {
                    u64::try_from(rng.below(3)).unwrap()
                };
                put_small(rng, &mut payload);
                put_small(rng, &mut payload);
                put_any_varint(rng, &mut payload, ranges);
                put_small(rng, &mut payload);
                let more = usize::try_from(ranges.min(4)).unwrap() * 2 + if ecn { 3 } else { 0 };
                for _ in 0..more {
                    put_small(rng, &mut payload);
                }
            }
            7 | 8 => {
                put_any_varint(rng, &mut payload, 0x06);
                put_small(rng, &mut payload);
                let length = rng.below(80);
                let claimed = if rng.one_in(8) {
                    small(rng)
                } else {
                    u64::try_from(length).unwrap()
                };
                put_any_varint(rng, &mut payload, claimed);
                payload.extend((0..length).map(|_| rng.byte()));
            }
            9 => {
                put_any_varint(rng, &mut payload, 0x1c);
                put_small(rng, &mut payload);
                put_small(rng, &mut payload);
                let length = rng.below(20);
                let claimed = if rng.one_in(6) {
                    small(rng)
                } else {
                    u64::try_from(length).unwrap()
                };
                put_any_varint(rng, &mut payload, claimed);
                payload.extend((0..length).map(|_| rng.byte()));
            }
            10 => {
                let kind = rng.pick(&[0x04, 0x05, 0x07, 0x08, 0x10, 0x1d, 0x1e, 0x30, 0x3f]);
                put_any_varint(rng, &mut payload, kind);
            }
            11 => payload.push(rng.pick(&[0x40, 0x80, 0xc0, 0x41])),
            _ => payload.extend((0..=rng.below(8)).map(|_| rng.byte())),
        }
    }
    if rng.one_in(6) {
        payload.truncate(rng.below(payload.len() + 1));
    }
    payload
}

/// The frame walk that skips zero runs returns, for every payload, what the walk that read one
/// varint per PADDING byte returned.
#[test]
fn crypto_frames_matches_the_per_byte_model() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for case in 0..30_000 {
        let payload = frames_payload(&mut rng);
        assert_eq!(
            crypto_frames(&payload),
            model::crypto_frames(&payload),
            "case {case}: {payload:02x?}"
        );
    }
}

/// An Initial packet whose Length is shorter than 4 + 16 (the four-byte packet-number window plus
/// the 16-byte AES-128-GCM header-protection sample) is rejected before key derivation.
#[test]
fn decrypt_rejects_short_length_initials() {
    for length in [4u8, 8, 19] {
        // Long header Initial, QUIC v1, 8-byte DCID, 0-byte SCID, 0-byte token, 1-byte Length.
        let mut datagram = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 0x08];
        datagram.extend_from_slice(&[0xaa; 8]);
        datagram.push(0x00); // SCID len
        datagram.push(0x00); // Token len
        datagram.push(length);
        datagram.resize(1200, 0x00);
        let header = InitialHeader::parse(&datagram).expect("header parses");
        assert!(
            decrypt(&datagram, &header).is_none(),
            "length={length} must be rejected"
        );
    }
}

/// Builds a valid QUIC v1 Initial packet carrying `payload` and packet number `pn` sealed under
/// `dcid`'s client Initial keys, for exercising [`open_with`] and [`coalesced_frames`].
fn seal_initial(dcid: &[u8], pn: u8, payload: &[u8]) -> Vec<u8> {
    let keys = crate::tls::client_initial_keys(dcid);
    let mut header = vec![0xc0];
    header.extend_from_slice(&QUIC_V1.to_be_bytes());
    header.push(u8::try_from(dcid.len()).expect("short dcid"));
    header.extend_from_slice(dcid);
    header.push(0x00); // SCID len
    header.push(0x00); // Token len
    let length = u64::try_from(1 + payload.len() + keys.packet.tag_len()).expect("fits varint");
    put_varint(&mut header, length, 2);
    let pn_offset = header.len();
    header.push(pn);

    let mut packet = Vec::with_capacity(header.len() + payload.len() + keys.packet.tag_len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(payload);
    packet.resize(packet.len() + keys.packet.tag_len(), 0);
    keys.packet
        .encrypt(u64::from(pn), &mut packet, header.len());
    keys.header.encrypt(pn_offset, &mut packet);
    packet
}

/// Standard `<= 1500` B Initials reuse the thread-local pooled allocation across calls (including
/// after a failed-tag decryption), coalesced multi-Initial datagrams hold distinct live buffers
/// simultaneously, and jumbo `> 2048` B Initials decrypt accurately without being retained in the
/// pool.
#[test]
fn opened_frames_pool_reuses_standard_buffers_supports_coalesced_and_drops_jumbos() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    FRAME_POOL.with_borrow_mut(Vec::clear);

    // 1. Standard Initial decrypts, returns its buffer on drop, and the next decrypt (even after a
    //    tampered-tag failure) reuses the exact same pooled allocation.
    let payload_a = filled(1162, 0x3c);
    let datagram_a = seal_initial(&dcid, 0, &payload_a);
    let header_a = InitialHeader::parse(&datagram_a).expect("header parses");
    let first_ptr = {
        let (_, opened) = decrypt(&datagram_a, &header_a).expect("valid Initial opens");
        assert_eq!(&*opened.frames, payload_a.as_slice());
        assert_eq!(opened.frames.as_ref(), payload_a.as_slice());
        assert_eq!(opened.frames.0.capacity(), INITIAL_POOL_CAP);
        opened.frames.0.as_ptr()
    };
    assert_eq!(FRAME_POOL.with_borrow(Vec::len), 1);

    let mut tampered = datagram_a.clone();
    *tampered.last_mut().expect("non-empty") ^= 0x01;
    let tampered_header = InitialHeader::parse(&tampered).expect("header parses");
    assert!(decrypt(&tampered, &tampered_header).is_none());
    assert_eq!(
        FRAME_POOL.with_borrow(Vec::len),
        1,
        "failed decryption must return its buffer to the pool"
    );

    let (_, reopened) = decrypt(&datagram_a, &header_a).expect("valid Initial opens");
    assert_eq!(
        reopened.frames.0.as_ptr(),
        first_ptr,
        "subsequent standard Initial must reuse the pooled buffer"
    );
    assert_eq!(&*reopened.frames, payload_a.as_slice());
    drop(reopened);

    // 2. Coalesced multi-Initial datagram keeps both opened buffers alive at once.
    let payload_b = filled(320, 0x5a);
    let mut coalesced = seal_initial(&dcid, 0, &payload_a);
    coalesced.extend_from_slice(&seal_initial(&dcid, 1, &payload_b));
    let first_header = InitialHeader::parse(&coalesced).expect("first header parses");
    let (keys, first) = decrypt(&coalesced, &first_header).expect("first opens");
    let followers =
        coalesced_frames(&keys, &coalesced, &first_header).expect("coalesced follower opens");
    assert_eq!(followers.len(), 1);
    assert_eq!(&*first.frames, payload_a.as_slice());
    assert_eq!(&*followers[0].frames, payload_b.as_slice());
    assert_ne!(first.frames.0.as_ptr(), followers[0].frames.0.as_ptr());
    drop(followers);
    drop(first);
    assert_eq!(FRAME_POOL.with_borrow(Vec::len), 2);

    // 3. Jumbo `> MAX_POOLED_CAP` Initial decrypts accurately, rejects tampered tags, and is freed
    //    instead of retained in the pool.
    FRAME_POOL.with_borrow_mut(Vec::clear);
    let jumbo_payload = filled(MAX_POOLED_CAP + 256, 0x77);
    let jumbo_datagram = seal_initial(&dcid, 2, &jumbo_payload);
    let jumbo_header = InitialHeader::parse(&jumbo_datagram).expect("jumbo header parses");
    {
        let (_, opened) = decrypt(&jumbo_datagram, &jumbo_header).expect("jumbo Initial opens");
        assert_eq!(&*opened.frames, jumbo_payload.as_slice());
        assert!(opened.frames.0.capacity() > MAX_POOLED_CAP);
    }
    assert_eq!(
        FRAME_POOL.with_borrow(Vec::len),
        0,
        "jumbo buffer above MAX_POOLED_CAP must not be retained in the pool"
    );

    let mut tampered_jumbo = jumbo_datagram;
    *tampered_jumbo.last_mut().expect("non-empty") ^= 0x80;
    let tampered_jumbo_header = InitialHeader::parse(&tampered_jumbo).expect("header parses");
    assert!(decrypt(&tampered_jumbo, &tampered_jumbo_header).is_none());
    assert_eq!(FRAME_POOL.with_borrow(Vec::len), 0);
}
