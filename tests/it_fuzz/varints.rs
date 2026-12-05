//! QUIC variable-length integers, `volto::varint`.

use super::*;

// ---------------------------------------------------------------------------
// QUIC varints
// ---------------------------------------------------------------------------
//
// The varint codec lives in `src/varint.rs`, not in an `h3` module, and these
// tests import it as `volto::varint`: `src/h3/frame.rs` imports
// `peek_varint`/`put_varint` from `crate::varint`, and there is no second
// implementation.
//
// `it_props` already states the two properties that matter most about it:
// `a_varint_round_trips_and_leaves_the_remainder_alone` (encode then decode is
// the identity, in exactly `varint_len` bytes, with the tail untouched) and
// `every_proper_prefix_of_a_varint_needs_more_bytes` (a truncated encoding is
// always "need more", never a value, and a failed `take_varint` consumes
// nothing). Neither is repeated. What is added is the other direction: what
// `peek_varint` does with bytes that were never an encoding, and the fact that
// an encoding *longer than necessary* -- which RFC 9000 §16 permits and no
// encoder in this tree emits -- decodes to the value it spells.

proptest! {
    #![proptest_config(config(2048))]

    /// Arbitrary bytes: `peek_varint` never panics, and whatever it answers
    /// agrees with the self-description of the first byte.
    ///
    /// RFC 9000 §16 puts the length in the two most significant bits of the
    /// first byte, so the length is knowable before the value is. A decoder that
    /// returned a value having consumed a different number of bytes has gone out
    /// of step with the peer's writer, and every field after it is misread --
    /// which is exactly how a frame length becomes a frame type. Stated over
    /// noise rather than over encodings, because the bytes this runs on are a
    /// peer's.
    #[test]
    fn peeking_at_arbitrary_bytes_agrees_with_the_length_prefix(
        raw in prop_oneof![
            3 => prop::collection::vec(any::<u8>(), 0..12),
            2 => prop::collection::vec(
                prop_oneof![
                    Just(0x00u8), Just(0x3f), Just(0x40),
                    Just(0x80), Just(0xc0), Just(0xff), any::<u8>(),
                ],
                0..12,
            ),
            1 => prop::collection::vec(any::<u8>(), 0..600),
        ],
    ) {
        match varint::peek_varint(&raw) {
            None => {
                // The only reason to need more is that the length the first
                // byte announced has not all arrived.
                prop_assert!(
                    raw.is_empty() || raw.len() < 1usize << (raw[0] >> 6),
                    "refused {} bytes announcing {}",
                    raw.len(),
                    1usize << (raw[0] >> 6)
                );
            }
            Some((value, used)) => {
                prop_assert_eq!(used, 1usize << (raw[0] >> 6));
                prop_assert!(used <= raw.len());

                // The value is the announced bytes with the two length bits
                // masked off, big-endian -- computed here rather than taken from
                // the module under test.
                let mut expected = u64::from(raw[0] & 0x3f);
                for byte in &raw[1..used] {
                    expected = (expected << 8) | u64::from(*byte);
                }
                prop_assert_eq!(value, expected);
                prop_assert!(value <= VARINT_MAX);
            }
        }
    }

    /// A varint written longer than it needs to be still decodes to its value,
    /// in every length that can hold it.
    ///
    /// `varint_len` gives the shortest and `put_varint` only ever writes that
    /// one, so no test built out of `put_varint` alone can reach this: the
    /// non-minimal forms are what a *peer* may send. `it_props` pins the same
    /// permission one layer up, through `datagram::decode`; this pins it at the
    /// varint itself, where a length-class bug would actually live.
    #[test]
    fn a_varint_written_longer_than_it_needs_decodes_to_the_same_value(
        value in any_varint(),
        tail in payload(16),
    ) {
        let minimum = varint::varint_len(value);
        for length in [1usize, 2, 4, 8] {
            if length < minimum {
                continue;
            }

            let mut buf = BytesMut::new();
            put_varint_in(&mut buf, value, length);
            buf.put_slice(&tail);

            let (decoded, used) = varint::peek_varint(&buf).expect("a whole varint");
            prop_assert_eq!(decoded, value, "in {} bytes", length);
            prop_assert_eq!(used, length);

            let mut taking = buf.freeze();
            prop_assert_eq!(varint::take_varint(&mut taking), Some(value));
            prop_assert_eq!(&taking[..], &tail[..]);
        }
    }
}

/// Every one-byte varint, and every boundary of the other three classes.
///
/// "Round-trips for every u62" is not something a generator can state, so the
/// class small enough to enumerate is checked exhaustively and the three that
/// are not are checked where an off-by-one would live: each power of two, each
/// value one below it, and each length-class boundary either side.
#[test]
fn every_short_varint_and_every_class_boundary_round_trips() {
    let mut values: Vec<u64> = (0..=0x3fu64).collect();
    for boundary in [
        0x3fu64,
        0x40,
        0x3fff,
        0x4000,
        0x3fff_ffff,
        0x4000_0000,
        VARINT_MAX,
    ] {
        values.push(boundary.saturating_sub(1));
        values.push(boundary);
        values.push(boundary.saturating_add(1).min(VARINT_MAX));
    }
    for shift in 0..62 {
        values.push(1u64 << shift);
        values.push((1u64 << shift) - 1);
    }

    for value in values {
        let mut buf = BytesMut::new();
        varint::put_varint(&mut buf, value);
        assert_eq!(buf.len(), varint::varint_len(value), "{value:#x}");
        assert_eq!(
            varint::peek_varint(&buf),
            Some((value, buf.len())),
            "{value:#x}"
        );

        let mut taking = buf.freeze();
        assert_eq!(varint::take_varint(&mut taking), Some(value), "{value:#x}");
        assert!(taking.is_empty(), "{value:#x}");
    }
}
