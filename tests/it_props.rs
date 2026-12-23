//! Property tests over the hand-rolled parsers that read untrusted bytes, and over the destination
//! policy's IPv6 forms that carry an IPv4 address.
//!
//! `datagram`, `capsule`, `tunnel::udp::parse_target` and `client::socks5` all decode input a peer
//! controls, and all four are small enough that the interesting failures are not "the happy path is
//! wrong" but "some prefix, some chunking, some length nobody wrote a case for". The unit tests
//! next to each module pin the cases a human thought of; these pin the shape of the answer for
//! every input in a range, which is where a truncation or an off-by-one hides.
//!
//! The `datagram`, `capsule`, `authority` and `socks5` fuzz targets under `fuzz/` reach the same
//! parsers and run once a day. This file states properties those targets do not assert, such as
//! decoding that does not depend on chunking, runs them on stable Rust in every CI run, and shrinks
//! a failure to a minimal case. The destination policy has no fuzz target. Run more cases with:
//!
//! ```sh
//! PROPTEST_CASES=100000 cargo test --release --test it_props
//! ```
//!
//! `PROPTEST_CASES` is honoured by every property here: the per-property case counts below are
//! defaults for CI, applied only when the variable is unset.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: the generated
// inputs have the lengths this file chose for them.
#![allow(clippy::as_conversions)]

#[path = "common/proptest_support.rs"]
mod props;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{BufMut, Bytes, BytesMut};
use proptest::prelude::*;

use props::{config, pattern, payload, put_varint_in};

use volto::capsule::{
    self, CAPSULE_TYPE_DATAGRAM, Capsule, CapsuleDecoder, MAX_DATAGRAM_CAPSULE_VALUE,
};
use volto::client::socks5::{self, Address, Command, Host, MAX_DOMAIN, MAX_HANDSHAKE, MAX_REPLY};
use volto::datagram::{
    self, CONTEXT_ID_UDP_PAYLOAD, DecodeError, MAX_QUARTER_STREAM_ID, MAX_UDP_PAYLOAD,
};
use volto::policy::Policy;
use volto::tunnel::udp::parse_target;
use volto::varint::{self, VARINT_MAX};

/// The RFC 9298 §2 default template prefix.
const PREFIX: &str = "/.well-known/masque/udp/";

/// Varints across all four length classes, with the boundaries oversampled.
///
/// A uniform `0..=VARINT_MAX` would spend almost every case on 8-byte encodings and never see a
/// 1-byte one.
fn any_varint() -> impl Strategy<Value = u64> {
    prop_oneof![
        2 => 0u64..=0x3f,
        2 => 0x40u64..=0x3fff,
        2 => 0x4000u64..=0x3fff_ffff,
        2 => 0x4000_0000u64..=VARINT_MAX,
        1 => prop::sample::select(vec![
            0,
            1,
            0x3f,
            0x40,
            0x3fff,
            0x4000,
            0x3fff_ffff,
            0x4000_0000,
            MAX_QUARTER_STREAM_ID,
            MAX_QUARTER_STREAM_ID + 1,
            VARINT_MAX,
        ]),
    ]
}

/// A legal Quarter Stream ID, boundaries included.
fn any_quarter_stream_id() -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => 0u64..=MAX_QUARTER_STREAM_ID,
        1 => prop::sample::select(vec![0, 1, 0x3f, 0x40, 0x3fff, 0x4000, MAX_QUARTER_STREAM_ID]),
    ]
}

/// Writes `value` as a varint of any length that can hold it, not necessarily the shortest -- which
/// RFC 9000 §16 explicitly permits and `put_varint`, which only ever emits the shortest, cannot
/// produce.
fn put_padded_varint(buf: &mut BytesMut, value: u64, length: prop::sample::Index) {
    let lengths: Vec<usize> = [1usize, 2, 4, 8]
        .into_iter()
        .filter(|candidate| *candidate >= varint::varint_len(value))
        .collect();

    put_varint_in(buf, value, *length.get(&lengths));
}

/// Bytes aimed at every branch of `datagram::decode`: long noise, short noise (where the two
/// truncation errors live), and well-formed datagrams cut at an arbitrary point.
fn datagram_ish_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => prop::collection::vec(any::<u8>(), 0..1500),
        3 => prop::collection::vec(any::<u8>(), 0..12),
        2 => (any_quarter_stream_id(), any_varint(), payload(32), 0usize..24).prop_map(
            |(quarter_stream_id, context_id, payload, cut)| {
                let encoded = datagram::encode(quarter_stream_id, context_id, &payload);
                encoded[..cut.min(encoded.len())].to_vec()
            }
        ),
    ]
}

// ---------------------------------------------------------------------------
// QUIC varints and HTTP datagrams
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(config(1024))]

    /// Round trip: what `put_varint` writes, `take_varint` reads back, in exactly `varint_len`
    /// bytes, leaving whatever followed it untouched.
    #[test]
    fn a_varint_round_trips_and_leaves_the_remainder_alone(
        value in any_varint(),
        tail in payload(64),
    ) {
        let mut buf = BytesMut::new();
        varint::put_varint(&mut buf, value);
        let encoded_len = varint::varint_len(value);
        prop_assert_eq!(buf.len(), encoded_len);

        buf.put_slice(&tail);
        let mut bytes = buf.freeze();

        let (peeked, peeked_len) = varint::peek_varint(&bytes).expect("a whole varint");
        prop_assert_eq!(peeked, value);
        prop_assert_eq!(peeked_len, encoded_len);

        prop_assert_eq!(varint::take_varint(&mut bytes), Some(value));
        prop_assert_eq!(&bytes[..], &tail[..], "the remainder must be untouched");
    }

    /// Every proper prefix of a varint is "need more bytes", never a value and never a panic -- and
    /// `take_varint` must not consume on failure.
    #[test]
    fn every_proper_prefix_of_a_varint_needs_more_bytes(value in any_varint()) {
        let mut buf = BytesMut::new();
        varint::put_varint(&mut buf, value);
        let encoded = buf.freeze();

        for cut in 0..encoded.len() {
            let prefix = encoded.slice(..cut);
            prop_assert_eq!(varint::peek_varint(&prefix), None, "peek at {} bytes", cut);

            let mut taking = prefix.clone();
            prop_assert_eq!(varint::take_varint(&mut taking), None, "take at {} bytes", cut);
            prop_assert_eq!(&taking[..], &prefix[..], "a failed take must not consume");
        }
    }

    /// Dividing a legal QUIC stream id by four can never leave the Quarter Stream ID range, so
    /// nothing legitimate is ever refused as too large.
    #[test]
    fn a_quarter_stream_id_from_a_legal_stream_id_is_always_legal(
        stream_id in 0u64..=VARINT_MAX,
    ) {
        let quarter = datagram::quarter_stream_id(stream_id);
        prop_assert_eq!(quarter, stream_id / 4);
        prop_assert!(quarter <= MAX_QUARTER_STREAM_ID);
    }
}

proptest! {
    #![proptest_config(config(512))]

    /// `encoded_len` predicts `encode`, and a datagram survives the round trip with its three parts
    /// intact.
    #[test]
    fn a_datagram_round_trips(
        quarter_stream_id in any_quarter_stream_id(),
        context_id in any_varint(),
        payload in prop_oneof![
            8 => payload(2048),
            1 => payload(MAX_UDP_PAYLOAD),
            1 => Just(pattern(MAX_UDP_PAYLOAD, 0xa5)),
        ],
    ) {
        let encoded = datagram::encode(quarter_stream_id, context_id, &payload);
        prop_assert_eq!(
            encoded.len(),
            datagram::encoded_len(quarter_stream_id, context_id, payload.len())
        );

        let decoded = datagram::decode(encoded).expect("what we encoded decodes");
        prop_assert_eq!(decoded.quarter_stream_id, quarter_stream_id);
        prop_assert_eq!(decoded.context_id, context_id);
        prop_assert_eq!(&decoded.payload[..], &payload[..]);
    }

    /// The UDP helper is `encode` with Context ID 0, and says so on the wire.
    #[test]
    fn a_udp_payload_encodes_with_context_zero(
        quarter_stream_id in any_quarter_stream_id(),
        payload in payload(1500),
    ) {
        let decoded = datagram::decode(datagram::encode_udp_payload(quarter_stream_id, &payload))
            .expect("decodes");
        prop_assert_eq!(decoded.context_id, CONTEXT_ID_UDP_PAYLOAD);
        prop_assert_eq!(decoded.quarter_stream_id, quarter_stream_id);
        prop_assert_eq!(&decoded.payload[..], &payload[..]);
    }

    /// A Quarter Stream ID above the legal maximum is a connection error, not a dropped datagram --
    /// RFC 9297 §2.1 makes that a MUST, and only that class.
    #[test]
    fn an_oversized_quarter_stream_id_is_a_connection_error(
        quarter_stream_id in (MAX_QUARTER_STREAM_ID + 1)..=VARINT_MAX,
        context_id in any_varint(),
        payload in payload(256),
    ) {
        let encoded = datagram::encode(quarter_stream_id, context_id, &payload);
        let error = datagram::decode(encoded).expect_err("above the maximum");

        prop_assert_eq!(error, DecodeError::QuarterStreamIdTooLarge(quarter_stream_id));
        prop_assert!(error.is_connection_error());
    }

    /// A varint may be written longer than it needs to be (RFC 9000 §16), and a peer that does so
    /// must still be understood. `encode` is therefore a normaliser, not the inverse of `decode`:
    /// same meaning, shorter bytes.
    #[test]
    fn a_non_minimally_encoded_datagram_decodes_to_the_same_values(
        quarter_stream_id in any_quarter_stream_id(),
        context_id in any_varint(),
        payload in payload(64),
        padding in (any::<prop::sample::Index>(), any::<prop::sample::Index>()),
    ) {
        let mut buf = BytesMut::new();
        put_padded_varint(&mut buf, quarter_stream_id, padding.0);
        put_padded_varint(&mut buf, context_id, padding.1);
        buf.put_slice(&payload);

        let decoded = datagram::decode(buf.freeze()).expect("a padded varint is still a varint");
        prop_assert_eq!(decoded.quarter_stream_id, quarter_stream_id);
        prop_assert_eq!(decoded.context_id, context_id);
        prop_assert_eq!(&decoded.payload[..], &payload[..]);
    }

    /// Arbitrary bytes: never a panic, errors classified exactly as the unit test
    /// `only_quarter_stream_id_failures_are_connection_errors` says, and a success that re-encodes
    /// to itself whenever the input was minimal.
    #[test]
    fn decoding_arbitrary_bytes_never_panics(raw in datagram_ish_bytes()) {
        let bytes = Bytes::from(raw.clone());

        match datagram::decode(bytes) {
            Err(error) => {
                // Only a Quarter Stream ID failure is a connection error. A Context ID that does
                // not parse must stay droppable, or a peer could kill every session on the
                // connection with one two-byte datagram.
                let connection_error = matches!(
                    error,
                    DecodeError::MissingQuarterStreamId | DecodeError::QuarterStreamIdTooLarge(_)
                );
                prop_assert_eq!(
                    error.is_connection_error(),
                    connection_error,
                    "{:?} was classified against the rule",
                    error
                );
            }
            Ok(decoded) => {
                let re_encoded = datagram::encode(
                    decoded.quarter_stream_id,
                    decoded.context_id,
                    &decoded.payload,
                );

                // Canonical re-encoding always decodes back to the same values.
                prop_assert_eq!(
                    datagram::decode(re_encoded.clone()).expect("re-encoded decodes"),
                    decoded.clone()
                );

                // Byte equality only holds when the input used the shortest encoding for both
                // varints: RFC 9000 §16 permits longer forms and `peek_varint` accepts them, so
                // `encode` is a normaliser rather than an inverse. That is deliberate, not a
                // defect.
                let (_, quarter_len) = varint::peek_varint(&raw).expect("it decoded");
                let (_, context_len) =
                    varint::peek_varint(&raw[quarter_len..]).expect("it decoded");
                let minimal = quarter_len == varint::varint_len(decoded.quarter_stream_id)
                    && context_len == varint::varint_len(decoded.context_id);
                if minimal {
                    prop_assert_eq!(&re_encoded[..], &raw[..]);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The capsule decoder
// ---------------------------------------------------------------------------

/// One capsule to put on the wire.
#[derive(Debug, Clone)]
enum Spec {
    /// A DATAGRAM capsule, which the decoder must surface.
    Datagram { context_id: u64, payload: Vec<u8> },
    /// A capsule of a type the decoder does not know, which it must skip.
    Unknown { capsule_type: u64, value: Vec<u8> },
}

fn any_spec() -> impl Strategy<Value = Spec> {
    let sizes = prop_oneof![7 => 0usize..64, 2 => 0usize..512, 1 => 0usize..2000];
    prop_oneof![
        3 => (any_varint(), sizes.clone(), any::<u8>()).prop_map(|(context_id, length, seed)| {
            Spec::Datagram { context_id, payload: pattern(length, seed) }
        }),
        1 => (1u64..=VARINT_MAX, sizes, any::<u8>()).prop_map(|(capsule_type, length, seed)| {
            Spec::Unknown { capsule_type, value: pattern(length, seed) }
        }),
    ]
}

/// Encodes a capsule of a type the decoder does not know.
fn encode_unknown(capsule_type: u64, value: &[u8]) -> Bytes {
    let mut buf = BytesMut::new();
    varint::put_varint(&mut buf, capsule_type);
    varint::put_varint(&mut buf, value.len() as u64);
    buf.put_slice(value);
    buf.freeze()
}

/// Serialises `specs`, returning the wire bytes, the capsules a correct decoder must surface, and
/// the byte offsets at which the sequence is between capsules.
fn wire(specs: &[Spec]) -> (Bytes, Vec<Capsule>, BTreeSet<usize>) {
    let mut buf = BytesMut::new();
    let mut expected = Vec::new();
    let mut boundaries = BTreeSet::new();
    boundaries.insert(0);

    for spec in specs {
        match spec {
            Spec::Datagram {
                context_id,
                payload,
            } => {
                buf.extend_from_slice(&capsule::encode_datagram(*context_id, payload));
                expected.push(Capsule::Datagram {
                    context_id: *context_id,
                    payload: Bytes::copy_from_slice(payload),
                });
            }
            Spec::Unknown {
                capsule_type,
                value,
            } => buf.extend_from_slice(&encode_unknown(*capsule_type, value)),
        }
        boundaries.insert(buf.len());
    }

    (buf.freeze(), expected, boundaries)
}

/// What a decoder did with a stream: the capsules, the errors, and whether it ended between
/// capsules.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Outcome {
    capsules: Vec<Capsule>,
    errors: Vec<capsule::Error>,
    boundary: bool,
}

/// Feeds `chunks` to a fresh decoder, draining after every push.
///
/// Draining continues past an error: every error path consumes the bytes it rejected before
/// returning, so the loop always makes progress, and continuing is what proves the decoder does not
/// become unusable. A panic inside `next_capsule` -- or a state that stops consuming -- is itself
/// the failure this driver catches.
fn drive(chunks: &[Bytes]) -> Outcome {
    let mut decoder = CapsuleDecoder::new();
    let mut capsules = Vec::new();
    let mut errors = Vec::new();

    for chunk in chunks {
        decoder.push(chunk.clone());
        loop {
            match decoder.next_capsule() {
                Ok(Some(capsule)) => capsules.push(capsule),
                Ok(None) => {
                    // Nothing may appear out of thin air: without new bytes the answer must stay
                    // the same.
                    assert_eq!(decoder.next_capsule(), Ok(None), "None must be stable");
                    break;
                }
                Err(error) => errors.push(error),
            }
        }
    }

    Outcome {
        capsules,
        errors,
        boundary: decoder.at_capsule_boundary(),
    }
}

/// Splits `bytes` at the offsets in `cuts` (clamped into range, deduplicated).
fn chunks(bytes: &Bytes, cuts: &[u16]) -> Vec<Bytes> {
    props::cut_offsets(bytes.len(), cuts)
        .windows(2)
        .map(|pair| bytes.slice(pair[0]..pair[1]))
        .filter(|chunk| !chunk.is_empty())
        .collect()
}

/// One chunk per byte, the worst case a stream can produce.
fn one_byte_at_a_time(bytes: &Bytes) -> Vec<Bytes> {
    (0..bytes.len())
        .map(|index| bytes.slice(index..index + 1))
        .collect()
}

proptest! {
    #![proptest_config(config(256))]

    /// Chunking invariance, the property the whole decoder exists for: capsules do not align with
    /// stream reads, so the answer must not depend on where the reads fall. Checked against a
    /// single push, against a byte at a time, and against random split points -- and
    /// `at_capsule_boundary` must be true at exactly the offsets that end a capsule.
    #[test]
    fn capsule_decoding_does_not_depend_on_chunking(
        specs in prop::collection::vec(any_spec(), 1..8),
        cuts in prop::collection::vec(any::<u16>(), 0..8),
    ) {
        let (bytes, expected, boundaries) = wire(&specs);

        let whole = drive(std::slice::from_ref(&bytes));
        prop_assert_eq!(&whole.capsules, &expected);
        prop_assert!(whole.errors.is_empty(), "well-formed input: {:?}", whole.errors);
        prop_assert!(whole.boundary);

        prop_assert_eq!(&drive(&chunks(&bytes, &cuts)), &whole, "cuts {:?}", cuts);
        prop_assert_eq!(&drive(&one_byte_at_a_time(&bytes)), &whole);

        // The boundary flag has to be exact, not merely true at the end: a decoder that claimed to
        // be between capsules mid-value would let a truncated stream pass as well-formed.
        let mut decoder = CapsuleDecoder::new();
        for prefix_len in 0..=bytes.len() {
            if prefix_len > 0 {
                decoder.push(bytes.slice(prefix_len - 1..prefix_len));
            }
            while decoder.next_capsule().expect("well-formed input").is_some() {}
            prop_assert_eq!(
                decoder.at_capsule_boundary(),
                boundaries.contains(&prefix_len),
                "after {} of {} bytes",
                prefix_len,
                bytes.len()
            );
        }
    }

    /// A truncated sequence is "not yet", not "malformed": no error, no boundary, and pushing the
    /// missing tail completes it.
    #[test]
    fn a_truncated_capsule_sequence_waits_for_the_rest(
        specs in prop::collection::vec(any_spec(), 1..6),
        cut in any::<u16>(),
    ) {
        let (bytes, expected, boundaries) = wire(&specs);
        let cut = usize::from(cut) % (bytes.len() + 1);

        let mut decoder = CapsuleDecoder::new();
        decoder.push(bytes.slice(..cut));
        let mut decoded = Vec::new();
        while let Some(capsule) = decoder.next_capsule().expect("a prefix is not an error") {
            decoded.push(capsule);
        }
        prop_assert_eq!(
            decoder.at_capsule_boundary(),
            boundaries.contains(&cut),
            "cut at {}",
            cut
        );

        decoder.push(bytes.slice(cut..));
        while let Some(capsule) = decoder.next_capsule().expect("the whole thing decodes") {
            decoded.push(capsule);
        }

        prop_assert_eq!(decoded, expected);
        prop_assert!(decoder.at_capsule_boundary());
    }

    /// Arbitrary and near-miss bytes, pushed in arbitrary chunks: no panic, no stall, and the same
    /// outcome however the bytes are split.
    #[test]
    fn arbitrary_capsule_bytes_decode_the_same_however_they_are_chunked(
        bytes in capsule_ish_bytes(),
        cuts in prop::collection::vec(any::<u16>(), 0..8),
    ) {
        let whole = drive(std::slice::from_ref(&bytes));
        prop_assert_eq!(drive(&chunks(&bytes, &cuts)), whole.clone(), "cuts {:?}", cuts);
        prop_assert_eq!(drive(&one_byte_at_a_time(&bytes)), whole);
    }
}

/// Bytes that look enough like capsules to reach the interesting states: pure noise, an alphabet of
/// varint prefixes, and well-formed sequences with a few bytes corrupted.
fn capsule_ish_bytes() -> impl Strategy<Value = Bytes> {
    prop_oneof![
        2 => prop::collection::vec(any::<u8>(), 0..512).prop_map(Bytes::from),
        2 => prop::collection::vec(
            prop_oneof![
                Just(0x00u8), Just(0x01), Just(0x02), Just(0x3f),
                Just(0x40), Just(0x80), Just(0xc0), Just(0xff),
                any::<u8>(),
            ],
            0..512,
        ).prop_map(Bytes::from),
        3 => (
            prop::collection::vec(any_spec(), 1..6),
            prop::collection::vec((any::<u16>(), any::<u8>()), 0..8),
        ).prop_map(|(specs, edits)| {
            let (bytes, _, _) = wire(&specs);
            let mut buf = BytesMut::from(&bytes[..]);
            for (index, byte) in edits {
                if !buf.is_empty() {
                    let index = usize::from(index) % buf.len();
                    buf[index] = byte;
                }
            }
            buf.freeze()
        }),
    ]
}

proptest! {
    #![proptest_config(config(512))]

    /// A DATAGRAM capsule that declares more than a UDP payload can hold is refused from its header
    /// alone -- before a single value byte is accepted, which is the whole point: the declared
    /// length must never become an allocation.
    #[test]
    fn an_oversized_datagram_capsule_is_refused_from_its_header(
        length in (MAX_DATAGRAM_CAPSULE_VALUE + 1)..=VARINT_MAX,
    ) {
        let mut header = BytesMut::new();
        varint::put_varint(&mut header, CAPSULE_TYPE_DATAGRAM);
        varint::put_varint(&mut header, length);

        let mut decoder = CapsuleDecoder::new();
        decoder.push(header.freeze());

        prop_assert_eq!(
            decoder.next_capsule(),
            Err(capsule::Error::DatagramTooLarge { length })
        );

        // Not one byte of the value was waited for: the decoder is back at a header, so the next
        // bytes are read as the next capsule rather than as the rejected capsule's value.
        // (`tunnel::udp` resets the stream on this error and never pushes again -- this only pins
        // that the rejection costs no buffering, whatever the declared length claimed.)
        decoder.push(capsule::encode_datagram(0, b"next"));
        prop_assert_eq!(
            decoder.next_capsule(),
            Ok(Some(Capsule::Datagram {
                context_id: 0,
                payload: Bytes::from_static(b"next"),
            }))
        );
    }

    /// The complement: at or below the maximum the header is accepted and the decoder simply waits
    /// for the value.
    ///
    /// Length 0 is excluded, and not arbitrarily: a zero-length value is already complete when its
    /// header arrives, and a DATAGRAM capsule with no room for its Context ID is malformed rather
    /// than pending. That case is pinned by
    /// `capsule::tests::a_datagram_capsule_without_a_context_id_is_malformed` and used again in
    /// `the_decoder_resumes_at_the_next_capsule_after_an_error` below.
    #[test]
    fn a_datagram_capsule_within_the_maximum_is_accepted(
        length in 1..=MAX_DATAGRAM_CAPSULE_VALUE,
    ) {
        let mut header = BytesMut::new();
        varint::put_varint(&mut header, CAPSULE_TYPE_DATAGRAM);
        varint::put_varint(&mut header, length);

        let mut decoder = CapsuleDecoder::new();
        decoder.push(header.freeze());
        prop_assert_eq!(decoder.next_capsule(), Ok(None));
    }
}

/// A DATAGRAM capsule of exactly `MAX_DATAGRAM_CAPSULE_VALUE` bytes decodes.
///
/// Pushing 64 KiB is not something to repeat 100000 times, so the boundary is a single case rather
/// than a property.
#[test]
fn a_datagram_capsule_at_exactly_the_maximum_decodes() {
    // An 8-byte Context ID varint leaves room for the largest possible UDP payload, which is how
    // the cap was derived in the first place.
    let context_id = VARINT_MAX;
    let payload = pattern(MAX_UDP_PAYLOAD, 0x5c);
    let encoded = capsule::encode_datagram(context_id, &payload);

    let mut header = BytesMut::new();
    varint::put_varint(&mut header, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut header, MAX_DATAGRAM_CAPSULE_VALUE);
    assert_eq!(
        &encoded[..header.len()],
        &header[..],
        "the largest capsule must be exactly the cap"
    );

    let mut decoder = CapsuleDecoder::new();
    decoder.push(encoded.clone());
    assert_eq!(
        decoder.next_capsule(),
        Ok(Some(Capsule::Datagram {
            context_id,
            payload: Bytes::from(payload),
        }))
    );
    assert!(decoder.at_capsule_boundary());
}

/// What the decoder does *after* an error, which the properties above exercise but do not describe:
/// both errors consume the bytes they rejected and leave the decoder at a header, so the next call
/// resumes at the following capsule rather than repeating the error. Neither error is sticky;
/// deciding to abort the stream is the caller's job.
#[test]
fn the_decoder_resumes_at_the_next_capsule_after_an_error() {
    let mut wire = BytesMut::new();
    // A DATAGRAM capsule with no room for its Context ID: malformed.
    varint::put_varint(&mut wire, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut wire, 0);
    // A DATAGRAM capsule that declares more than a UDP payload can hold. Its value never arrives,
    // because the header alone is the error.
    varint::put_varint(&mut wire, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut wire, MAX_DATAGRAM_CAPSULE_VALUE + 1);
    wire.extend_from_slice(&capsule::encode_datagram(9, b"still readable"));

    let mut decoder = CapsuleDecoder::new();
    decoder.push(wire.freeze());

    assert_eq!(
        decoder.next_capsule(),
        Err(capsule::Error::MalformedDatagram)
    );
    assert_eq!(
        decoder.next_capsule(),
        Err(capsule::Error::DatagramTooLarge {
            length: MAX_DATAGRAM_CAPSULE_VALUE + 1
        })
    );
    assert_eq!(
        decoder.next_capsule(),
        Ok(Some(Capsule::Datagram {
            context_id: 9,
            payload: Bytes::from_static(b"still readable"),
        }))
    );
    assert_eq!(decoder.next_capsule(), Ok(None));
    assert!(decoder.at_capsule_boundary());

    // Worth knowing rather than worth changing: because a rejected capsule is consumed, a decoder
    // that has nothing else buffered reports a boundary immediately after an error -- the flag
    // answers "is the buffer between capsules", not "was the stream so far well formed". Nothing
    // consults it there (`tunnel::udp` resets the stream on `Err` and only asks about the boundary
    // at a clean EOF), but a caller that tried to recover from an error would have to keep the
    // error, not the flag.
    let mut header = BytesMut::new();
    varint::put_varint(&mut header, CAPSULE_TYPE_DATAGRAM);
    varint::put_varint(&mut header, MAX_DATAGRAM_CAPSULE_VALUE + 1);

    let mut decoder = CapsuleDecoder::new();
    decoder.push(header.freeze());
    assert!(decoder.next_capsule().is_err());
    assert!(decoder.at_capsule_boundary());
}

// ---------------------------------------------------------------------------
// The CONNECT-UDP URI template
// ---------------------------------------------------------------------------

/// Percent-encodes every byte, which is always a legal spelling of a segment and is how an IPv6
/// literal reaches the server in the RFC 9298 §3 form.
fn percent_encode_all(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("%{byte:02X}")).collect()
}

/// Host characters that survive a path segment without being encoded.
///
/// A literal `%` would start a percent escape and `/` would break the segment, so the generator
/// cannot produce either and nothing here is filtered out.
fn literal_host() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            prop::char::range('a', 'z'),
            prop::char::range('A', 'Z'),
            prop::char::range('0', '9'),
            prop::sample::select(vec!['.', '-', '_', '~']),
        ],
        1..64,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

proptest! {
    #![proptest_config(config(1024))]

    /// The template round trips: whatever host and port were put in the path come back out, with or
    /// without the optional trailing slash.
    #[test]
    fn the_template_round_trips_a_literal_host(
        host in literal_host(),
        port in 1u16..=u16::MAX,
        trailing_slash in any::<bool>(),
    ) {
        let slash = if trailing_slash { "/" } else { "" };
        let path = format!("{PREFIX}{host}/{port}{slash}");
        prop_assert_eq!(parse_target(&path, None), Ok((host, port)));
    }

    /// The same for a percent-encoded host: every reg-name character, each one encoded, decodes
    /// back to the host it spelled.
    #[test]
    fn the_template_round_trips_a_percent_encoded_host(
        // RFC 3986's `unreserved` and `sub-delims`, the characters a reg-name is made of
        // (`tunnel::parse_host`). A colon belongs to an IPv6 address, which
        // `the_template_round_trips_ip_literals` covers, and every other character is refused.
        // Excluded by construction rather than by `prop_assume!`: the rejection budget is a
        // constant 1024 while `PROPTEST_CASES` scales, so an assume that discards a share of the
        // inputs aborts any run long enough to be called a fuzzer.
        host in "[A-Za-z0-9._~!$&'()*+,;=-]{1,32}",
        port in 1u16..=u16::MAX,
    ) {
        let path = format!("{PREFIX}{}/{port}/", percent_encode_all(host.as_bytes()));
        prop_assert_eq!(parse_target(&path, None), Ok((host, port)));
    }

    /// IP literals in both accepted spellings: bare with escaped colons, and bracketed, which is
    /// not the RFC form but is what some clients send.
    #[test]
    fn the_template_round_trips_ip_literals(
        v4 in any::<[u8; 4]>(),
        v6 in any::<[u16; 8]>(),
        port in 1u16..=u16::MAX,
    ) {
        let v4 = std::net::Ipv4Addr::from(v4).to_string();
        prop_assert_eq!(
            parse_target(&format!("{PREFIX}{v4}/{port}/"), None),
            Ok((v4.clone(), port))
        );

        let v6 = std::net::Ipv6Addr::from(v6).to_string();
        let escaped = v6.replace(':', "%3A");
        prop_assert_eq!(
            parse_target(&format!("{PREFIX}{escaped}/{port}/"), None),
            Ok((v6.clone(), port))
        );

        // The bracketed spelling reaches the same host as the bare one: the brackets are the
        // template's syntax and come off with it.
        let bracketed = format!("[{v6}]").replace(':', "%3A");
        prop_assert_eq!(
            parse_target(&format!("{PREFIX}{bracketed}/{port}/"), None),
            Ok((v6, port))
        );
    }

    /// A query string means the request URI is not the template, whatever the path says. An empty
    /// query is indistinguishable from none and is allowed.
    #[test]
    fn any_query_string_is_refused(
        host in literal_host(),
        port in 1u16..=u16::MAX,
        query in "\\PC{1,32}",
    ) {
        let path = format!("{PREFIX}{host}/{port}/");
        prop_assert!(parse_target(&path, Some(&query)).is_err());
        prop_assert!(parse_target(&path, Some("")).is_ok(), "an empty query is no query");
    }

    /// Anything not under the well-known prefix is refused.
    #[test]
    fn a_path_outside_the_template_is_refused(path in "\\PC{0,64}") {
        prop_assume!(!path.starts_with(PREFIX));
        prop_assert!(parse_target(&path, None).is_err());
    }

    /// The prefix with one edit is refused, however plausible, in front of a target that parses
    /// under the real prefix.
    ///
    /// Random text almost never starts with `/`, so the property above never comes near the prefix.
    /// These are the near misses: a character deleted, replaced or upper-cased, the trailing slash
    /// dropped, or another protocol segment in place of `udp`.
    #[test]
    fn a_near_miss_of_the_template_is_refused(
        prefix in near_miss_prefix(),
        host in literal_host(),
        port in 1u16..,
    ) {
        prop_assert!(
            parse_target(&format!("{PREFIX}{host}/{port}/"), None).is_ok(),
            "the target itself must parse under the real prefix"
        );
        let path = format!("{prefix}{host}/{port}/");
        prop_assert!(parse_target(&path, None).is_err(), "{:?} was accepted", path);
    }

    /// Only 1..=65535 is a port. Zero is refused explicitly (it can never be a UDP destination),
    /// and anything that is not a `u16` fails to parse.
    #[test]
    fn a_port_outside_the_range_is_refused(
        host in literal_host(),
        port in prop_oneof![
            Just("0".to_owned()),
            Just("65536".to_owned()),
            Just("-1".to_owned()),
            Just(String::new()),
            (65536u64..=u64::MAX).prop_map(|port| port.to_string()),
            "[^0-9]{1,8}",
        ],
    ) {
        let path = format!("{PREFIX}{host}/{port}/");
        prop_assert!(parse_target(&path, None).is_err(), "port {:?}", port);
    }

    /// A port is `*DIGIT` (RFC 3986 §3.2.3), so a sign is not a port however well `u16::from_str`
    /// reads it. Percent-encoded signs are generated too, because the template is decoded before
    /// the number is read: `%2B443` and `+443` are one request.
    #[test]
    fn a_signed_port_is_refused(
        host in literal_host(),
        sign in prop_oneof![
            Just("+".to_owned()),
            Just("-".to_owned()),
            Just("%2B".to_owned()),
            Just("%2D".to_owned()),
        ],
        port in 1u16..=u16::MAX,
    ) {
        let path = format!("{PREFIX}{host}/{sign}{port}/");
        prop_assert!(parse_target(&path, None).is_err(), "port {sign}{port}");
    }

    /// A port has one spelling: any run of leading zeros in front of a port is refused,
    /// percent-encoded or not, because the template is decoded before the number is read.
    #[test]
    fn a_port_with_a_leading_zero_is_refused(
        host in literal_host(),
        zeros in prop_oneof![Just("0"), Just("00"), Just("%30"), Just("0%30")],
        port in 1u16..=u16::MAX,
    ) {
        let path = format!("{PREFIX}{host}/{zeros}{port}/");
        prop_assert!(parse_target(&path, None).is_err(), "port {zeros}{port}");
    }

    /// Arbitrary input never panics, and a success is always a usable target: a non-empty host and
    /// a non-zero port.
    #[test]
    fn arbitrary_input_never_panics(
        path in template_ish_path(),
        query in prop::option::of("\\PC{0,16}"),
    ) {
        if let Ok((host, port)) = parse_target(&path, query.as_deref()) {
            prop_assert!(!host.is_empty());
            prop_assert!(port > 0);
            prop_assert!(query.is_none_or(|query| query.is_empty()));
        }
    }
}

/// What the template accepts that a reader might not expect, pinned so that a future tightening is
/// a deliberate change rather than a surprise.
///
/// None of it is a defect: percent-encoding applies to the whole template, the port segment
/// included.
#[test]
fn the_template_accepts_more_spellings_than_it_advertises() {
    // Percent-encoding applies to the port segment too.
    assert_eq!(
        parse_target("/.well-known/masque/udp/example.com/%35%33/", None),
        Ok(("example.com".to_owned(), 53))
    );

    // A decoded host is judged as a host: a space, a control character and a slash are not reg-name
    // characters.
    assert!(parse_target("/.well-known/masque/udp/%20%01not%2Fa%2Fhost/53/", None).is_err());
    // Nor is anything whose escapes do not spell UTF-8.
    assert!(parse_target("/.well-known/masque/udp/%FF/53/", None).is_err());
}

/// The well-known prefix with one edit, and never the prefix itself.
fn near_miss_prefix() -> impl Strategy<Value = String> {
    let edited = |edit: fn(&mut String, usize, char)| {
        (0..PREFIX.len(), prop::char::range(' ', '~')).prop_map(move |(at, ch)| {
            let mut prefix = PREFIX.to_owned();
            edit(&mut prefix, at, ch);
            prefix
        })
    };

    prop_oneof![
        edited(|prefix, at, _| {
            prefix.remove(at);
        }),
        edited(|prefix, at, ch| prefix.replace_range(at..=at, ch.encode_utf8(&mut [0; 4]))),
        edited(|prefix, at, _| prefix[at..=at].make_ascii_uppercase()),
        "[a-z]{0,6}".prop_map(|segment| format!("/.well-known/masque/{segment}/")),
    ]
    .prop_filter("an edit that leaves the prefix as it was", |prefix| {
        prefix != PREFIX
    })
}

/// Paths aimed at the template's edges: percent escapes (including sequences that decode to invalid
/// UTF-8), control characters, empty and over-long segments, too many segments, and pure noise.
fn template_ish_path() -> impl Strategy<Value = String> {
    let segment = prop_oneof![
        2 => "\\PC{0,12}",
        2 => "[a-z0-9.:%\\[\\]-]{0,12}",
        1 => Just(String::new()),
        1 => prop::collection::vec(any::<u8>(), 0..16).prop_map(|raw| percent_encode_all(&raw)),
        1 => (0usize..3000).prop_map(|length| "a".repeat(length)),
        1 => prop::sample::select(vec![
            "%".to_owned(),
            "%2".to_owned(),
            "%2F".to_owned(),
            "%FF".to_owned(),
            "%C3%28".to_owned(),
            "0".to_owned(),
            "65536".to_owned(),
            "+53".to_owned(),
            "\u{7f}".to_owned(),
        ]),
    ];

    prop_oneof![
        3 => (prop::collection::vec(segment.clone(), 0..4), any::<bool>()).prop_map(
            |(segments, trailing_slash)| {
                let slash = if trailing_slash { "/" } else { "" };
                format!("{PREFIX}{}{slash}", segments.join("/"))
            }
        ),
        1 => prop::collection::vec(segment, 0..4)
            .prop_map(|segments| format!("/{}", segments.join("/"))),
        1 => "\\PC{0,48}",
        // Without this branch the strategy above practically never lands on a path that parses, and
        // the success half of the property would be vacuous: two segments have to line up, and the
        // second has to be a port. A near-miss port keeps the failing side represented too.
        2 => (literal_host(), 0u32..70_000, any::<bool>()).prop_map(
            |(host, port, trailing_slash)| {
                let slash = if trailing_slash { "/" } else { "" };
                format!("{PREFIX}{host}/{port}{slash}")
            }
        ),
    ]
}

// ---------------------------------------------------------------------------
// The destination policy over the IPv6 forms that carry an IPv4 address
// ---------------------------------------------------------------------------

/// The default policy and the one with private space open.
fn policies() -> [Policy; 2] {
    [false, true].map(|allow_private_networks| {
        Policy::new(&volto::config::Security {
            allow_private_networks,
            ..Default::default()
        })
    })
}

/// The IPv4 addresses no setting opens, spelled out rather than read from the server: unspecified,
/// broadcast and multicast.
fn never_a_destination(v4: Ipv4Addr) -> bool {
    v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()
}

proptest! {
    #![proptest_config(config(1024))]

    /// The IPv4-mapped form and the well-known NAT64 prefix get exactly the verdict of the IPv4
    /// address they carry, under both settings. Both lie inside `::/8`, and its row must not shadow
    /// either.
    #[test]
    fn the_mapped_form_and_nat64_are_judged_as_their_ipv4(octets in any::<[u8; 4]>()) {
        let v4 = Ipv4Addr::from(octets);
        let [a, b, c, d] = octets.map(u16::from);
        let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, (a << 8) | b, (c << 8) | d);
        let nat64 = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, (a << 8) | b, (c << 8) | d);

        for policy in policies() {
            let expected = policy.allows_address(IpAddr::V4(v4));
            prop_assert_eq!(policy.allows_address(IpAddr::V6(mapped)), expected, "{}", mapped);
            prop_assert_eq!(policy.allows_address(IpAddr::V6(nat64)), expected, "{}", nat64);
        }
    }

    /// The IPv4-translated form of RFC 2765, `::ffff:0:a.b.c.d`, and the IPv4-compatible form of
    /// RFC 4291, `::a.b.c.d`, are refused by default whatever they carry, and with private space
    /// open each is refused exactly when what it carries is never a destination.
    #[test]
    fn the_translated_and_compatible_forms_are_private_and_keep_the_never_bucket(
        octets in any::<[u8; 4]>()
    ) {
        let v4 = Ipv4Addr::from(octets);
        let [a, b, c, d] = octets.map(u16::from);
        let translated = Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, (a << 8) | b, (c << 8) | d);
        let compatible = Ipv6Addr::new(0, 0, 0, 0, 0, 0, (a << 8) | b, (c << 8) | d);
        let [strict, permissive] = policies();

        for address in [translated, compatible] {
            prop_assert!(!strict.allows_address(IpAddr::V6(address)), "{}", address);
            prop_assert_eq!(
                permissive.allows_address(IpAddr::V6(address)),
                !never_a_destination(v4),
                "{} carries {}", address, v4
            );
        }
    }

    /// Every other address in `::/8` is refused by default: the first octet is zero, and the
    /// address is neither IPv4-mapped nor in `64:ff9b::/96`.
    #[test]
    fn the_rest_of_the_reserved_block_is_refused_by_default(
        segments in any::<[u16; 8]>().prop_map(|mut segments| {
            segments[0] &= 0x00ff;
            segments
        })
    ) {
        let address = Ipv6Addr::from(segments);
        let mapped = segments[..5] == [0; 5] && segments[5] == 0xffff;
        let nat64 = segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
        prop_assume!(!mapped && !nat64);

        let [strict, _] = policies();
        prop_assert!(!strict.allows_address(IpAddr::V6(address)), "{}", address);
    }
}

// ---------------------------------------------------------------------------
// The SOCKS5 wire format of `bauta`
// ---------------------------------------------------------------------------

/// Any address a SOCKS5 message can name: an IPv4 or IPv6 address, or a name under the module's
/// rule.
fn socks5_address() -> impl Strategy<Value = Address> {
    let name = prop::string::string_regex(&format!("[A-Za-z0-9._-]{{1,{MAX_DOMAIN}}}"))
        .expect("a valid regex");
    let host = prop_oneof![
        any::<[u8; 4]>().prop_map(|octets| Host::Ip(Ipv4Addr::from(octets).into())),
        any::<[u8; 16]>().prop_map(|octets| Host::Ip(Ipv6Addr::from(octets).into())),
        name.prop_map(|name| Host::Name(name.into())),
    ];
    (host, any::<u16>()).prop_map(|(host, port)| Address { host, port })
}

proptest! {
    #![proptest_config(config(256))]

    /// A datagram header written for any address reads back as that address, with the payload
    /// behind it.
    #[test]
    fn a_socks5_udp_header_reads_back_its_address(
        address in socks5_address(),
        payload in payload(64),
    ) {
        let mut bytes = Vec::new();
        socks5::put_udp_header(&mut bytes, &address);
        bytes.extend_from_slice(&payload);
        prop_assert_eq!(socks5::udp_header(&bytes), Ok((address, &payload[..])));
    }

    /// Every strict prefix of a greeting and of a request needs more bytes, the whole of each is
    /// read with its length whatever follows it, and the two together fit in `MAX_HANDSHAKE` bytes.
    #[test]
    fn a_socks5_handshake_needs_more_until_each_message_is_whole(
        other_methods in prop::collection::vec(1u8..=255, 0..255),
        no_authentication_at in any::<prop::sample::Index>(),
        address in socks5_address(),
        connect in any::<bool>(),
        after in payload(16),
    ) {
        let mut methods = other_methods;
        methods.insert(no_authentication_at.index(methods.len() + 1), 0);
        let mut greeting = vec![5, methods.len() as u8];
        greeting.extend_from_slice(&methods);

        // A request is the version, the command and a reserved byte, then the address as a datagram
        // header writes it after its own three bytes.
        let (command_byte, command) = if connect {
            (1, Command::Connect(address.clone()))
        } else {
            (3, Command::UdpAssociate)
        };
        let mut request = Vec::new();
        socks5::put_udp_header(&mut request, &address);
        request[..3].copy_from_slice(&[5, command_byte, 0]);

        prop_assert!(greeting.len() + request.len() <= MAX_HANDSHAKE);
        for end in 0..greeting.len() {
            prop_assert_eq!(socks5::greeting(&greeting[..end]), Ok(None), "{} bytes", end);
        }
        for end in 0..request.len() {
            prop_assert_eq!(socks5::request(&request[..end]), Ok(None), "{} bytes", end);
        }
        let length = request.len();
        request.extend_from_slice(&after);
        prop_assert_eq!(socks5::request(&request), Ok(Some((command, length))));
        greeting.extend_from_slice(&request);
        prop_assert_eq!(socks5::greeting(&greeting), Ok(Some(methods.len() + 2)));
    }

    /// Every strict prefix of a SOCKS5 `UDP ASSOCIATE` reply needs more bytes, the whole reply
    /// parses back to its bound address regardless of trailing bytes, and any reply fits in
    /// `MAX_REPLY` bytes.
    #[test]
    fn a_socks5_reply_needs_more_until_whole_and_round_trips_its_bound_address(
        address in socks5_address(),
        reserved in any::<u8>(),
        after in payload(16),
    ) {
        let mut wire = Vec::new();
        socks5::put_udp_header(&mut wire, &address);
        wire[..3].copy_from_slice(&[5, 0, reserved]);

        prop_assert!(wire.len() <= MAX_REPLY);
        for end in 0..wire.len() {
            prop_assert_eq!(socks5::parse_reply(&wire[..end]), Ok(None), "{} bytes", end);
        }
        let length = wire.len();
        wire.extend_from_slice(&after);
        prop_assert_eq!(socks5::parse_reply(&wire), Ok(Some((address, length))));
    }
}
