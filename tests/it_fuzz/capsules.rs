//! HTTP Datagrams and capsules, `datagram` and `capsule`.

use super::*;

// ---------------------------------------------------------------------------
// HTTP Datagrams and capsules
// ---------------------------------------------------------------------------
//
// `it_props` covers both in depth and neither is repeated here:
//
// * `a_datagram_round_trips`, `a_udp_payload_encodes_with_context_zero`,
//   `an_oversized_quarter_stream_id_is_a_connection_error`,
//   `a_non_minimally_encoded_datagram_decodes_to_the_same_values` and
//   `decoding_arbitrary_bytes_never_panics` for `datagram`;
// * `capsule_decoding_does_not_depend_on_chunking` (against a single push, a byte at a time, and
//   random cuts), `a_truncated_capsule_sequence_waits_for_the_rest`,
//   `arbitrary_capsule_bytes_decode_the_same_however_they_are_chunked`,
//   `an_oversized_datagram_capsule_is_refused_from_its_header` and
//   `a_datagram_capsule_within_the_maximum_is_accepted` for `capsule`.
//
// The two below are what those leave: which of the two truncation errors a given cut produces, and
// what an *unknown* capsule type does with a declared length -- the cap `it_props` exercises is the
// DATAGRAM one, and an unknown type has none.

proptest! {
    #![proptest_config(config(512))]

    /// Every proper prefix of an encoded datagram is the truncation error that belongs to where the
    /// cut fell, and the second of them is never a connection error.
    ///
    /// `it_props` checks that the classification rule holds for whatever error comes out; this
    /// checks *which* error comes out, which is the part that decides whether a two-byte datagram
    /// can end every tunnel on a connection. A cut inside the Quarter Stream ID is
    /// `MissingQuarterStreamId` -- RFC 9297 §2.1 makes that a connection error, and it is the only
    /// one -- and a cut after it is `MissingContextId`, which must stay droppable.
    #[test]
    fn where_a_datagram_is_cut_decides_which_truncation_error_it_is(
        quarter_stream_id in 0u64..=(1 << 60) - 1,
        context_id in any_varint(),
        body in payload(64),
    ) {
        let encoded = datagram::encode(quarter_stream_id, context_id, &body);
        let quarter_len = varint::varint_len(quarter_stream_id);
        let context_len = varint::varint_len(context_id);

        for cut in 0..quarter_len + context_len {
            let prefix = Bytes::copy_from_slice(&encoded[..cut]);
            let error = datagram::decode(prefix).expect_err("a prefix is not a datagram");

            if cut < quarter_len {
                prop_assert_eq!(error, DecodeError::MissingQuarterStreamId, "cut at {}", cut);
                prop_assert!(error.is_connection_error());
            } else {
                prop_assert_eq!(error, DecodeError::MissingContextId, "cut at {}", cut);
                prop_assert!(
                    !error.is_connection_error(),
                    "a truncated Context ID must not end the connection"
                );
            }
        }
    }

    /// An unknown capsule type may declare any length at all: it is discarded as it arrives, so
    /// there is nothing to bound and nothing to refuse.
    ///
    /// The complement of `it_props`'s
    /// `an_oversized_datagram_capsule_is_refused_from_its_header`: that cap is
    /// specific to the DATAGRAM capsule, whose value has to be held whole
    /// because a Context ID has to be read off the front of it. This pins that
    /// the *absence* of a cap on the other types is not a hole -- a peer that
    /// declares 2^62-1 bytes of an unknown capsule gets no error and costs no
    /// memory, because the decoder never accumulates a byte of it.
    #[test]
    fn an_unknown_capsule_may_declare_any_length_and_is_never_buffered(
        capsule_type in any_varint().prop_filter(
            "not DATAGRAM",
            |kind| *kind != capsule::CAPSULE_TYPE_DATAGRAM,
        ),
        length in prop_oneof![
            2 => Just(VARINT_MAX),
            2 => Just(capsule::MAX_DATAGRAM_CAPSULE_VALUE + 1),
            3 => (1u64 << 32)..=VARINT_MAX,
        ],
        arriving in payload(256),
    ) {
        let mut header = BytesMut::new();
        varint::put_varint(&mut header, capsule_type);
        varint::put_varint(&mut header, length);

        let mut decoder = CapsuleDecoder::new();
        decoder.push(header.freeze());
        prop_assert_eq!(decoder.next_capsule(), Ok(None), "an unknown type is not refused");
        prop_assert_eq!(
            decoder.buffered_len(),
            0,
            "the header is consumed, so nothing of it is held"
        );
        prop_assert!(!decoder.at_capsule_boundary(), "it is mid-capsule");

        // The bytes below are a proper prefix of the declared value, however large the declaration
        // is, so the decoder must discard them rather than hold them waiting for the rest.
        prop_assert!(
            (arriving.len() as u64) < length,
            "the arriving bytes must stay below the declared length"
        );

        // However much of the value arrives, it is consumed and not held: the decoder still wants
        // more, and still is not at a boundary.
        decoder.push(Bytes::from(arriving));
        prop_assert_eq!(decoder.next_capsule(), Ok(None));
        prop_assert_eq!(
            decoder.buffered_len(),
            0,
            "a skipped value is discarded as it arrives, so nothing is held"
        );
        prop_assert!(!decoder.at_capsule_boundary());
    }

    /// `CapsuleDecoder::next_udp_capsule` enforces RFC 9298 §5's `MAX_UDP_PAYLOAD` bound on
    /// Context ID 0 while yielding `UdpCapsule::OtherContext` for non-zero Context IDs within
    /// `MAX_DATAGRAM_CAPSULE_VALUE`.
    #[test]
    fn next_udp_capsule_enforces_payload_bound_on_context_zero_only(
        context_id in prop_oneof![3 => Just(0u64), 2 => 1u64..=256],
        extra in 0usize..=7,
        at_limit in any::<bool>(),
    ) {
        let len = if at_limit {
            datagram::MAX_UDP_PAYLOAD.saturating_sub(extra).max(datagram::MAX_UDP_PAYLOAD - 3)
                + extra
        } else {
            extra
        };
        let value_len = varint::varint_len(context_id) + len;
        prop_assume!(value_len as u64 <= capsule::MAX_DATAGRAM_CAPSULE_VALUE);

        let body = vec![0x42u8; len];
        let encoded = capsule::encode_datagram(context_id, &body);
        let mut decoder = CapsuleDecoder::new();
        decoder.push(encoded);
        let outcome = decoder.next_udp_capsule();
        if context_id == 0 && len > datagram::MAX_UDP_PAYLOAD {
            prop_assert_eq!(outcome, Err(capsule::Error::PayloadTooLarge { length: len }));
        } else if context_id == 0 {
            prop_assert_eq!(outcome, Ok(Some(capsule::UdpCapsule::Payload(Bytes::from(body)))));
            prop_assert_eq!(decoder.next_udp_capsule(), Ok(None));
            prop_assert!(decoder.at_capsule_boundary());
        } else {
            prop_assert_eq!(outcome, Ok(Some(capsule::UdpCapsule::OtherContext(context_id))));
            prop_assert_eq!(decoder.next_udp_capsule(), Ok(None));
            prop_assert!(decoder.at_capsule_boundary());
        }
    }
}
