//! Two modes on the HTTP/3 datagram codec, chosen by the first byte.
//!
//! Even inputs: arbitrary bytes through [`datagram::decode`], cross-checked against an independent
//! RFC 9000 §16 + RFC 9297 §2.1 reference decoder across both `Ok` and exact [`DecodeError`]
//! outcomes (`MissingQuarterStreamId`, `QuarterStreamIdTooLarge`, `MissingContextId`). A
//! successful decode is re-encoded and decoded again, and the two decodes must agree: the wire
//! form may shorten (varints have non-canonical spellings) but the meaning must not move.
//! [`varint::peek_varint`] and [`varint::take_varint`] must also agree with each other and with
//! the independent RFC 9000 §16 varint decoder on the raw bytes.
//!
//! Odd inputs: a structured round trip through [`datagram::encode`], with [`datagram::encoded_len`]
//! checked against the bytes actually produced, plus a byte-for-byte equivalence oracle between
//! [`UdpPayloadBuf::encode`] and [`datagram::encode`] for raw UDP payloads.

#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use volto::datagram::{
    self, CONTEXT_ID_UDP_PAYLOAD, DecodeError, MAX_QUARTER_STREAM_ID, UdpPayloadBuf,
};
use volto::varint::{self, VARINT_MAX};

/// Independent RFC 9000 §16 variable-length integer decoder.
fn ref_decode_varint(input: &[u8]) -> Option<(u64, usize)> {
    let &first = input.first()?;
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &input[1..len] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, len))
}

/// Independent RFC 9297 §2.1 HTTP Datagram reference decoder.
fn ref_decode_datagram(input: &[u8]) -> Result<(u64, u64, &[u8]), DecodeError> {
    let (qsid, q_len) = ref_decode_varint(input).ok_or(DecodeError::MissingQuarterStreamId)?;
    if qsid > MAX_QUARTER_STREAM_ID {
        return Err(DecodeError::QuarterStreamIdTooLarge(qsid));
    }
    let after_qsid = &input[q_len..];
    let (ctx, c_len) = ref_decode_varint(after_qsid).ok_or(DecodeError::MissingContextId)?;
    Ok((qsid, ctx, &after_qsid[c_len..]))
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    if mode & 1 == 0 {
        let peeked = varint::peek_varint(rest);
        let taken = {
            let mut buf = Bytes::copy_from_slice(rest);
            varint::take_varint(&mut buf).map(|value| (value, rest.len() - buf.len()))
        };
        let reference = ref_decode_varint(rest);
        assert_eq!(peeked, taken, "peek_varint and take_varint must agree");
        assert_eq!(
            peeked, reference,
            "varint codec must match RFC 9000 §16 reference decoder"
        );

        let actual = datagram::decode(Bytes::copy_from_slice(rest));
        let expected = ref_decode_datagram(rest);
        let first = match (actual, expected) {
            (Ok(first), Ok((ref_qsid, ref_ctx, ref_payload))) => {
                assert_eq!(first.quarter_stream_id, ref_qsid);
                assert_eq!(first.context_id, ref_ctx);
                assert_eq!(&first.payload[..], ref_payload);
                first
            }
            (Err(actual_err), Err(ref_err)) => {
                assert_eq!(
                    actual_err, ref_err,
                    "DecodeError variant must match RFC 9297 §2.1 reference"
                );
                assert_eq!(
                    actual_err.is_connection_error(),
                    matches!(
                        ref_err,
                        DecodeError::MissingQuarterStreamId
                            | DecodeError::QuarterStreamIdTooLarge(_)
                    )
                );
                return;
            }
            (actual, expected) => {
                panic!("datagram::decode returned {actual:?} but reference returned {expected:?}");
            }
        };

        let reencoded = datagram::encode(first.quarter_stream_id, first.context_id, &first.payload);
        if first.context_id == CONTEXT_ID_UDP_PAYLOAD {
            let via_buf = UdpPayloadBuf::copy_from(&first.payload).encode(first.quarter_stream_id);
            assert_eq!(
                via_buf, reencoded,
                "UdpPayloadBuf must match datagram::encode"
            );
        }
        let second = datagram::decode(reencoded).expect("re-encoding must decode");
        assert_eq!(second, first, "meaning must not move across a re-encode");
        return;
    }

    let Some(id_bytes) = rest.get(..16) else {
        return;
    };
    let quarter_stream_id =
        u64::from_le_bytes(id_bytes[..8].try_into().unwrap()) % (MAX_QUARTER_STREAM_ID + 1);
    let context_id = u64::from_le_bytes(id_bytes[8..].try_into().unwrap()) % (VARINT_MAX + 1);
    let payload = &rest[16..];

    let encoded = datagram::encode(quarter_stream_id, context_id, payload);
    assert_eq!(
        encoded.len(),
        datagram::encoded_len(quarter_stream_id, context_id, payload.len()),
        "encoded_len must account for every byte"
    );
    let decoded = datagram::decode(encoded).expect("round trip must decode");
    assert_eq!(decoded.quarter_stream_id, quarter_stream_id);
    assert_eq!(decoded.context_id, context_id);
    assert_eq!(&decoded.payload[..], payload);

    // Equivalence oracle for in-place `UdpPayloadBuf` prefix encoding against `datagram::encode`.
    let buf = UdpPayloadBuf::copy_from(payload);
    assert_eq!(buf.payload(), payload);
    let udp_encoded = buf.encode(quarter_stream_id);
    let udp_ref = datagram::encode(quarter_stream_id, CONTEXT_ID_UDP_PAYLOAD, payload);
    assert_eq!(
        udp_encoded, udp_ref,
        "UdpPayloadBuf::encode must match datagram::encode byte-for-byte"
    );
    assert_eq!(
        udp_encoded.len(),
        datagram::udp_payload_prefix_len(quarter_stream_id) + payload.len(),
        "udp_payload_prefix_len + payload.len() must match encoded length"
    );
    let udp_decoded = datagram::decode(udp_encoded).expect("UdpPayloadBuf output must decode");
    assert_eq!(udp_decoded.quarter_stream_id, quarter_stream_id);
    assert_eq!(udp_decoded.context_id, CONTEXT_ID_UDP_PAYLOAD);
    assert_eq!(&udp_decoded.payload[..], payload);
});
