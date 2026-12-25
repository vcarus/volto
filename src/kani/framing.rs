use bytes::Bytes;

use crate::datagram::{
    self, CONTEXT_ID_UDP_PAYLOAD, DecodeError, MAX_QUARTER_STREAM_ID, UDP_PAYLOAD_PREFIX_MAX,
    put_udp_payload_prefix, quarter_stream_id, udp_payload_prefix_len,
};
use crate::varint::{
    TypeLength, VARINT_MAX, VARINT_MAX_LEN, peek_varint, put_varint, take_from, varint_len,
    varint_len_of_first,
};

/// Proves over all 2^62 valid QUIC varint values that canonical encoding never panics, writes
/// exactly `varint_len(v)` bytes (`1..=8`), and `peek_varint` recovers `(v, varint_len(v))`.
#[kani::proof]
#[kani::unwind(10)]
fn proof_varint_canonical_roundtrip() {
    let value: u64 = kani::any();
    kani::assume(value <= VARINT_MAX);

    let mut encoded = [0u8; VARINT_MAX_LEN];
    let expected_len = varint_len(value);
    assert!((1..=VARINT_MAX_LEN).contains(&expected_len));

    let mut cursor = &mut encoded[..expected_len];
    put_varint(&mut cursor, value);
    assert!(cursor.is_empty());

    let decoded = peek_varint(&encoded[..expected_len]);
    assert_eq!(decoded, Some((value, expected_len)));
}

/// Proves over all 2^64 8-byte bit patterns and lengths `0..=8` that `peek_varint` is total
/// (never panics or overflows), succeeds iff enough bytes are present for the 2-bit length prefix,
/// and always yields a value `<= VARINT_MAX`.
#[kani::proof]
#[kani::unwind(10)]
fn proof_varint_peek_totality() {
    let raw: [u8; VARINT_MAX_LEN] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= VARINT_MAX_LEN);

    let slice = &raw[..len];
    match peek_varint(slice) {
        None => {
            assert!(len == 0 || len < varint_len_of_first(raw[0]));
        }
        Some((value, used)) => {
            assert!(len > 0);
            assert_eq!(used, varint_len_of_first(raw[0]));
            assert!(used <= len);
            assert!(value <= VARINT_MAX);
        }
    }
}

/// Proves over all 2^128 `(remaining: u64, chunk_len: usize)` pairs that `take_from` never
/// underflows or overflows, never reads past `chunk_len`, and conserves `take + left == remaining`.
#[kani::proof]
fn proof_take_from_conservation() {
    let remaining: u64 = kani::any();
    let chunk_len: usize = kani::any();

    let (take, left) = take_from(remaining, chunk_len);
    assert!(take <= chunk_len);
    assert_eq!(
        u128::from(u64::try_from(take).unwrap()) + u128::from(left),
        u128::from(remaining)
    );
}

/// Proves that `TypeLength::take` produces the exact same decoded `(type, length)` and remaining
/// byte count whether a 4-byte stream arrives in one piece or split at any byte boundary `0..=len`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_type_length_chunk_split_equivalence() {
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    let cut: usize = kani::any();
    kani::assume(len <= 4 && cut <= len);

    let base = Bytes::from_owner(raw);

    let mut whole_tl = TypeLength::default();
    let mut whole_chunk = base.slice(..len);
    let whole_out = whole_tl.take(&mut whole_chunk);

    let mut split_tl = TypeLength::default();
    let mut first = base.slice(..cut);
    let mut second = base.slice(cut..len);
    let split_out = split_tl
        .take(&mut first)
        .or_else(|| split_tl.take(&mut second));

    assert_eq!(whole_out, split_out);
    assert_eq!(whole_tl.held(), split_tl.held());
    assert!(split_tl.held() < 2 * VARINT_MAX_LEN);
    assert_eq!(whole_chunk.len(), first.len() + second.len());
}

/// Proves over all symbolic `(quarter_stream_id, context_id)` varints and 2-byte payloads that
/// `quarter_stream_id`, `put_udp_payload_prefix`, and `datagram::decode` round-trip identically
/// for valid Quarter Stream IDs (`<= 2^60 - 1`) and fail with `QuarterStreamIdTooLarge` whenever
/// `quarter_stream_id > 2^60 - 1`, without invoking `BytesMut` pointer-tagged vector growth.
#[kani::proof]
#[kani::unwind(10)]
fn proof_http_datagram_roundtrip_and_qsid_bound() {
    let stream_id: u64 = kani::any();
    kani::assume(stream_id <= VARINT_MAX);
    assert!(quarter_stream_id(stream_id) <= MAX_QUARTER_STREAM_ID);

    let qsid: u64 = kani::any();
    let cid: u64 = kani::any();
    let payload: [u8; 2] = kani::any();
    kani::assume(qsid <= VARINT_MAX && cid <= VARINT_MAX);

    let qsid_len = varint_len(qsid);
    let cid_len = varint_len(cid);
    let total_len = qsid_len + cid_len + payload.len();
    let mut wire = [0u8; 18];
    {
        let mut cursor = &mut wire[..qsid_len + cid_len];
        put_varint(&mut cursor, qsid);
        put_varint(&mut cursor, cid);
        assert!(cursor.is_empty());
    }
    wire[qsid_len + cid_len..total_len].copy_from_slice(&payload);
    let frozen = Bytes::from_owner(wire).slice(..total_len);

    if qsid <= MAX_QUARTER_STREAM_ID {
        let decoded = datagram::decode(frozen).expect("valid qsid must decode");
        assert_eq!(decoded.quarter_stream_id, qsid);
        assert_eq!(decoded.context_id, cid);
        assert_eq!(&decoded.payload[..], &payload[..]);

        if cid == CONTEXT_ID_UDP_PAYLOAD {
            let prefix_len = udp_payload_prefix_len(qsid);
            assert!(prefix_len <= UDP_PAYLOAD_PREFIX_MAX);
            assert_eq!(prefix_len, qsid_len + 1);
            let mut prefix = [0u8; UDP_PAYLOAD_PREFIX_MAX];
            put_udp_payload_prefix(&mut &mut prefix[..prefix_len], qsid);
            assert_eq!(&prefix[..prefix_len], &wire[..prefix_len]);
        }
    } else {
        assert_eq!(
            datagram::decode(frozen),
            Err(DecodeError::QuarterStreamIdTooLarge(qsid))
        );
    }
}
