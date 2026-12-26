use bytes::Bytes;

use crate::base64;
use crate::capsule::{
    CAPSULE_TYPE_DATAGRAM, MAX_DATAGRAM_CAPSULE_VALUE, UDP_DATAGRAM_HEADER_MAX,
    datagram_header_len, put_datagram_header,
};
use crate::client::socks5::{
    self, GreetingRefusal, HostRef, MethodRefusal, Unusable, greeting, method_reply, parse_reply,
    request, udp_header_ref,
};
use crate::datagram::{
    self, CONTEXT_ID_UDP_PAYLOAD, DecodeError, MAX_QUARTER_STREAM_ID, MAX_UDP_PAYLOAD,
    UDP_PAYLOAD_PREFIX_MAX, put_udp_payload_prefix, quarter_stream_id, udp_payload_prefix_len,
};
use crate::h3api::{DATA_HEADER_ROOM, FRAME_DATA, FRAME_HEADERS, put_header};
use crate::hello;
use crate::names::root_relative;
use crate::tunnel::udp::budget::{
    CONNECTION_UNANSWERED_MULTIPLIER, DatagramRoom, QUEUED_DATAGRAM_COST, Unanswered,
};
use crate::tunnel::{JUDGED_CONNECTION_SPECIFIC_FIELDS, first_connection_specific, parse_host};
use crate::varint::{
    TypeLength, VARINT_MAX, VARINT_MAX_LEN, peek_two, peek_varint, put_varint, take_from,
    varint_len, varint_len_of_first,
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

/// Proves over symbolic byte sequences up to 22 bytes (covering IPv4 = 10 bytes, IPv6 = 22 bytes,
/// and 0..=2-byte domain names) that the SOCKS5 wire parsers (`greeting`, `method_reply`,
/// `udp_header_ref`, `request`, and `parse_reply`) are panic-free and slice-safe, consume at most
/// `len` bytes, reject non-zero UDP fragment numbers, and enforce RFC 1928 version and address
/// length bounds without quadratic UTF-8 loop unrolling (D139, D164, D169).
#[kani::proof]
#[kani::unwind(4)]
fn proof_socks5_framing_bounds() {
    let raw: [u8; 22] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    // Cap greeting method-list length and domain length at <= 2 under `unwind(4)` while still
    // exercising empty, 1-byte, 2-byte, truncated, and invalid-character cases alongside full
    // 10-byte IPv4 and 22-byte IPv6 headers.
    let g_len = len.min(5);
    if g_len >= 2 {
        kani::assume(raw[1] <= 2);
    }
    if len >= 5 && raw[3] == 3 {
        kani::assume(raw[4] <= 2);
    }
    let slice = &raw[..len];
    let g_slice = &raw[..g_len];

    // 1. Client greeting parser.
    match greeting(g_slice) {
        Ok(None) => {
            assert!(g_len < 2 || (raw[0] == 5 && g_len < 2 + usize::from(raw[1])));
        }
        Ok(Some(used)) => {
            assert!(raw[0] == 5);
            assert!(used >= 2 && used <= g_len);
            assert_eq!(used, 2 + usize::from(raw[1]));
            assert!(g_slice[2..used].contains(&0));
        }
        Err(GreetingRefusal::Version) => assert!(g_len >= 1 && raw[0] != 5),
        Err(GreetingRefusal::NoAcceptableMethod) => {
            assert!(g_len >= 2 && raw[0] == 5 && g_len >= 2 + usize::from(raw[1]));
        }
    }

    // 2. Upstream proxy 2-byte method reply parser.
    match method_reply(g_slice) {
        Ok(None) => assert!(g_len == 0 || (g_len == 1 && raw[0] == 5)),
        Ok(Some(used)) => assert!(g_len >= 2 && raw[0] == 5 && raw[1] == 0 && used == 2),
        Err(MethodRefusal::Version(v)) => assert!(g_len >= 1 && v == raw[0] && v != 5),
        Err(MethodRefusal::Rejected(m)) => {
            assert!(g_len >= 2 && raw[0] == 5 && m == raw[1] && m != 0)
        }
    }

    // 3. Zero-allocation UDP datagram header parser (`udp_header_ref`) across IPv4, IPv6, and
    // domain addresses.
    match udp_header_ref(slice) {
        Err(Unusable::Fragment) => assert!(len >= 3 && raw[2] != 0),
        Err(Unusable::Malformed) => {}
        Ok((addr, payload)) => {
            assert!(len >= 8 && raw[2] == 0);
            assert!(payload.len() <= len - 8);
            match addr.host {
                HostRef::Ip(std::net::IpAddr::V4(_)) => assert_eq!(len - payload.len(), 10),
                HostRef::Ip(std::net::IpAddr::V6(_)) => assert_eq!(len - payload.len(), 22),
                HostRef::Name(name) => {
                    assert!(!name.is_empty() && name.len() <= socks5::MAX_DOMAIN);
                    assert_eq!(len - payload.len(), 7 + name.len());
                }
            }
        }
    }

    // 4. Request and upstream reply parsers (`request` and `parse_reply`). Skip repeating the
    // `DOMAIN` (`raw[3] == 3`) `from_utf8` path already verified via `address_ref` in step 3 so
    // `Box<str>` allocation + UTF-8 validation is not unwound three times per run.
    if len < 4 || raw[3] != 3 {
        if let Ok(Some((_, used))) = request(slice) {
            assert!(used == 10 || used == 22);
            assert!(used <= len);
            assert_eq!(raw[0], 5);
        }
        if let Ok(Some((_, used))) = parse_reply(slice) {
            assert!(used == 10 || used == 22);
            assert!(used <= len);
            assert_eq!(raw[0], 5);
            assert_eq!(raw[1], 0);
        }
    }
}

/// Proves over all symbolic 0..=64-byte inputs (large enough to reach complete outer ECH
/// ClientHellos, whose minimum wire length is 59 bytes) that `hello::first_flight`,
/// `hello::client_hello_body`, `hello::server_name`, and `hello::ech` are total, panic-free, and
/// slice-safe, and that any returned `Ech::Outer` has non-overlapping, in-bounds `enc` and
/// non-empty `payload` ranges so `EchKey::opens` can never panic when slicing or zeroing AAD
/// (D115, D169).
///
/// Loop unwind bound: `extension_block` consumes >= 40 bytes, leaving <= 24 bytes for extensions;
/// `find_extension` and `walk_extensions` consume >= 4 bytes per iteration (<= 6 iterations), and
/// `server_name`'s entry loop scans <= 18 bytes at >= 3 bytes per iteration (<= 6 iterations).
#[kani::proof]
#[kani::unwind(10)]
fn proof_hello_parsers_total_and_in_bounds() {
    let raw: [u8; 64] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let slice = &raw[..len];

    if let hello::FirstFlight::Named(name) = hello::first_flight(slice) {
        assert!(name.len() <= len);
    }

    if let Some(body) = hello::client_hello_body(slice) {
        assert!(body.len() <= len);
        if let Some(sni) = hello::server_name(body) {
            assert!(sni.len() <= body.len());
        }
        if let Some(hello::Ech::Outer(outer)) = hello::ech(body) {
            assert!(outer.enc.start <= outer.enc.end);
            assert!(outer.enc.end <= outer.payload.start);
            assert!(outer.payload.start < outer.payload.end);
            assert!(outer.payload.end <= body.len());
            assert!(body.get(outer.enc).is_some());
            assert!(body.get(outer.payload).is_some());
        }
    }
}

/// Proves over all valid UDP payload lengths `0..=MAX_UDP_PAYLOAD` (65,527 bytes) that
/// `capsule::datagram_header_len(0, payload_len)` fits in `UDP_DATAGRAM_HEADER_MAX` (6 bytes),
/// `capsule::put_datagram_header` encodes cleanly into a 6-byte stack array with zero heap
/// allocation, and `TypeLength::take` plus `peek_varint` recover the exact
/// `(CAPSULE_TYPE_DATAGRAM, 1 + payload_len)` header within `MAX_DATAGRAM_CAPSULE_VALUE` and
/// Context ID `0` (D169).
#[kani::proof]
#[kani::unwind(10)]
fn proof_capsule_header_and_decoder_bounds() {
    let payload_len: usize = kani::any();
    kani::assume(payload_len <= MAX_UDP_PAYLOAD);

    let header_len = datagram_header_len(CONTEXT_ID_UDP_PAYLOAD, payload_len);
    assert!((3..=UDP_DATAGRAM_HEADER_MAX).contains(&header_len));

    let mut hdr = [0u8; UDP_DATAGRAM_HEADER_MAX];
    put_datagram_header(&mut hdr[..header_len], CONTEXT_ID_UDP_PAYLOAD, payload_len);

    let mut chunk = Bytes::from_owner(hdr).slice(..header_len);
    let mut tl = TypeLength::default();
    let (capsule_type, value_len) = tl
        .take(&mut chunk)
        .expect("complete DATAGRAM capsule header must decode");
    assert_eq!(capsule_type, CAPSULE_TYPE_DATAGRAM);
    assert_eq!(value_len, u64::try_from(payload_len).unwrap() + 1);
    assert!(value_len <= MAX_DATAGRAM_CAPSULE_VALUE);
    assert_eq!(tl.held(), 0);

    let (context_id, cid_used) =
        peek_varint(&chunk).expect("Context ID varint must follow capsule header");
    assert_eq!(context_id, CONTEXT_ID_UDP_PAYLOAD);
    assert_eq!(cid_used, 1);
    assert_eq!(chunk.len(), 1);
}

/// Proves over all symbolic 1..=4-byte raw inputs (spanning 1 and 2 Base64 quanta) and 4/8-byte
/// wire inputs that `base64::encode_into` produces exact `len.div_ceil(3) * 4` wire bytes and
/// round-trips through `base64::decode_into`, and that `base64::decode_into` is total, rejects
/// empty, undersized-output, non-multiple-of-4, and interior-`=` inputs, and canonically
/// re-encodes every accepted quantum (D13, D169). Stack buffers eliminate heap/zeroize SAT blowup.
#[kani::proof]
#[kani::unwind(6)]
fn proof_base64_roundtrip_and_strict_framing() {
    let mut enc = [0u8; 8];
    let mut dec = [0u8; 6];

    // 1. Empty, undersized output buffer, and non-multiple-of-4 framing rejection.
    assert_eq!(base64::encode_into(&[], &mut enc), 0);
    assert!(base64::decode_into(&[], &mut dec).is_none());
    let odd: [u8; 5] = kani::any();
    assert!(base64::decode_into(&odd[..1], &mut dec).is_none());
    assert!(base64::decode_into(&odd[..2], &mut dec).is_none());
    assert!(base64::decode_into(&odd[..3], &mut dec).is_none());
    assert!(base64::decode_into(&odd[..5], &mut dec).is_none());
    assert!(base64::decode_into(&[b'A'; 4], &mut dec[..2]).is_none());

    // 2. Raw `1..=4`-byte encode -> decode roundtrip across 1 and 2 quanta.
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume((1..=4).contains(&len));
    let enc_len = base64::encode_into(&raw[..len], &mut enc);
    assert_eq!(enc_len, len.div_ceil(3) * 4);
    let dec_len = base64::decode_into(&enc[..enc_len], &mut dec).expect("encoded bytes decode");
    assert_eq!(dec_len, len);
    assert_eq!(&dec[..dec_len], &raw[..len]);

    // 3. Single-quantum wire totality, canonical re-encoding, and 2-quantum interior-`=` rejection.
    let wire4: [u8; 4] = kani::any();
    if let Some(dlen) = base64::decode_into(&wire4, &mut dec[..3]) {
        assert!((1..=3).contains(&dlen));
        let mut reenc = [0u8; 4];
        assert_eq!(base64::encode_into(&dec[..dlen], &mut reenc), 4);
        if wire4[3] != b'=' {
            assert_eq!(reenc, wire4);
        }
    }

    let mut wire8: [u8; 8] = kani::any();
    let pad_pos: usize = kani::any();
    kani::assume(pad_pos < 6);
    wire8[pad_pos] = b'=';
    assert!(base64::decode_into(&wire8, &mut dec).is_none());
}

/// Proves over all symbolic `0..=6`-byte ASCII slices that `crate::tunnel::parse_port` is total,
/// rejects empty strings, zero, leading zeros, `+` signs, non-digits, and values above `65535`,
/// and accepts every canonical decimal spelling in `1..=65535` with exact decimal round-trip
/// (D169).
#[kani::proof]
#[kani::unwind(8)]
fn proof_parse_port_canonical_rfc3986() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let mut i = 0;
    while i < len {
        kani::assume(raw[i] < 0x80);
        i += 1;
    }
    let text = std::str::from_utf8(&raw[..len]).expect("ASCII is valid UTF-8");

    match crate::tunnel::parse_port(text) {
        Ok(port) => {
            assert!(port >= 1);
            assert!((1..=5).contains(&len));
            assert!(raw[0] != b'0');
            // Canonical decimal round-trip into a 5-byte stack buffer using 16-bit division.
            let mut digits = [0u8; 5];
            let mut pos = digits.len();
            let mut rem = port;
            while rem > 0 {
                pos -= 1;
                digits[pos] = b'0' + u8::try_from(rem % 10).unwrap();
                rem /= 10;
            }
            assert_eq!(&digits[pos..], &raw[..len]);
        }
        Err(_) => {
            let all_digits = len > 0 && raw[..len].iter().all(u8::is_ascii_digit);
            if all_digits && raw[0] != b'0' {
                // Every non-empty, leading-zero-free all-digit rejection must be u16 overflow.
                let mut value: u32 = 0;
                let mut j = 0;
                while j < len {
                    value = value * 10 + u32::from(raw[j] - b'0');
                    j += 1;
                }
                assert!(value > u32::from(u16::MAX));
            }
        }
    }
}

/// Proves over arbitrary symbolic `per_session: u32`, `refund: u32`, and `DatagramRoom`
/// `(space, len)` values up to `u32::MAX` / `usize::MAX` that `Unanswered` and `DatagramRoom`
/// never overflow or underflow: `per_session == 0` always permits `charge` without mutating state,
/// `per_session > 0` caps charges at `total = per_session.saturating_mul(8)` and saturates refunds
/// at `total`, and `DatagramRoom::claim(len)` succeeds iff `len <= room` while lowering the bound
/// by `len.saturating_add(QUEUED_DATAGRAM_COST)` (D84, D169).
#[kani::proof]
#[kani::unwind(12)]
fn proof_udp_budget_unanswered_and_datagram_room_bounds() {
    // 1. Unanswered: arbitrary `per_session` across full `u32` domain (`0..=u32::MAX`).
    let per_session: u32 = kani::any();
    let refund_amount: u32 = kani::any();
    let budget = Unanswered::new(per_session);
    let expected_total = per_session.saturating_mul(CONNECTION_UNANSWERED_MULTIPLIER);
    assert_eq!(budget.per_session(), per_session);
    assert_eq!(budget.total(), expected_total);
    assert_eq!(budget.remaining(), expected_total);

    if per_session == 0 {
        assert!(budget.charge());
        assert_eq!(budget.remaining(), 0);
        budget.refund(refund_amount);
        assert_eq!(budget.remaining(), 0);
    } else {
        // Any non-zero `per_session` has `total >= CONNECTION_UNANSWERED_MULTIPLIER >= 8`.
        assert!(budget.charge());
        assert_eq!(budget.remaining(), expected_total - 1);
        assert!(budget.charge());
        assert_eq!(budget.remaining(), expected_total - 2);

        let before = budget.remaining();
        budget.refund(refund_amount);
        assert_eq!(
            budget.remaining(),
            before.saturating_add(refund_amount).min(expected_total)
        );
        assert!(budget.remaining() <= expected_total);
    }

    // 2. Unanswered exhaustion: `per_session == 1` permits exactly 8 charges before failing.
    let small = Unanswered::new(1);
    let mut i = 0u32;
    while i < CONNECTION_UNANSWERED_MULTIPLIER {
        assert!(small.charge());
        i += 1;
    }
    assert_eq!(small.remaining(), 0);
    assert!(!small.charge());
    assert_eq!(small.remaining(), 0);
    small.refund(refund_amount);
    assert_eq!(
        small.remaining(),
        refund_amount.min(CONNECTION_UNANSWERED_MULTIPLIER)
    );

    // 3. DatagramRoom: arbitrary `space`, `seed_len`, `claim_len`, and `reset_space` across full
    // `usize` domain.
    let room = DatagramRoom::default();
    assert_eq!(room.get(), 0);

    let initial_space: usize = kani::any();
    let seed_len: usize = kani::any();
    room.reset(initial_space, seed_len);
    let seeded = initial_space.saturating_sub(seed_len.saturating_add(QUEUED_DATAGRAM_COST));
    assert_eq!(room.get(), seeded);

    let claim_len: usize = kani::any();
    let claimed = room.claim(claim_len);
    assert_eq!(claimed, claim_len <= seeded);
    if claimed {
        assert_eq!(
            room.get(),
            seeded.saturating_sub(claim_len.saturating_add(QUEUED_DATAGRAM_COST))
        );
    } else {
        assert_eq!(room.get(), seeded);
    }

    let next_space: usize = kani::any();
    let next_len: usize = kani::any();
    room.reset(next_space, next_len);
    assert_eq!(
        room.get(),
        next_space.saturating_sub(next_len.saturating_add(QUEUED_DATAGRAM_COST))
    );
}

/// Proves over symbolic `kind in {DATA, HEADERS}` and `payload_len < 2^30` on a stack buffer
/// `[u8; 16]` (zero heap allocation) that the in-place sealing room arithmetic of
/// `DATA_HEADER_ROOM = 5` satisfies `start <= DATA_HEADER_ROOM`, `DATA_HEADER_ROOM - start == 1 +
/// varint_len(payload_len)`, and round-trips `(kind, payload_len)` via `put_header` and
/// `peek_varint`; and proves over symbolic `0..=6`-byte ASCII slices (`< 8` bytes so `from_utf8`
/// stays scalar without `usize` pointer-alignment SWAR) that `names::root_relative` is total,
/// strips at most one trailing `'.'`, and preserves prefix bytes (D78, D106, D169).
#[kani::proof]
#[kani::unwind(8)]
fn proof_h3_seal_header_room_and_names_root_relative() {
    // 1. In-place HTTP/3 frame header sealing room arithmetic on a 16-byte stack buffer.
    let kind = if kani::any::<bool>() {
        FRAME_DATA
    } else {
        FRAME_HEADERS
    };
    let payload_len: u64 = kani::any();
    kani::assume(payload_len < (1u64 << 30));

    assert_eq!(varint_len(kind), 1);
    let header_len = varint_len(kind) + varint_len(payload_len);
    let start = DATA_HEADER_ROOM
        .checked_sub(header_len)
        .expect("payload below 2^30 fits in DATA_HEADER_ROOM");
    assert!(start <= DATA_HEADER_ROOM);
    assert_eq!(DATA_HEADER_ROOM - start, 1 + varint_len(payload_len));

    let mut buf = [0u8; 16];
    {
        let mut room = &mut buf[start..DATA_HEADER_ROOM];
        put_header(&mut room, kind, payload_len);
        assert!(room.is_empty());
    }
    let header = &buf[start..DATA_HEADER_ROOM];
    let (dec_kind, kind_used) = peek_varint(header).expect("type varint must decode");
    assert_eq!(dec_kind, kind);
    assert_eq!(kind_used, 1);
    let (dec_len, len_used) = peek_varint(&header[kind_used..]).expect("length varint must decode");
    assert_eq!(dec_len, payload_len);
    assert_eq!(kind_used + len_used, header.len());

    // 2. `names::root_relative` totality and single-trailing-dot stripping over 0..=6 ASCII bytes.
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let mut i = 0;
    while i < len {
        kani::assume(raw[i] < 0x80);
        i += 1;
    }
    let text = std::str::from_utf8(&raw[..len]).expect("ASCII is valid UTF-8");
    let rel = root_relative(text);
    let expected_len = if len > 0 && raw[len - 1] == b'.' {
        len - 1
    } else {
        len
    };
    assert_eq!(rel.len(), expected_len);
    assert!(text.len() - rel.len() <= 1);
    if expected_len > 0 {
        let probe: usize = kani::any();
        kani::assume(probe < expected_len);
        assert_eq!(rel.as_bytes()[probe], raw[probe]);
    }
    assert_eq!(root_relative(".."), ".");
    assert_eq!(root_relative("a."), "a");
    assert_eq!(root_relative("."), "");
    assert_eq!(root_relative("a"), "a");
    assert_eq!(root_relative(""), "");
}

/// Proves over all 256 `u8` bitmasks that `tunnel::first_connection_specific` matches
/// `JUDGED_CONNECTION_SPECIFIC_FIELDS` precedence (with `0` and high bits `4..8` alone yielding
/// `None`), and proves over all symbolic `0..=4`-byte unbracketed colon-free ASCII slices that
/// `tunnel::parse_host` never panics, rejects empty / `[` / `]` / `%` / non-reg-name bytes, and
/// accepts iff every byte is RFC 3986 `unreserved` or `sub-delims`, returning the exact input
/// slice without entering `Ipv6Addr::from_str` in CBMC (D169).
#[kani::proof]
#[kani::unwind(8)]
fn proof_tunnel_request_connection_specific_precedence_and_reg_name_host() {
    // 1. `first_connection_specific` over all 256 `u8` masks (pointer + len check avoids memcmp).
    let mask: u8 = kani::any();
    let expected = if mask & 0x01 != 0 {
        Some(JUDGED_CONNECTION_SPECIFIC_FIELDS[0])
    } else if mask & 0x02 != 0 {
        Some(JUDGED_CONNECTION_SPECIFIC_FIELDS[1])
    } else if mask & 0x04 != 0 {
        Some(JUDGED_CONNECTION_SPECIFIC_FIELDS[2])
    } else if mask & 0x08 != 0 {
        Some(JUDGED_CONNECTION_SPECIFIC_FIELDS[3])
    } else {
        None
    };
    let actual = first_connection_specific(mask);
    assert_eq!(actual.map(str::as_ptr), expected.map(str::as_ptr));
    assert_eq!(actual.map(str::len), expected.map(str::len));

    // 2. `parse_host` over all `0..=4`-byte unbracketed colon-free ASCII slices (keeping
    // `Ipv6Addr::from_str` unreachable in CBMC while exercising stray `[` and `]`).
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    kani::assume(!(len >= 2 && raw[0] == b'[' && raw[len - 1] == b']'));
    let mut i = 0;
    let mut all_reg_name = len > 0;
    while i < len {
        let byte = raw[i];
        kani::assume(byte < 0x80 && byte != b':');
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        let is_sub_delim = matches!(
            byte,
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
        );
        if !(is_unreserved || is_sub_delim) {
            all_reg_name = false;
        }
        i += 1;
    }

    let text = std::str::from_utf8(&raw[..len]).expect("ASCII is valid UTF-8");
    match parse_host(text) {
        Ok(accepted) => {
            assert!(all_reg_name);
            assert_eq!(accepted.as_ptr(), text.as_ptr());
            assert_eq!(accepted.len(), text.len());
        }
        Err(_) => {
            assert!(!all_reg_name);
        }
    }

    // Empty bracketed literal exits before `Ipv6Addr::from_str`.
    assert!(parse_host("[]").is_err());
}

/// Proves over all symbolic `0..=5`-byte unbracketed ASCII slices (`< 8` bytes so `from_utf8`
/// stays scalar without `usize` pointer-alignment SWAR, pruning symbolic `Ipv6Addr::from_str`
/// while verifying bracketed IPv6 boundaries concretely) that `tunnel::tcp::split_authority` is
/// total, rejects `@` userinfo, missing/empty/zero/invalid ports, stray brackets, and unbracketed
/// IPv6 colons, accepts valid `host:port` and `[v6]:port` with ports in `1..=65535`, and enforces
/// the `MAX_HOST_LEN` (255-byte) host bound without looping over 256 symbolic bytes (D16, D169).
#[kani::proof]
#[kani::unwind(10)]
fn proof_tunnel_tcp_split_authority_bounds_and_no_userinfo() {
    use crate::tunnel::tcp::{MAX_AUTHORITY_LEN, split_authority};
    use crate::tunnel::{MAX_HOST_LEN, parse_host};

    let raw: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    kani::assume(len == 0 || raw[0] != b'[');
    let mut i = 0;
    let mut has_at = false;
    let mut colons = 0usize;
    while i < len {
        kani::assume(raw[i] < 0x80);
        if raw[i] == b'@' {
            has_at = true;
        }
        if raw[i] == b':' {
            colons += 1;
        }
        i += 1;
    }
    let text = std::str::from_utf8(&raw[..len]).expect("ASCII is valid UTF-8");
    let parsed = split_authority(text);

    if has_at || colons != 1 || (len > 0 && raw[len - 1] == b':') {
        assert!(parsed.is_err());
    }

    if let Ok((host, port)) = parsed {
        assert!(!has_at);
        assert_eq!(colons, 1);
        assert!(!host.is_empty() && host.len() <= MAX_HOST_LEN);
        assert!(port >= 1);
        let hb = host.as_bytes();
        let mut k = 0;
        while k < hb.len() {
            assert!(hb[k] != b':' && hb[k] != b'[' && hb[k] != b']');
            k += 1;
        }
    }

    // Concrete valid and invalid boundaries keeping `Ipv6Addr::from_str` and `memcmp` unreachable.
    let (h1, p1) = split_authority("a:1").expect("valid min port");
    assert_eq!((h1.len(), h1.as_bytes()[0], p1), (1, b'a', 1));
    let (h2, p2) = split_authority("a:65535").expect("valid max port");
    assert_eq!((h2.len(), h2.as_bytes()[0], p2), (1, b'a', 65535));
    assert!(split_authority("[]:80").is_err());
    assert!(split_authority("[::1]").is_err());
    assert!(split_authority("[::1").is_err());
    assert!(split_authority("u@a:80").is_err());
    assert!(split_authority("::1:80").is_err());
    assert!(split_authority("a:0").is_err());
    assert!(split_authority("a:").is_err());
    assert!(split_authority("a").is_err());

    // Explicit >255-byte host rejection via `parse_host`'s O(1) length guard (zero loop
    // iterations, avoiding `memchr` unwinding over 256+ bytes under `unwind(18)`).
    const OVER_255_HOST: &str = concat!(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    const BRACKETED_OVER_255_HOST: &str = concat!(
        "[",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "]",
    );
    assert_eq!(MAX_HOST_LEN, 255);
    assert_eq!(MAX_AUTHORITY_LEN, MAX_HOST_LEN + 8);
    assert_eq!(OVER_255_HOST.len(), MAX_HOST_LEN + 1);
    assert!(parse_host(OVER_255_HOST).is_err());
    assert!(parse_host(BRACKETED_OVER_255_HOST).is_err());
}

/// Proves over all symbolic `0..=4`-byte ASCII slices (`< 8` bytes so `from_utf8` stays scalar
/// without `usize` SWAR alignment, zero heap allocation, and zero `memcmp`) that
/// `names::host_name` rejects empty strings, lone dots, leading dots, empty labels (`..`),
/// leading/trailing hyphens, and all-numeric final labels, while every accepted `DnsName` is a
/// non-empty zero-copy prefix of `text` matching `names::root_relative(text)` length, without a
/// trailing dot, containing only DNS host-name ASCII bytes (D106, D169).
#[kani::proof]
#[kani::unwind(16)]
fn proof_names_host_name_syntax_and_root_relative_bounds() {
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());

    let mut i = 0;
    let mut has_double_dot = false;
    while i < len {
        kani::assume(raw[i] < 0x80);
        if i + 1 < len && raw[i] == b'.' && raw[i + 1] == b'.' {
            has_double_dot = true;
        }
        i += 1;
    }

    let text = std::str::from_utf8(&raw[..len]).expect("ASCII is valid UTF-8");
    let rel = root_relative(text);
    let rel_bytes = rel.as_bytes();
    let parsed = crate::names::host_name(text);

    let trailing_hyphen = (len > 0 && raw[len - 1] == b'-')
        || (len >= 2 && raw[len - 2] == b'-' && raw[len - 1] == b'.');
    if len == 0 || raw[0] == b'.' || raw[0] == b'-' || has_double_dot || trailing_hyphen {
        assert!(parsed.is_none());
    }

    // Check whether the final non-empty label of `rel` is all ASCII digits `0..=9`.
    if !rel_bytes.is_empty() {
        let mut last_start = 0usize;
        let mut j = 0usize;
        while j < rel_bytes.len() {
            if rel_bytes[j] == b'.' {
                last_start = j + 1;
            }
            j += 1;
        }
        if last_start < rel_bytes.len() {
            let mut all_digits = true;
            let mut k = last_start;
            while k < rel_bytes.len() {
                if !rel_bytes[k].is_ascii_digit() {
                    all_digits = false;
                }
                k += 1;
            }
            if all_digits {
                assert!(parsed.is_none());
            }
        }
    }

    if let Some(dns) = parsed {
        let s: &str = dns.as_ref();
        let bytes = s.as_bytes();
        assert!(!bytes.is_empty());
        assert_eq!(bytes.len(), rel_bytes.len());
        assert_eq!(bytes.as_ptr(), text.as_ptr());
        assert!(bytes[bytes.len() - 1] != b'.');
        let mut k = 0usize;
        while k < bytes.len() {
            assert!(matches!(
                bytes[k],
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'
            ));
            k += 1;
        }
    }
}

/// Proves over all symbolic `0..=16`-byte stack buffers and all valid `(a, b) <= VARINT_MAX`
/// pairs (zero heap allocation, zero `memcmp`) that `varint_len_of_first` returns the exact
/// power-of-two length in `{1, 2, 4, 8}`, `peek_two` is total and agrees with sequential
/// `peek_varint`, and `put_varint` into a `[u8; 16]` stack slice round-trips `(a, b)` through
/// `peek_two` with exact length `varint_len(a) + varint_len(b)` (D169).
#[kani::proof]
#[kani::unwind(10)]
fn proof_varint_peek_two_and_len_of_first_bounds() {
    let raw: [u8; 2 * VARINT_MAX_LEN] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let slice = &raw[..len];

    if len == 0 {
        assert_eq!(peek_varint(slice), None);
        assert_eq!(peek_two(slice), None);
    } else {
        let first_len = varint_len_of_first(raw[0]);
        assert!(matches!(first_len, 1 | 2 | 4 | 8));
        assert_eq!(first_len, 1usize << (raw[0] >> 6));
    }

    let sequential = match peek_varint(slice) {
        Some((a, n1)) => match peek_varint(&slice[n1..]) {
            Some((b, n2)) => Some((a, b, n1 + n2)),
            None => None,
        },
        None => None,
    };
    let paired = peek_two(slice);
    assert_eq!(paired, sequential);
    if let Some((a, b, total)) = paired {
        assert!(a <= VARINT_MAX);
        assert!(b <= VARINT_MAX);
        assert!((2..=len).contains(&total));
        assert!(total <= 2 * VARINT_MAX_LEN);
    }

    // Stack-only round-trip of two arbitrary valid QUIC varints (`<= VARINT_MAX`).
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    kani::assume(a <= VARINT_MAX && b <= VARINT_MAX);

    let a_len = varint_len(a);
    let b_len = varint_len(b);
    let total_len = a_len + b_len;
    assert!((2..=2 * VARINT_MAX_LEN).contains(&total_len));

    let mut encoded = [0u8; 2 * VARINT_MAX_LEN];
    {
        let mut cursor = &mut encoded[..total_len];
        put_varint(&mut cursor, a);
        put_varint(&mut cursor, b);
        assert!(cursor.is_empty());
    }
    assert_eq!(peek_two(&encoded[..total_len]), Some((a, b, total_len)));
}
