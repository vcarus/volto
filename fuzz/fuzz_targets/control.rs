//! The rules of the peer's control stream and of its two QPACK streams, `h3::control`, through
//! `volto::h3::ControlRules`: what the server applies to a client's streams, and what the client
//! half applies to a server's.
//!
//! The first byte chooses the mode in its low two bits, the role in bit 2 (set for the client
//! half) and, in the wire mode, the first chunk length in its top four bits. The rest is the input
//! of the mode:
//!
//! * 0, the wire: bytes of the control stream, fed both as a single chunk and cut into chunks of 1
//!   to 16 bytes into independent `(FrameDecoder, ControlRules, BufferBudget)` instances, asserting
//!   identical decoded frame sequences, terminal `goaway()` and `max_push_id()` states, identical
//!   error classification, and `budget.held() == 0` after dropping both decoders.
//! * 1, decoded frames: records of a kind byte and a value, built into items directly, so that a
//!   value near the varint limit and every pairing of an item with "SETTINGS seen" is reached
//!   without the fuzzer spelling a frame. Bit 7 of the kind byte is "SETTINGS seen", bit 6 takes
//!   the value as the varint limit less one byte, and otherwise it is eight bytes with the top two
//!   bits cleared. A SETTINGS record's body is a length byte and that many bytes of payload, which
//!   the role's decoder reads into the frame `accept` gets. When bit 3 of the control byte is set
//!   in mode 1, the input instead drives a structured SETTINGS frame of up to 36 `(id, value)`
//!   varint pairs across the 16-entry `Seen::Inline` -> `Seen::Overflow` boundary and checks both
//!   roles against a `HashSet<u64>` reference oracle.
//! * 2 and 3, the bytes of the QPACK encoder stream and of the decoder stream, one by one into
//!   the reader's step, as `serve_qpack` does.
//!
//! Every mode stops at the first violation, as the connection does. Oracles beyond "no panic": an
//! accepted GOAWAY is recorded and never larger than the one before it, and at the client half it
//! names a client-initiated bidirectional stream; an accepted MAX_PUSH_ID comes from a client,
//! is recorded and never smaller than the one before it; no CANCEL_PUSH and no frame the control
//! stream does not carry is accepted; nothing but a SETTINGS frame is accepted before SETTINGS;
//! and each QPACK byte gets the verdict of a model of RFC 9204 written here from the rules: with
//! no dynamic table the encoder stream accepts only a Set Dynamic Table Capacity of zero, the
//! decoder stream only a Stream Cancellation, and an integer runs to at most nine continuation
//! bytes and at most `VARINT_MAX` (2^62 - 1, RFC 9204 §4.1.1).

#![no_main]

use std::collections::HashSet;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use libfuzzer_sys::fuzz_target;
use volto::h3::ControlRules;
use volto::h3::error::Code;
use volto::h3::frame::{
    BufferBudget, Error as FrameError, Frame, FrameDecoder, Item, StreamKind, put_header,
};
use volto::h3::settings::{
    SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_H3_DATAGRAM, SETTING_VOLTO_FEC, SETTING_VOLTO_SESSION,
    Settings,
};
use volto::varint::{VARINT_MAX, put_varint};

/// The SETTINGS frame type, RFC 9114 §7.2.4.
const SETTINGS: u64 = 0x04;

/// The continuation bytes an integer may run to on a QPACK stream (`MAX_INTEGER_CONTINUATION`).
const MAX_CONTINUATION: usize = 9;

fn control_kind(client: bool) -> StreamKind {
    if client {
        StreamKind::ClientControl
    } else {
        StreamKind::ServerControl
    }
}

/// Applies `item` and checks the verdict against the rules stated in the module documentation.
/// Returns `Ok(())` when the item was accepted, or `Err(code)` with the HTTP/3 violation code.
fn apply(rules: &mut ControlRules, client: bool, item: Item, seen: bool) -> Result<(), Code> {
    let goaway_before = rules.goaway();
    let push_before = rules.max_push_id();
    let what = format!("{item:?}");
    let settings = matches!(item, Item::Frame(Frame::Settings(_)));
    let shape = match &item {
        Item::Frame(Frame::Goaway(value)) => Some(('g', *value)),
        Item::Frame(Frame::MaxPushId(value)) => Some(('m', *value)),
        Item::Frame(Frame::CancelPush(value)) => Some(('c', *value)),
        Item::Skipped { .. } => Some(('s', 0)),
        _ => None,
    };
    if let Err(violation) = rules.control(item, seen) {
        return Err(violation.code());
    }
    if !seen {
        assert!(settings, "{what} accepted before SETTINGS");
        return Ok(());
    }
    match shape {
        Some(('g', value)) => {
            assert_eq!(
                rules.goaway(),
                Some(value),
                "an accepted GOAWAY is recorded"
            );
            assert!(
                goaway_before.is_none_or(|before| value <= before),
                "a GOAWAY grew from {goaway_before:?} to {value}"
            );
            assert!(
                !client || value % 4 == 0,
                "a GOAWAY naming stream {value} at a client"
            );
        }
        Some(('m', value)) => {
            assert!(!client, "a MAX_PUSH_ID from a server was accepted");
            assert_eq!(rules.max_push_id(), Some(value));
            assert!(
                push_before.is_none_or(|before| value >= before),
                "a MAX_PUSH_ID shrank from {push_before:?} to {value}"
            );
        }
        Some(('c', _)) => panic!("{what} was accepted"),
        Some(_) => {}
        None => panic!("{what} accepted after SETTINGS"),
    }
    Ok(())
}

/// Comparable summary of one decoded control-stream item for chunk-split differential checking.
#[derive(Debug, PartialEq, Eq)]
enum DecodedControlItem {
    Settings(Settings),
    Goaway(u64),
    CancelPush(u64),
    MaxPushId(u64),
    PushPromise,
    Headers(usize),
    Data(usize),
    Skipped(u64),
}

fn summarise_item(item: &Item) -> DecodedControlItem {
    match item {
        Item::Frame(Frame::Settings(settings)) => DecodedControlItem::Settings(*settings),
        Item::Frame(Frame::Goaway(id)) => DecodedControlItem::Goaway(*id),
        Item::Frame(Frame::CancelPush(id)) => DecodedControlItem::CancelPush(*id),
        Item::Frame(Frame::MaxPushId(id)) => DecodedControlItem::MaxPushId(*id),
        Item::Frame(Frame::PushPromise) => DecodedControlItem::PushPromise,
        Item::Frame(Frame::Headers(bytes)) => DecodedControlItem::Headers(bytes.len()),
        Item::Data(bytes) => DecodedControlItem::Data(bytes.len()),
        Item::Skipped { kind } => DecodedControlItem::Skipped(*kind),
    }
}

/// Terminal outcome of driving a control-stream byte sequence through `FrameDecoder` and
/// `ControlRules`.
#[derive(Debug, PartialEq, Eq)]
enum ControlStop {
    Eof,
    DecodeError(Option<Code>),
    RuleError(Code),
}

/// Complete observable trace of one control-stream decode run.
#[derive(Debug, PartialEq, Eq)]
struct ControlTrace {
    items: Vec<DecodedControlItem>,
    stop: ControlStop,
    goaway: Option<u64>,
    max_push_id: Option<u64>,
}

/// Runs `chunks` through a fresh `(FrameDecoder, ControlRules, BufferBudget)` triple and asserts
/// zero retained budget after dropping the decoder.
fn run_wire(client: bool, chunks: &[Bytes]) -> ControlTrace {
    let mut rules = ControlRules::new(client);
    let budget = Arc::new(BufferBudget::default());
    let mut decoder = FrameDecoder::new(control_kind(client), Arc::clone(&budget));
    let mut items = Vec::new();
    let mut seen = false;
    let mut stop = ControlStop::Eof;

    'chunks: for chunk in chunks {
        if !chunk.is_empty() {
            decoder.push(chunk.clone());
        }
        loop {
            match decoder.next_item() {
                Ok(Some(item)) => {
                    items.push(summarise_item(&item));
                    let settings = matches!(item, Item::Frame(Frame::Settings(_)));
                    if let Err(code) = apply(&mut rules, client, item, seen) {
                        stop = ControlStop::RuleError(code);
                        break 'chunks;
                    }
                    seen |= settings;
                }
                Ok(None) => break,
                Err(err) => {
                    let code = match err {
                        FrameError::Protocol(violation) => Some(violation.code()),
                        FrameError::Stream(_) => None,
                    };
                    stop = ControlStop::DecodeError(code);
                    break 'chunks;
                }
            }
        }
    }

    drop(decoder);
    assert_eq!(
        budget.held(),
        0,
        "BufferBudget leaked bytes after dropping FrameDecoder"
    );

    ControlTrace {
        items,
        stop,
        goaway: rules.goaway(),
        max_push_id: rules.max_push_id(),
    }
}

/// The control stream's bytes through the role's decoder, compared between a single chunk and
/// fuzz-derived chunk boundaries as `serve_control` reads them.
fn wire(client: bool, first_chunk: usize, data: &[u8]) {
    let all = Bytes::copy_from_slice(data);
    let single = run_wire(client, std::slice::from_ref(&all));

    let mut chunks = Vec::new();
    let mut chunk_len = first_chunk;
    let mut offset = 0;
    while offset < all.len() {
        let take = chunk_len.min(all.len() - offset);
        chunks.push(all.slice(offset..offset + take));
        offset += take;
        chunk_len = (chunk_len % 16) + 1;
    }
    let chunked = run_wire(client, &chunks);

    assert_eq!(
        chunked, single,
        "control stream chunk-split diverged from single-chunk decode (client={client}, first_chunk={first_chunk})"
    );
}

/// A SETTINGS frame with `payload`, read by the role's decoder; `None` when the decoder refuses it.
fn settings_frame(client: bool, payload: &[u8]) -> Option<Item> {
    let mut wire = BytesMut::new();
    put_header(&mut wire, SETTINGS, u64::try_from(payload.len()).ok()?);
    wire.put_slice(payload);
    let mut decoder = FrameDecoder::new(control_kind(client), Arc::new(BufferBudget::default()));
    decoder.push(wire.freeze());
    decoder.next_item().ok().flatten()
}

/// Items built from records, as `accept` would get them from any decoder.
fn decoded(client: bool, mut data: &[u8]) {
    let mut rules = ControlRules::new(client);
    while let Some((&kind, rest)) = data.split_first() {
        data = rest;
        let seen = kind & 0x80 != 0;
        let value = if kind & 0x40 != 0 {
            let Some((&below, rest)) = data.split_first() else {
                return;
            };
            data = rest;
            VARINT_MAX - u64::from(below)
        } else {
            let mut bytes = [0; 8];
            let take = data.len().min(8);
            bytes[..take].copy_from_slice(&data[..take]);
            data = &data[take..];
            u64::from_be_bytes(bytes) & VARINT_MAX
        };
        let item = match kind & 0x07 {
            0 => {
                let length = usize::try_from(value & 0xff).unwrap_or(0).min(data.len());
                let (payload, rest) = data.split_at(length);
                data = rest;
                match settings_frame(client, payload) {
                    Some(item) => item,
                    None => continue,
                }
            }
            1 => Item::Frame(Frame::Goaway(value)),
            2 => Item::Frame(Frame::CancelPush(value)),
            3 => Item::Frame(Frame::MaxPushId(value)),
            4 => Item::Skipped { kind: value },
            5 => Item::Frame(Frame::PushPromise),
            6 => Item::Frame(Frame::Headers(Bytes::new())),
            _ => Item::Data(Bytes::new()),
        };
        if apply(&mut rules, client, item, seen).is_err() {
            return;
        }
    }
}

/// The model's state between two bytes of a QPACK stream.
enum Model {
    Instruction,
    Integer { value: u128, continuation: usize },
}

/// The bytes of a QPACK stream, each checked against the model.
fn qpack(client: bool, encoder: bool, data: &[u8]) {
    let mut rules = ControlRules::new(client);
    let mut model = Model::Instruction;
    for &byte in data {
        let (verdict, next) = match model {
            Model::Integer { continuation, .. } if continuation + 1 > MAX_CONTINUATION => {
                (false, Model::Instruction)
            }
            Model::Integer {
                value,
                continuation,
            } => {
                let next_value = value + (u128::from(byte & 0x7f) << (7 * continuation));
                if next_value > u128::from(VARINT_MAX) {
                    (false, Model::Instruction)
                } else if byte & 0x80 != 0 {
                    (
                        true,
                        Model::Integer {
                            value: next_value,
                            continuation: continuation + 1,
                        },
                    )
                } else {
                    (true, Model::Instruction)
                }
            }
            // Set Dynamic Table Capacity, `001` and a 5-bit prefix, of zero.
            Model::Instruction if encoder => (byte == 0x20, Model::Instruction),
            // Stream Cancellation, `01` and a 6-bit prefix, which continues when it is full.
            Model::Instruction if byte & 0xc0 == 0x40 && byte & 0x3f == 0x3f => (
                true,
                Model::Integer {
                    value: 63,
                    continuation: 0,
                },
            ),
            Model::Instruction => (byte & 0xc0 == 0x40, Model::Instruction),
        };
        let taken = rules.qpack(encoder, byte).is_ok();
        assert_eq!(
            taken, verdict,
            "byte {byte:#04x} on the encoder stream: {encoder}"
        );
        if !taken {
            return;
        }
        model = next;
    }
}

/// Builds up to 36 structured `(id, value)` varint pairs mixing known, reserved HTTP/2, `0x00`,
/// and fuzzer-chosen identifiers across the 16-entry `Seen::Inline` -> `Seen::Overflow` boundary
/// and checks both `FrameDecoder` and `ControlRules` against a `HashSet<u64>` reference oracle for
/// both server and client roles.
fn structured_settings(mut data: &[u8]) {
    const MAX_PAIRS: usize = 36;
    let mut pairs = Vec::with_capacity(MAX_PAIRS);
    for idx in 0..MAX_PAIRS {
        let Some((&sel, rest)) = data.split_first() else {
            break;
        };
        data = rest;
        let id = match sel & 0x0f {
            0 => SETTING_VOLTO_FEC,
            1 => SETTING_VOLTO_SESSION,
            2 => SETTING_H3_DATAGRAM,
            3 => SETTING_ENABLE_CONNECT_PROTOCOL,
            4 => 0x02,
            5 => 0x03,
            6 => 0x04,
            7 => 0x05,
            8 => 0x00,
            9..=13 => {
                let low = if let Some((&b, rest)) = data.split_first() {
                    data = rest;
                    u64::from(b)
                } else {
                    u64::try_from(idx).unwrap_or(0)
                };
                0x1000 + (u64::from(sel & 0x0f) << 8) + low
            }
            _ => {
                let mut bytes = [0u8; 8];
                let take = data.len().min(4);
                bytes[4..4 + take].copy_from_slice(&data[..take]);
                data = &data[take..];
                u64::from_be_bytes(bytes) & VARINT_MAX
            }
        };
        let value = match sel >> 4 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => {
                let mut bytes = [0u8; 8];
                let take = data.len().min(2);
                bytes[6..6 + take].copy_from_slice(&data[..take]);
                data = &data[take..];
                u64::from_be_bytes(bytes) & VARINT_MAX
            }
        };
        pairs.push((id, value));
    }

    // Reference oracle using `HashSet<u64>` for duplicate detection.
    let mut seen = HashSet::new();
    let mut decode_ok = true;
    let mut expected_datagrams = false;
    let mut expected_connect_protocol = 0u64;
    for &(id, value) in &pairs {
        if matches!(id, 0x02..=0x05) {
            decode_ok = false;
            break;
        }
        if !seen.insert(id) {
            decode_ok = false;
            break;
        }
        if id == SETTING_H3_DATAGRAM {
            if value > 1 {
                decode_ok = false;
                break;
            }
            expected_datagrams = value == 1;
        } else if id == SETTING_ENABLE_CONNECT_PROTOCOL {
            expected_connect_protocol = value;
        }
    }

    let mut payload = BytesMut::new();
    for &(id, value) in &pairs {
        put_varint(&mut payload, id);
        put_varint(&mut payload, value);
    }

    for client in [false, true] {
        let mut wire = BytesMut::new();
        put_header(
            &mut wire,
            SETTINGS,
            u64::try_from(payload.len()).expect("payload length fits in u64"),
        );
        wire.put_slice(&payload);
        let mut decoder =
            FrameDecoder::new(control_kind(client), Arc::new(BufferBudget::default()));
        decoder.push(wire.freeze());
        match decoder.next_item() {
            Ok(Some(Item::Frame(Frame::Settings(settings)))) => {
                assert!(decode_ok, "invalid SETTINGS accepted for client={client}");
                assert_eq!(settings.datagrams, expected_datagrams);
                let mut rules = ControlRules::new(client);
                let accepted = rules
                    .control(Item::Frame(Frame::Settings(settings)), false)
                    .is_ok();
                let expect_control_ok = !client || expected_connect_protocol <= 1;
                assert_eq!(
                    accepted, expect_control_ok,
                    "ControlRules disagreed with oracle for client={client}"
                );
            }
            Err(_) => {
                assert!(!decode_ok, "valid SETTINGS rejected for client={client}");
            }
            other => panic!("unexpected SETTINGS decoder item: {other:?}"),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&control, rest)) = data.split_first() else {
        return;
    };
    let client = control & 0x04 != 0;
    match control & 0x03 {
        0 => wire(client, 1 + usize::from(control >> 4), rest),
        1 if control & 0x08 != 0 => structured_settings(rest),
        1 => decoded(client, rest),
        2 => qpack(client, true, rest),
        _ => qpack(client, false, rest),
    }
});
