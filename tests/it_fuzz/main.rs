//! Property-based fuzzing of the protocol codec: frames, QPACK, Huffman.
//!
//! `it_props` already fuzzes the three parsers that were hand-rolled before the HTTP/3 layer moved
//! in-tree -- `datagram`, `capsule` and the CONNECT-UDP path template. This file is the other half,
//! aimed at what D75 brought with it: `h3::frame`, `h3::qpack`, `h3::huffman` and `h3::message`.
//! Nothing here repeats a property `it_props` states; where the two touch the same module the
//! comment says which property over there already covers it and what this one adds.
//!
//! Three things shape it.
//!
//! * **Both kinds of input.** Every property is driven by a structured generator -- something a
//!   real encoder could have produced -- *and* by arbitrary bytes, usually through a `prop_oneof!`
//!   that mixes well-formed sequences, mutated well-formed sequences, and pure noise. A generator
//!   that only builds valid input never reaches an error path; one that only emits noise
//!   practically never reaches a success path.
//! * **Chunk boundaries where the API is incremental.** The frame layer is fed by a QUIC stream,
//!   and a frame does not align with a stream read in either direction, so the answer must not
//!   depend on where the reads fall. The frame properties below therefore write the same bytes
//!   twice -- once whole, once split at generated points -- and compare.
//! * **The pure functions, called directly.** `frame::FrameDecoder` and `request::build_request`
//!   are `pub` so that the properties can feed the decoder a chosen chunk sequence on a chosen
//!   `StreamKind`, and hand the request validator a field section built pseudo-header by
//!   pseudo-header. Reaching either through a live connection costs exactly what a property wants
//!   to vary: quinn decides where the chunk boundaries fall, and a QUIC stream per pseudo-header
//!   combination is not a thing to generate thousands of. The properties that do put bytes on a
//!   real stream stay alongside them, because that is where a peer meets this code.
//!
//! The last two sections are of another kind. One holds the premise of the `tls` fuzz target's ECH
//! modes, that the fixture's ECH ClientHello is accepted. The other runs the body of the fuzz
//! target `obfuscation`, which `fuzz/fuzz_targets/obfuscation/body.rs` holds apart from the target
//! so that this binary can compile it, on stable, and writes that target's seed corpus.
//!
//! Run it as a fuzzer with:
//!
//! ```sh
//! PROPTEST_CASES=300000 cargo test --release --test it_fuzz
//! ```
//!
//! `PROPTEST_CASES` is honoured by every property here; the per-property counts below are CI
//! defaults, applied only when the variable is unset. With the variable set, every property runs
//! the same count, and almost all of the run is spent in the five properties that put bytes on a
//! QUIC stream, since each of their cases is a round trip. That is why their defaults are the low
//! ones. At the defaults those five take under a second, and the whole binary takes between ten and
//! fifteen seconds in a debug build on the dev host.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: the generated
// inputs have the lengths this file chose for them.
#![allow(clippy::as_conversions)]

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/proptest_support.rs"]
mod props;

mod capsules;
mod fec;
mod frames;
#[deny(clippy::as_conversions)]
mod frameseq;
mod huffman;
mod huffman_strings;
mod messages;
mod obfuscation;
mod qpack_sections;
mod requests;
mod responses;
mod tls_target;
mod varints;

use std::borrow::Cow;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use proptest::prelude::*;

use common::rawstream::RESERVED_HTTP2_TYPES;
use props::{config, pattern, payload, put_varint_in};

use volto::capsule::{self, CapsuleDecoder};
use volto::datagram::{self, DecodeError};
use volto::h3::MAX_FIELD_SECTION_SIZE;
use volto::h3::error::Code;
use volto::h3::frame::{self, BufferBudget, Frame, FrameDecoder, FrameReader, Item, StreamKind};
use volto::h3::message::{self, FieldValue, Fields, Method, Request, Status};
use volto::h3::qpack::{self, Field};
use volto::h3::request::build_request;
use volto::quicapi;
use volto::varint::{self, VARINT_MAX};

/// The per-field overhead in RFC 9114 §4.2.2's field-section size formula.
///
/// Written out here rather than reached for in `qpack`, where it is private anyway: a test that
/// computed the limit with the same constant the code enforces it with would agree with the code
/// whatever the constant held.
///
//= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.2
//# The size of a field list is calculated based on the uncompressed size
//# of fields, including the length of the name and value in bytes plus an
//# overhead of 32 bytes for each field.
const FIELD_OVERHEAD: u64 = 32;

/// Varints across all four length classes, with the boundaries oversampled.
fn any_varint() -> impl Strategy<Value = u64> {
    prop_oneof![
        2 => 0u64..=0x3f,
        2 => 0x40u64..=0x3fff,
        2 => 0x4000u64..=0x3fff_ffff,
        2 => 0x4000_0000u64..=VARINT_MAX,
        1 => prop::sample::select(vec![
            0, 1, 0x3f, 0x40, 0x3fff, 0x4000, 0x3fff_ffff, 0x4000_0000, VARINT_MAX,
        ]),
    ]
}

/// Splits `bytes` at the offsets in `cuts`, clamped into range and deduplicated.
fn split_at(bytes: &[u8], cuts: &[u16]) -> Vec<Vec<u8>> {
    props::cut_offsets(bytes.len(), cuts)
        .windows(2)
        .map(|pair| bytes[pair[0]..pair[1]].to_vec())
        .filter(|chunk| !chunk.is_empty())
        .collect()
}

/// Field names and values from every corner: valid, one octet outside the set, empty, and noise.
fn any_name_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => "[a-z0-9!#$%&'*+.^_`|~-]{0,24}".prop_map(String::into_bytes),
        2 => prop::collection::vec(any::<u8>(), 0..16),
        2 => prop::sample::select(vec![
            Vec::new(),
            b":method".to_vec(),
            b"Proxy-Authorization".to_vec(),
            b"proxy-authorization".to_vec(),
            b"host".to_vec(),
            b"a b".to_vec(),
            b"a\rb".to_vec(),
        ]),
    ]
}

fn any_value_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => prop::collection::vec(
            prop_oneof![0x21u8..=0x7e, 0x80u8..=0xff, Just(b' '), Just(b'\t')],
            0..24,
        ),
        3 => prop::collection::vec(any::<u8>(), 0..24),
        1 => prop::sample::select(vec![
            Vec::new(),
            b"Basic dXNlcjE6czNjcmV0".to_vec(),
            vec![b'\r'],
            vec![b'\n'],
            vec![0x00],
            vec![0x7f],
        ]),
    ]
}
