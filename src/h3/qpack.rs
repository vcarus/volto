//! QPACK field-section coding (RFC 9204), static table only.
//!
//! This server advertises `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0` and
//! `SETTINGS_QPACK_BLOCKED_STREAMS = 0`, which RFC 9204 §3.2.3 and §2.1.2 make binding on the
//! encoder: it may not insert into the dynamic table, so every field line it sends is either a
//! static-table reference or a literal. So the whole dynamic table is left out: insertion,
//! eviction, the two instruction streams, and the head-of-line blocking they can introduce. A field
//! line that does reference the dynamic table is therefore a protocol violation, and is answered as
//! RFC 9204 §2.2.3 requires.
//!
//! Encoding uses the exact `(name, value)` in the static table when there is one, its name alone
//! when only that matches, and a literal otherwise. Nothing is Huffman-encoded; [`super::huffman`]
//! says why.

use std::borrow::Cow;

use bytes::{BufMut, BytesMut};

use crate::varint::len_u64;

use super::error::{Code, Violation};
use super::huffman;

/// Per-field overhead in the size formula of RFC 9114 §4.2.2.
///
/// "The size of a field list is calculated based on the uncompressed size of fields, including the
/// length of the name and value in bytes plus an overhead of 32 bytes for each field."
const FIELD_OVERHEAD: u64 = 32;

/// One decoded field line.
///
/// Bytes rather than the [`super::message`] types, because a pseudo-header is neither a field name
/// nor a field value: `:method` is not a token, and RFC 9114 §4.3's rule that the pseudo-headers
/// come first can only be checked while the two kinds are still one sequence. Sorting them out is
/// [`super::request`]'s job, and it is the same pass that validates them.
///
/// `Cow` rather than `Vec` so that a static-table hit costs a pointer instead of a copy. Every
/// pseudo-header of a CONNECT request is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// The field name, always lowercase on the wire (RFC 9114 §4.2).
    pub name: Cow<'static, [u8]>,
    /// The field value.
    pub value: Cow<'static, [u8]>,
}

/// One field line's contribution to the field section size (RFC 9114 §4.2.2), saturating so
/// extreme lengths never wrap.
fn field_size(name_len: usize, value_len: usize) -> u64 {
    len_u64(name_len)
        .saturating_add(len_u64(value_len))
        .saturating_add(FIELD_OVERHEAD)
}

impl Field {
    /// The field's contribution to the field section size (RFC 9114 §4.2.2).
    #[cfg(test)]
    fn size(&self) -> u64 {
        field_size(self.name.len(), self.value.len())
    }
}

/// The QPACK static table (RFC 9204 Appendix A), indexed from 0.
#[rustfmt::skip]
const STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (b"strict-transport-security", b"max-age=31536000; includesubdomains"),
    (b"strict-transport-security", b"max-age=31536000; includesubdomains; preload"),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (b"content-security-policy", b"script-src 'none'; object-src 'none'; base-uri 'none'"),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

/// Decodes an encoded field section, invoking `on_field` for each decoded field line.
///
/// `max_section_size` is the value advertised in `SETTINGS_MAX_FIELD_SECTION_SIZE`; a peer that
/// ignores it is cut off at that point rather than allowed to make this server accumulate fields
/// for it.
pub(in crate::h3) fn decode_each(
    block: &[u8],
    max_section_size: u64,
    mut on_field: impl FnMut(Field) -> Result<(), Violation>,
) -> Result<(), Violation> {
    let mut reader = Reader::new(block);
    let mut size = 0u64;

    // 4.5.1. Encoded Field Section Prefix.
    let (_, required_insert_count) = reader.take_int(8)?;
    if required_insert_count != 0 {
        // With a zero table capacity the encoder cannot have inserted anything, so no conformant
        // encoder could have produced a non-zero count.
        //
        //= https://www.rfc-editor.org/rfc/rfc9204#section-4.5.1.1
        //# If the decoder encounters a value of EncodedInsertCount that could
        //# not have been produced by a conformant encoder, it MUST treat this
        //# as a connection error of type QPACK_DECOMPRESSION_FAILED.
        return Err(connection_error(
            "a non-zero Required Insert Count with no dynamic table",
        ));
    }
    // 4.5.1.2. Base, encoded as a Sign bit and a Delta Base value. The Delta Base itself is read
    // and discarded: RFC 9204 §4.5.1.2 derives Base from it, and Base only ever names dynamic
    // entries, every one of which is refused below. Parsing it is still necessary to find where the
    // field lines start.
    let (flags, _delta_base) = reader.take_int(7)?;

    //= https://www.rfc-editor.org/rfc/rfc9204#section-4.5.1.2
    //# An endpoint MUST treat a field block with a Sign bit of 1 as invalid
    //# if the value of Required Insert Count is less than or equal to the
    //# value of Delta Base.
    //
    // Required Insert Count is zero above, as a zero table capacity requires, and zero is less than
    // or equal to every Delta Base. So a Sign bit of 1 is invalid here whatever follows it.
    // §4.5.1.2 gives "invalid" no class. This decoder answers it as the same connection error as
    // the Required Insert Count fault above, because after a prefix it cannot read this endpoint
    // cannot say what the field lines were encoded against.
    if flags & 1 == 1 {
        return Err(connection_error(
            "a Sign bit of 1 with a zero Required Insert Count",
        ));
    }

    while let Some(first) = reader.peek() {
        let field = if first & 0b1000_0000 != 0 {
            // 4.5.2. Indexed Field Line: | 1 | T | Index (6+) |
            let (_, index) = reader.take_int(6)?;
            if first & 0b0100_0000 == 0 {
                return Err(dynamic_reference());
            }
            let (name, value) = static_entry(index)?;
            size = size.saturating_add(field_size(name.len(), value.len()));
            if size > max_section_size {
                return Err(section_too_large(max_section_size));
            }
            Field {
                name: Cow::Borrowed(name),
                value: Cow::Borrowed(value),
            }
        } else if first & 0b1100_0000 == 0b0100_0000 {
            // 4.5.4. Literal Field Line With Name Reference:
            // | 0 | 1 | N | T | Name Index (4+) |
            let (_, index) = reader.take_int(4)?;
            if first & 0b0001_0000 == 0 {
                return Err(dynamic_reference());
            }
            let (name, _) = static_entry(index)?;
            let value = match reader.take_raw_string(7)? {
                RawString::Plain(literal) => {
                    size = size.saturating_add(field_size(name.len(), literal.len()));
                    if size > max_section_size {
                        return Err(section_too_large(max_section_size));
                    }
                    literal.to_vec()
                }
                RawString::Huffman(literal) => {
                    let decoded = huffman::decode(literal)?;
                    size = size.saturating_add(field_size(name.len(), decoded.len()));
                    if size > max_section_size {
                        return Err(section_too_large(max_section_size));
                    }
                    decoded
                }
            };
            Field {
                name: Cow::Borrowed(name),
                value: Cow::Owned(value),
            }
        } else if first & 0b1110_0000 == 0b0010_0000 {
            // 4.5.6. Literal Field Line With Literal Name:
            // | 0 | 0 | 1 | N | H | Name Length (3+) |
            let raw_name = reader.take_raw_string(3)?;
            let raw_value = reader.take_raw_string(7)?;
            // Decode any Huffman half first so QPACK_DECOMPRESSION_FAILED wins over
            // FieldSectionTooLarge, then check the section limit before copying plain literals.
            let (name, value) = match (raw_name, raw_value) {
                (RawString::Plain(name), RawString::Plain(value)) => {
                    size = size.saturating_add(field_size(name.len(), value.len()));
                    if size > max_section_size {
                        return Err(section_too_large(max_section_size));
                    }
                    (name.to_vec(), value.to_vec())
                }
                (RawString::Huffman(name), RawString::Plain(value)) => {
                    let name = huffman::decode(name)?;
                    size = size.saturating_add(field_size(name.len(), value.len()));
                    if size > max_section_size {
                        return Err(section_too_large(max_section_size));
                    }
                    (name, value.to_vec())
                }
                (RawString::Plain(name), RawString::Huffman(value)) => {
                    let value = huffman::decode(value)?;
                    size = size.saturating_add(field_size(name.len(), value.len()));
                    if size > max_section_size {
                        return Err(section_too_large(max_section_size));
                    }
                    (name.to_vec(), value)
                }
                (RawString::Huffman(name), RawString::Huffman(value)) => {
                    let name = huffman::decode(name)?;
                    let value = huffman::decode(value)?;
                    size = size.saturating_add(field_size(name.len(), value.len()));
                    if size > max_section_size {
                        return Err(section_too_large(max_section_size));
                    }
                    (name, value)
                }
            };
            Field {
                name: Cow::Owned(name),
                value: Cow::Owned(value),
            }
        } else {
            // 4.5.3. Indexed Field Line With Post-Base Index and 4.5.5. Literal Field Line With
            // Post-Base Name Reference. Both name dynamic table entries only, so neither can occur
            // here.
            return Err(dynamic_reference());
        };

        on_field(field)?;
    }

    Ok(())
}

/// Decodes an encoded field section into a `Vec<Field>`.
///
/// `max_section_size` is the value advertised in `SETTINGS_MAX_FIELD_SECTION_SIZE`; a peer that
/// ignores it is cut off at that point rather than allowed to make this server accumulate fields
/// for it.
pub fn decode(block: &[u8], max_section_size: u64) -> Result<Vec<Field>, Violation> {
    // Standard CONNECT and CONNECT-UDP field sections carry 3 to 7 lines, so pre-sizing avoids
    // repeated Vec reallocations while leaving empty blocks allocation-free.
    let mut fields = Vec::with_capacity(if block.is_empty() { 0 } else { 8 });
    decode_each(block, max_section_size, |field| {
        fields.push(field);
        Ok(())
    })?;
    Ok(fields)
}

/// Encodes a field section: the prefix, then one line per field.
///
/// The prefix is always `0x00 0x00`: Required Insert Count 0, then a sign bit of 0 and a Delta Base
/// of 0, which make the Base 0. The first byte is required. RFC 9204 §2.1.2: "For a field section
/// encoded with no references to the dynamic table, the Required Insert Count is zero." The second
/// is this encoder's choice. §4.5.1.2: "A field section that was encoded without references to the
/// dynamic table can use any value for the Base; setting Delta Base to zero is one of the most
/// efficient encodings."
pub fn encode<'a, I>(out: &mut BytesMut, fields: I)
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    out.put_u8(0);
    out.put_u8(0);

    for (name, value) in fields {
        match find(name, value) {
            // 4.5.2. Indexed Field Line, T = 1 (static).
            Found::Entry(index) => put_int(out, 6, 0b11, index),
            // 4.5.4. Literal Field Line With Name Reference, N = 0, T = 1.
            Found::Name(index) => {
                put_int(out, 4, 0b0101, index);
                put_string(out, 7, 0, value);
            }
            // 4.5.6. Literal Field Line With Literal Name, N = 0, H = 0.
            Found::Nothing => {
                put_string(out, 3, 0b0010, name);
                put_string(out, 7, 0, value);
            }
        }
    }
}

/// What the static table has to offer for one field.
enum Found {
    /// Both name and value match entry `0`.
    Entry(u64),
    /// Only the name matches, at entry `0`.
    Name(u64),
    /// Neither: the field has to be spelled out.
    Nothing,
}

/// Searches the static table for `name`/`value`, in one pass.
///
/// Linear because the table is 99 entries and a response carries three of them at most: an index
/// would cost more to build than it could ever save.
fn find(name: &[u8], value: &[u8]) -> Found {
    let mut name_only = None;

    // Counted in `u64` rather than through `enumerate`, because a static table index goes on the
    // wire as one.
    for (index, (entry_name, entry_value)) in (0u64..).zip(STATIC_TABLE.iter()) {
        if *entry_name != name {
            continue;
        }
        if *entry_value == value {
            return Found::Entry(index);
        }
        name_only.get_or_insert(index);
    }

    name_only.map_or(Found::Nothing, Found::Name)
}

/// Looks up a static table entry, rejecting an index past its end.
fn static_entry(index: u64) -> Result<(&'static [u8], &'static [u8]), Violation> {
    usize::try_from(index)
        .ok()
        .and_then(|index| STATIC_TABLE.get(index))
        .copied()
        .ok_or_else(|| {
            //= https://www.rfc-editor.org/rfc/rfc9204#section-3.1
            //# When the decoder encounters an invalid static table index in a
            //# field line representation, it MUST treat this as a connection
            //# error of type QPACK_DECOMPRESSION_FAILED.
            connection_error("static table index out of range")
        })
}

/// A reference to the dynamic table, which this decoder never has entries for.
fn dynamic_reference() -> Violation {
    //= https://www.rfc-editor.org/rfc/rfc9204#section-2.2.3
    //# If the decoder encounters a reference in a field line representation to
    //# a dynamic table entry that has already been evicted or that has an
    //# absolute index greater than or equal to the declared Required Insert
    //# Count (Section 4.5.1), it MUST treat this as a connection error of type
    //# QPACK_DECOMPRESSION_FAILED.
    connection_error("a dynamic table reference with a zero table capacity")
}

/// A failure this decoder answers by closing the connection.
///
/// This decoder can reach four: a dynamic-table reference (§2.2.3), an invalid static index (§3.1),
/// a Required Insert Count no conformant encoder could produce (§4.5.1.1), and a Sign bit of 1
/// (§4.5.1.2). The RFC calls the last one invalid without a class, and this server grades it the
/// same way. The two others RFC 9204 names (§2.1.2, §2.2.1) need a dynamic table. Each is quoted
/// where it is raised.
fn connection_error(detail: &'static str) -> Violation {
    Violation::connection(Code::QPACK_DECOMPRESSION_FAILED, detail)
}

/// A failure answered on the one stream it arrived on.
///
/// Every other fault in a field section, such as a representation that ends early or a Huffman
/// literal that does not decode, ends only its request. That is our own rule: RFC 7541 §5.2 calls a
/// bad literal a "decoding error" without a class. With no dynamic table this decoder keeps no
/// state between sections, so nothing is left out of step, and the answer costs one request rather
/// than every tunnel on the connection. The one case the RFC does class, an integer too large to
/// decode, is a stream error under §7.4, quoted where it is raised.
fn stream_error(detail: &'static str) -> Violation {
    Violation::stream(Code::QPACK_DECOMPRESSION_FAILED, detail)
}

/// Exceeding `SETTINGS_MAX_FIELD_SECTION_SIZE` is a stream-level 431, not a QPACK failure.
fn section_too_large(max_section_size: u64) -> Violation {
    Violation::field_section_too_large(format!(
        "field section exceeds the advertised {max_section_size} bytes"
    ))
}

/// A wire-validated string literal before copying or Huffman decoding.
enum RawString<'a> {
    Plain(&'a [u8]),
    Huffman(&'a [u8]),
}

/// A cursor over an encoded field section.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// The next byte without consuming it, or `None` at the end of the section.
    fn peek(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    /// Reads a prefixed integer with a `prefix_bits`-wide field (RFC 7541 §5.1).
    ///
    /// Returns the bits above the prefix, which are the representation's flags, along with the
    /// value.
    fn take_int(&mut self, prefix_bits: u32) -> Result<(u8, u64), Violation> {
        let (first, rest) = self.buf.split_first().ok_or_else(truncated)?;
        self.buf = rest;

        // Computed in `u16` so a full eight-bit prefix (the Required Insert Count) does not shift a
        // `u8` by its own width. Back to `u8` is exact both times: no call site passes more than
        // eight prefix bits, so the mask is at most 255, and the flags are what is left of a byte
        // after a shift right.
        #[allow(clippy::as_conversions)]
        let mask = ((1u16 << prefix_bits) - 1) as u8;
        #[allow(clippy::as_conversions)]
        let flags = (u16::from(*first) >> prefix_bits) as u8;
        let mut value = u64::from(first & mask);
        if value < u64::from(mask) {
            return Ok((flags, value));
        }

        // The continuation bytes carry seven bits each, least significant first.
        let mut shift = 0u32;
        loop {
            let (byte, rest) = self.buf.split_first().ok_or_else(truncated)?;
            self.buf = rest;

            let added = u64::from(byte & 0x7f)
                .checked_shl(shift)
                .and_then(|added| {
                    // A shift that dropped bits, or a sum past 2^64, is a value no field section
                    // can legitimately carry.
                    (added >> shift == u64::from(byte & 0x7f)).then_some(added)
                })
                .and_then(|added| value.checked_add(added))
                //= https://www.rfc-editor.org/rfc/rfc9204#section-7.4
                //# If an implementation encounters a value larger than it is
                //# able to decode, this MUST be treated as a stream error of
                //# type QPACK_DECOMPRESSION_FAILED if on a request stream or a
                //# connection error of the appropriate type if on the encoder
                //# or decoder stream.
                .ok_or_else(|| stream_error("prefixed integer overflows"))?;
            value = added;

            if byte & 0x80 == 0 {
                return Ok((flags, value));
            }
            shift += 7;
        }
    }

    /// Reads a string literal's wire framing: a length with an `H` bit above it, then slices the
    /// payload without allocating so callers can reject oversized non-Huffman literals before
    /// copying.
    fn take_raw_string(&mut self, prefix_bits: u32) -> Result<RawString<'a>, Violation> {
        let (flags, length) = self.take_int(prefix_bits)?;
        let length = usize::try_from(length).map_err(|_| truncated())?;
        if self.buf.len() < length {
            return Err(truncated());
        }

        let (literal, rest) = self.buf.split_at(length);
        self.buf = rest;

        // The Huffman bit is the one immediately above the length prefix.
        if flags & 1 == 0 {
            Ok(RawString::Plain(literal))
        } else {
            Ok(RawString::Huffman(literal))
        }
    }
}

/// The section ended in the middle of a field line.
///
/// A stream error: see [`stream_error`] for why this class rather than the other.
fn truncated() -> Violation {
    stream_error("the field section ended mid-representation")
}

/// Writes a prefixed integer with `flags` in the bits above the prefix.
///
/// Every `as u8` here writes a byte a line above it has already bounded: the flags are masked to
/// eight bits, `mask` is at most 255 because no call site passes more than eight prefix bits, the
/// short form is taken only while `value` is below the mask, a continuation byte is masked to seven
/// bits, and the last one is written only once `remaining` is below 0x80.
#[allow(clippy::as_conversions)]
fn put_int(out: &mut impl BufMut, prefix_bits: u32, flags: u8, value: u64) {
    let mask = u64::from((1u16 << prefix_bits) - 1);
    let flags = ((u16::from(flags) << prefix_bits) & 0xff) as u8;

    if value < mask {
        out.put_u8(flags | value as u8);
        return;
    }

    out.put_u8(flags | mask as u8);
    let mut remaining = value - mask;
    while remaining >= 0x80 {
        out.put_u8((remaining as u8 & 0x7f) | 0x80);
        remaining >>= 7;
    }
    out.put_u8(remaining as u8);
}

/// Writes a string literal, never Huffman-encoded.
///
/// `flags` are the bits above the `H` bit, which this encoder always leaves clear.
/// [`super::huffman`] says why nothing is Huffman-encoded.
fn put_string(out: &mut BytesMut, prefix_bits: u32, flags: u8, value: &[u8]) {
    put_int(out, prefix_bits, flags << 1, len_u64(value.len()));
    out.put_slice(value);
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod kani_proofs {
    use super::{Reader, put_int};

    /// Proves over all QPACK prefix widths (`3, 4, 6, 7, 8`) that (a) `put_int` followed by
    /// `Reader::take_int` round-trips every `u64` value and its flag bits on a stack slice, and
    /// (b) `Reader::take_int` on any bounded 12-byte buffer is total and never panics or
    /// overflows.
    #[kani::proof]
    #[kani::unwind(13)]
    fn proof_qpack_prefixed_int_roundtrip_and_totality() {
        const PREFIXES: [u32; 5] = [3, 4, 6, 7, 8];
        let idx: usize = kani::any();
        kani::assume(idx < PREFIXES.len());
        let prefix_bits = PREFIXES[idx];

        let value: u64 = kani::any();
        let raw_flags: u8 = kani::any();
        let expected_flags = if prefix_bits == 8 {
            0
        } else {
            raw_flags & ((1u8 << (8 - prefix_bits)) - 1)
        };

        let mut buf = [0u8; 12];
        let encoded_len = {
            let mut cursor = &mut buf[..];
            put_int(&mut cursor, prefix_bits, expected_flags, value);
            12 - cursor.len()
        };
        assert!((1..=11).contains(&encoded_len));

        let mut reader = Reader::new(&buf[..encoded_len]);
        let decoded = reader.take_int(prefix_bits);
        assert_eq!(decoded, Ok((expected_flags, value)));
        assert!(reader.buf.is_empty());

        let raw: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let mut arbitrary = Reader::new(&raw[..len]);
        let _ = arbitrary.take_int(prefix_bits);
    }
}
