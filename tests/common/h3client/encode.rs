use super::*;

/// Turns a request into the field lines that carry it (RFC 9114 §4.3).
///
/// Pseudo-headers first and in the order RFC 9114 §4.3.1 lists them, then the
/// regular fields as they were set. Every pseudo-header the request carries is
/// sent and no others, so what reaches the wire is exactly what the test asked
/// for -- a classic CONNECT names only `:method` and `:authority`
/// (RFC 9114 §4.4), an extended one adds `:scheme`, `:path` and `:protocol`
/// (RFC 8441 §4), and a request that leaves one of them out is a request the
/// server is meant to refuse.
pub(super) fn request_fields(request: &Request) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut fields = vec![(
        b":method".to_vec(),
        request.method.as_str().as_bytes().to_vec(),
    )];

    let mut push = |name: &[u8], value: &[u8]| fields.push((name.to_vec(), value.to_vec()));

    if let Some(scheme) = &request.scheme {
        push(b":scheme", scheme.as_bytes());
    }
    if let Some(authority) = &request.authority {
        push(b":authority", authority.as_bytes());
    }
    if let Some(path) = &request.path {
        // `:path` is the path and the query as one field (RFC 9114 §4.3.1); the
        // request keeps them apart because the server hands them on separately.
        match &request.query {
            Some(query) => push(b":path", format!("{path}?{query}").as_bytes()),
            None => push(b":path", path.as_bytes()),
        }
    }
    if let Some(protocol) = &request.protocol {
        push(b":protocol", protocol.as_bytes());
    }

    for (name, value) in request.fields.iter() {
        push(name.as_bytes(), value.as_bytes());
    }

    fields
}

/// Encodes a field section with every name and value Huffman-coded.
///
/// Written here rather than reached for in [`volto::h3::qpack`], whose encoder
/// has no way to set the `H` bit -- deliberately, since the server saves
/// nothing worth having by compressing three response fields. Every line uses
/// the "Literal Field Line With Literal Name" form of RFC 9204 §4.5.6 even when
/// the static table has the exact entry, because the point is to put a
/// Huffman-coded literal in front of the server's decoder rather than to encode
/// well.
pub(super) fn put_huffman_section(out: &mut BytesMut, fields: &[(Vec<u8>, Vec<u8>)]) {
    // Encoded Field Section Prefix (RFC 9204 §4.5.1): Required Insert Count 0,
    // Base 0 -- the only prefix a section that names no dynamic entry may have.
    out.put_u8(0);
    out.put_u8(0);

    for (name, value) in fields {
        // 4.5.6: | 0 | 0 | 1 | N | H | Name Length (3+) |, so the bits above
        // the 3-bit prefix are 0b001 then N = 0 then H = 1.
        put_huffman_string(out, 3, 0b0_0101, name);
        // The value is an 8-bit prefix string literal: | H | Value Length (7+) |.
        put_huffman_string(out, 7, 0b1, value);
    }
}

/// Writes one Huffman-coded string literal with `flags` above its length prefix.
///
/// `flags` include the `H` bit, which is why this takes them whole rather than
/// setting the bit itself: in RFC 9204 §4.5.6 the name's `H` sits in the middle
/// of the representation's own flags, not at the top of the byte.
fn put_huffman_string(out: &mut BytesMut, prefix_bits: u32, flags: u8, value: &[u8]) {
    let encoded = huffman::encode(value);
    // RFC 9204 §4.1.2: "the indicated length is the size of the string after
    // encoding".
    put_prefixed_int(out, prefix_bits, flags, encoded.len() as u64);
    out.put_slice(&encoded);
}

/// Writes a prefixed integer with `flags` in the bits above the prefix.
///
/// RFC 7541 §5.1's encoding, transcribed here rather than borrowed from the
/// server: these bytes are what the server is asked to parse, so a shared
/// mistake would be invisible.
///
/// That independence covers the Huffman path and nothing else. [`put_huffman_string`]
/// is the only caller -- a Huffman literal has to declare the length of what it
/// encoded -- while an ordinary request is encoded by `qpack::encode`, the
/// server's own encoder.
fn put_prefixed_int(out: &mut BytesMut, prefix_bits: u32, flags: u8, value: u64) {
    // Computed in `u16` so a full eight-bit prefix does not shift by the width
    // of the type it is shifting.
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

/// The size of a field section as RFC 9114 §4.2.2 defines it.
///
/// "The size of a field list is calculated based on the uncompressed size of
/// fields, including the length of the name and value in bytes plus an overhead
/// of 32 bytes for each field."
///
/// The 32 is written out here rather than shared with `volto::h3::qpack`,
/// deliberately: this arithmetic is what holds the server to the limit it
/// advertises, and a constant common to both ends could drift from the RFC
/// without either noticing. Same reasoning as [`super::huffman`].
pub(super) fn section_size(fields: &[(Vec<u8>, Vec<u8>)]) -> u64 {
    fields
        .iter()
        .map(|(name, value)| name.len() as u64 + value.len() as u64 + 32)
        .sum()
}

/// The bytes of this client's control stream: its type, then SETTINGS.
///
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` is sent because the requests that follow
/// are extended CONNECT ones; the QPACK pair is sent as zeroes because this
/// client, like the server, has no dynamic table and so must forbid the peer's
/// encoder from using one (RFC 9204 §3.2.3, §2.1.2). The grease pair is there to
/// exercise RFC 9114 §7.2.4's rule that unknown identifiers are ignored on every
/// connection this suite opens.
pub(super) fn control_preface(datagrams: bool) -> BytesMut {
    /// One reserved identifier of the form 0x1f * N + 0x21 (RFC 9114 §7.2.4.1).
    ///
    /// N is arbitrary; this one differs from the server's only so that the two
    /// greases can be told apart in a packet capture.
    const GREASE: u64 = super::super::rawstream::grease_type(5);

    let mut settings = BytesMut::new();
    for (identifier, value) in [
        (SETTING_QPACK_MAX_TABLE_CAPACITY, 0),
        (SETTING_QPACK_BLOCKED_STREAMS, 0),
        (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
        // Sent as an explicit 0 rather than left out: RFC 9297 §2.1.1 gives the
        // two the same meaning, and the explicit form also proves the server
        // reads the value rather than the identifier's presence.
        (SETTING_H3_DATAGRAM, u64::from(datagrams)),
        (GREASE, 0),
    ] {
        put_varint(&mut settings, identifier);
        put_varint(&mut settings, value);
    }

    let mut preface = BytesMut::new();
    put_varint(&mut preface, STREAM_CONTROL);
    frame::put_header(&mut preface, frame::SETTINGS, settings.len() as u64);
    preface.extend_from_slice(&settings);
    preface
}
