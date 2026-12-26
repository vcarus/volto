//! Three modes on the D106 SNI gate, chosen by the low two bits of the first byte.
//!
//! This is the parser that runs first and trusts least: it reads a UDP datagram before quinn has
//! seen it, before a handshake has begun and therefore before anything has authenticated, on bytes
//! whose sender chose every one of them. A panic here is a packet that stops the server.
//!
//! Even inputs: a whole datagram through [`gate::judgement`]: the long header, the Initial packet
//! protection under the keys the datagram's own Destination Connection ID derives, the frame walk
//! that assembles the offset-0 CRYPTO stream, and the ClientHello reader on the far side of it.
//!
//! Inputs whose low bits are `01`: CRYPTO bytes straight into [`gate::first_flight`]. The only way
//! to reach the ClientHello reader through a datagram is to spell an Initial packet that
//! authenticates, which a fuzzer cannot do by luck; the seed corpus carries a few real ones, and
//! this mode is what actually explores the TLS parsing behind them.
//!
//! Inputs whose low bits are `11`: the frames of an Initial packet, sealed by
//! [`gate::sealed_initial`] and read back through [`gate::held_fragments`], which walks them with
//! the gate's own frame walk. The CRYPTO frames it returns are compared with those of
//! [`crypto_fragments`], a walk written here from RFC 9000's frame definitions a byte at a time, so
//! the gate's word-wise scans are judged by a reader that shares nothing with them.
//!
//! The seeds are written by a test in `tests/it_gate_shapes/seeds.rs`, so `cargo test` refreshes
//! `fuzz/corpus/gate/` and the mode byte in front of each seed is kept in step with the constants
//! below.

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use volto::gate::{self, FirstFlight, Names, Refusal, Verdict};

/// Header Form bit: set on a long header (RFC 9000 §17).
const LONG_HEADER_FORM: u8 = 0x80;

/// Long Packet Type bits, zero for an Initial in QUIC v1 (RFC 9000 §17.2.2).
const LONG_PACKET_TYPE: u8 = 0x30;

/// The smallest UDP payload a server judges an Initial in (RFC 9000 §14.1).
const MIN_INITIAL_DATAGRAM: usize = 1200;

/// The shortest Destination Connection ID a client's first Initial may carry (RFC 9000 §7.2).
const MIN_CLIENT_CONNECTION_ID: usize = 8;

/// The TLS `client_hello` handshake message type (RFC 8446 §4).
const CLIENT_HELLO: u8 = 1;

/// The lists a datagram may be judged against, chosen by the mode byte.
///
/// `localhost` is the name the seed corpus asks for, so the first two hold it and the third does
/// not: under the third, every seed that names a host is a refusal for its name. An empty list is
/// not here, because an empty list is the gate switched off and `poll_recv` never calls the
/// judgement path at all.
const NAMES: [&[&str]; 3] = [
    &["localhost"],
    &["localhost", "other.example"],
    &["other.example"],
];

/// [`NAMES`], built once rather than on every iteration.
static LISTS: LazyLock<[Names; 3]> = LazyLock::new(|| {
    NAMES.map(|list| {
        let configured: Vec<String> = list.iter().map(|name| (*name).to_owned()).collect();
        Names::new(&configured)
    })
});

/// Longest a refused name may print as, which `logfmt::bounded_bytes` caps.
///
/// The same bound `fuzz_targets/auth.rs` asserts: a peer-chosen token reaches a log line through
/// `escaped_bytes`, and a `server_name` may be 65535 bytes long.
const MAX_BOUNDED: usize = 256;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    match mode & 0b11 {
        0b01 => return read_a_first_flight(rest),
        0b11 => return walk_the_frames(rest),
        _ => {}
    }

    let list = usize::from(mode >> 1) % LISTS.len();
    judge_a_datagram(rest, &LISTS[list], NAMES[list]);
});

/// Every datagram whose verdict the gate's own documentation states.
///
/// `list` is the plain text `names` was built from, so a refusal for a name can be judged against
/// the list without going through [`Names::accepts`].
fn judge_a_datagram(datagram: &[u8], names: &Names, list: &[&str]) {
    // A verdict is a function of the bytes and the list, and of nothing else: the gate keeps no
    // state between datagrams. Judged once here. The seed corpus test judges each seed twice, which
    // pins that without paying two decryptions per fuzz iteration.
    let verdict = gate::judgement(datagram, names);

    let long_header = datagram
        .first()
        .is_some_and(|first| first & LONG_HEADER_FORM != 0);
    let initial = datagram
        .first()
        .is_some_and(|first| first & LONG_PACKET_TYPE == 0);
    let version = datagram
        .get(1..5)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));

    // The shapes the module documentation promises to pass. Everything here is a packet quinn drops
    // without a word, so refusing one would be the gate costing a legitimate peer something for
    // nothing.
    let passes = !long_header
        || version.is_none()
        || (version == Some(1) && !initial)
        || (version == Some(1) && initial && datagram.len() < MIN_INITIAL_DATAGRAM);
    if passes {
        assert_eq!(
            verdict,
            Verdict::Pass,
            "a datagram quinn answers nothing to must pass"
        );
    }

    // The one shape the gate refuses on the header alone, and the departure from RFC 9000 §5.2.2
    // that D106 is about: a Version Negotiation packet is a reply, and a reply is what a scan came
    // for.
    if let Some(named) = version
        && long_header
        && named != 1
    {
        assert_eq!(
            verdict,
            Verdict::Refuse(Refusal::Version(named)),
            "a long header naming another version must draw nothing"
        );
    }

    match &verdict {
        Verdict::Pass => {}
        // The one refusal that is decided on the header alone.
        Verdict::Refuse(Refusal::Version(refused)) => {
            assert_eq!(Some(*refused), version, "the version that was refused");
            assert_ne!(*refused, 1, "version 1 is the one we speak");
        }
        // The seven that need a v1 Initial in a datagram large enough for a server to look at. Six
        // of them are decided behind the packet protection, which is only reachable by opening the
        // packet; the seventh, the connection ID length, is decided on such a packet's header.
        Verdict::Refuse(refusal) => {
            assert!(
                long_header
                    && initial
                    && version == Some(1)
                    && datagram.len() >= MIN_INITIAL_DATAGRAM,
                "{refusal:?} on a datagram that carries no Initial packet"
            );
            match refusal {
                Refusal::OtherName(name) => {
                    // The refusal carries the peer's bytes raw, so the bound is asked of the
                    // rendering the log line builds from them, which is where `escaped_bytes` is
                    // applied.
                    assert!(
                        volto::logfmt::escaped_bytes(name).len() < MAX_BOUNDED,
                        "an unbounded name reached a log"
                    );
                    names_outside_the_list_are_refused(datagram, name, list);
                }
                // Decided on the header, ahead of the decryption: the length it names is the length
                // byte the datagram carries, and it is under the floor RFC 9000 §7.2 sets.
                Refusal::ShortConnectionId(length) => {
                    assert_eq!(
                        Some(*length),
                        datagram.get(5).map(|byte| usize::from(*byte)),
                        "a refused length that is not the one in the header"
                    );
                    assert!(
                        *length < MIN_CLIENT_CONNECTION_ID,
                        "a connection ID a client may choose was refused for its length"
                    );
                }
                _ => {}
            }
        }
    }

    refusing_needs_the_keys_this_datagram_carries(datagram, names, &verdict);
}

/// The gate's purpose, in both directions: a name refused is not on the list, and the same datagram
/// passes once its name is.
///
/// The first half reads the list as text, with the one normalisation the gate documents (ASCII
/// case, one trailing root dot), so it does not rest on [`Names::accepts`]. The second half judges
/// the datagram again against a list that holds exactly the refused name. A name that is not UTF-8
/// cannot be on any list, so only the bound above applies to it.
fn names_outside_the_list_are_refused(datagram: &[u8], name: &[u8], list: &[&str]) {
    let Ok(text) = std::str::from_utf8(name) else {
        return;
    };

    let relative = text.strip_suffix('.').unwrap_or(text);
    assert!(
        !list.iter().any(|held| held.eq_ignore_ascii_case(relative)),
        "{text:?} is on the list {list:?} and was refused"
    );

    assert_eq!(
        gate::judgement(datagram, &Names::new(&[text.to_owned()])),
        Verdict::Pass,
        "{text:?} was refused by a list that holds it"
    );
}

/// Only a packet the gate could open may be refused for what was behind its packet protection,
/// which is the ClientHello.
///
/// The keys are derived from the Destination Connection ID in the datagram itself, so changing that
/// field must turn any such refusal into a pass. A packet keyed by something the gate cannot see is
/// exactly the shape of every client Initial after the server has answered (RFC 9000 §7.2, RFC 9001
/// §5.2), and refusing those would cost every admitted handshake a probe timeout.
///
/// `Refusal::ShortConnectionId` is not in this set. It is read off the header ahead of the
/// decryption, the way quinn reads its own, so rotating a byte of the connection ID leaves both the
/// length it names and the refusal.
fn refusing_needs_the_keys_this_datagram_carries(
    datagram: &[u8],
    names: &Names,
    verdict: &Verdict,
) {
    let refused_by_what_was_opened = matches!(
        verdict,
        Verdict::Refuse(
            Refusal::Frames
                | Refusal::TooLong
                | Refusal::Conflict
                | Refusal::NotClientHello
                | Refusal::Anonymous
                | Refusal::OtherName(_)
        )
    );
    if !refused_by_what_was_opened {
        return;
    }

    // Reachable only through a header the gate parsed and opened, so the connection ID is at least
    // eight bytes and byte 6 is its first.
    let mut rotated = datagram.to_vec();
    rotated[6] ^= 0x01;
    assert_eq!(
        gate::judgement(&rotated, names),
        Verdict::Pass,
        "a datagram whose keys the gate cannot derive was refused"
    );
}

/// The most frame bytes [`walk_the_frames`] takes from an input: under what one sealed Initial
/// carries, so the packet holds every byte that [`crypto_fragments`] walks.
const FRAMES_MAX: usize = 4096;

/// The Destination Connection ID the frames are sealed under. Any eight bytes derive keys that
/// [`gate::held_fragments`] opens with.
const FRAMES_DCID: [u8; 8] = [0x5a; 8];

/// Maximum Initial CRYPTO flight length the gate accepts (`hello::MAX_INITIAL_FLIGHT`).
const MAX_INITIAL_FLIGHT: u64 = 16_384;

/// The gate's frame walk and [`crypto_fragments`], on frames the fuzzer chose: both must accept
/// the same payloads and return the same CRYPTO frames, and [`gate::judgement`] must agree with
/// the independent walk and [`gate::first_flight`].
///
/// The frames are padded with zeros, which are PADDING frames, to a whole minimum datagram, so the
/// sealed packet adds no padding of its own and both walks read the same plaintext.
fn walk_the_frames(frames: &[u8]) {
    let mut payload = frames[..frames.len().min(FRAMES_MAX)].to_vec();
    payload.resize(payload.len().max(MIN_INITIAL_DATAGRAM), 0);
    let sealed = gate::sealed_initial(&FRAMES_DCID, 0, &payload);

    let walked = crypto_fragments(&payload);
    assert_eq!(
        gate::held_fragments(&sealed),
        walked,
        "the gate's frame walk and RFC 9000's disagree on {payload:02x?}"
    );

    // Cross-check the stateless gate verdict against the independent frame walk and
    // `gate::first_flight` so `judge`'s inline fast path stays in lockstep with `held_fragments`.
    let verdict = gate::judgement(&sealed, &LISTS[0]);
    match walked.as_deref() {
        None => assert_eq!(
            verdict,
            Verdict::Refuse(Refusal::Frames),
            "unparseable Initial frames must refuse with Refusal::Frames"
        ),
        Some([]) => assert_eq!(
            verdict,
            Verdict::Pass,
            "an Initial with no CRYPTO frames must pass"
        ),
        Some([(offset, bytes)]) => {
            let end = u64::try_from(bytes.len())
                .ok()
                .and_then(|len| offset.checked_add(len));
            if end.is_none_or(|end| end > MAX_INITIAL_FLIGHT) {
                assert_eq!(
                    verdict,
                    Verdict::Refuse(Refusal::TooLong),
                    "single CRYPTO fragment past MAX_INITIAL_FLIGHT must refuse as TooLong"
                );
            } else if *offset != 0 || bytes.is_empty() {
                assert_eq!(
                    verdict,
                    Verdict::Pass,
                    "single CRYPTO fragment with non-zero offset or empty payload must pass"
                );
            } else {
                let expected = match gate::first_flight(bytes) {
                    FirstFlight::Truncated => Verdict::Pass,
                    FirstFlight::NotAClientHello => Verdict::Refuse(Refusal::NotClientHello),
                    FirstFlight::Anonymous => Verdict::Refuse(Refusal::Anonymous),
                    FirstFlight::Named(name) => {
                        let accepted = std::str::from_utf8(name).is_ok_and(|text| {
                            let relative = text.strip_suffix('.').unwrap_or(text);
                            NAMES[0]
                                .iter()
                                .any(|held| held.eq_ignore_ascii_case(relative))
                        });
                        if accepted {
                            Verdict::Pass
                        } else {
                            Verdict::Refuse(Refusal::OtherName(name.to_vec()))
                        }
                    }
                };
                assert_eq!(
                    verdict, expected,
                    "gate::judgement disagreed with gate::first_flight on offset-0 CRYPTO frame"
                );
            }
        }
        Some(_) => {
            // Multi-fragment Initials are reassembled by `Stream` (which may refuse with TooLong
            // or Conflict depending on arrival order) and can never fail earlier header or frame
            // validation once `crypto_fragments` succeeded.
            assert!(
                !matches!(
                    verdict,
                    Verdict::Refuse(
                        Refusal::Version(_) | Refusal::ShortConnectionId(_) | Refusal::Frames
                    )
                ),
                "valid multi-fragment Initial returned unexpected early refusal {verdict:?}"
            );
        }
    }
}

/// PADDING (RFC 9000 §19.1).
const PADDING: u64 = 0x00;
/// PING (RFC 9000 §19.2).
const PING: u64 = 0x01;
/// ACK (RFC 9000 §19.3).
const ACK: u64 = 0x02;
/// ACK with ECN counts (RFC 9000 §19.3).
const ACK_ECN: u64 = 0x03;
/// CRYPTO (RFC 9000 §19.6).
const CRYPTO: u64 = 0x06;
/// CONNECTION_CLOSE of the transport, the one an Initial packet may carry (RFC 9000 §19.19).
const CONNECTION_CLOSE: u64 = 0x1c;

/// The CRYPTO frames of an Initial packet's `payload`, each as its offset and data in the order
/// they came, or `None` when a frame runs past the payload or has a type that RFC 9000 §17.2.2
/// does not allow in an Initial packet.
///
/// Written from the frame layouts of RFC 9000 §19 a byte at a time, and sharing no code with the
/// gate. A frame type spelt in more bytes than it needs is read as its value. RFC 9000 §12.4 lets
/// a receiver treat that as an error and does not require it, and the gate reads it the same way.
/// The walk checks the layout only: an offset plus a length past 2^62 is a fault quinn finds after
/// the gate has passed the packet.
fn crypto_fragments(payload: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut frames = Fields { rest: payload };
    let mut fragments = Vec::new();

    while !frames.rest.is_empty() {
        match frames.varint()? {
            PADDING | PING => {}
            frame @ (ACK | ACK_ECN) => {
                let _largest_acknowledged = frames.varint()?;
                let _ack_delay = frames.varint()?;
                let ranges = frames.varint()?;
                let _first_ack_range = frames.varint()?;
                // Each range takes at least two bytes, so a count the payload cannot hold ends the
                // walk at a `?` within the payload's length.
                for _ in 0..ranges {
                    let _gap = frames.varint()?;
                    let _ack_range_length = frames.varint()?;
                }
                if frame == ACK_ECN {
                    for _ in 0..3 {
                        let _count = frames.varint()?;
                    }
                }
            }
            CRYPTO => {
                let offset = frames.varint()?;
                let length = frames.varint()?;
                fragments.push((offset, frames.take(length)?.to_vec()));
            }
            CONNECTION_CLOSE => {
                let _error_code = frames.varint()?;
                let _frame_type = frames.varint()?;
                let reason = frames.varint()?;
                frames.take(reason)?;
            }
            _ => return None,
        }
    }

    Some(fragments)
}

/// The unread rest of a payload, read one field at a time.
struct Fields<'a> {
    rest: &'a [u8],
}

impl<'a> Fields<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(byte)
    }

    /// A variable-length integer (RFC 9000 §16): the two high bits of the first byte give its
    /// length as 1, 2, 4 or 8 bytes, and the other bits are the value, most significant first.
    fn varint(&mut self) -> Option<u64> {
        let first = self.byte()?;
        let mut value = u64::from(first & 0x3f);
        for _ in 1..1u32 << (first >> 6) {
            value = value << 8 | u64::from(self.byte()?);
        }
        Some(value)
    }

    /// The next `length` bytes, or `None` if fewer are left.
    fn take(&mut self, length: u64) -> Option<&'a [u8]> {
        let length = usize::try_from(length).ok()?;
        if length > self.rest.len() {
            return None;
        }
        let (taken, rest) = self.rest.split_at(length);
        self.rest = rest;
        Some(taken)
    }
}

/// The hand-written TLS reader, on bytes that never had to be a ClientHello.
fn read_a_first_flight(crypto: &[u8]) {
    let read = gate::first_flight(crypto);
    assert_eq!(
        gate::first_flight(crypto),
        read,
        "the same CRYPTO bytes read twice"
    );
    gate::probe_client_hello_ech(crypto);

    match crypto.first() {
        None => assert_eq!(
            read,
            FirstFlight::Truncated,
            "nothing at all is not a message"
        ),
        Some(&kind) if kind != CLIENT_HELLO => assert_eq!(
            read,
            FirstFlight::NotAClientHello,
            "a first handshake message of type {kind}"
        ),
        Some(_) => {}
    }

    if let FirstFlight::Named(name) = &read {
        // The name is read out of the message rather than composed: the type byte and the three
        // length bytes are in front of it at the very least.
        assert!(
            name.len() + 4 <= crypto.len(),
            "a name longer than the bytes it came from"
        );
    }

    fail_open_before_the_message_is_whole(crypto, &read);
}

/// The fail-open rule, judged against a length read here rather than there.
///
/// A ClientHello may be spread over several Initial packets, and the gate is only allowed to name a
/// flight it has all of: every cut before the declared end of the message must read as
/// [`FirstFlight::Truncated`], and no cut at or after it may. This reads the 24-bit length itself
/// so that the oracle is not the code under test.
fn fail_open_before_the_message_is_whole(crypto: &[u8], read: &FirstFlight<'_>) {
    if crypto.first() != Some(&CLIENT_HELLO) {
        return;
    }
    let Some(header) = crypto.get(1..4) else {
        assert_eq!(*read, FirstFlight::Truncated, "no length, no message");
        return;
    };
    let declared =
        (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
    let end = declared + 4;

    if crypto.len() < end {
        assert_eq!(
            *read,
            FirstFlight::Truncated,
            "a ClientHello of {declared} bytes with {} present must fail open",
            crypto.len().saturating_sub(4)
        );
        return;
    }

    assert_ne!(
        *read,
        FirstFlight::Truncated,
        "a whole ClientHello was read as an unfinished one"
    );

    // Any strict prefix of the message is unfinished, whatever field the cut lands in. A handful
    // rather than all of them: this runs on every input.
    for cut in [4, end / 2, end - 1] {
        if cut >= end {
            continue;
        }
        assert_eq!(
            gate::first_flight(&crypto[..cut]),
            FirstFlight::Truncated,
            "a ClientHello cut at {cut} of {end} bytes must fail open"
        );
    }
}
