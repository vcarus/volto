//! What the gate makes of one datagram, and of one held flight once its ClientHello is whole.
//!
//! Both judgements are here so that a reader can check that they agree.

use std::net::SocketAddr;

use super::hold::{Dropped, HOLD_HELLO_BYTES};
use super::initial::{
    INITIAL_PACKET_TYPE, InitialHeader, LONG_HEADER_FORM, LONG_PACKET_TYPE, Opened, QUIC_V1,
    Refused, Stream, coalesced_frames, decrypt, fragment_range, visit_crypto_frames,
};
use super::replay::Replay;
use super::{
    FirstFlight, MIN_CLIENT_CONNECTION_ID, MIN_INITIAL_DATAGRAM, Names, Policy, first_flight,
};
use crate::hello::{self, Ech, Message};
use crate::quicapi::ConnectionId;

/// Stack-inline collector for the CRYPTO frames extracted from one Initial datagram.
///
/// Almost every Initial datagram carries one CRYPTO frame (or two to four with coalesced
/// Initials); keeping up to four entries inline avoids a per-datagram `Vec` allocation on the ECH
/// full-flight hold path while overflowing cleanly to the heap for larger frame counts.
pub(super) enum FlightFragments<'a> {
    Inline {
        items: [(u64, &'a [u8]); 4],
        len: usize,
    },
    Heap(Vec<(u64, &'a [u8])>),
}

impl<'a> FlightFragments<'a> {
    fn new() -> Self {
        Self::Inline {
            items: [(0, &[]); 4],
            len: 0,
        }
    }

    fn push(&mut self, item: (u64, &'a [u8])) {
        match self {
            Self::Inline { items, len } if *len < items.len() => {
                items[*len] = item;
                *len += 1;
            }
            Self::Inline { items, len } => {
                let mut vec = Vec::with_capacity(items.len() * 2);
                vec.extend_from_slice(&items[..*len]);
                vec.push(item);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.push(item),
        }
    }

    pub(super) fn as_slice(&self) -> &[(u64, &'a [u8])] {
        match self {
            Self::Inline { items, len } => &items[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

/// The CRYPTO frames the hold reads from one datagram: those of its first packet, `frames`, and
/// those of the Initial packets of the same flight coalesced behind it, `more`, in that order.
///
/// `None` when a packet's frames do not parse, or carry a type no Initial packet may, which makes
/// the whole flight one the hold drops: quinn would close the connection over it, which is a reply.
pub(super) fn flight_fragments<'a>(
    frames: &'a [u8],
    more: &'a [Opened],
) -> Option<FlightFragments<'a>> {
    let mut fragments = FlightFragments::new();
    visit_crypto_frames(frames, |offset, bytes| fragments.push((offset, bytes)))?;
    for opened in more {
        visit_crypto_frames(&opened.frames, |offset, bytes| {
            fragments.push((offset, bytes));
        })?;
    }
    Some(fragments)
}

/// What [`classify`] made of a datagram.
pub(super) enum Classified {
    /// Hand it to quinn unchanged.
    Pass,
    /// Make quinn's decoder throw it away.
    Refuse(Refusal),
    /// A first Initial that opened under the keys its own Destination Connection ID derives: that
    /// connection ID, and the packet opened.
    Opened {
        dcid: ConnectionId,
        first: Opened,
        /// The Initial packets coalesced behind it, opened, when [`classify`] was asked for them,
        /// or `None` when one of those makes the datagram one the hold drops ([`coalesced_frames`]
        /// says which).
        more: Option<Vec<Opened>>,
    },
}

/// What should happen to one datagram, as far as it can be said without reading its ClientHello:
/// passed, refused, or opened as a first Initial.
///
/// A function of the datagram's bytes alone, with no socket: the [`judgement`](super::judgement)
/// and [`Screening`](super::Screening) seams reach it without a bound port, and the receive path is
/// the only code that knows about batches, strides and blinding.
///
/// `coalesced` asks for the Initial packets behind the first as well ([`coalesced_frames`]), which
/// only the hold reads.
///
/// # A short Destination Connection ID
///
/// A Destination Connection ID under eight bytes is judged ahead of the decryption, as quinn judges
/// it: `Endpoint::early_validate_first_packet` answers one with a CONNECTION_CLOSE before it opens
/// the packet, and its one exemption needs the length of this endpoint's own IDs, which is eight.
/// Nothing legitimate is this shape: a client's first Initial has at least eight bytes (RFC 9000
/// §7.2, quoted at `MIN_CLIENT_CONNECTION_ID`), and every later one, a Retry's included, carries
/// the eight this endpoint chose. After the decryption, the shape that costs no cryptography (a
/// 1200-byte Initial with a short ID and a payload nobody sealed) would pass, because a packet that
/// fails decryption is passed.
pub(super) fn classify(datagram: &[u8], coalesced: bool) -> Classified {
    let Some(&first) = datagram.first() else {
        return Classified::Pass;
    };

    // A short header names a connection by its ID, which is state this module does not have; see
    // the module documentation. It is also, by RFC 9000 §12.2, only ever the last packet in a
    // datagram, so a handshake can never be hiding behind one.
    //
    //= https://www.rfc-editor.org/rfc/rfc9000#section-12.2
    //# A packet with a short header does not include a
    //# length, so it can only be the last packet included in a UDP datagram.
    if first & LONG_HEADER_FORM == 0 {
        return Classified::Pass;
    }

    let Some(version) = datagram.get(1..5) else {
        // Too short for quinn to read a version out of, so too short for it to answer with a
        // Version Negotiation packet.
        return Classified::Pass;
    };
    let version = u32::from_be_bytes([version[0], version[1], version[2], version[3]]);

    //= https://www.rfc-editor.org/rfc/rfc9000#section-5.2.2
    //# If a server receives a packet that indicates an unsupported version
    //# and if the packet is large enough to initiate a new connection for
    //# any supported version, the server SHOULD send a Version Negotiation
    //# packet as described in Section 6.1.
    //
    // A deliberate departure from that SHOULD, and the reason the gate exists: a Version
    // Negotiation packet is a reply, and a reply is what a scan is looking for. D106. The module
    // documentation says what refusing does to the six draft versions quinn also supports.
    if version != QUIC_V1 {
        return Classified::Refuse(Refusal::Version(version));
    }

    // Handshake, 0-RTT and Retry packets for a connection this endpoint does not hold are dropped
    // by quinn without a reply, and for one it does hold they belong to a handshake that already
    // passed this gate.
    if first & LONG_PACKET_TYPE != INITIAL_PACKET_TYPE {
        return Classified::Pass;
    }

    if datagram.len() < MIN_INITIAL_DATAGRAM {
        return Classified::Pass;
    }

    let Some(header) = InitialHeader::parse(datagram) else {
        // Not a packet quinn could decode either (a header that runs off the end of the datagram, a
        // length field that claims more than arrived), and one it drops without a reply.
        return Classified::Pass;
    };

    // Judged ahead of the decryption, as quinn judges it; "A short Destination Connection ID" above
    // says why.
    if header.dcid.len() < MIN_CLIENT_CONNECTION_ID {
        return Classified::Refuse(Refusal::ShortConnectionId(header.dcid.len()));
    }

    let Some((keys, first)) = decrypt(datagram, &header) else {
        // A later Initial of a flight this gate already judged, as the module documentation says,
        // or a forgery quinn drops without a reply. Passed rather than dropped, because the
        // Handshake packet that carries the client's Finished is often coalesced behind it, and
        // dropping the datagram would cost every admitted handshake a probe timeout.
        //
        //= https://www.rfc-editor.org/rfc/rfc9000#section-7.2
        //# Upon first receiving an Initial or Retry packet from the server, the
        //# client uses the Source Connection ID supplied by the server as the
        //# Destination Connection ID for subsequent packets, including any 0-RTT
        //# packets.
        return Classified::Pass;
    };

    let more = if coalesced {
        coalesced_frames(&keys, datagram, &header)
    } else {
        Some(Vec::new())
    };
    Classified::Opened {
        dcid: ConnectionId::new(&datagram[header.dcid]),
        first,
        more,
    }
}

/// What should happen to one datagram without the hold: its ClientHello is judged by its name, from
/// what its first packet holds.
pub(super) fn judge(datagram: &[u8], expected: &Names) -> Verdict {
    let frames = match classify(datagram, false) {
        Classified::Pass => return Verdict::Pass,
        Classified::Refuse(refusal) => return Verdict::Refuse(refusal),
        Classified::Opened { first, .. } => first.frames,
    };

    // Walk CRYPTO frames without allocating a fragment Vec, and keep a single CRYPTO frame inline
    // so the common single-packet ClientHello borrows directly from `frames` with zero Stream
    // allocation. quinn closes a connection over a frame it cannot parse or one no Initial may
    // carry, which is a reply; the hold drops the same shape.
    enum Fragments<'a> {
        None,
        One(u64, &'a [u8]),
        Many(Result<Stream, Refused>),
    }

    let mut state = Fragments::None;
    let parsed = visit_crypto_frames(&frames, |offset, bytes| {
        state = match std::mem::replace(&mut state, Fragments::None) {
            Fragments::None => Fragments::One(offset, bytes),
            Fragments::One(first_offset, first_bytes) => {
                let mut stream = Stream::default();
                let res = stream
                    .insert(first_offset, first_bytes)
                    .and_then(|()| stream.insert(offset, bytes))
                    .map(|()| stream);
                Fragments::Many(res)
            }
            Fragments::Many(Ok(mut stream)) => {
                let res = stream.insert(offset, bytes).map(|()| stream);
                Fragments::Many(res)
            }
            Fragments::Many(Err(refused)) => Fragments::Many(Err(refused)),
        };
    });
    if parsed.is_none() {
        return Verdict::Refuse(Refusal::Frames);
    }

    let stream;
    let crypto = match state {
        Fragments::None => return Verdict::Pass,
        Fragments::One(offset, bytes) => {
            if fragment_range(offset, bytes.len()).is_err() {
                return Verdict::Refuse(Refusal::TooLong);
            }
            if offset != 0 || bytes.is_empty() {
                return Verdict::Pass;
            }
            bytes
        }
        Fragments::Many(Err(refused)) => {
            return Verdict::Refuse(match refused {
                Refused::TooLong => Refusal::TooLong,
                Refused::Conflict => Refusal::Conflict,
            });
        }
        Fragments::Many(Ok(assembled)) => {
            stream = assembled;
            stream.contiguous()
        }
    };
    if crypto.is_empty() {
        // No CRYPTO frame at offset 0: an acknowledgement, or a later fragment of a first flight
        // whose beginning was already judged.
        return Verdict::Pass;
    }

    let name = match first_flight(crypto) {
        // A ClientHello that does not fit in this packet is judged by the second gate in the TLS
        // layer instead; see the module documentation.
        FirstFlight::Truncated => return Verdict::Pass,
        FirstFlight::NotAClientHello => return Verdict::Refuse(Refusal::NotClientHello),
        FirstFlight::Anonymous => None,
        FirstFlight::Named(name) => Some(name),
    };
    match by_name(expected, name) {
        Ok(()) => Verdict::Pass,
        Err(refusal) => Verdict::Refuse(refusal.into()),
    }
}

/// Why [`by_name`] refused a ClientHello.
enum NameRefusal {
    /// It carries no `server_name`.
    Anonymous,
    /// It names a host off the list, carried as it arrived.
    OtherName(Vec<u8>),
}

/// The name rule both judgements apply to a whole ClientHello without ECH: `name` is its
/// `server_name`, or `None` for none, and it has to be on `names`. The refusal copies the name,
/// because it outlives the CRYPTO bytes the name is borrowed from.
fn by_name(names: &Names, name: Option<&[u8]>) -> Result<(), NameRefusal> {
    match name {
        None => Err(NameRefusal::Anonymous),
        Some(name) if names.accepts_bytes(name) => Ok(()),
        Some(name) => Err(NameRefusal::OtherName(name.to_vec())),
    }
}

impl From<NameRefusal> for Refusal {
    fn from(refusal: NameRefusal) -> Self {
        match refusal {
            NameRefusal::Anonymous => Self::Anonymous,
            NameRefusal::OtherName(name) => Self::OtherName(name),
        }
    }
}

impl From<NameRefusal> for Dropped {
    fn from(refusal: NameRefusal) -> Self {
        match refusal {
            NameRefusal::Anonymous => Self::Anonymous,
            NameRefusal::OtherName(name) => Self::OtherName(name),
        }
    }
}

/// The gate's verdict on one datagram.
///
/// Public, and hidden, for the callers outside this module: the fuzz target and the tests behind
/// [`judgement`] have to be able to say which verdict they got. Inside the crate, `judge` returns
/// it and `screen_one` matches on it.
#[doc(hidden)]
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Hand it to quinn unchanged.
    Pass,
    /// Make quinn's decoder throw it away.
    Refuse(Refusal),
}

/// Why a datagram was refused, and what the refusal was about.
///
/// The values are the parser's own, not the logger's: a peer-chosen name is carried raw and is
/// bounded and escaped in [`log_refusal`], inside the `debug!` that prints it. Nothing is rendered
/// for a build that is not logging at DEBUG, which a flood of refused handshakes is the reason to
/// care about.
///
/// Hidden, and public for the same reason [`Verdict`] is.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A long header naming a QUIC version this server does not speak.
    Version(u32),
    /// An Initial whose Destination Connection ID is under [`MIN_CLIENT_CONNECTION_ID`] bytes,
    /// carrying the length it had.
    ShortConnectionId(usize),
    /// A first Initial whose frames do not parse, or carry a type no Initial packet may carry.
    Frames,
    /// A first Initial whose CRYPTO frames reach past the most libssl reads at the Initial level.
    TooLong,
    /// A first Initial whose CRYPTO frames carry different bytes at one offset.
    Conflict,
    /// A first flight that does not begin with a ClientHello.
    NotClientHello,
    /// A complete ClientHello with no `server_name` extension.
    Anonymous,
    /// A ClientHello naming somebody else, carrying the name it gave.
    ///
    /// Peer-chosen bytes, exactly as the extension spelled them: whatever reads them owes them
    /// [`crate::logfmt::escaped_bytes`] before they reach a log.
    OtherName(Vec<u8>),
}

/// Verdict on a flight's ClientHello before mutating [`Replay`].
pub(super) enum FlightOutcome<'a> {
    /// The ClientHello is not whole yet.
    Incomplete,
    /// Admitted without ECH replay state (a plaintext ClientHello permitted by policy).
    AdmitPlain,
    /// Admitted by an ECH key; caller checks and records `enc` in [`Replay`].
    AdmitEch(&'a [u8]),
    /// Rejected with the given drop reason.
    Drop(Dropped),
}

/// Evaluates D115's rule table on `contiguous` without mutating [`Replay`].
///
/// Split from [`judge_flight`] so the single-packet fast path in [`super::hold::Memory::take`] can
/// reject probes with zero allocations and secure buffer room before burning an ECH replay tag.
pub(super) fn judge_flight_without_replay<'a>(
    contiguous: &'a [u8],
    policy: &Policy,
) -> FlightOutcome<'a> {
    let mut header = hello::Reader::new(contiguous);
    if let (Some(hello::CLIENT_HELLO), Some(length)) = (header.u8(), header.u24())
        && length.saturating_add(4) > HOLD_HELLO_BYTES
    {
        return FlightOutcome::Drop(Dropped::TooLong);
    }
    let body = match hello::client_hello(contiguous) {
        Message::Incomplete => return FlightOutcome::Incomplete,
        Message::NotAClientHello => return FlightOutcome::Drop(Dropped::NotClientHello),
        Message::ClientHello(body) => body,
    };
    let Some(ech) = hello::ech(body) else {
        return FlightOutcome::Drop(Dropped::UnreadableExtensions);
    };
    match ech {
        Ech::Outer(outer) => match policy
            .ech
            .as_deref()
            .and_then(|keys| keys.by_config_id(outer.config_id))
        {
            Some(key) if key.opens(body, &outer) => FlightOutcome::AdmitEch(&body[outer.enc]),
            _ => FlightOutcome::Drop(Dropped::EchNotOpened),
        },
        Ech::Malformed => FlightOutcome::Drop(Dropped::EchNotOpened),
        Ech::Absent if policy.require_ech => FlightOutcome::Drop(Dropped::EchRequired),
        Ech::Absent if policy.names.is_empty() => FlightOutcome::AdmitPlain,
        Ech::Absent => match by_name(&policy.names, hello::server_name(body)) {
            Ok(()) => FlightOutcome::AdmitPlain,
            Err(why) => FlightOutcome::Drop(why.into()),
        },
    }
}

/// The verdict on a flight whose CRYPTO stream starts with `contiguous`: `None` while the
/// ClientHello is not whole, `Ok` to admit it.
///
/// D115's rule table, in the order a ClientHello answers it:
///
/// 1. An ECH extension that opens under the key its config_id names is admitted, unless the replay
///    record holds its `enc` from another address. The outer name is not consulted: the name a
///    client asks for is the inner one, and the TLS layer judges that one against `expected_sni`.
/// 2. An ECH extension that names neither key's config_id, that the named key does not open, or
///    that is not a well-formed outer one, is dropped, whether or not `require_ech` is on. Our own
///    rule and a deviation from RFC 9849 §7.1, which has the server go on with the outer
///    ClientHello: "Otherwise, if all candidate ECHConfig values fail to decrypt the extension,
///    the client-facing server MUST ignore the extension and proceed with the connection using
///    ClientHelloOuter". Going on would send this server's ECHConfigList as `retry_configs` to a
///    peer without the key (D115).
/// 3. No ECH extension is dropped under `require_ech`, and otherwise judged by its name by
///    [`by_name`], the stateless gate's rule, with an empty list admitting every name.
///
/// A whole ClientHello whose extension block libssl would refuse to parse is dropped before any of
/// that, because this gate cannot then say whether it carries an ECH extension, and libssl, which
/// would read it differently or not at all, is the parser the rule protects. A ClientHello with no
/// extension block is dropped there too: libssl reads it as one without extensions, and it cannot
/// complete a QUIC handshake, since it carries no transport parameters. Only the block's framing is
/// checked: a ClientHello libssl refuses for another reason (a session ID over 32 bytes, an odd
/// cipher suite list, a duplicated extension, bytes after the message) is judged like any other,
/// and libssl refuses it.
pub(super) fn judge_flight(
    contiguous: &[u8],
    policy: &Policy,
    from: SocketAddr,
    replay: &mut Replay,
) -> Option<Result<(), Dropped>> {
    match judge_flight_without_replay(contiguous, policy) {
        FlightOutcome::Incomplete => None,
        FlightOutcome::AdmitPlain => Some(Ok(())),
        FlightOutcome::AdmitEch(enc) => {
            if replay.admit(enc, from) {
                Some(Ok(()))
            } else {
                Some(Err(Dropped::Replayed))
            }
        }
        FlightOutcome::Drop(why) => Some(Err(why)),
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;
    use crate::gate::initial::Packet;

    fn crypto_frame(offset: u8, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06, offset, u8::try_from(data.len()).expect("short")];
        frame.extend_from_slice(data);
        frame
    }

    fn opened(frames: &[u8]) -> Opened {
        Opened {
            frames: BytesMut::from(frames),
            packet: Packet {
                number: 0,
                number_length: 1,
                reserved: 0,
                scid: 0..0,
                token: 0..0,
            },
        }
    }

    /// `flight_fragments` keeps 0..=4 CRYPTO frames inline on the stack and overflows to the heap
    /// for 5+ frames while preserving exact arrival order across coalesced packets.
    #[test]
    fn flight_fragments_preserves_order_across_inline_and_heap_overflow() {
        for count in 0usize..=8 {
            let mut first = Vec::new();
            let mut second = Vec::new();
            let mut expected = Vec::new();
            for i in 0..count {
                let offset = u8::try_from(i * 4).expect("small");
                let byte = b'a' + u8::try_from(i).expect("small");
                let frame = crypto_frame(offset, &[byte, byte]);
                if i < 3 {
                    first.extend_from_slice(&frame);
                } else {
                    second.extend_from_slice(&frame);
                }
                expected.push((u64::from(offset), vec![byte, byte]));
            }
            let more = if second.is_empty() {
                Vec::new()
            } else {
                vec![opened(&second)]
            };
            let collected = flight_fragments(&first, &more).expect("valid CRYPTO frames");
            if count <= 4 {
                assert!(
                    matches!(collected, FlightFragments::Inline { len, .. } if len == count),
                    "count {count} must stay inline"
                );
            } else {
                assert!(
                    matches!(collected, FlightFragments::Heap(ref v) if v.len() == count),
                    "count {count} must spill to heap"
                );
            }
            let actual: Vec<(u64, Vec<u8>)> = collected
                .as_slice()
                .iter()
                .map(|&(off, bytes)| (off, bytes.to_vec()))
                .collect();
            assert_eq!(actual, expected, "count {count}");
        }
    }
}
