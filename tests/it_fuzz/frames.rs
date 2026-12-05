//! The HTTP/3 frame layer, `h3::frame`, on chosen chunks and on a QUIC stream.

use super::*;

// ---------------------------------------------------------------------------
// The frame layer
// ---------------------------------------------------------------------------
//
// Two ways in, and the properties below use both.
//
// `frame::FrameDecoder` is the pure state machine: it holds every byte of its
// own state, so a property can hand it a chunk sequence it chose -- one byte at
// a time, or cut at generated offsets -- and can build it for any of the
// `StreamKind`s this server reads. Those are the two things a loopback
// connection cannot give. quinn decides how a write is packetised, so a
// *write*-splitting property only ever states that the answer survived whatever
// chunking quinn picked; and `FrameReader::new` is the permissive constructor,
// the one this suite's client uses for a response stream, so the request-stream
// and tunnel verdicts -- SETTINGS, GOAWAY, CANCEL_PUSH, MAX_PUSH_ID,
// PUSH_PROMISE and a post-CONNECT HEADERS, each refused from the frame header
// alone -- are out of its reach entirely. The server reads its peer's control
// stream through the stricter `FrameReader::on_server_control`, which a test
// binary cannot reach.
//
// The properties that put bytes on a real QUIC stream stay. The decoder is only
// half of what a peer meets: `FrameReader` is the other half, and it is what
// turns the end of a stream into RFC 9114 §7.1's verdict. That the in-process
// half really is the half the wire runs is itself a property --
// `a_stream_reader_adds_only_the_end_of_stream_rule_to_the_decoder` -- so
// neither side is trusted on its own.

/// ALPN for the bare QUIC pair below; it speaks no protocol quinn knows about.
const FUZZ_ALPN: &str = "volto-fuzz";

/// Upper bound for one case on the loopback pair.
const WIRE_TIMEOUT: Duration = Duration::from_secs(20);

/// Frame types RFC 9114 §7.2 defines.
const KNOWN_TYPES: [u64; 7] = [
    frame::DATA,
    frame::HEADERS,
    frame::CANCEL_PUSH,
    frame::SETTINGS,
    frame::PUSH_PROMISE,
    frame::GOAWAY,
    frame::MAX_PUSH_ID,
];

/// The types `begin` buffers, and so the ones a declared length can be refused
/// for.
const BUFFERED_TYPES: [u64; 6] = [
    frame::HEADERS,
    frame::SETTINGS,
    frame::GOAWAY,
    frame::CANCEL_PUSH,
    frame::MAX_PUSH_ID,
    frame::PUSH_PROMISE,
];

/// A connected pair of QUIC endpoints, built once and shared by every wire
/// property.
///
/// One connection, one stream per case: a handshake per case would dominate the
/// run time, and nothing here is about the handshake.
struct Wire {
    runtime: tokio::runtime::Runtime,
    /// The writing half, which opens the stream each case runs on.
    writer: quicapi::Connection,
    /// The reading half, where `FrameReader` sits.
    reader: quicapi::Connection,
    /// One case at a time on the shared connection.
    ///
    /// `cargo test` runs the properties in this file on several threads at
    /// once, and `accept_bi` hands out whichever stream arrived -- not the one
    /// the calling thread opened. Without this, two cases running together each
    /// read the other's bytes. Serialising costs nothing that matters: what is
    /// slow here is the round trip, and the round trips would have queued behind
    /// each other on one connection anyway.
    gate: Mutex<()>,
    /// Kept alive: dropping an endpoint closes its connections.
    _endpoints: (quicapi::Endpoint, quicapi::Endpoint),
}

fn wire() -> &'static Wire {
    static WIRE: OnceLock<Wire> = OnceLock::new();
    WIRE.get_or_init(build_wire)
}

fn build_wire() -> Wire {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime");

    let (writer, reader, endpoints) = runtime.block_on(async {
        let (server_endpoint, certificate) = common::server_endpoint(&[FUZZ_ALPN], transport());
        let addr = server_endpoint.local_addr().expect("local address");

        let client_endpoint =
            common::client_endpoint_with_transport(&certificate, &[FUZZ_ALPN], transport());

        // Both halves of the accept in one future: an `Incoming` that is never
        // awaited is a handshake that never finishes, so joining on `accept()`
        // alone would leave the client waiting for a peer that has stopped.
        let accepting = async {
            server_endpoint
                .accept()
                .await
                .expect("an incoming connection")
                .await
                .expect("server handshake")
        };
        let connecting = async {
            client_endpoint
                .connect(addr, "localhost")
                .expect("start connecting")
                .await
                .expect("client handshake")
        };
        let (client, server) = tokio::join!(connecting, accepting);

        (client, server, (client_endpoint, server_endpoint))
    });

    Wire {
        runtime,
        writer,
        reader,
        gate: Mutex::new(()),
        _endpoints: endpoints,
    }
}

/// Transport parameters generous enough that nothing here is about them.
///
/// The stream limit is what a long run needs: one bidirectional stream per case,
/// and a case that ends with the reader refusing a frame leaves its stream to be
/// retired asynchronously.
fn transport() -> quicapi::TransportConfig {
    let mut transport = quicapi::TransportConfig::default();
    transport.max_concurrent_bidi_streams(4096u32.into());
    transport.max_idle_timeout(Some(
        Duration::from_secs(300).try_into().expect("idle timeout"),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport
}

/// What the reader made of a stream, in a form two runs can be compared in.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// DATA payload. Consecutive ones are merged by [`normalise`], because how
    /// a frame's payload is cut into chunks is quinn's choice, not the codec's.
    Data(Vec<u8>),
    /// A frame of an unknown type, skipped whole (RFC 9114 §9).
    Skipped(u64),
    /// A HEADERS frame, still QPACK-encoded.
    Headers(Vec<u8>),
    /// SETTINGS, reduced to the one setting this server acts on.
    Settings(bool),
    Goaway(u64),
    CancelPush(u64),
    MaxPushId(u64),
    PushPromise,
    /// The peer finished and the stream ended at a frame boundary.
    End,
    /// The bytes ran out inside a frame.
    ///
    /// Only an in-process run can end here: a [`FrameDecoder`] is told nothing
    /// about how the stream ends, so "no more input" and "the peer finished"
    /// are the same state to it and [`FrameDecoder::at_frame_boundary`] is the
    /// question a caller asks. On the wire that question has already been put,
    /// and its answer is [`Step::Violation`] with H3_FRAME_ERROR.
    Incomplete,
    /// The peer broke one of RFC 9114 §7's rules.
    Violation {
        code: u64,
        connection: bool,
    },
    /// The stream itself failed. Not a codec answer; recorded so a run that
    /// reached one is not silently compared against one that did not.
    Broken,
}

impl Step {
    fn of(item: Item) -> Self {
        match item {
            Item::Data(bytes) => Self::Data(bytes.to_vec()),
            Item::Skipped { kind } => Self::Skipped(kind),
            Item::Frame(Frame::Headers(bytes)) => Self::Headers(bytes.to_vec()),
            Item::Frame(Frame::Settings(settings)) => Self::Settings(settings.datagrams),
            Item::Frame(Frame::Goaway(id)) => Self::Goaway(id),
            Item::Frame(Frame::CancelPush(id)) => Self::CancelPush(id),
            Item::Frame(Frame::MaxPushId(id)) => Self::MaxPushId(id),
            Item::Frame(Frame::PushPromise) => Self::PushPromise,
        }
    }

    fn of_error(error: &frame::Error) -> Self {
        match error {
            frame::Error::Protocol(violation) => Self::Violation {
                code: violation.code().value(),
                connection: violation.is_connection_error(),
            },
            frame::Error::Stream(_) => Self::Broken,
        }
    }
}

/// Merges consecutive [`Step::Data`], which is the one thing a run may disagree
/// about without the codec being wrong.
///
/// A DATA frame's payload is handed out in the chunks quinn delivered it in, and
/// quinn chooses those from packetisation. The bytes and their order are the
/// codec's answer; where the cuts fall are not. Two adjacent DATA frames merge
/// into one entry here, which is the small amount of resolution this costs.
fn normalise(steps: Vec<Step>) -> Vec<Step> {
    let mut out: Vec<Step> = Vec::with_capacity(steps.len());
    for step in steps {
        match (out.last_mut(), step) {
            (Some(Step::Data(held)), Step::Data(more)) => held.extend_from_slice(&more),
            (_, step) => out.push(step),
        }
    }
    out
}

/// Writes `chunks` on a fresh stream and reads them back with a [`FrameReader`]
/// drawing on `budget`.
///
/// The stream is finished as soon as the last chunk is written, so a reader
/// waiting for bytes that never come sees the end rather than hanging. That
/// makes "the stream ended part-way through a frame" -- RFC 9114 §7.1's
/// H3_FRAME_ERROR -- the answer for a truncated input, which is exactly the
/// answer a real peer would get. (The one path that does not finish is a write
/// the reader stopped, which means the reader has already answered.)
fn drive_with(chunks: &[Vec<u8>], budget: &Arc<BufferBudget>) -> Vec<Step> {
    let wire = wire();
    let budget = Arc::clone(budget);

    // A failed case panics out of here, which poisons the gate; the wire itself
    // is none the worse for it, so the guard is taken back rather than becoming
    // a second failure on every case after the first.
    let _guard = wire.gate.lock().unwrap_or_else(PoisonError::into_inner);

    wire.runtime.block_on(async move {
        let attempt = async {
            let (mut send, _client_recv) = wire.writer.open_bi().await.expect("open a stream");

            let write = async move {
                for chunk in chunks {
                    // A failed write is not a failure of the test: a reader that
                    // has refused the stream stops it, and STOP_SENDING is what
                    // that looks like from here.
                    if send.write_all(chunk).await.is_err() {
                        return;
                    }
                }
                let _ = send.finish();
            };

            let read = async move {
                let (_server_send, recv) = wire.reader.accept_bi().await.expect("accept a stream");
                let mut reader = FrameReader::new(recv, budget);
                let mut steps = Vec::new();
                loop {
                    match reader.next().await {
                        Ok(Some(item)) => steps.push(Step::of(item)),
                        Ok(None) => {
                            steps.push(Step::End);
                            break;
                        }
                        Err(error) => {
                            steps.push(Step::of_error(&error));
                            break;
                        }
                    }
                }
                steps
            };

            let (_, steps) = tokio::join!(write, read);
            normalise(steps)
        };

        tokio::time::timeout(WIRE_TIMEOUT, attempt)
            .await
            .expect("a stream must not outlast the timeout")
    })
}

/// [`drive_with`] on a budget of this stream's own.
fn drive(chunks: &[Vec<u8>]) -> Vec<Step> {
    drive_with(chunks, &Arc::new(BufferBudget::default()))
}

/// Pushes `chunks` through `decoder`, appending what comes out to `steps`.
///
/// `false` once the decoder has refused something, which is the end of what it
/// has to say: the chunk it stopped in is not consumed, and pushing another
/// would trip [`FrameDecoder::push`]'s debug assertion. Every other return
/// leaves the decoder ready for more, which is what lets a caller feed it in
/// stages -- a request, then the CONNECT being answered, then the tunnel.
fn feed(decoder: &mut FrameDecoder, chunks: &[Vec<u8>], steps: &mut Vec<Step>) -> bool {
    for chunk in chunks {
        decoder.push(Bytes::from(chunk.clone()));
        loop {
            match decoder.next_item() {
                Ok(Some(item)) => steps.push(Step::of(item)),
                Ok(None) => break,
                Err(error) => {
                    steps.push(Step::of_error(&error));
                    return false;
                }
            }
        }
    }
    true
}

/// Where a decoder that has run out of input stands (RFC 9114 §7.1).
fn terminal(decoder: &FrameDecoder) -> Step {
    if decoder.at_frame_boundary() {
        Step::End
    } else {
        Step::Incomplete
    }
}

/// What a decoder for `kind` makes of `chunks`, in the vocabulary [`drive`]
/// answers in.
fn decode_chunks(kind: StreamKind, chunks: &[Vec<u8>]) -> Vec<Step> {
    let mut decoder = FrameDecoder::new(kind, Arc::new(BufferBudget::default()));
    let mut steps = Vec::new();
    if feed(&mut decoder, chunks, &mut steps) {
        steps.push(terminal(&decoder));
    }
    normalise(steps)
}

/// Reads `request`, answers the CONNECT if `narrow`, then reads `tail`.
///
/// The transition RFC 9114 §4.4 turns on, which no constructor reaches: a
/// stream that carried a field section a moment ago is a tunnel now.
fn through_connect(narrow: bool, request: &[Vec<u8>], tail: &[Vec<u8>]) -> Vec<Step> {
    let mut decoder = FrameDecoder::new(StreamKind::Request, Arc::new(BufferBudget::default()));
    let mut steps = Vec::new();

    if feed(&mut decoder, request, &mut steps) {
        if narrow {
            decoder.connect_completed();
        }
        if feed(&mut decoder, tail, &mut steps) {
            steps.push(terminal(&decoder));
        }
    }
    normalise(steps)
}

/// The frame types that may not appear on `kind` at all.
///
/// Written out here rather than asked of `frame`, where the rule is private
/// anyway: a test that read the table the code enforces would agree with the
/// code whatever the table held.
fn refused_on(kind: StreamKind) -> &'static [u64] {
    match kind {
        // The permissive kind: RFC 9114 §6.2.1 makes the control stream the
        // place every one of them belongs, and this kind applies none of the
        // timing rules.
        StreamKind::Control => &[],
        // Nothing that earns H3_FRAME_UNEXPECTED on a fresh decoder: it has not
        // seen SETTINGS, so every known buffered type but SETTINGS is refused
        // there as H3_MISSING_SETTINGS (RFC 9114 §6.2.1), and the
        // second-SETTINGS and post-SETTINGS rules cannot be reached without a
        // SETTINGS first. The strict kind's ordering is pinned by the unit test
        // in `src/h3/frame/tests.rs` and by `it_hostile`.
        StreamKind::ServerControl => &[],
        StreamKind::Request => &[
            frame::SETTINGS,
            frame::GOAWAY,
            frame::CANCEL_PUSH,
            frame::MAX_PUSH_ID,
            frame::PUSH_PROMISE,
        ],
        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.4
        //# Once the CONNECT method has completed, only DATA frames are permitted
        //# to be sent on the stream.
        StreamKind::Tunnel => &[
            frame::HEADERS,
            frame::SETTINGS,
            frame::GOAWAY,
            frame::CANCEL_PUSH,
            frame::MAX_PUSH_ID,
            frame::PUSH_PROMISE,
        ],
        // The server's control stream as the client half reads it. Empty for
        // the reason `ServerControl` is: on a fresh decoder every refusal is
        // H3_MISSING_SETTINGS.
        StreamKind::ClientControl => &[],
        // A response stream before its final response. DATA is refused there
        // too (RFC 9114 §4.1: DATA before the final response's HEADERS is an
        // invalid sequence). PUSH_PROMISE is refused as well, but with
        // H3_ID_ERROR (RFC 9114 §7.2.5), so it is not in this list of
        // H3_FRAME_UNEXPECTED refusals.
        StreamKind::Response => &[
            frame::DATA,
            frame::SETTINGS,
            frame::GOAWAY,
            frame::CANCEL_PUSH,
            frame::MAX_PUSH_ID,
        ],
    }
}

/// The refusal every rule in [`refused_on`] hands out.
fn frame_unexpected() -> Step {
    Step::Violation {
        code: Code::H3_FRAME_UNEXPECTED.value(),
        connection: true,
    }
}

/// A frame every stream kind may carry, for the bytes before the one under test.
///
/// DATA, or a type RFC 9114 §9 says to skip. Neither is refused anywhere, so a
/// property about where the *next* frame may appear is not decided by these.
fn any_allowed_frame_spec() -> impl Strategy<Value = FrameSpec> {
    prop_oneof![
        2 => payload(96).prop_map(|payload| FrameSpec { kind: frame::DATA, payload }),
        1 => any_unknown_type().prop_flat_map(|kind| {
            payload(96).prop_map(move |payload| FrameSpec { kind, payload })
        }),
    ]
}

/// What [`any_allowed_frame_spec`] frames must decode to, computed from the
/// specs rather than from a run.
fn expected_steps(specs: &[FrameSpec]) -> Vec<Step> {
    normalise(
        specs
            .iter()
            .map(|spec| match spec.kind {
                frame::DATA => Step::Data(spec.payload.clone()),
                kind => Step::Skipped(kind),
            })
            .collect(),
    )
}

/// Whether `prefix` is what `whole` had answered by some point in its input.
///
/// Element-wise equality, except that the last entry may be a byte-prefix of its
/// counterpart: DATA payload is handed out as it arrives, so a run whose bytes
/// stopped inside a DATA frame has rightly reported fewer of them.
fn is_answer_prefix(prefix: &[Step], whole: &[Step]) -> bool {
    if prefix.len() > whole.len() {
        return false;
    }
    let Some((last, rest)) = prefix.split_last() else {
        return true;
    };
    if rest != &whole[..rest.len()] {
        return false;
    }
    match (last, &whole[rest.len()]) {
        (Step::Data(held), Step::Data(all)) => all.starts_with(held),
        (left, right) => left == right,
    }
}

/// Every stream kind a decoder can be built for.
fn any_stream_kind() -> impl Strategy<Value = StreamKind> {
    prop::sample::select(vec![
        StreamKind::Control,
        StreamKind::ServerControl,
        StreamKind::Request,
        StreamKind::Tunnel,
        StreamKind::ClientControl,
        StreamKind::Response,
    ])
}

/// One frame to put on the wire.
#[derive(Debug, Clone)]
struct FrameSpec {
    kind: u64,
    payload: Vec<u8>,
}

/// Encodes them with the crate's own `frame::put_header`, unlike the raw-stream
/// helpers, which hand-write their varints: this is a round trip through the
/// codec under test and the encoder is deliberately half of it.
fn frame_bytes(specs: &[FrameSpec]) -> Vec<u8> {
    let mut out = BytesMut::new();
    for spec in specs {
        frame::put_header(&mut out, spec.kind, spec.payload.len() as u64);
        out.put_slice(&spec.payload);
    }
    out.to_vec()
}

/// A frame type that is neither defined by RFC 9114 §7.2 nor reserved by
/// §11.2.1, so RFC 9114 §9 says it must be skipped.
fn any_unknown_type() -> impl Strategy<Value = u64> {
    prop_oneof![
        // The reserved "grease" types of RFC 9114 §7.2.8, which a real client
        // sends precisely to catch a peer that cannot skip what it does not
        // know: 0x1f * N + 0x21.
        2 => (0u64..=0x0002_0000).prop_map(|n| 0x1f * n + 0x21),
        3 => any_varint(),
    ]
    .prop_filter("a type this server knows", |kind| {
        !KNOWN_TYPES.contains(kind) && !RESERVED_HTTP2_TYPES.contains(kind)
    })
}

/// A well-formed payload for `kind`, so the structured generator reaches the
/// parsers behind the framing rather than stopping at them.
fn well_formed_payload(kind: u64) -> BoxedStrategy<Vec<u8>> {
    match kind {
        frame::DATA => payload(1024).boxed(),
        frame::HEADERS => prop::collection::vec((payload(24), payload(48)), 0..6)
            .prop_map(|fields| {
                let mut block = BytesMut::new();
                qpack::encode(
                    &mut block,
                    fields
                        .iter()
                        .map(|(name, value)| (name.as_slice(), value.as_slice())),
                );
                block.to_vec()
            })
            .boxed(),
        frame::SETTINGS => prop::collection::vec((any_varint(), any_varint()), 0..8)
            .prop_map(|pairs| {
                let mut out = BytesMut::new();
                let mut seen = Vec::new();
                for (identifier, value) in pairs {
                    // RFC 9114 §7.2.4 forbids a repeat and §11.2.2 the five
                    // HTTP/2 identifiers; a "well-formed" payload has neither,
                    // and the mutated generator is what reaches those branches.
                    if seen.contains(&identifier) || (identifier <= 0x05 && identifier != 0x01) {
                        continue;
                    }
                    seen.push(identifier);
                    // RFC 9297 §2.1.1 restricts this one to 0 or 1; every other
                    // value is either ignored or acted on whatever it says.
                    let value = if identifier == volto::h3::settings::SETTING_H3_DATAGRAM {
                        value & 1
                    } else {
                        value
                    };
                    varint::put_varint(&mut out, identifier);
                    varint::put_varint(&mut out, value);
                }
                out.to_vec()
            })
            .boxed(),
        frame::GOAWAY | frame::CANCEL_PUSH | frame::MAX_PUSH_ID => any_varint()
            .prop_map(|value| {
                let mut out = BytesMut::new();
                varint::put_varint(&mut out, value);
                out.to_vec()
            })
            .boxed(),
        // PUSH_PROMISE's payload is never parsed -- receiving one at all is the
        // fault -- and an unknown type's is skipped without being looked at.
        _ => payload(256).boxed(),
    }
}

fn any_frame_spec() -> impl Strategy<Value = FrameSpec> {
    prop_oneof![
        5 => prop::sample::select(KNOWN_TYPES.to_vec())
            .prop_flat_map(|kind| well_formed_payload(kind).prop_map(move |payload| FrameSpec { kind, payload })),
        3 => any_unknown_type()
            .prop_flat_map(|kind| payload(128).prop_map(move |payload| FrameSpec { kind, payload })),
        1 => prop::sample::select(RESERVED_HTTP2_TYPES.to_vec())
            .prop_flat_map(|kind| payload(32).prop_map(move |payload| FrameSpec { kind, payload })),
    ]
}

/// Bytes aimed at every branch of the frame decoder: well-formed sequences,
/// well-formed sequences with a few bytes rewritten, an alphabet of varint
/// prefixes, and pure noise.
fn frame_ish_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => prop::collection::vec(any_frame_spec(), 1..5).prop_map(|specs| frame_bytes(&specs)),
        3 => (
            prop::collection::vec(any_frame_spec(), 1..5),
            prop::collection::vec((any::<u16>(), any::<u8>()), 1..8),
        ).prop_map(|(specs, edits)| {
            let mut bytes = frame_bytes(&specs);
            for (index, byte) in edits {
                if !bytes.is_empty() {
                    let index = usize::from(index) % bytes.len();
                    bytes[index] = byte;
                }
            }
            bytes
        }),
        2 => prop::collection::vec(
            prop_oneof![
                Just(0x00u8), Just(0x01), Just(0x02), Just(0x03), Just(0x04),
                Just(0x3f), Just(0x40), Just(0x80), Just(0xc0), Just(0xff),
                any::<u8>(),
            ],
            0..256,
        ),
        1 => prop::collection::vec(any::<u8>(), 0..512),
    ]
}

proptest! {
    // Low by default and scaled by `PROPTEST_CASES`: every case here is a QUIC
    // stream with a round trip on it, some three orders of magnitude dearer than
    // a pure-function case.
    #![proptest_config(config(64))]

    /// Arbitrary bytes never panic the frame layer, no answer it gives is
    /// larger than what it says it buffers, and where the writes were split
    /// makes no difference to any of it.
    ///
    /// The three claims are one property because they are one run: splitting the
    /// writes is only interesting if the unsplit run is also checked, and the
    /// size bound has to hold in both.
    #[test]
    fn arbitrary_frame_bytes_decode_the_same_however_the_writes_are_split(
        bytes in frame_ish_bytes(),
        cuts in prop::collection::vec(any::<u16>(), 0..6),
    ) {
        let whole = drive(std::slice::from_ref(&bytes));
        prop_assert_eq!(drive(&split_at(&bytes, &cuts)), whole.clone(), "cuts {:?}", cuts);

        for step in &whole {
            // The per-frame cap is on the *declared* length, so nothing the
            // decoder hands back may be past it. A HEADERS frame larger than
            // this would mean the length check was skipped, which is the bound
            // an unauthenticated peer's memory footprint rests on.
            if let Step::Headers(block) = step {
                prop_assert!(
                    block.len() as u64 <= MAX_FIELD_SECTION_SIZE,
                    "a {}-byte HEADERS frame came back",
                    block.len()
                );
            }
        }

        // A run either ends or fails, exactly once, at the end.
        let terminal = whole
            .iter()
            .filter(|step| matches!(step, Step::End | Step::Violation { .. } | Step::Broken))
            .count();
        prop_assert_eq!(terminal, 1, "{:?}", whole);
        prop_assert!(
            matches!(
                whole.last(),
                Some(Step::End | Step::Violation { .. } | Step::Broken)
            ),
            "a run must end with its terminal step: {:?}",
            whole
        );
    }

    /// RFC 9114 §9: a frame type this server does not know is skipped whole,
    /// whatever its payload is and wherever it sits in the sequence.
    ///
    /// The frames either side are the point: a decoder that mislaid the skipped
    /// frame's length by a byte would report the DATA after it as something
    /// else, or not at all.
    #[test]
    fn an_unknown_frame_type_is_skipped_without_disturbing_its_neighbours(
        kind in any_unknown_type(),
        skipped in payload(600),
        before in payload(64),
        after in payload(64),
        cuts in prop::collection::vec(any::<u16>(), 0..6),
    ) {
        let specs = [
            FrameSpec { kind: frame::DATA, payload: before.clone() },
            FrameSpec { kind, payload: skipped },
            FrameSpec { kind: frame::DATA, payload: after.clone() },
        ];
        let bytes = frame_bytes(&specs);

        let expected = vec![
            Step::Data(before.clone()),
            Step::Skipped(kind),
            Step::Data(after.clone()),
            Step::End,
        ];

        prop_assert_eq!(drive(std::slice::from_ref(&bytes)), expected.clone());
        prop_assert_eq!(drive(&split_at(&bytes, &cuts)), expected, "cuts {:?}", cuts);
    }

    /// RFC 9114 §7.2.8: a frame type reserved because HTTP/2 used it is a
    /// connection error of type H3_FRAME_UNEXPECTED, decided from the type
    /// alone.
    ///
    //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.8
    //# These frame types MUST NOT be sent, and their receipt MUST be treated
    //# as a connection error of type H3_FRAME_UNEXPECTED.
    ///
    /// "From the type alone" is the half worth a property: the payload is never
    /// written, so the refusal cannot have depended on it.
    #[test]
    fn a_reserved_http2_frame_type_is_a_connection_error(
        kind in prop::sample::select(RESERVED_HTTP2_TYPES.to_vec()),
        length in any_varint(),
        before in payload(48),
        cuts in prop::collection::vec(any::<u16>(), 0..4),
    ) {
        let mut bytes = BytesMut::new();
        frame::put_header(&mut bytes, frame::DATA, before.len() as u64);
        bytes.put_slice(&before);
        // Header only: whatever length it claims, not one byte of the payload
        // follows it.
        frame::put_header(&mut bytes, kind, length);
        let bytes = bytes.to_vec();

        let expected = vec![
            Step::Data(before.clone()),
            Step::Violation {
                code: Code::H3_FRAME_UNEXPECTED.value(),
                connection: true,
            },
        ];

        prop_assert_eq!(drive(std::slice::from_ref(&bytes)), expected.clone());
        prop_assert_eq!(drive(&split_at(&bytes, &cuts)), expected, "cuts {:?}", cuts);
    }

    /// A declared length past the per-frame cap is refused from the header
    /// alone.
    ///
    /// This is the allocation bound, stated the only way a test can state one
    /// without a heap profiler: nothing but the frame header is ever written,
    /// nine bytes for a 2^62-1 length. `drive_with` finishes the stream after
    /// it, so a decoder that waited for the payload before answering would see
    /// the stream end inside a frame and answer H3_FRAME_ERROR, which the
    /// equality below refuses. One that sized a buffer from the declared length
    /// would be asking for four exabytes before it could answer at all. The
    /// refusal arrives instead, and it is a stream error: the request is lost,
    /// the connection and its tunnels are not.
    ///
    /// That the refusal also costs the *connection's* budget nothing is checked
    /// by [`refusing_frames_never_charges_the_connections_budget`], as one case
    /// rather than a property: it needs a 64 KiB frame per run.
    #[test]
    fn a_length_past_the_cap_is_refused_from_the_header_alone(
        kinds in prop::collection::vec(prop::sample::select(BUFFERED_TYPES.to_vec()), 1..4),
        lengths in prop::collection::vec(
            prop_oneof![
                2 => Just(MAX_FIELD_SECTION_SIZE + 1),
                2 => Just(VARINT_MAX),
                3 => (MAX_FIELD_SECTION_SIZE + 1)..=VARINT_MAX,
            ],
            1..4,
        ),
    ) {
        let budget = Arc::new(BufferBudget::default());

        for (kind, length) in kinds.iter().zip(lengths.iter().cycle()) {
            let mut header = BytesMut::new();
            frame::put_header(&mut header, *kind, *length);
            prop_assert!(header.len() <= 16, "a frame header is two varints");

            prop_assert_eq!(
                drive_with(&[header.to_vec()], &budget),
                vec![Step::Violation {
                    code: Code::H3_EXCESSIVE_LOAD.value(),
                    connection: false,
                }],
                "type {:#x} declaring {} bytes",
                kind,
                length
            );
        }
    }

    /// A `FrameReader` on a QUIC stream answers what its `FrameDecoder` did,
    /// plus RFC 9114 §7.1's verdict on a stream that ended inside a frame.
    ///
    /// The bridge between the two halves of this section, and the reason the
    /// in-process properties are allowed to stand for on-wire behaviour: the
    /// same bytes go to a real stream and to a decoder built by hand, and the
    /// only difference permitted between the two answers is the one thing a
    /// decoder cannot know -- that the peer has finished sending.
    ///
    //= https://www.rfc-editor.org/rfc/rfc9114#section-7.1
    //# When a stream terminates cleanly, if the last frame on the stream was
    //# truncated, this MUST be treated as a connection error of type
    //# H3_FRAME_ERROR.
    ///
    /// `FrameReader::new` is the permissive constructor, so `StreamKind::Control`
    /// is the decoder this compares against; the other kinds have no on-wire
    /// spelling a test binary can reach, which is what makes this property the
    /// whole of the tie between them.
    #[test]
    fn a_stream_reader_adds_only_the_end_of_stream_rule_to_the_decoder(
        bytes in frame_ish_bytes(),
    ) {
        let decoded = decode_chunks(StreamKind::Control, std::slice::from_ref(&bytes));

        let expected: Vec<Step> = decoded
            .iter()
            .map(|step| match step {
                Step::Incomplete => Step::Violation {
                    code: Code::H3_FRAME_ERROR.value(),
                    connection: true,
                },
                other => other.clone(),
            })
            .collect();

        prop_assert_eq!(drive(std::slice::from_ref(&bytes)), expected);
    }
}

proptest! {
    // No QUIC stream, no round trip: these run at the speed of the state
    // machine, which is why the default is three orders of magnitude above the
    // wire properties above.
    #![proptest_config(config(4096))]

    /// A frame type that may not appear on this stream is refused from its
    /// header alone, at every length, wherever the chunk boundaries fall.
    ///
    /// The ordering is what this pins, and it is load-bearing in both
    /// directions. A frame type refused for *where it is* is a connection error
    /// (RFC 9114 §7.2.3, §7.2.4, §7.2.5, §7.2.7 and §4.1 each say so for one of
    /// them, and §4.4 for a tunnel), while a declared length past what this
    /// server buffers is a *stream* error answered with 431. So a SETTINGS frame
    /// on a request stream declaring 2^62-1 bytes must earn the first verdict
    /// and not the second: answering a MUST-close with a 431 would leave the
    /// connection running, and the peer would have learnt that a frame it may
    /// never send is merely too big.
    ///
    /// Not one byte of payload is ever written, so a decoder that waited for it
    /// would answer `Incomplete` here rather than refusing.
    #[test]
    fn a_frame_the_stream_may_not_carry_is_refused_from_its_header(
        kind in prop::sample::select(
            vec![StreamKind::Request, StreamKind::Tunnel, StreamKind::Response],
        ),
        choice in any::<u8>(),
        length in prop_oneof![
            3 => any_varint(),
            2 => prop::sample::select(vec![
                0, 1, MAX_FIELD_SECTION_SIZE - 1, MAX_FIELD_SECTION_SIZE,
                MAX_FIELD_SECTION_SIZE + 1, VARINT_MAX,
            ]),
        ],
        before in prop::collection::vec(any_allowed_frame_spec(), 0..3),
        cuts in prop::collection::vec(any::<u16>(), 0..6),
    ) {
        let refused = refused_on(kind);
        let refused_kind = refused[usize::from(choice) % refused.len()];

        // A response stream refuses DATA too, so only skipped types may come
        // before the frame under test there.
        let before: Vec<FrameSpec> = before
            .into_iter()
            .filter(|spec| kind != StreamKind::Response || spec.kind != frame::DATA)
            .collect();

        let mut bytes = frame_bytes(&before);
        let mut header = BytesMut::new();
        frame::put_header(&mut header, refused_kind, length);
        bytes.extend_from_slice(&header);

        let mut expected = expected_steps(&before);
        expected.push(frame_unexpected());
        let expected = normalise(expected);

        for (spelling, chunks) in [
            ("whole", vec![bytes.clone()]),
            ("byte at a time", bytes.iter().map(|byte| vec![*byte]).collect()),
            ("cut", split_at(&bytes, &cuts)),
        ] {
            prop_assert_eq!(
                decode_chunks(kind, &chunks),
                expected.clone(),
                "{:?}: type {:#x} of {} bytes, {}",
                kind, refused_kind, length, spelling
            );
        }

        // The complement, and the reason this is a rule about the stream rather
        // than about the frame: the very same bytes on the peer's control stream
        // are never refused for the type they name.
        let control = decode_chunks(StreamKind::Control, &[bytes]);
        prop_assert!(
            !control.contains(&frame_unexpected()),
            "type {:#x} of {} bytes belongs on the control stream: {:?}",
            refused_kind, length, control
        );
    }

    /// Answering the CONNECT narrows the stream to DATA, and does it from the
    /// frame header.
    ///
    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.4
    //# Receipt of any other known frame type MUST be treated as a connection
    //# error of type H3_FRAME_UNEXPECTED.
    ///
    /// The transition is the subject, so the two runs share every byte and
    /// differ only in whether the CONNECT was answered between them. HEADERS is
    /// the type that tells them apart: a request stream is made of it, and a
    /// tunnel may not carry one -- which is what stops a peer holding this
    /// connection's buffering budget in field sections on a stream that is
    /// carrying a socket.
    #[test]
    fn answering_the_connect_narrows_the_stream_to_data_frames(
        kind in prop::sample::select(
            KNOWN_TYPES.iter().copied().filter(|kind| *kind != frame::DATA).collect::<Vec<u64>>(),
        ),
        block in payload(96),
        body in payload(96),
        length in prop_oneof![
            3 => any_varint(),
            2 => prop::sample::select(vec![0, 1, MAX_FIELD_SECTION_SIZE, VARINT_MAX]),
        ],
        cuts in prop::collection::vec(any::<u16>(), 0..6),
    ) {
        let request = frame_bytes(&[FrameSpec { kind: frame::HEADERS, payload: block.clone() }]);

        let mut tail = frame_bytes(&[FrameSpec { kind: frame::DATA, payload: body.clone() }]);
        let mut header = BytesMut::new();
        frame::put_header(&mut header, kind, length);
        tail.extend_from_slice(&header);

        let request = split_at(&request, &cuts);
        let tail = split_at(&tail, &cuts);

        prop_assert_eq!(
            through_connect(true, &request, &tail),
            vec![Step::Headers(block.clone()), Step::Data(body.clone()), frame_unexpected()],
            "type {:#x} of {} bytes after the CONNECT completed",
            kind, length
        );

        // Without the transition the same bytes get the request stream's rules,
        // which refuse five of the six types and accept a field section.
        let open = through_connect(false, &request, &tail);
        if refused_on(StreamKind::Request).contains(&kind) {
            prop_assert_eq!(
                open,
                vec![Step::Headers(block), Step::Data(body), frame_unexpected()],
                "type {:#x} is refused on a request stream too",
                kind
            );
        } else {
            prop_assert!(
                !open.contains(&frame_unexpected()),
                "type {:#x} of {} bytes belongs on a request stream: {:?}",
                kind, length, open
            );
        }
    }

    /// Where the chunks fall changes nothing, on any stream kind: the same bytes
    /// whole, a byte at a time, and cut at generated offsets all decode alike.
    ///
    /// The property the wire runs could only approximate, since quinn chooses
    /// how a write is packetised and a single `write_all` may still arrive in
    /// pieces. Here the pieces are the test's, and "a byte at a time" is a
    /// spelling the wire has no way to ask for -- which is the case where a
    /// frame header straddles every boundary it has.
    #[test]
    fn frame_decoding_never_depends_on_where_the_chunks_fall(
        bytes in frame_ish_bytes(),
        kind in any_stream_kind(),
        cuts in prop::collection::vec(any::<u16>(), 0..8),
    ) {
        let whole = decode_chunks(kind, std::slice::from_ref(&bytes));

        let bytewise: Vec<Vec<u8>> = bytes.iter().map(|byte| vec![*byte]).collect();
        prop_assert_eq!(decode_chunks(kind, &bytewise), whole.clone(), "{:?}", kind);
        prop_assert_eq!(
            decode_chunks(kind, &split_at(&bytes, &cuts)),
            whole.clone(),
            "{:?}, cuts {:?}",
            kind, cuts
        );

        // A run says one terminal thing, at the end, whatever it was fed.
        let terminal = whole
            .iter()
            .filter(|step| matches!(
                step,
                Step::End | Step::Incomplete | Step::Violation { .. } | Step::Broken
            ))
            .count();
        prop_assert_eq!(terminal, 1, "{:?}", whole);

        for step in &whole {
            // Nothing handed back may be past the per-frame cap, which is on the
            // *declared* length: a larger field section would mean the check
            // that bounds an unauthenticated peer's memory had been skipped.
            if let Step::Headers(block) = step {
                prop_assert!(
                    block.len() as u64 <= MAX_FIELD_SECTION_SIZE,
                    "a {}-byte HEADERS frame came back",
                    block.len()
                );
            }
        }
    }

    /// What a decoder has already answered, more bytes never take back.
    ///
    /// An incremental decoder is only useful if its answers are final: this
    /// server hands DATA payload straight into a socket as it arrives, and a
    /// frame the decoder later decided it had misread is a frame whose bytes are
    /// already gone. So every prefix of an input must answer a prefix of what
    /// the whole input answers -- with the one allowance that a run cut inside a
    /// DATA frame has reported fewer of that frame's bytes, which is the same
    /// thing said about the payload rather than the item.
    ///
    /// It follows that a refusal is final too, which is the half that matters
    /// for the connection errors above: bytes after a violation cannot turn it
    /// into anything else, because the violation is the last thing either run
    /// says.
    #[test]
    fn more_bytes_never_revoke_what_a_decoder_has_already_answered(
        bytes in frame_ish_bytes(),
        kind in any_stream_kind(),
        cut in any::<u16>(),
    ) {
        let cut = usize::from(cut) % (bytes.len() + 1);
        let whole = decode_chunks(kind, std::slice::from_ref(&bytes));

        let mut answered = decode_chunks(kind, &[bytes[..cut].to_vec()]);
        // `End` and `Incomplete` are statements about the input stopping where
        // it did, not about the frames; they are what the extra bytes revise.
        if matches!(answered.last(), Some(Step::End | Step::Incomplete)) {
            answered.pop();
        }

        prop_assert!(
            is_answer_prefix(&answered, &whole),
            "{:?} cut at {}: {:?} is not what {:?} had said by then",
            kind, cut, answered, whole
        );
    }
}

/// Refusing a frame charges the connection's buffering budget nothing.
///
/// How the peak is checked without reading a counter: `BufferBudget::held` is
/// `#[cfg(test)]`-private, so instead a budget that has just refused sixty-four
/// frames declaring 2^62-1 bytes each is handed a HEADERS frame of exactly the
/// largest size it allows. That frame is 64 KiB of a 1 MiB budget and must be
/// accepted, which it cannot be if the refusals had charged anything like what
/// they declared. Sixty-four of them is four times the budget at the largest
/// *allowed* length, and sixteen would already fill it, so even a refusal that
/// charged only the cap rather than the declared length would show up here.
///
/// The refusals are made twice. Over the wire each reader is dropped before
/// the next starts, and a dropped decoder gives back what it charged, so that
/// half shows only that nothing outlives a refused stream. The second half
/// keeps sixty-four refusing decoders alive while the full frame arrives on
/// another, so a charge held for as long as the refused stream lives fails it
/// too. Those decoders are of the kind `FrameReader::new` builds, so they
/// refuse each frame the way the wire half does.
///
/// One case rather than a property: it writes 64 KiB, which is not something to
/// repeat twenty thousand times.
#[test]
fn refusing_frames_never_charges_the_connections_budget() {
    let budget = Arc::new(BufferBudget::default());

    for kind in BUFFERED_TYPES.iter().cycle().take(64) {
        let mut header = BytesMut::new();
        frame::put_header(&mut header, *kind, VARINT_MAX);
        assert_eq!(
            drive_with(&[header.to_vec()], &budget),
            vec![Step::Violation {
                code: Code::H3_EXCESSIVE_LOAD.value(),
                connection: false,
            }],
            "type {kind:#x}"
        );
    }

    let block = pattern(MAX_FIELD_SECTION_SIZE as usize, 0x5a);
    let mut full = BytesMut::new();
    frame::put_header(&mut full, frame::HEADERS, MAX_FIELD_SECTION_SIZE);
    full.put_slice(&block);

    assert_eq!(
        drive_with(&[full.to_vec()], &budget),
        vec![Step::Headers(block.clone()), Step::End],
        "the refused frames must not have charged the connection's budget"
    );

    let refused: Vec<FrameDecoder> = BUFFERED_TYPES
        .iter()
        .cycle()
        .take(64)
        .map(|kind| {
            let mut header = BytesMut::new();
            frame::put_header(&mut header, *kind, VARINT_MAX);
            let mut decoder = FrameDecoder::new(StreamKind::Control, Arc::clone(&budget));
            let mut steps = Vec::new();
            feed(&mut decoder, &[header.to_vec()], &mut steps);
            assert_eq!(
                steps,
                vec![Step::Violation {
                    code: Code::H3_EXCESSIVE_LOAD.value(),
                    connection: false,
                }],
                "type {kind:#x}"
            );
            decoder
        })
        .collect();

    let mut decoder = FrameDecoder::new(StreamKind::Control, Arc::clone(&budget));
    let mut steps = Vec::new();
    feed(&mut decoder, &[full.to_vec()], &mut steps);
    let steps = normalise(steps);
    // Summarised, because the block is 64 KiB.
    let seen: Vec<String> = steps
        .iter()
        .map(|step| match step {
            Step::Headers(bytes) => format!("Headers({} bytes)", bytes.len()),
            other => format!("{other:?}"),
        })
        .collect();
    assert!(
        steps == [Step::Headers(block)],
        "the {} refused decoders still alive must hold no charge on the \
         connection's budget, and the full frame was answered with {seen:?}",
        refused.len()
    );
}

/// A DATA frame declaring 2^62-1 bytes is *not* refused: it is streamed, so
/// there is nothing to allocate and nothing to bound.
///
/// The complement of the property above, and the reason that property names the
/// six buffered types rather than "every type": DATA is the one frame whose
/// declared length this server never has to hold, so the cap does not apply to
/// it. What ends the stream is the peer stopping mid-frame, which RFC 9114 §7.1
/// makes H3_FRAME_ERROR.
#[test]
fn a_data_frame_declaring_the_whole_varint_range_is_streamed_not_refused() {
    let mut bytes = BytesMut::new();
    frame::put_header(&mut bytes, frame::DATA, VARINT_MAX);
    bytes.put_slice(b"only these");

    assert_eq!(
        drive(&[bytes.to_vec()]),
        vec![
            Step::Data(b"only these".to_vec()),
            Step::Violation {
                code: Code::H3_FRAME_ERROR.value(),
                connection: true,
            },
        ]
    );
}
