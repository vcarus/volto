use super::*;

/// What the server told this client in its SETTINGS and GOAWAY.
///
/// Written by the connection task, read by [`SendRequest::send_request`]. Both values change the
/// client's own behaviour, which is why they are kept at all: everything else the server advertises
/// is validated by the codec and dropped.
#[derive(Debug)]
pub(super) struct Peer {
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`.
    ///
    /// RFC 9114 §4.2.2: "An implementation that has received this parameter SHOULD NOT send an HTTP
    /// message header that exceeds the indicated size, as the peer will likely refuse to process
    /// it."
    ///
    /// Until the server's SETTINGS arrive it holds the limit this server advertises, which is our
    /// rule and not the RFC's default of no limit. A test's first request is then judged the same
    /// way as its later ones.
    pub(super) max_field_section_size: AtomicU64,
    /// The identifier the server's GOAWAY carried, or [`NO_GOAWAY`].
    ///
    /// No valid 62-bit QUIC varint equals [`NO_GOAWAY`], so this single atomic also answers
    /// [`Self::closing`]. Kept because the identifier is the part a test can hold the server to:
    /// it names the first request that will be rejected, and `it_shutdown` opens a stream past it
    /// to prove the server really rejects it rather than trusting this client's own bookkeeping.
    pub(super) goaway: AtomicU64,
    /// The first rule the server broke on its unidirectional streams, if it broke one.
    ///
    /// Recorded as well as panicked with, because a panic inside a spawned task is caught by tokio
    /// and stored in a `JoinHandle` nobody awaits: the message would be printed and the test would
    /// still pass. [`Peer::check`] says where it is raised again.
    fault: Mutex<Option<String>>,
    /// Fast-path flag published under `fault`'s lock once the first fault is recorded, avoiding
    /// mutex acquisition on passing [`Peer::check`] and [`Peer::check_at`] calls.
    has_fault: AtomicBool,
    /// Whether the server's first control stream has been seen.
    ///
    /// RFC 9114 §6.2.1 allows exactly one control stream per connection, so a second one is a
    /// fault. The first stream sets this; every later one is recorded rather than read as if it
    /// were the first.
    control_seen: AtomicBool,
    /// Whether the server's QPACK encoder stream has been seen.
    ///
    /// RFC 9204 §4.2 allows at most one of each QPACK stream type, so a second one is a fault, as
    /// for [`Self::control_seen`].
    encoder_seen: AtomicBool,
    /// Whether the server's QPACK decoder stream has been seen.
    decoder_seen: AtomicBool,
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            max_field_section_size: AtomicU64::new(volto::h3::MAX_FIELD_SECTION_SIZE),
            goaway: AtomicU64::new(NO_GOAWAY),
            fault: Mutex::new(None),
            has_fault: AtomicBool::new(false),
            control_seen: AtomicBool::new(false),
            encoder_seen: AtomicBool::new(false),
            decoder_seen: AtomicBool::new(false),
        }
    }
}

impl Peer {
    /// Whether the server has sent a valid GOAWAY frame.
    pub(super) fn closing(&self) -> bool {
        self.goaway.load(Ordering::Relaxed) != NO_GOAWAY
    }

    /// Records that the server broke `rule` on a unidirectional stream, and panics.
    ///
    /// Only the first rule is kept: everything after a broken critical stream is a consequence of
    /// it, and the first one is what a reader needs.
    fn broke(&self, rule: String) -> ! {
        // Released before panicking, so the panic does not poison the mutex and turn every later
        // `check` into a confusing second failure.
        {
            let mut fault = self.fault.lock().expect("fault lock");
            if fault.is_none() {
                *fault = Some(rule.clone());
                self.has_fault.store(true, Ordering::Release);
            }
        }
        panic!("{rule}");
    }

    /// [`Self::broke`], unless the connection has closed: every stream ends with its connection,
    /// and that ending is not a fault.
    fn broke_unless_closed(&self, quic: &quicapi::Connection, rule: impl Into<String>) {
        if quic.close_reason().is_none() {
            self.broke(rule.into());
        }
    }

    /// Panics if the server has already broken a unidirectional-stream rule.
    ///
    /// Called at every request and response boundary, after every data read, and at [`H3Client`]
    /// teardown, which is the last place a fault recorded after the test's final exchange can fail
    /// the test. [`H3Client::closed_by_server`] makes the same check once the server's streams have
    /// been read to their end.
    #[track_caller]
    pub fn check(&self) {
        if !self.has_fault.load(Ordering::Acquire) {
            return;
        }
        if let Some(rule) = self.fault.lock().expect("fault lock").as_deref() {
            panic!("{rule}");
        }
    }

    /// [`Self::check`] for a caller inside a future, which names the test that awaited it. See
    /// [`H3Client::closed_by_server`].
    pub(super) fn check_at(&self, caller: &Location<'_>) {
        if !self.has_fault.load(Ordering::Acquire) {
            return;
        }
        if let Some(rule) = self.fault.lock().expect("fault lock").as_deref() {
            panic!("{rule}; judged at {caller}");
        }
    }
}

/// Accepts the server's unidirectional streams for the life of the connection.
///
/// The control stream is read for as long as it lasts, which is not optional: RFC 9114 §6.2.1
/// forbids a receiver from asking the sender to close it, and a dropped [`quinn::RecvStream`] sends
/// `STOP_SENDING`. It is also where the two pieces of server state this client acts on come from.
///
/// Returns only after every stream task has returned, which is what [`H3Client::closed_by_server`]
/// waits for. That wait is bounded by the connection: once it has ended, each task reads what had
/// arrived and then meets the connection error.
pub(super) async fn drive(quic: quicapi::Connection, peer: Arc<Peer>) {
    let mut streams = JoinSet::new();

    while let Ok(recv) = quic.accept_uni().await {
        while streams.try_join_next().is_some() {}
        streams.spawn(serve_uni(recv, peer.clone(), quic.clone()));
    }

    while streams.join_next().await.is_some() {}
}

/// Dispatches one of the server's unidirectional streams by its type.
///
/// A stream that ends before its type is not a fault, and is left alone. RFC 9114 §6.2.1 allows
/// exactly one control stream, so a second one is recorded rather than read as if it were the
/// first. The two QPACK streams are held to RFC 9204 §4.2 by [`read_qpack`]. A push stream is a
/// fault, because this client never sends MAX_PUSH_ID. Reserved and unknown types are drained.
async fn serve_uni(mut recv: quicapi::RecvStream, peer: Arc<Peer>, quic: quicapi::Connection) {
    //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2
    //# A sender can close or reset a unidirectional stream unless otherwise
    //# specified.  A receiver MUST tolerate unidirectional streams being
    //# closed or reset prior to the reception of the unidirectional stream
    //# header.
    let Some(stream_type) = read_varint(&mut recv).await else {
        return;
    };

    match stream_type {
        STREAM_CONTROL => {
            if peer.control_seen.swap(true, Ordering::Relaxed) {
                peer.broke("the server opened a second control stream".into());
            }
            read_control(recv, peer, quic).await
        }
        STREAM_QPACK_ENCODER | STREAM_QPACK_DECODER => {
            read_qpack(recv, stream_type, peer, quic).await;
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-4.6
        //# A client MUST treat receipt of a push stream as a connection
        //# error of type H3_ID_ERROR when no MAX_PUSH_ID frame has been sent or
        //# when the stream references a push ID that is greater than the maximum
        //# push ID.
        STREAM_PUSH => {
            peer.broke(
                "the server opened a push stream, but this client never sent MAX_PUSH_ID, \
                 which is H3_ID_ERROR"
                    .into(),
            );
        }

        // Reserved and unknown types: drained rather than stopped, so the server never sees this
        // client refuse a stream it opened.
        _ => drain(recv).await,
    }
}

/// Reads one of the server's QPACK streams until the connection ends, holding it to the rules
/// RFC 9204 states for one.
///
/// Recorded as faults: a second stream of the same type, the stream ending or being reset while the
/// connection lives, and any instruction this client's settings make illegal. A stream that ends
/// because the connection itself has ended is not a fault, as in [`read_control`].
///
/// Which instructions are legal follows from the zero table capacity both sides advertise. On the
/// encoder stream only Set Dynamic Table Capacity with a capacity of 0 is legal, and its only
/// encoding is the byte `0x20`: an insert needs room in the table, a duplicate needs an entry, and
/// any other capacity exceeds the limit (RFC 9204 §3.2.3). On the decoder stream only Stream
/// Cancellation is legal: this client never sends a field section with a non-zero Required Insert
/// Count, so a Section Acknowledgment refers to nothing, and an Insert Count Increment counts
/// inserts that never happened (RFC 9204 §4.4.1, §4.4.3).
async fn read_qpack(
    mut recv: quicapi::RecvStream,
    stream_type: u64,
    peer: Arc<Peer>,
    quic: quicapi::Connection,
) {
    let (name, seen) = if stream_type == STREAM_QPACK_ENCODER {
        ("encoder", &peer.encoder_seen)
    } else {
        ("decoder", &peer.decoder_seen)
    };

    //= https://www.rfc-editor.org/rfc/rfc9204#section-4.2
    //# Receipt of a second instance of either stream type MUST be
    //# treated as a connection error of type H3_STREAM_CREATION_ERROR.
    if seen.swap(true, Ordering::Relaxed) {
        peer.broke(format!(
            "the server opened a second QPACK {name} stream, which is H3_STREAM_CREATION_ERROR"
        ));
    }

    // Whether the last decoder-stream byte left a prefix integer unfinished (RFC 9204 §4.1.1): a
    // continuation byte has its top bit set.
    let mut continuing = false;

    loop {
        let chunk = match recv.read_chunk(usize::MAX, true).await {
            Ok(Some(chunk)) => chunk,

            //= https://www.rfc-editor.org/rfc/rfc9204#section-4.2
            //# Closure of either unidirectional stream type MUST be treated as a
            //# connection error of type H3_CLOSED_CRITICAL_STREAM.
            Ok(None) | Err(_) => {
                peer.broke_unless_closed(
                    &quic,
                    format!(
                        "the server closed or reset its QPACK {name} stream, which is \
                         H3_CLOSED_CRITICAL_STREAM"
                    ),
                );
                return;
            }
        };

        for &byte in &chunk.bytes {
            if stream_type == STREAM_QPACK_ENCODER {
                //= https://www.rfc-editor.org/rfc/rfc9204#section-4.3.1
                //# The decoder MUST treat a new dynamic table capacity
                //# value that exceeds this limit as a connection error of type
                //# QPACK_ENCODER_STREAM_ERROR.
                if byte != 0x20 {
                    peer.broke(format!(
                        "the server wrote {byte:#04x} on its QPACK encoder stream, and with a \
                         table capacity of 0 the only legal instruction is 0x20"
                    ));
                }
            } else if continuing {
                continuing = byte & 0x80 != 0;
            } else if byte & 0xc0 == 0x40 {
                // Stream Cancellation: '01' and a 6-bit prefix stream id.
                continuing = byte & 0x3f == 0x3f;
            } else {
                peer.broke(format!(
                    "the server wrote {byte:#04x} on its QPACK decoder stream, which is not a \
                     Stream Cancellation and refers to a table this client never used"
                ));
            }
        }
    }
}

/// Reads the server's control stream until the connection ends, holding it to the rules RFC 9114
/// states for one.
///
/// Every connection this suite opens runs through here, so these are assertions the whole suite
/// carries. Unknown and reserved-for-greasing types stay ignored, because §9 requires exactly that.
///
/// Also recorded as faults: a second control stream, a control stream that the server closes at a
/// frame boundary, and one that ends in the middle of a frame, unless the connection has ended
/// ([`Peer::broke_unless_closed`]).
async fn read_control(mut recv: quicapi::RecvStream, peer: Arc<Peer>, quic: quicapi::Connection) {
    const MID_FRAME: &str = "the server's control stream ended in the middle of a frame";
    let mut settings_seen = false;

    loop {
        let kind = match read_varint_or_end(&mut recv).await {
            VarintRead::Value(kind) => kind,
            //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
            //# If either control stream is closed at any point, this MUST be
            //# treated as a connection error of type H3_CLOSED_CRITICAL_STREAM.
            VarintRead::EndedBefore => {
                peer.broke_unless_closed(
                    &quic,
                    "the server closed its control stream at a frame boundary, which is \
                     H3_CLOSED_CRITICAL_STREAM",
                );
                return;
            }
            VarintRead::EndedInside => {
                peer.broke_unless_closed(&quic, MID_FRAME);
                return;
            }
        };
        let Some(length) = read_varint(&mut recv).await else {
            peer.broke_unless_closed(&quic, MID_FRAME);
            return;
        };
        if length > MAX_CONTROL_FRAME {
            peer.broke(format!(
                "the server sent a {length}-byte frame of type {kind:#x} on its control stream, \
                 past the {MAX_CONTROL_FRAME} bytes this client will read"
            ));
        }

        let mut payload = vec![0u8; length as usize];
        if recv.read_exact(&mut payload).await.is_err() {
            peer.broke_unless_closed(&quic, MID_FRAME);
            return;
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
        //# Each side MUST initiate a single control stream at the beginning of
        //# the connection and send its SETTINGS frame as the first frame on
        //# this stream.
        //
        // "Any other frame type" includes an unknown one: §9 makes the point explicitly, that an
        // unknown frame "does not satisfy that requirement".
        if !settings_seen && kind != frame::SETTINGS {
            peer.broke(format!(
                "the server's control stream opened with frame type {kind:#x} rather than SETTINGS"
            ));
        }

        match kind {
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4
            //# A SETTINGS frame MUST be sent as the first frame of each control
            //# stream (see Section 6.2.1) by each peer, and it MUST NOT be sent
            //# subsequently.
            frame::SETTINGS if settings_seen => {
                peer.broke("the server sent a second SETTINGS frame on its control stream".into());
            }
            frame::SETTINGS => {
                settings_seen = true;
                match validate_settings(&payload) {
                    Ok(Some(size)) => {
                        peer.max_field_section_size.store(size, Ordering::Relaxed);
                    }
                    Ok(None) => {}
                    Err(reason) => peer.broke(reason),
                }
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.1
            //# DATA frames MUST be associated with an HTTP request or response.
            //# If a DATA frame is received on a control stream, the recipient
            //# MUST respond with a connection error of type
            //# H3_FRAME_UNEXPECTED.

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.2
            //# HEADERS frames can only be sent on request streams or push
            //# streams. If a HEADERS frame is received on a control stream, the
            //# recipient MUST respond with a connection error of type
            //# H3_FRAME_UNEXPECTED.

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5
            //# If a PUSH_PROMISE frame is received on the control stream, the
            //# client MUST respond with a connection error of type
            //# H3_FRAME_UNEXPECTED.
            frame::DATA | frame::HEADERS | frame::PUSH_PROMISE => {
                peer.broke(format!(
                    "the server sent frame type {kind:#x}, which belongs on a request stream, \
                     on its control stream"
                ));
            }

            kind if RESERVED_HTTP2_TYPES.contains(&kind) => {
                peer.broke(format!(
                    "the server sent frame type {kind:#x}, reserved because HTTP/2 used it"
                ));
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.7
            //# A server MUST NOT send a MAX_PUSH_ID frame. A client MUST treat
            //# the receipt of a MAX_PUSH_ID frame as a connection error of type
            //# H3_FRAME_UNEXPECTED.
            frame::MAX_PUSH_ID => {
                peer.broke(
                    "the server sent MAX_PUSH_ID on its control stream (RFC 9114 §7.2.7)".into(),
                );
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.3
            // No push ID is ever authorized by this client, so CANCEL_PUSH is always H3_ID_ERROR.
            frame::CANCEL_PUSH => {
                peer.broke(
                    "the server sent CANCEL_PUSH when no push ID was authorized (RFC 9114 §7.2.3)"
                        .into(),
                );
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-5.2
            //# Requests or pushes with the indicated identifier or greater are
            //# rejected (Section 4.1.1) by the sender of the GOAWAY.
            //
            // Every request this client could still open would be past it: the identifier is the
            // next stream it has not used yet. The identifier itself is recorded so a test can open
            // a stream past it and hold the server to that sentence on the wire.
            frame::GOAWAY => match peek_varint(&payload) {
                None => peer.broke("the server sent a truncated GOAWAY frame".into()),
                Some((_, used)) if used != payload.len() => peer.broke(format!(
                    "the server sent a GOAWAY frame with {} trailing bytes",
                    payload.len() - used
                )),
                Some((identifier, _)) if identifier % 4 != 0 => peer.broke(format!(
                    "the server sent a GOAWAY with non-client-bidirectional stream ID {identifier}"
                )),
                Some((identifier, _)) => {
                    let previous = peer.goaway.load(Ordering::Relaxed);
                    if previous != NO_GOAWAY && identifier > previous {
                        peer.broke(format!(
                            "the server sent an increasing GOAWAY stream ID ({identifier} > {previous})"
                        ));
                    }
                    peer.goaway.store(identifier, Ordering::Relaxed);
                }
            },

            //= https://www.rfc-editor.org/rfc/rfc9114#section-9
            //# Implementations MUST ignore unknown or unsupported values in all
            //# extensible protocol elements.
            _ => {}
        }
    }
}

/// Validates a server SETTINGS payload per RFC 9114 §7.2.4 and returns
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` if present.
fn validate_settings(mut payload: &[u8]) -> Result<Option<u64>, String> {
    let mut seen = std::collections::HashSet::new();
    let mut max_field = None;
    while !payload.is_empty() {
        let Some((identifier, used)) = peek_varint(payload) else {
            return Err("the server sent a SETTINGS frame with a truncated identifier".into());
        };
        payload = &payload[used..];
        let Some((value, used)) = peek_varint(payload) else {
            return Err(format!(
                "the server sent a SETTINGS frame with a truncated value for {identifier:#x}"
            ));
        };
        payload = &payload[used..];
        if (0x02..=0x05).contains(&identifier) {
            return Err(format!(
                "the server sent reserved HTTP/2 setting identifier {identifier:#x}"
            ));
        }
        if !seen.insert(identifier) {
            return Err(format!(
                "the server sent duplicate setting identifier {identifier:#x}"
            ));
        }
        if identifier == SETTING_MAX_FIELD_SECTION_SIZE {
            max_field = Some(value);
        }
    }
    Ok(max_field)
}

/// Reads one QUIC variable-length integer from a stream (RFC 9000 §16).
///
/// `None` when the stream ends, or is reset, before the whole integer has arrived.
/// [`read_varint_or_end`] tells the two places it can end apart.
async fn read_varint(recv: &mut quicapi::RecvStream) -> Option<u64> {
    match read_varint_or_end(recv).await {
        VarintRead::Value(value) => Some(value),
        VarintRead::EndedBefore | VarintRead::EndedInside => None,
    }
}

/// What [`read_varint_or_end`] found.
enum VarintRead {
    /// A whole integer.
    Value(u64),
    /// The stream ended, or was reset, before the integer's first byte.
    EndedBefore,
    /// The stream ended, or was reset, after the first byte and before the last.
    EndedInside,
}

/// Reads one QUIC variable-length integer, and says where the stream ended if it did.
///
/// Only the length has to be worked out here -- it is in the first byte's two most significant bits
/// -- after which the bytes go to `peek_varint`, the same shape the server's own `read_stream_type`
/// uses. `it_settings` keeps a reader of its own that decodes independently, for the frame Surge
/// disconnects over.
async fn read_varint_or_end(recv: &mut quicapi::RecvStream) -> VarintRead {
    let mut buf = [0u8; 8];
    if recv.read_exact(&mut buf[..1]).await.is_err() {
        return VarintRead::EndedBefore;
    }

    let length = 1usize << (buf[0] >> 6);
    if length > 1 && recv.read_exact(&mut buf[1..length]).await.is_err() {
        return VarintRead::EndedInside;
    }

    VarintRead::Value(peek_varint(&buf[..length]).expect("a whole varint").0)
}

/// Reads a stream to its end, discarding everything on it.
async fn drain(mut recv: quicapi::RecvStream) {
    while let Ok(Some(_)) = recv.read_chunk(usize::MAX, true).await {}
}
