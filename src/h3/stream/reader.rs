//! The receiving half of a request stream whose CONNECT has completed: a tunnel's body, and the
//! watch for the peer's reset.

use bytes::Bytes;

use super::answer;
use crate::h3::error::{Code, StreamError, Violation};
use crate::h3::frame::{self, FrameReader, Item};
use crate::h3::handle::Handle;
use crate::quicapi;

/// The receiving half of a split request stream.
pub struct Reader {
    handle: Handle,
    frames: FrameReader,
    /// A frame-layer error [`Self::try_recv_data`] found and has not reported.
    ///
    /// Kept rather than acted on, because the pieces handed out before it may not have reached the
    /// far side of the tunnel yet. [`Self::recv_data`] reports it the next time it is called, which
    /// a caller does only once it has dealt with those pieces. Boxed so live tunnels do not pay for
    /// a cold error payload on every `Reader`.
    deferred: Option<Box<frame::Error>>,
}

impl Reader {
    /// The receiving half of a request stream whose CONNECT has completed.
    ///
    /// Puts `frames` under RFC 9114 §4.4's rules first ([`FrameReader::connect_completed`]), so
    /// every tunnel's reader applies them whoever builds it:
    /// [`Stream::split`](super::Stream::split) on the server, and the client half once a 2xx has
    /// answered its CONNECT.
    pub(in crate::h3) fn for_tunnel(handle: Handle, mut frames: FrameReader) -> Self {
        frames.connect_completed();
        Self {
            handle,
            frames,
            deferred: None,
        }
    }

    /// Reads the next chunk of body data.
    ///
    /// `Ok(None)` means the peer finished its sending side: for a CONNECT tunnel, the client's FIN.
    ///
    /// Cancel-safe: every byte read is accounted for in `self` before this returns, so a caller may
    /// poll it inside a `select!` with a timeout, as a UDP session does.
    pub async fn recv_data(&mut self) -> Result<Option<Bytes>, StreamError> {
        if let Some(error) = self.deferred.take() {
            return Err(self.report(*error));
        }

        loop {
            let item = match self.frames.next().await {
                Ok(Some(item)) => item,
                Ok(None) => return Ok(None),
                Err(error) => return Err(self.report(error)),
            };

            match body_piece(item) {
                Ok(Some(data)) => return Ok(Some(data)),
                Ok(None) => {}
                Err(error) => return Err(self.report(error)),
            }
        }
    }

    /// The next chunk of body data if it can be decoded without waiting, from bytes this reader has
    /// already taken from quinn.
    ///
    /// The way to gather what one read took ([`frame::READ_AHEAD_CHUNKS`]) into one write: call
    /// [`Self::recv_data`] for the first piece, then this until it returns `None`.
    ///
    /// `None` means only that nothing more is ready. It never means the stream ended: the client's
    /// FIN, a reset and a lost connection are all reported by [`Self::recv_data`], after every
    /// piece that came before them. Like that method it never hands out an empty piece.
    ///
    /// A protocol violation found here is not reported here. It is kept and reported by the next
    /// [`Self::recv_data`], and this returns `None` until then. The pieces before the violation
    /// have been handed out by the time it is found, but the caller may not have written them yet;
    /// acting on the violation now, which can close the connection, would put it ahead of them.
    ///
    /// Does not take the connection's lock.
    pub(crate) fn try_recv_data(&mut self) -> Option<Bytes> {
        if self.deferred.is_some() {
            return None;
        }

        loop {
            let found = match self.frames.try_next() {
                Ok(Some(item)) => body_piece(item),
                Ok(None) => return None,
                Err(error) => Err(error),
            };

            match found {
                Ok(Some(data)) => return Some(data),
                Ok(None) => {}
                Err(error) => {
                    self.deferred = Some(Box::new(error));
                    return None;
                }
            }
        }
    }

    /// How long [`Reader::reset_by_peer`] may take to notice a reset that arrived while quinn held
    /// bytes of the stream that no read had taken.
    ///
    /// Only that case costs anything: a zero-length read cannot wait on a stream that has bytes to
    /// give, so the watcher looks again on a timer instead. A reset that lands while quinn has
    /// nothing of the stream wakes the waiting read at once. Bytes in the read-ahead do not count
    /// either way (see `FrameReader::readable`).
    ///
    /// 250 ms is an order of magnitude under the 2 s in which
    /// `tests/it_tcp.rs::a_client_reset_closes_a_target_that_stopped_reading` requires the target's
    /// close. Without a bound, a client that reset its request stream while its target had stopped
    /// reading would hold the target socket, its file descriptor and the tunnel slot for the life
    /// of the QUIC connection. A peer cannot stretch it: the timer is this server's, and sending
    /// more bytes only keeps the watcher on the same timer.
    const RESET_PEEK_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);

    /// Resolves when the peer resets this stream, with the reset as an error.
    ///
    /// [`Self::recv_data`] already reports a reset as the `Err` a read fails with, but only to a
    /// caller that is reading. A CONNECT tunnel spends much of its life not reading: with a chunk
    /// in hand and a target that has stopped taking bytes, the pump waits in a write instead, and
    /// nothing there watches the request stream. Such a write can select on this.
    ///
    /// It reports a reset and a lost connection, and never resolves for any other ending. A clean
    /// FIN and a stream this endpoint stopped both belong to the reading half, which is where a
    /// caller meets them; ending the wait here would turn one of them into an abort.
    ///
    /// # Why not `quinn::RecvStream::received_reset`
    ///
    /// `received_reset` registers a waker in quinn's single read slot on every poll that finds no
    /// reset, and a `select!` that drops the arm leaves the entry behind: a leak per tunnel in
    /// release builds, and a failed `debug_assert` in `RecvStream::drop` in debug builds once the
    /// stream was read to its end. A zero-length read registers only through quinn's read path, and
    /// quinn removes that entry when the stream becomes readable, so it is safe to abandon.
    /// `received_reset` must not be called anywhere under `src/`, and
    /// `nothing_calls_received_reset` in `tests/it_release_assets/source.rs` holds that.
    ///
    /// # What that costs
    ///
    /// A zero-length read waits only while the stream has nothing to give. With bytes already
    /// buffered it returns at once, and a stalled upload is in that state. So the wait there is a
    /// poll on a timer rather than a wake-up, and `RESET_PEEK_INTERVAL` bounds how late the reset
    /// is noticed. A reset that arrives while nothing is buffered needs no timer: it wakes the
    /// waiting read at once, as any read error would.
    ///
    /// # The read-ahead
    ///
    /// The zero-length read asks quinn alone (`FrameReader::readable` says what that leaves out). A
    /// reset found here is reported while the read-ahead may still hold bytes the client sent
    /// before it. The reading half would hand those out first; this reports only the reset, and a
    /// tunnel acting on it drops them with the rest of the stream. That matches quinn, which
    /// discards a reset stream's unread bytes.
    ///
    /// # A lost connection
    ///
    /// The end of the connection is reported too, as [`StreamError::Connection`], whatever state
    /// the stream is in. The zero-length read cannot be relied on for it: quinn reports the
    /// connection's error only to a read that finds nothing, so while bytes are waiting it keeps
    /// answering that they are, after the connection is gone. So every wait here also watches the
    /// connection's close. Without that, a tunnel whose write to its target is stalled outlives its
    /// connection until the tunnel's own stall bound, holding its target socket.
    ///
    /// Cancel-safe, so a `select!` may poll it and drop it repeatedly.
    pub async fn reset_by_peer(&mut self) -> StreamError {
        // Built once per call, so the connection's lock is taken for it once and not on every pass
        // of the timer below.
        let closed = self.handle.quic.closed();
        tokio::pin!(closed);
        // Lazily initialized on the first stalled-upload peek so non-stalled streams allocate no
        // timer state, then reset across subsequent peek ticks.
        let sleep: Option<tokio::time::Sleep> = None;
        tokio::pin!(sleep);

        loop {
            match self.frames.readable().await {
                // Bytes are waiting in quinn, so a read cannot wait on this stream and nothing will
                // wake it. Look again shortly.
                Ok(true) => {
                    let now = tokio::time::Instant::now();
                    let deadline = now.checked_add(Self::RESET_PEEK_INTERVAL).unwrap_or(now);
                    if let Some(active) = sleep.as_mut().as_pin_mut() {
                        active.reset(deadline);
                    } else {
                        sleep.set(Some(tokio::time::sleep_until(deadline)));
                    }
                    let active_sleep = sleep.as_mut().as_pin_mut().expect("just initialized");
                    tokio::select! {
                        () = active_sleep => {}
                        error = &mut closed => return StreamError::Connection(self.handle.interpret(error)),
                    }
                }

                // The peer finished and quinn has handed over everything it sent; the read-ahead
                // may still hold the last of it. That is not a reset and can no longer become one.
                Ok(false) => return StreamError::Connection(self.handle.interpret(closed.await)),

                Err(quicapi::ReadError::Reset(code)) => {
                    return StreamError::RemoteTerminate {
                        code: Code::new(code.into_inner()),
                    };
                }

                // The connection under the stream went away, which is an ending this half can
                // report: no reader is left to meet it either.
                Err(quicapi::ReadError::ConnectionLost(error)) => {
                    return StreamError::Connection(self.handle.interpret(error));
                }

                // A stream this endpoint has already stopped or finished with, and the
                // ordered/unordered mix-up that cannot happen here: nothing a tunnel acts on, short
                // of the connection's end.
                Err(_) => return StreamError::Connection(self.handle.interpret(closed.await)),
            }
        }
    }

    /// Asks the peer to stop sending on this stream.
    pub(crate) fn stop_receiving(&mut self, code: Code) {
        self.frames.stop(code);
    }

    /// Answers a frame-layer failure and reports it as a stream error.
    ///
    /// Only the receiving half is here, so nothing resets the response side: that is the caller's
    /// decision, and the tunnels make it differently for a client abort than for a target failure.
    fn report(&mut self, error: frame::Error) -> StreamError {
        answer(&self.handle, &mut self.frames, None, error)
    }
}

/// What one decoded item of a tunnel's body is to a [`Reader`]: a piece to hand out, nothing, or a
/// violation.
///
/// One function for [`Reader::recv_data`] and [`Reader::try_recv_data`], so the two cannot disagree
/// about which items surface.
fn body_piece(item: Item) -> Result<Option<Bytes>, frame::Error> {
    match item {
        // RFC 9114 §9's rule that unknown values are ignored, quoted in full in `super`.
        Item::Skipped { .. } => Ok(None),

        // An empty DATA frame is legal and says nothing, so it must not surface as `Some(empty)`: a
        // caller relaying the body would put a zero-length packet on the far side of the tunnel,
        // and a caller counting chunks would count one that carried nothing.
        Item::Data(data) if data.is_empty() => Ok(None),

        Item::Data(data) => Ok(Some(data)),

        // Unreachable: `frame::misplaced` refuses it from the header once `split` has run. The
        // verdict is repeated rather than relayed.
        Item::Frame(_) => Err(Violation::connection(
            Code::H3_FRAME_UNEXPECTED,
            frame::NON_DATA_FRAME_ON_A_TUNNEL,
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3::varint;
    use bytes::BytesMut;
    use std::assert_matches;

    // -----------------------------------------------------------------------
    // A tunnel's reader over a live QUIC stream
    // -----------------------------------------------------------------------

    use crate::h3::frame::loopback;

    /// The [`Reader`] a split request stream hands a tunnel, on the server side of `upload`.
    fn tunnel_reader(upload: &mut loopback::Upload) -> Reader {
        let handle = Handle::for_tests(upload.server.clone());
        let frames = FrameReader::on_request_stream(upload.take_recv(), handle.budget());
        Reader::for_tunnel(handle, frames)
    }

    /// Appends one frame of `kind` carrying `payload` to `wire`.
    fn push_frame(wire: &mut BytesMut, kind: u64, payload: &[u8]) {
        // A test length, far inside a `u64`.
        #[allow(clippy::as_conversions)]
        frame::put_header(wire, kind, payload.len() as u64);
        wire.extend_from_slice(payload);
    }

    /// The value `future` has without waiting, or `None` if it would wait.
    fn poll_once<F: std::future::Future>(future: std::pin::Pin<&mut F>) -> Option<F::Output> {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match future.poll(&mut cx) {
            std::task::Poll::Ready(value) => Some(value),
            std::task::Poll::Pending => None,
        }
    }

    /// One awaited read and then `try_recv_data` hand out the whole body, in order, with no empty
    /// piece, and in far fewer awaits than there are frames.
    ///
    /// The body mixes empty DATA frames and reserved frame types among the ordinary ones, because
    /// both are items the decoder produces that must not reach the tunnel as a piece.
    #[tokio::test]
    async fn try_recv_data_gathers_what_one_read_took_and_no_empty_piece() {
        const FRAMES: u8 = 120;
        let mut wire = BytesMut::new();
        let mut payload = Vec::new();
        for index in 0..FRAMES {
            let body = vec![index; 700];
            push_frame(&mut wire, frame::DATA, &body);
            push_frame(&mut wire, frame::DATA, b"");
            // 0x21 is the first reserved type of RFC 9114 §7.2.8.
            push_frame(&mut wire, 0x21, b"grease");
            payload.extend_from_slice(&body);
        }

        let mut upload = loopback::Upload::start(&wire).await;
        upload.send.finish().expect("finish the request stream");
        let mut reader = tunnel_reader(&mut upload);

        let mut delivered = Vec::new();
        let mut awaits = 0;
        while let Some(first) = tokio::time::timeout(loopback::TIMEOUT, reader.recv_data())
            .await
            .expect("the body must arrive")
            .expect("the body is well formed")
        {
            awaits += 1;
            assert!(!first.is_empty(), "an empty piece surfaced");
            delivered.extend_from_slice(&first);
            while let Some(more) = reader.try_recv_data() {
                assert!(!more.is_empty(), "an empty piece surfaced");
                delivered.extend_from_slice(&more);
            }
        }

        assert_eq!(delivered, payload, "every byte, in order");
        assert!(
            awaits < usize::from(FRAMES) / 4,
            "{awaits} awaited reads for {FRAMES} frames"
        );
    }

    /// A violation found while gathering is reported only after the pieces before it, and by
    /// `recv_data`.
    ///
    /// A HEADERS frame on a tunnel is a connection error (RFC 9114 §4.4). It sits behind ten DATA
    /// frames in the same read. `try_recv_data` hands out all ten and then nothing, and the
    /// connection is still open at that point: closing it is what reporting the violation does, and
    /// that must wait until the caller has written the ten. The next `recv_data` reports it.
    #[tokio::test]
    async fn a_violation_behind_data_is_reported_after_that_data() {
        let mut wire = BytesMut::new();
        let mut payload = Vec::new();
        for index in 0..10u8 {
            let body = vec![index; 1000];
            push_frame(&mut wire, frame::DATA, &body);
            payload.extend_from_slice(&body);
        }
        push_frame(&mut wire, frame::HEADERS, b"trailer");
        push_frame(&mut wire, frame::DATA, b"never relayed");

        let mut upload = loopback::Upload::start(&wire).await;
        let mut reader = tunnel_reader(&mut upload);

        let mut delivered = Vec::new();
        let first = reader
            .recv_data()
            .await
            .expect("the first piece is well formed")
            .expect("the first piece");
        delivered.extend_from_slice(&first);
        while let Some(more) = reader.try_recv_data() {
            delivered.extend_from_slice(&more);
        }

        assert_eq!(delivered, payload, "the ten frames before the violation");
        assert!(
            upload.server.close_reason().is_none(),
            "the violation was acted on before the data ahead of it was handed back"
        );
        assert!(
            reader.try_recv_data().is_none(),
            "nothing follows a violation"
        );

        let error = tokio::time::timeout(loopback::TIMEOUT, reader.recv_data())
            .await
            .expect("the kept violation needs no read")
            .expect_err("the violation must be reported");
        assert_matches!(
            error,
            StreamError::Connection(_),
            "expected a connection error, got {error}"
        );
        assert!(
            upload.server.close_reason().is_some(),
            "reporting a connection error closes the connection"
        );
    }

    /// A reset that arrives while the read-ahead holds the rest of the body, and quinn holds
    /// nothing, wakes the watcher at once.
    ///
    /// The watcher asks quinn with a zero-length read. The first awaited read took everything quinn
    /// had, so that read parks rather than finding bytes and going on the 250 ms timer, and the
    /// reset completes it. Polled by hand: a watcher on the timer would still be asleep on the
    /// second poll, so the answer does not depend on how fast the host is.
    #[tokio::test]
    async fn the_watcher_wakes_for_a_reset_while_the_read_ahead_holds_bytes() {
        let (wire, _) = loopback::numbered_frames(10, 1000);
        let mut upload = loopback::Upload::start(&wire).await;
        let mut reader = tunnel_reader(&mut upload);

        reader
            .recv_data()
            .await
            .expect("the first piece is well formed")
            .expect("the first piece");

        let watcher = reader.reset_by_peer();
        tokio::pin!(watcher);
        assert!(
            poll_once(watcher.as_mut()).is_none(),
            "nothing has been reset yet"
        );

        upload
            .send
            .reset(varint(Code::H3_REQUEST_CANCELLED))
            .expect("reset the request stream");
        upload.settle().await;

        let error = poll_once(watcher.as_mut())
            .expect("the reset must complete the parked read without a timer");
        assert_matches!(
            error,
            StreamError::RemoteTerminate { code } if code == Code::H3_REQUEST_CANCELLED,
            "expected the peer's reset, got {error}"
        );
    }

    /// The watcher reports a lost connection while quinn still holds bytes of the stream that no
    /// read has taken.
    ///
    /// That is the state of a tunnel whose write to its target is stalled, and there the
    /// zero-length read keeps answering that bytes are waiting after the connection is gone,
    /// because quinn looks at the connection's error only when a read finds nothing. A watcher that
    /// only asked again on its timer never ended, and held the tunnel and its target socket until
    /// the tunnel's own stall bound.
    #[tokio::test]
    async fn the_watcher_reports_a_lost_connection_while_quinn_holds_bytes() {
        let (wire, _) = loopback::numbered_frames(10, 1000);
        let mut upload = loopback::Upload::start(&wire).await;
        let mut reader = tunnel_reader(&mut upload);

        let watcher = reader.reset_by_peer();
        tokio::pin!(watcher);
        assert!(
            poll_once(watcher.as_mut()).is_none(),
            "nothing has ended yet"
        );

        upload.server.close(quicapi::VarInt::from_u32(0), b"gone");

        let error = tokio::time::timeout(loopback::TIMEOUT, watcher)
            .await
            .expect("the watcher must report the lost connection");
        assert_matches!(
            error,
            StreamError::Connection(_),
            "expected the lost connection, got {error}"
        );
    }

    /// After a local violation close (`Handle::fail`), `Reader::reset_by_peer` and
    /// `Reader::recv_data` must report `ConnectionError::Local` with the recorded violation code
    /// rather than `ConnectionError::Transport(LocallyClosed)`.
    #[tokio::test]
    async fn local_violation_close_is_reported_as_local_by_reader() {
        let mut upload = loopback::Upload::start(&[]).await;
        let mut reader = tunnel_reader(&mut upload);
        let _ = reader.handle.fail(Violation::connection(
            Code::H3_FRAME_UNEXPECTED,
            "bad frame",
        ));

        let err = tokio::time::timeout(loopback::TIMEOUT, reader.reset_by_peer())
            .await
            .expect("reset_by_peer resolves");
        assert_matches!(
            err,
            StreamError::Connection(crate::h3::error::ConnectionError::Local(ref v))
                if v.code() == Code::H3_FRAME_UNEXPECTED,
            "expected Local(H3_FRAME_UNEXPECTED), got {err}"
        );

        let err = tokio::time::timeout(loopback::TIMEOUT, reader.recv_data())
            .await
            .expect("recv_data resolves")
            .expect_err("recv_data fails on closed connection");
        assert_matches!(
            err,
            StreamError::Connection(crate::h3::error::ConnectionError::Local(ref v))
                if v.code() == Code::H3_FRAME_UNEXPECTED,
            "expected Local(H3_FRAME_UNEXPECTED), got {err}"
        );
    }
}
