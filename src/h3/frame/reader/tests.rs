use std::assert_matches;

use bytes::BytesMut;

use super::*;
use crate::h3::error::{ConnectionError, StreamError};
use crate::h3::frame::{DATA, Frame, HEADERS, put_header};

// -----------------------------------------------------------------------
// The reader over a live QUIC stream
// -----------------------------------------------------------------------

/// A tunnel's reader on the server side of `upload`.
fn tunnel_reader(recv: quicapi::RecvStream) -> FrameReader {
    let mut reader = FrameReader::on_request_stream(recv, BufferBudget::unshared());
    reader.connect_completed();
    reader
}

/// Reads DATA items into `delivered` until the reader stops, and returns how it stopped: `Ok(())`
/// for the clean end of the stream.
async fn read_body(reader: &mut FrameReader, delivered: &mut Vec<u8>) -> Result<(), Error> {
    loop {
        let item = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("the reader must not wait on bytes that are already here")?;
        match item {
            Some(Item::Data(data)) => delivered.extend_from_slice(&data),
            Some(other) => panic!("expected only DATA, got {other:?}"),
            None => return Ok(()),
        }
    }
}

/// The chunks one read took from quinn are handed out in order, ahead of a reset the stream meets
/// afterwards.
///
/// The body and then the reset are each inside quinn on the server before the reader is asked for
/// them. quinn drops a stream's unread bytes when its reset arrives, so what comes out between the
/// first item and the reset is exactly what the first read took. A reader that takes one chunk per
/// read hands out a single chunk here, under 1.5 KB; one with a read-ahead hands out up to
/// `READ_AHEAD_CHUNKS` of them, every byte in the order it was sent, and only then reports the
/// reset.
#[tokio::test]
async fn chunks_one_read_took_are_delivered_before_a_later_reset() {
    let (wire, payload) = loopback::numbered_frames(48, 1000);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());

    let mut delivered = Vec::new();
    match reader.next().await.expect("the first item") {
        Some(Item::Data(data)) => delivered.extend_from_slice(&data),
        other => panic!("expected DATA, got {other:?}"),
    }

    upload
        .send
        .reset(crate::h3::varint(Code::H3_REQUEST_CANCELLED))
        .expect("reset the request stream");
    upload.settle().await;

    let error = read_body(&mut reader, &mut delivered)
        .await
        .expect_err("the reset must be reported");
    assert_matches!(
                error,
                Error::Stream(StreamError::RemoteTerminate { code }) if code.value() == 0x10c
            ,
            "expected the peer's reset, got {error:?}");

    assert_eq!(
        delivered,
        payload[..delivered.len()],
        "the bytes handed out must be the body's prefix, in order"
    );
    assert!(
        delivered.len() > 8 * 1024,
        "one read took {} bytes before the reset, which is a single chunk; \
             a read must take several",
        delivered.len()
    );
}

/// Before its CONNECT completes, a request stream is read one chunk at a time, as it always was.
///
/// The same sequence as above on a reader still in request mode, with reserved frames of 1000 bytes
/// in place of DATA, which a request stream refuses: what comes out before the reset is what one
/// chunk holds, under two of them. This is what keeps the read-ahead out of reach of a peer that
/// has not authenticated.
#[tokio::test]
async fn a_stream_whose_connect_has_not_completed_reads_one_chunk_at_a_time() {
    // Reserved types of RFC 9114 §7.2.8, a different one per frame so the order shows.
    let kinds: Vec<u64> = (0..48).map(|n| 0x1f * n + 0x21).collect();
    let mut wire = BytesMut::new();
    for kind in &kinds {
        put_header(&mut wire, *kind, 1000);
        wire.extend_from_slice(&[0; 1000]);
    }
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = FrameReader::on_request_stream(upload.take_recv(), BufferBudget::unshared());

    let mut skipped = Vec::new();
    match reader.next().await.expect("the first item") {
        Some(Item::Skipped { kind }) => skipped.push(kind),
        other => panic!("expected a skipped frame, got {other:?}"),
    }

    upload
        .send
        .reset(crate::h3::varint(Code::H3_REQUEST_CANCELLED))
        .expect("reset the request stream");
    upload.settle().await;

    loop {
        let item = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("the reader must not wait on bytes that are already here");
        match item {
            Ok(Some(Item::Skipped { kind })) => skipped.push(kind),
            Err(_) => break,
            other => panic!("expected a skipped frame or the reset, got {other:?}"),
        }
    }
    assert_eq!(skipped, kinds[..skipped.len()]);
    assert!(
        skipped.len() < 3,
        "a request stream took {} frames of 1000 bytes in one read; only a tunnel reads ahead",
        skipped.len()
    );
}

/// Every byte before the client's FIN is handed out before the end of the stream is.
///
/// The body is far more than one read-ahead, so the end is met after several reads have each been
/// drained.
#[tokio::test]
async fn everything_before_the_fin_comes_out_before_the_end() {
    let (wire, payload) = loopback::numbered_frames(200, 1000);
    let mut upload = loopback::Upload::start(&wire).await;
    upload.send.finish().expect("finish the request stream");
    let mut reader = tunnel_reader(upload.take_recv());

    let mut delivered = Vec::new();
    read_body(&mut reader, &mut delivered)
        .await
        .expect("a body that ends between frames ends cleanly");
    assert_eq!(delivered, payload, "every byte, in order, then the end");
}

/// A stream that ends inside a frame is still refused, after every byte before that frame (RFC 9114
/// §7.1, quoted on `at_frame_boundary`).
///
/// The truncated frame's header and part of its payload arrive in the same read as whole frames
/// before it. The verdict depends on where the decoder stands when quinn reports the end, so it
/// must be reached only after the read-ahead has been drained into the decoder.
#[tokio::test]
async fn a_stream_that_ends_inside_a_frame_is_refused_after_the_frames_before_it() {
    let (mut wire, payload) = loopback::numbered_frames(40, 1000);
    let mut truncated = BytesMut::new();
    put_header(&mut truncated, DATA, 10);
    wire.extend_from_slice(&truncated);
    wire.extend_from_slice(b"abc");

    let mut upload = loopback::Upload::start(&wire).await;
    upload.send.finish().expect("finish the request stream");
    let mut reader = tunnel_reader(upload.take_recv());

    let mut delivered = Vec::new();
    let error = read_body(&mut reader, &mut delivered)
        .await
        .expect_err("a truncated frame must be refused");
    let Error::Protocol(violation) = error else {
        panic!("expected a protocol violation, got {error:?}");
    };
    assert_eq!(violation.code(), Code::H3_FRAME_ERROR);
    assert!(violation.is_connection_error());

    let mut expected = payload;
    expected.extend_from_slice(b"abc");
    assert_eq!(
        delivered, expected,
        "everything before the end, including the truncated frame's bytes, comes first"
    );
}

/// The verdict on a truncated last frame is the same on every later read, so a caller that polls
/// again after the error never sees a clean end.
#[tokio::test]
async fn a_truncated_frame_is_refused_on_every_later_read() {
    let mut wire = BytesMut::new();
    put_header(&mut wire, DATA, 10);
    wire.extend_from_slice(b"abc");

    let mut upload = loopback::Upload::start(&wire).await;
    upload.send.finish().expect("finish the request stream");
    let mut reader = tunnel_reader(upload.take_recv());

    let mut delivered = Vec::new();
    read_body(&mut reader, &mut delivered)
        .await
        .expect_err("a truncated frame must be refused");
    for _ in 0..2 {
        let again = reader.next().await;
        let Err(Error::Protocol(violation)) = again else {
            panic!("a later read must repeat the refusal, got {again:?}");
        };
        assert_eq!(violation.code(), Code::H3_FRAME_ERROR);
        assert!(violation.is_connection_error());
    }
}

/// A DATA frame that declares 1000 bytes, with only its first 10 sent.
fn a_frame_part_sent() -> BytesMut {
    let mut wire = BytesMut::new();
    put_header(&mut wire, DATA, 1000);
    wire.extend_from_slice(&[7; 10]);
    wire
}

/// A reset inside a frame is the answer to every later read. quinn answers a read after a reset as
/// a clean end, which inside a frame would be a truncated frame and close the connection.
#[tokio::test]
async fn a_reset_inside_a_frame_is_reported_on_every_later_read() {
    let mut upload = loopback::Upload::start(&a_frame_part_sent()).await;
    let mut reader = tunnel_reader(upload.take_recv());
    assert_eq!(read_bytes(&mut reader, 10).await, [7; 10]);

    upload
        .send
        .reset(crate::h3::varint(Code::H3_REQUEST_CANCELLED))
        .expect("reset the request stream");
    upload.settle().await;

    for _ in 0..2 {
        let again = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("a read after the reset must be answered at once");
        assert_matches!(
            again,
            Err(Error::Stream(StreamError::RemoteTerminate { code })) if code.value() == 0x10c,
            "every read must report the peer's reset, got {again:?}"
        );
    }
}

/// A refused frame is the answer to every later read, and its payload is never decoded as frames.
///
/// The HEADERS frame on a tunnel carries a whole DATA frame as its payload.
#[tokio::test]
async fn a_refused_frame_is_refused_on_every_later_read() {
    let mut payload = BytesMut::new();
    put_header(&mut payload, DATA, 5);
    payload.extend_from_slice(b"hello");
    let mut wire = BytesMut::new();
    put_header(&mut wire, HEADERS, crate::varint::len_u64(payload.len()));
    wire.extend_from_slice(&payload);

    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());

    for _ in 0..2 {
        let again = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("the refusal needs no wait");
        let Err(Error::Protocol(violation)) = again else {
            panic!("every read must repeat the refusal, got {again:?}");
        };
        assert_eq!(violation.code(), Code::H3_FRAME_UNEXPECTED);
        assert!(violation.is_connection_error());
    }
}

/// `try_next` hands out what the last read took and then stops, without reading quinn.
///
/// It is a plain function, so it cannot wait. What this pins is that the awaited reads take several
/// chunks each and `try_next` hands those out, and that the end of the stream, inside quinn the
/// whole time, still comes from `next` after the last of them.
#[tokio::test]
async fn try_next_hands_out_the_read_ahead_and_never_the_end() {
    let (wire, payload) = loopback::numbered_frames(100, 1000);
    let mut upload = loopback::Upload::start(&wire).await;
    upload.send.finish().expect("finish the request stream");
    upload.settle().await;
    let mut reader = tunnel_reader(upload.take_recv());

    let mut delivered = Vec::new();
    let mut reads = 0;
    loop {
        match reader.next().await.expect("the body") {
            Some(Item::Data(data)) => delivered.extend_from_slice(&data),
            Some(other) => panic!("expected DATA, got {other:?}"),
            None => break,
        }
        reads += 1;
        while let Some(item) = reader.try_next().expect("the read-ahead decodes") {
            let Item::Data(data) = item else {
                panic!("expected DATA, got {item:?}");
            };
            delivered.extend_from_slice(&data);
        }
    }

    assert_eq!(delivered, payload);
    assert!(
        reads < 100,
        "{reads} awaited reads for a body of 100 frames: `try_next` handed out \
             nothing the reads took"
    );
}

/// `stop` drops what the read-ahead holds and the rest of the chunk the decoder is working through,
/// as quinn drops a stopped stream's unread bytes.
#[tokio::test]
async fn stopping_a_stream_empties_its_read_ahead() {
    let (wire, _) = loopback::numbered_frames(48, 1000);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());

    assert_matches!(
        reader.next().await.expect("the first item"),
        Some(Item::Data(_))
    );
    reader.stop(Code::H3_REQUEST_CANCELLED);

    // Nothing is left: not the read-ahead, and not the rest of the chunk the first item was cut
    // from.
    let mut left = 0;
    while let Some(item) = reader.try_next().expect("decodes") {
        let Item::Data(data) = item else {
            panic!("expected DATA, got {item:?}");
        };
        left += data.len();
    }
    assert_eq!(
        left, 0,
        "{left} bytes were still handed out after the stream was stopped"
    );
    assert!(
        reader.decoder.chunk.is_empty(),
        "the decoder keeps its chunk"
    );
    assert!(reader.recv.ahead_is_empty());
}

/// A request refused after its HEADERS, with DATA behind them in the same chunk, ends as the stop
/// says: the peer is asked to stop with the refusal's code, every later read is the end of the
/// stream, and the DATA is never handed out.
#[tokio::test]
async fn a_refused_request_discards_the_data_behind_its_headers() {
    let mut wire = BytesMut::new();
    put_header(&mut wire, HEADERS, 2);
    wire.extend_from_slice(&[0, 0]);
    put_header(&mut wire, DATA, 5);
    wire.extend_from_slice(b"hello");
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = FrameReader::on_request_stream(upload.take_recv(), BufferBudget::unshared());

    assert_matches!(
        reader.next().await,
        Ok(Some(Item::Frame(Frame::Headers(_))))
    );
    assert!(
        !reader.decoder.chunk.is_empty(),
        "the DATA must be in the chunk the HEADERS came from"
    );
    reader.stop(Code::H3_REQUEST_REJECTED);
    assert!(
        reader.decoder.chunk.is_empty(),
        "the stop discards the DATA"
    );

    for _ in 0..2 {
        let again = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("a read after stop must be answered at once");
        assert_matches!(again, Ok(None), "the DATA must not be handed out");
    }
    let stopped = tokio::time::timeout(loopback::TIMEOUT, upload.send.stopped())
        .await
        .expect("the stop must reach the peer")
        .expect("the connection is still up");
    assert_eq!(stopped, Some(crate::h3::varint(Code::H3_REQUEST_REJECTED)));
}

/// Reads DATA items until `expected` bytes have come out, and returns them.
async fn read_bytes(reader: &mut FrameReader, expected: usize) -> Vec<u8> {
    let mut delivered = Vec::new();
    while delivered.len() < expected {
        let item = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("the reader must be woken for bytes that arrive")
            .expect("the body decodes");
        match item {
            Some(Item::Data(data)) => delivered.extend_from_slice(&data),
            other => panic!("expected DATA, got {other:?}"),
        }
    }
    delivered
}

/// Waits twice on a stream with nothing queued and drops each wait after one poll.
///
/// The first wait asks quinn, which stores the reader's waker. The second is one the record of
/// quinn's wakes answers without asking. One poll is the whole wait: each reaches its answer or its
/// `Pending` without yielding first.
async fn wait_and_drop_twice(reader: &mut FrameReader) {
    for _ in 0..2 {
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, reader.next())
                .await
                .is_err(),
            "nothing is queued, so the read must wait"
        );
    }
}

/// A tunnel's read that was dropped while it waited is still woken when bytes arrive, whether they
/// arrive while no read exists or while a later one waits.
///
/// This pins what `frame::recv` rests on: quinn keeps the waker of a read that found nothing after
/// that read's future is gone. If quinn dropped the waker with the future, the reads here would
/// never ask quinn again, and the test would fail at its timeout.
#[tokio::test]
async fn a_read_dropped_while_it_waits_is_still_woken() {
    let (wire, payload) = loopback::numbered_frames(1, 100);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());
    assert_eq!(read_bytes(&mut reader, payload.len()).await, payload);

    // Bytes that arrive while no read exists.
    wait_and_drop_twice(&mut reader).await;
    upload
        .send
        .write_all(&wire)
        .await
        .expect("write the second frame");
    upload.settle().await;
    assert_eq!(read_bytes(&mut reader, payload.len()).await, payload);

    // Bytes that arrive while a read waits: the read is polled first, finds the record unwoken, and
    // is woken through it by the write.
    wait_and_drop_twice(&mut reader).await;
    let (delivered, ()) = tokio::join!(read_bytes(&mut reader, payload.len()), async {
        upload
            .send
            .write_all(&wire)
            .await
            .expect("write the third frame");
    });
    assert_eq!(delivered, payload);
}

/// The same for the peer's reset, which is an ending and not data: it reaches a tunnel's reader
/// after a wait that was dropped.
#[tokio::test]
async fn a_reset_reaches_a_read_after_a_dropped_wait() {
    let (wire, payload) = loopback::numbered_frames(1, 100);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());
    assert_eq!(read_bytes(&mut reader, payload.len()).await, payload);

    wait_and_drop_twice(&mut reader).await;
    upload
        .send
        .reset(crate::h3::varint(Code::H3_REQUEST_CANCELLED))
        .expect("reset the request stream");

    let error = tokio::time::timeout(loopback::TIMEOUT, reader.next())
        .await
        .expect("the reset must wake the reader")
        .expect_err("the reset must be reported");
    assert_matches!(
        error,
        Error::Stream(StreamError::RemoteTerminate { code }) if code.value() == 0x10c,
        "expected the peer's reset, got {error:?}"
    );
}

/// A tunnel's read parked with nothing queued is woken by the end of the connection, and reports
/// it.
///
/// When the connection ends, quinn wakes every read that waits on one of its streams. A reader that
/// lost that wake, or did not ask quinn again after it, would wait for ever, and the test fails at
/// its timeout.
#[tokio::test]
async fn the_end_of_the_connection_wakes_a_parked_read() {
    let (wire, payload) = loopback::numbered_frames(1, 100);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());
    assert_eq!(read_bytes(&mut reader, payload.len()).await, payload);

    let (read, ()) = tokio::join!(
        tokio::time::timeout(loopback::TIMEOUT, reader.next()),
        async {
            // The read asks quinn and parks on its first poll, which comes before this resumes.
            tokio::task::yield_now().await;
            upload.client.close(quicapi::VarInt::from_u32(0), b"");
        }
    );
    let error = read
        .expect("the end of the connection must wake the reader")
        .expect_err("the end of the connection must be reported");
    assert_matches!(
        error,
        Error::Stream(StreamError::Connection(_)),
        "expected the lost connection, got {error:?}"
    );
}

/// A lost connection is the answer to every later read, with the peer's close each time.
#[tokio::test]
async fn a_lost_connection_is_reported_on_every_later_read() {
    let (wire, payload) = loopback::numbered_frames(1, 100);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());
    assert_eq!(read_bytes(&mut reader, payload.len()).await, payload);

    upload
        .client
        .close(crate::h3::varint(Code::H3_INTERNAL_ERROR), b"");
    for _ in 0..2 {
        let again = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("the end of the connection must be answered");
        assert_matches!(
            again,
            Err(Error::Stream(StreamError::Connection(ConnectionError::ApplicationClose { code })))
                if code == Code::H3_INTERNAL_ERROR,
            "every read must report the peer's close, got {again:?}"
        );
    }
}

/// A read after `stop` is answered at once with the end of the stream. quinn drops a stopped
/// stream's waker without waking it, so a read that waited on quinn would wait for ever.
#[tokio::test]
async fn a_read_after_stop_does_not_wait_for_a_wake() {
    let (wire, payload) = loopback::numbered_frames(1, 100);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());
    assert_eq!(read_bytes(&mut reader, payload.len()).await, payload);

    wait_and_drop_twice(&mut reader).await;
    reader.stop(Code::H3_REQUEST_CANCELLED);

    let item = tokio::time::timeout(loopback::TIMEOUT, reader.next())
        .await
        .expect("a read after stop must be answered at once")
        .expect("a stream this side stopped ends without an error");
    assert_matches!(item, None, "a stopped stream has nothing to read");
}

/// A read after `stop` inside a frame is the end of the stream on every call. The stop is this
/// side's, so it is no truncated frame of the peer's.
#[tokio::test]
async fn a_read_after_stop_inside_a_frame_is_the_end_of_the_stream() {
    let mut upload = loopback::Upload::start(&a_frame_part_sent()).await;
    let mut reader = tunnel_reader(upload.take_recv());
    assert_eq!(read_bytes(&mut reader, 10).await, [7; 10]);

    reader.stop(Code::H3_REQUEST_CANCELLED);

    for _ in 0..2 {
        let again = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("a read after stop must be answered at once");
        assert_matches!(again, Ok(None), "a stopped stream has nothing to read");
    }
}

/// A stop after the peer's reset keeps the reset as the answer to every later read: the stream had
/// already ended when this side stopped it.
#[tokio::test]
async fn a_stop_after_a_reset_keeps_the_reset() {
    let (wire, payload) = loopback::numbered_frames(1, 100);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = tunnel_reader(upload.take_recv());
    assert_eq!(read_bytes(&mut reader, payload.len()).await, payload);

    upload
        .send
        .reset(crate::h3::varint(Code::H3_REQUEST_CANCELLED))
        .expect("reset the request stream");
    upload.settle().await;
    let first = tokio::time::timeout(loopback::TIMEOUT, reader.next())
        .await
        .expect("the reset must be answered at once");
    assert_matches!(
        first,
        Err(Error::Stream(StreamError::RemoteTerminate { code })) if code.value() == 0x10c
    );

    reader.stop(Code::H3_INTERNAL_ERROR);
    for _ in 0..2 {
        let again = tokio::time::timeout(loopback::TIMEOUT, reader.next())
            .await
            .expect("a read after stop must be answered at once");
        assert_matches!(
            again,
            Err(Error::Stream(StreamError::RemoteTerminate { code })) if code.value() == 0x10c,
            "every read must still report the peer's reset, got {again:?}"
        );
    }
}

/// One poll of a loop over [`FrameReader::next`] returns `Pending` before it has taken everything
/// quinn holds, once it has used up the task's budget.
///
/// A reader without a tunnel takes one chunk per read, and every chunk here is under 1.5 KB, so the
/// 510 KB of body are far more than the 128 reads of one budget. A loop that read the stream
/// without charging the budget would take all of it in one poll.
#[tokio::test]
async fn one_poll_of_a_reading_loop_stops_at_the_budget() {
    let (wire, payload) = loopback::numbered_frames(255, 2000);
    let mut upload = loopback::Upload::start(&wire).await;
    let mut reader = FrameReader::new(upload.take_recv(), BufferBudget::unshared());

    // Inside a task of its own, so the poll runs with a whole budget.
    let (first, second) = tokio::spawn(async move {
        let delivered = std::sync::atomic::AtomicUsize::new(0);
        let mut reading = std::pin::pin!(async {
            loop {
                match reader.next().await {
                    Ok(Some(Item::Data(data))) => {
                        delivered.fetch_add(data.len(), std::sync::atomic::Ordering::Relaxed);
                    }
                    other => panic!("expected DATA, got {other:?}"),
                }
            }
        });
        let mut poll_once = async || {
            let polled =
                std::future::poll_fn(|cx| std::task::Poll::Ready(reading.as_mut().poll(cx))).await;
            assert!(polled.is_pending(), "the loop never ends");
            delivered.load(std::sync::atomic::Ordering::Relaxed)
        };

        let first = poll_once().await;
        // A new poll of this task starts with a new budget.
        tokio::task::yield_now().await;
        let second = poll_once().await;
        (first, second)
    })
    .await
    .expect("the reading task");

    assert!(
        first > 0,
        "the first poll must read something, or the bound proves nothing"
    );
    assert!(
        first < payload.len(),
        "one poll read {first} of the {} bytes quinn held",
        payload.len()
    );
    assert!(
        second > first,
        "the second poll must read more: {first} then {second}"
    );
}
