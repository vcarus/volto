//! A running CONNECT-UDP session: the packet loop between the client and the target socket, its
//! idle deadline, the RFC 9298 §7 amplification limit, and the close line it writes when it ends.
//!
//! [`Session::new`] takes what [`super::setup::establish`] hands over: the request stream after its
//! 200, the connected target socket and the stream's claim on its datagrams. Target packets are
//! received into a [`PacketBlock`] and go to the client through [`DatagramPath`], or as DATAGRAM
//! capsules on the request stream.

use std::pin::Pin;

use bytes::Bytes;
#[cfg(test)]
use rustix::io::Errno;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

use super::block::PacketBlock;
use super::path::DatagramPath;
use crate::capsule::{self, CapsuleDecoder, UdpCapsule};
use crate::datagram::{self, Count, MAX_UDP_PAYLOAD};
use crate::h3api::{self, DatagramReceiver, Reader, Stream, Writer};
use crate::tunnel::Context;
use crate::tunnel::progress::{self, Delivery};

mod state;
use self::state::{Amplification, BURST, Event, Source, Step, before_deadline, burst_continues};
pub(super) use self::state::{Ended, Record, is_per_packet_error};

/// A running UDP session.
pub(super) struct Session<'a> {
    /// The request stream's id, and the Quarter Stream ID that follows from it.
    stream_id: u64,
    quarter_stream_id: u64,
    socket: UdpSocket,
    /// Payloads the connection's router decoded for this session, and this session's claim on its
    /// Quarter Stream ID.
    inbound: DatagramReceiver,
    reader: Reader,
    writer: Writer,
    /// The request stream body is a capsule sequence (RFC 9297 §3.2).
    decoder: CapsuleDecoder,
    /// Whether packets towards the target are still counted, RFC 9298 §7. See [`Amplification`].
    amplification: Amplification,
    /// The QUIC datagram half of the target -> client direction, or `None` when the peer's
    /// transport parameters leave no QUIC datagram path.
    ///
    /// Asked once, when the session starts: quinn answers `None` exactly when the peer sent no
    /// `max_datagram_frame_size`, and the peer's transport parameters are fixed by the handshake,
    /// which is over before any request arrives. The HTTP/3 half, `SETTINGS_H3_DATAGRAM`, can still
    /// arrive after the session starts, which is why [`Context::datagrams_allowed`] is read for
    /// every packet.
    datagrams: Option<DatagramPath>,
    /// When this session becomes idle enough to close.
    ///
    /// Pushed out by [`Self::touch`] whenever a packet crosses the proxy, and by nothing else.
    /// [`Self::run`] says why arrival alone must not count.
    deadline: tokio::time::Instant,
    /// What the session carried, and how it ended, for its close line.
    pub(super) record: Record,
    /// The connection state this session reads its budgets and its QUIC connection from.
    ctx: &'a Context,
}

impl<'a> Session<'a> {
    /// The session over an answered request `stream`, its target `socket` and the datagrams it
    /// claimed, `inbound`. Its idle deadline starts now.
    pub(super) fn new(
        stream: Stream,
        socket: UdpSocket,
        inbound: DatagramReceiver,
        ctx: &'a Context,
    ) -> Self {
        let stream_id = stream.id();
        let quarter_stream_id = datagram::quarter_stream_id(stream_id);
        let (writer, reader) = stream.split();
        let now = tokio::time::Instant::now();
        Session {
            stream_id,
            quarter_stream_id,
            socket,
            inbound,
            reader,
            writer,
            decoder: CapsuleDecoder::new(),
            // Zero is the operator's way of switching the mitigation off, so it means "uncapped"
            // rather than "nothing may be sent".
            amplification: match ctx.unanswered.per_session() {
                0 => Amplification::Uncounted,
                _ => Amplification::Unanswered { charged: 0 },
            },
            datagrams: ctx
                .quic
                .max_datagram_size()
                .map(|limit| DatagramPath::new(stream_id, quarter_stream_id, limit)),
            deadline: saturating_deadline(now, ctx.stall_budget),
            record: Record {
                remote: ctx.remote,
                stream_id,
                quarter_stream_id,
                started: now,
                to_target: Count::default(),
                to_client: Count::default(),
                ended: None,
            },
            ctx,
        }
    }

    /// Pumps the session until it closes, one direction at a time.
    ///
    /// # The idle deadline
    ///
    /// The deadline covers *waiting for* one of the three sources, or for the stop, and nothing
    /// else: all four awaits in the loop are cancel-safe (`DatagramReceiver::recv`, the socket's
    /// `async_io` and the stream read all resume where they left off, and the kept `stopped` is
    /// polled again), so an expiry cannot lose anything half-done. The socket's receive runs only
    /// once the socket is ready, inside one poll, and the same `READABLE | ERROR` interest
    /// `UdpSocket::recv` waits on is what wakes the session for an ICMP error queued on the socket.
    ///
    /// Handling the event is deliberately outside it: the capsule write in `forward_to_client` must
    /// not be cancelled, and bounds itself (see there).
    ///
    /// A deadline rather than a per-wait timeout, because "idle" has to mean "no packet crossed the
    /// proxy", not "no bytes arrived": [`Self::touch`] pushes it out when a payload reaches the
    /// target or the target answers, and again when a capsule carrying the answer has been written,
    /// and nothing else does. A wait re-armed by arrival alone would let a peer hold this session's
    /// socket, buffers and tunnel slot for ever by sending bytes that complete nothing, such as one
    /// byte a second into a capsule that never finishes.
    pub(super) async fn run(&mut self) {
        let stream_id = self.stream_id;

        // Each target packet lands behind room for its prefix in a block, so both paths hand quinn
        // a piece of the block rather than a copy. A session leaves room for a capsule unless it
        // can never send one: the peer's SETTINGS_H3_DATAGRAM is never withdrawn once it has
        // arrived, and the transport parameter behind `datagrams` is fixed at the handshake, so a
        // session that starts on the datagram path stays on it. What a session holds: see
        // [`RECV_BLOCK_SIZE`].
        let mut packets = if self.datagram_path().is_some() {
            PacketBlock::new(self.quarter_stream_id)
        } else {
            PacketBlock::with_capsule_room(self.quarter_stream_id)
        };

        // The client's STOP_SENDING on the request stream. On the datagram path nothing is written
        // on that stream, so no write meets the stop, and a target that keeps sending keeps the
        // idle deadline away: without this watch such a session would hold its socket and its
        // tunnel slot for a client that has said it reads no more (D87). Built once and kept, as
        // the TCP relay keeps its own: [`Writer::stopped`] says why that is sound, and what quinn
        // keeps per stream for it.
        let stopped = self.writer.stopped();
        tokio::pin!(stopped);

        // The idle timer, kept across waits: [`before_deadline`] says why. Seed `now` from
        // `started` so the first wait reuses `Session::new`'s clock read, and reuse each
        // `Session::touch()` timestamp on active turns while untouched turns sample fresh (D92).
        let idle = tokio::time::sleep_until(self.deadline);
        tokio::pin!(idle);
        let mut now = Some(self.record.started);

        let ended = loop {
            // The deadline covers *waiting for* one of the three sources, or for the stop, and
            // nothing else; all four awaits below are cancel-safe. Handling the event is outside
            // it. "The idle deadline" above says why.
            let sources = async {
                tokio::select! {
                    payload = self.inbound.recv() => Event::Inbound(payload),
                    received = self.socket.async_io(
                        Interest::READABLE | Interest::ERROR,
                        || packets.recv(&self.socket),
                    ) => Event::Socket(received),
                    chunk = self.reader.recv_data() => Event::Stream(chunk),
                    // Resolves once, and the event it makes ends the session, so it is not polled
                    // after it has resolved.
                    error = &mut stopped => Event::Stopped(error),
                }
            };

            let Some(event) = before_deadline(
                now.take().unwrap_or_else(tokio::time::Instant::now),
                self.deadline,
                idle.as_mut(),
                sources,
            )
            .await
            else {
                debug!(
                    stream_id,
                    timeout_secs = self.ctx.stall_budget.as_secs(),
                    "udp session idle timeout"
                );
                break Ended::IdleTimeout;
            };

            // What else the source that woke the session already has ready is handled before the
            // next wait, up to `BURST` events in all; see there for the bound. Only payloads and
            // packets: a stream chunk is decoded whole by `handle_stream_chunk`, and the request
            // stream's reader already reads ahead.
            let source = match &event {
                Event::Inbound(Some(_)) => Some(Source::Inbound),
                Event::Socket(Ok(_)) => Some(Source::Socket),
                _ => None,
            };

            let mut touched = false;
            let mut step = self
                .handle(event, &mut packets, idle.as_mut(), &mut touched)
                .await;
            let mut handled = 1;
            while let Some(source) = source
                && burst_continues(handled, step)
            {
                let Some(event) = self.ready(source, &mut packets) else {
                    break;
                };
                step = self
                    .handle(event, &mut packets, idle.as_mut(), &mut touched)
                    .await;
                handled += 1;
            }
            if touched {
                now = Some(self.touch());
            }

            match step {
                Step::Continue => {}
                Step::Stop(ended) => break ended,
                // Stop the receiving half with the code the sending half was reset with. Dropping
                // the `Reader` would send code 0, which is no HTTP/3 error code, and RFC 9114 §8
                // says: "Because new error codes can be defined without negotiation (see Section
                // 9), use of an error code in an unexpected context or receipt of an unknown error
                // code MUST be treated as equivalent to H3_NO_ERROR."
                Step::Aborted(ended, code) => {
                    self.record.ended = Some(ended);
                    self.reader.stop_receiving(code);
                    return;
                }
            }
        };

        // RFC 9298 §3.1: closing the UDP socket and closing the request stream go together. The
        // socket closes when `self` drops; the stream needs saying explicitly. Box the one-shot
        // close-wait future so steady-state sessions do not carry its timer and stream-stop state.
        self.reader.stop_receiving(h3api::Code::H3_NO_ERROR);
        let ended = match self.writer.finish() {
            Ok(()) => Box::pin(self.until_delivered(ended)).await,
            Err(error) => {
                debug!(stream_id, %error, "failed to finish the connect-udp stream");
                ended
            }
        };
        self.record.ended = Some(ended);
    }

    /// Waits until the client has acknowledged the request stream that was just finished, and says
    /// how the session ended. The wait is `progress::until_delivered`, which the TCP relay shares.
    ///
    /// What the stream still holds is the FIN, and on the capsule path the last DATAGRAM capsules,
    /// as many as the client's credit allowed. The silence bound runs from the start of the wait,
    /// because the session has stopped reading the client already. A lapsed wait is reset as a
    /// lapsed capsule write is. A fresh `stopped` rather than the one `run` keeps, which may have
    /// resolved already, and a resolved future is not polled again.
    ///
    /// The acknowledgement and the client's STOP_SENDING keep the session's `ended`. After the end
    /// of the session the server owes the client nothing but the end of the stream, so a client
    /// that stops reading there has lost nothing, and `bauta` ends every flow that way. The silence
    /// bound and the end of the connection replace it with the client abort, the one a lapsed
    /// capsule write records: the client did not take the end of the session. The record is unset
    /// during the wait, so a task ended from outside then is reported as cut, as a TCP tunnel's is.
    async fn until_delivered(&mut self, ended: Ended) -> Ended {
        let stream_id = self.stream_id;
        let budget = self.ctx.stall_budget;
        let ready = std::future::ready(());
        match progress::until_delivered(self.writer.stopped(), ready, &self.ctx.quic, budget).await
        {
            Delivery::Acknowledged
            | Delivery::Stopped(h3api::StreamError::RemoteTerminate { .. }) => ended,
            Delivery::Stopped(error) => {
                debug!(
                    stream_id,
                    %error,
                    "the connect-udp stream ended before its end was acknowledged"
                );
                Ended::ClientAbort
            }
            Delivery::Silent => {
                debug!(
                    stream_id,
                    timeout_secs = budget.as_secs(),
                    "nothing reached the client of the end of the connect-udp stream, resetting it"
                );
                self.writer.reset(h3api::Code::H3_REQUEST_CANCELLED);
                Ended::ClientAbort
            }
        }
    }

    /// Handles one event from one of the three sources, or the stop.
    ///
    /// Every rule that applies to a packet is applied here, one packet at a time, whether the event
    /// came from the wait or from a burst.
    async fn handle(
        &mut self,
        event: Event,
        packets: &mut PacketBlock,
        idle: Pin<&mut tokio::time::Sleep>,
        touched: &mut bool,
    ) -> Step {
        match event {
            Event::Inbound(Some(payload)) => self.forward_to_target(payload, touched).await,
            // Unreachable: `DatagramReceiver::recv` does not return `None` while the receiver
            // exists, and the session owns `inbound`. Handled rather than asserted, as an ending
            // neither peer chose, so the record calls it a cut.
            Event::Inbound(None) => Step::Stop(Ended::Cut),
            Event::Socket(Ok(len)) => self.forward_to_client(packets, len, idle, touched).await,
            Event::Socket(Err(error)) => {
                let per_packet = is_per_packet_error(&error);
                debug!(
                    stream_id = self.stream_id,
                    %error,
                    per_packet,
                    "target socket failed"
                );
                if per_packet {
                    Step::Continue
                } else {
                    Step::Stop(Ended::TargetError)
                }
            }
            Event::Stream(chunk) => self.handle_stream_chunk(chunk, touched).await,
            Event::Stopped(h3api::StreamError::RemoteTerminate { code, .. }) => {
                // Cold one-shot abort path; box so steady-state sessions stay compact.
                Box::pin(self.client_stopped(code, touched)).await
            }
            // The connection ended under the stream. The stream read reports the same ending;
            // whichever arm the wait takes, the record is the same.
            Event::Stopped(error) => {
                debug!(stream_id = self.stream_id, %error, "connect-udp stream failed");
                Step::Stop(Ended::ClientAbort)
            }
        }
    }

    /// The next event `source` has ready, without waiting, or `None` if it has nothing.
    ///
    /// The socket is read with `READABLE` alone. tokio's `try_io` compares its cached readiness
    /// with `Interest::mask`, and in tokio 1.54 that mask is empty for a combined interest such as
    /// `READABLE | ERROR`, so a combined interest would never read at all. An error the kernel
    /// returns from the read is graded as the wait grades it. An error with no readable packet
    /// behind it ends the burst, and the next wait, which does include `ERROR`, picks it up. The
    /// socket is read only while packets go out as QUIC datagrams: on the capsule fallback every
    /// packet is a write to the request stream that can wait for the client, and those are left one
    /// per wake.
    fn ready(&mut self, source: Source, packets: &mut PacketBlock) -> Option<Event> {
        match source {
            Source::Inbound => self
                .inbound
                .try_recv()
                .map(|payload| Event::Inbound(Some(payload))),
            Source::Socket => {
                self.datagram_path()?;
                match self
                    .socket
                    .try_io(Interest::READABLE, || packets.recv(&self.socket))
                {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
                    received => Some(Event::Socket(received)),
                }
            }
        }
    }

    /// The QUIC datagram path to the client, when both of its halves are present:
    /// SETTINGS_H3_DATAGRAM (RFC 9297 §2.1.1) and the peer's `max_datagram_frame_size` (RFC 9221
    /// §3). See [`Session::datagrams`].
    fn datagram_path(&mut self) -> Option<&mut DatagramPath> {
        self.datagrams
            .as_mut()
            .filter(|_| self.ctx.datagrams_allowed())
    }

    /// Resets the sending half with `code` and ends the session with [`Step::Aborted`] carrying
    /// `ended` and the same code.
    fn abort(&mut self, ended: Ended, code: h3api::Code) -> Step {
        self.writer.reset(code);
        Step::Aborted(ended, code)
    }

    /// Pushes the idle deadline out by one timeout from now and returns the sampled timestamp so
    /// [`Self::run`] can pass it straight into [`before_deadline`] on the next turn.
    ///
    /// Called when a payload reaches the target, when the target answers, and on the capsule path
    /// once the write that carries the answer to the client has completed, so that the write's own
    /// time is not taken from the next wait. Bytes that produce none of these (a capsule still
    /// being assembled or skipped, a packet dropped by a budget or a full queue) leave the deadline
    /// where it is. So the timeout measures the session moving packets, not the peer sending bytes.
    ///
    /// The two directions are deliberately not symmetric about drops. A target packet counts on
    /// receipt, before the RFC 9298 §6.1 size check that may yet drop it, because a target
    /// answering at all is the target consenting to the conversation. A client payload the
    /// unanswered budget drops counts for nothing, because the budget exists to doubt that consent.
    fn touch(&mut self) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        self.deadline = saturating_deadline(now, self.ctx.stall_budget);
        now
    }

    /// Ends the session on a context-0 payload of `length` bytes from the client, more than a UDP
    /// datagram can carry. RFC 9298 §5 makes that an abort of the stream, so the payload is not
    /// truncated.
    fn oversized(&mut self, length: usize) -> Step {
        warn!(
            log_id = "wh1im9zt",
            remote = %self.ctx.remote,
            quarter_stream_id = self.quarter_stream_id,
            length,
            "client sent an oversized UDP payload, aborting the session"
        );
        self.abort(Ended::Malformed, h3api::Code::H3_DATAGRAM_ERROR)
    }

    /// Forwards a payload received from the client to the target.
    async fn forward_to_target(&mut self, payload: Bytes, touched: &mut bool) -> Step {
        // The capsule reader applies this rule to a capsule; this is the same rule for a QUIC
        // datagram.
        if payload.len() > MAX_UDP_PAYLOAD {
            return self.oversized(payload.len());
        }

        // RFC 9298 §7. The packet is dropped rather than the session closed: a legitimate flow
        // whose target is merely slow to answer must be able to recover once a reply arrives, and
        // UDP loss is not an error condition.
        if let Amplification::Unanswered { charged } = &mut self.amplification {
            if *charged == self.ctx.unanswered.per_session() {
                debug!(
                    quarter_stream_id = self.quarter_stream_id,
                    "unanswered packet budget exhausted, dropping outbound packet"
                );
                return Step::Continue;
            }

            // The connection's own total. Exhausting it ends this session rather than muting it;
            // `budget::Unanswered::charge` says why.
            if !self.ctx.unanswered.charge() {
                match self.ctx.unanswered_closures.record() {
                    Some(closures) => warn!(
                        log_id = "xc3zqhh7",
                        remote = %self.ctx.remote,
                        stream_id = self.stream_id,
                        quarter_stream_id = self.quarter_stream_id,
                        closures,
                        "the connection's unanswered packet budget is spent, closing this \
                         session; further closures on this connection are logged at debug \
                         level until the count doubles"
                    ),
                    None => debug!(
                        remote = %self.ctx.remote,
                        stream_id = self.stream_id,
                        quarter_stream_id = self.quarter_stream_id,
                        "the connection's unanswered packet budget is spent, closing this session"
                    ),
                }
                return self.abort(Ended::UnansweredBudget, h3api::Code::H3_REQUEST_CANCELLED);
            }

            *charged += 1;
        }

        match self.socket.send(&payload).await {
            Ok(_) => {
                self.record.to_target.add(payload.len());
                *touched = true;
                Step::Continue
            }
            Err(error) if is_per_packet_error(&error) => {
                debug!(
                    quarter_stream_id = self.quarter_stream_id,
                    length = payload.len(),
                    %error,
                    "target socket refused this packet, dropping it"
                );
                Step::Continue
            }
            Err(error) => {
                // The target is unreachable (ICMP) or the socket is broken.
                debug!(
                    stream_id = self.stream_id,
                    quarter_stream_id = self.quarter_stream_id,
                    %error,
                    "failed to send to the target"
                );
                Step::Stop(Ended::TargetError)
            }
        }
    }

    /// Forwards the packet in `packets`, of `len` payload bytes, to the client.
    async fn forward_to_client(
        &mut self,
        packets: &mut PacketBlock,
        len: usize,
        idle: Pin<&mut tokio::time::Sleep>,
        touched: &mut bool,
    ) -> Step {
        // The socket is connected, so this is the target answering: the cap is lifted and what this
        // session charged goes back (RFC 9298 §7).
        if let Amplification::Unanswered { charged } =
            std::mem::replace(&mut self.amplification, Amplification::Uncounted)
        {
            self.ctx.unanswered.refund(charged);
        }
        *touched = true;

        let ctx = self.ctx;
        if let Some(datagrams) = self.datagram_path() {
            if datagrams.send(ctx, packets) {
                self.record.to_client.add(len);
            }
            return Step::Continue;
        }

        // No datagram path, so capsules are the channel. This is not the RFC 9298 §6.1 oversize
        // case, where a datagram path exists. The capsule header is written into the room in front
        // of the packet. Box the timed capsule write so datagram-mode sessions do not reserve
        // stack space for `send_data_in_place` and `client_stopped`.
        let frame = packets.take_capsule();
        Box::pin(self.send_capsule_to_client(frame, len, idle, touched)).await
    }

    /// Sends one DATAGRAM capsule on the request stream, bounded by `stall_budget` using the
    /// session's pinned `idle` timer.
    async fn send_capsule_to_client(
        &mut self,
        frame: bytes::BytesMut,
        len: usize,
        mut idle: Pin<&mut tokio::time::Sleep>,
        touched: &mut bool,
    ) -> Step {
        // The one write in this session that can block for as long as the peer likes:
        // `send_data_in_place` applies the peer's flow control, so a client that stops reading the
        // stream parks it indefinitely. A write that has not completed within a whole idle timeout
        // is treated as that client. The bound is on the write finishing, not on progress inside
        // it, as with the TCP half-close bound that uses the same knob.
        //
        // `send_data_in_place` is not cancel-safe (see its rustdoc), so an expired write resets the
        // stream instead of finishing it. Reusing `run`'s pinned `idle` avoids allocating a new
        // timer per capsule; `before_deadline` reconciles `idle` with `self.deadline` on the next
        // wait.
        idle.as_mut().reset(saturating_deadline(
            tokio::time::Instant::now(),
            self.ctx.stall_budget,
        ));
        let sent = self.writer.send_data_in_place(frame);
        let outcome = tokio::select! {
            biased;
            result = sent => Ok(result),
            () = idle.as_mut() => Err(()),
        };
        match outcome {
            Ok(Ok(())) => {
                self.record.to_client.add(len);
                // `run` calls `touch()` once after this turn returns, keeping the write's own time
                // out of the next wait's budget.
                Step::Continue
            }
            Ok(Err(h3api::StreamError::RemoteTerminate { code, .. })) => {
                self.client_stopped(code, touched).await
            }
            Ok(Err(error)) => {
                debug!(
                    stream_id = self.stream_id,
                    quarter_stream_id = self.quarter_stream_id,
                    %error,
                    "failed to send a DATAGRAM capsule"
                );
                Step::Stop(Ended::ClientAbort)
            }
            Err(_elapsed) => {
                debug!(
                    quarter_stream_id = self.quarter_stream_id,
                    timeout_secs = self.ctx.stall_budget.as_secs(),
                    "client stopped reading the capsule stream, resetting it"
                );
                self.abort(Ended::ClientAbort, h3api::Code::H3_REQUEST_CANCELLED)
            }
        }
    }

    /// Handles a client `STOP_SENDING` carrying `code`, whether reported by `Writer::stopped` or
    /// by a capsule-path `send_data_in_place` failure.
    ///
    /// Our rule: a client that aborts reading the response has cancelled the request, whatever it
    /// does with its own half. RFC 9114 §4.1.1: "Clients cancel requests if the response is no
    /// longer of interest". Both halves carry the client's code, except when a paired FIN is
    /// already buffered on the request stream (as `bauta` sends when closing an association): drain
    /// up to `BURST` ready chunks first so a clean FIN is reported as `Ended::Finished`.
    async fn client_stopped(&mut self, code: h3api::Code, touched: &mut bool) -> Step {
        for _ in 0..BURST {
            let ready = tokio::select! {
                biased;
                chunk = self.reader.recv_data() => Some(chunk),
                () = std::future::ready(()) => None,
            };
            let Some(chunk) = ready else { break };
            let step = self.handle_stream_chunk(chunk, touched).await;
            if step != Step::Continue {
                return step;
            }
        }
        debug!(
            stream_id = self.stream_id,
            code = code.value(),
            "client stopped reading the connect-udp stream"
        );
        self.abort(Ended::ClientAbort, code)
    }

    /// Handles bytes, EOF or an error on the request stream.
    ///
    /// The body is a capsule sequence. A DATAGRAM capsule carries a UDP payload the client chose to
    /// send reliably instead of in a QUIC datagram, and is forwarded exactly the same way.
    async fn handle_stream_chunk(
        &mut self,
        chunk: Result<Option<Bytes>, h3api::StreamError>,
        touched: &mut bool,
    ) -> Step {
        let stream_id = self.stream_id;

        match chunk {
            Ok(Some(data)) => {
                self.decoder.push(data);

                loop {
                    match self.decoder.next_udp_capsule() {
                        Ok(Some(UdpCapsule::Payload(payload))) => {
                            match self.forward_to_target(payload, touched).await {
                                Step::Continue => {}
                                over => return over,
                            }
                        }
                        // RFC 9298 §5, as for datagrams: drop silently.
                        Ok(Some(UdpCapsule::OtherContext(context_id))) => {
                            debug!(
                                stream_id,
                                context_id, "dropping capsule with an unknown context id"
                            );
                        }
                        // More bytes needed.
                        Ok(None) => return Step::Continue,
                        Err(capsule::Error::PayloadTooLarge { length }) => {
                            return self.oversized(length);
                        }
                        Err(error) => {
                            debug!(stream_id, %error, "malformed capsule");
                            // `capsule::Error` says which code each error draws, and why.
                            return self.abort(Ended::Malformed, error.code());
                        }
                    }
                }
            }
            // RFC 9298 §3.1: the client closing the stream ends the session.
            Ok(None) => {
                if self.decoder.at_capsule_boundary() {
                    debug!(stream_id, "client closed the connect-udp stream");
                    Step::Stop(Ended::Finished)
                } else {
                    // RFC 9297 §3.3: a stream carrying capsules that "is terminated cleanly [...]
                    // and the last Capsule on the stream was truncated [...] MUST be treated as if
                    // it were a malformed or incomplete message", and the same section sends HTTP/3
                    // to RFC 9114 §4.1.2, where a malformed message "MUST be treated as a stream
                    // error of type H3_MESSAGE_ERROR".
                    debug!(stream_id, "connect-udp stream ended mid-capsule");
                    self.abort(Ended::Malformed, h3api::Code::H3_MESSAGE_ERROR)
                }
            }
            Err(error) => {
                match h3api::peer_reset_code(&error) {
                    Some(code) => debug!(stream_id, code, "client reset the connect-udp stream"),
                    None => debug!(stream_id, %error, "connect-udp stream failed"),
                }
                Step::Stop(Ended::ClientAbort)
            }
        }
    }
}

/// Adds `budget` to `now`, halving `budget` on `Instant` overflow so extreme durations clamp to a
/// far-future deadline rather than panicking.
fn saturating_deadline(
    now: tokio::time::Instant,
    mut budget: std::time::Duration,
) -> tokio::time::Instant {
    if let Some(target) = now.checked_add(budget) {
        return target;
    }
    while !budget.is_zero() {
        budget /= 2;
        if let Some(target) = now.checked_add(budget) {
            return target;
        }
    }
    now
}

#[cfg(test)]
mod tests;
