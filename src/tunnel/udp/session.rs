//! A running CONNECT-UDP session: the packet loop between the client and the target socket, its
//! idle deadline, the RFC 9298 §7 amplification limit, and the close line it writes when it ends.
//!
//! [`Session::new`] takes what [`super::setup::establish`] hands over: the request stream after its
//! 200, the connected target socket and the stream's claim on its datagrams. Target packets are
//! received into a [`PacketBlock`] and go to the client through [`DatagramPath`], or as DATAGRAM
//! capsules on the request stream.

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use rustix::io::Errno;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

use super::block::PacketBlock;
use super::path::DatagramPath;
use crate::capsule::{self, CapsuleDecoder, UdpCapsule};
use crate::datagram::{self, Count, MAX_UDP_PAYLOAD};
use crate::h3api::{self, DatagramReceiver, Reader, Stream, Writer};
use crate::tunnel::{Context, ended, progress};

/// What one UDP session carried, and the `udp session closed` line that reports it (D127).
///
/// The line is written when this is dropped, with the session, not after [`Session::run`] returns.
/// `crate::conn` aborts a connection's request tasks when the connection ends, and the end of the
/// shutdown grace drops them. A session that is still open then never reaches the statement after
/// `run` in [`super::run`]. Those are the long sessions, which the record is mainly for.
pub(super) struct Record {
    /// The connection's peer address, as `connection established` prints it.
    remote: std::net::SocketAddr,
    stream_id: u64,
    quarter_stream_id: u64,
    /// When the session started, after the 200.
    started: tokio::time::Instant,
    /// Packets whose send to the target completed.
    to_target: Count,
    /// Packets from the target that quinn took as QUIC datagrams or that the request stream took as
    /// DATAGRAM capsules.
    to_client: Count,
    /// How the session ended, once [`Session::run`] has decided. `None` at the drop means the task
    /// was ended from outside.
    pub(super) ended: Option<Ended>,
}

/// How a UDP session ended, as the close line's `ended` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    /// The client finished the request stream at a capsule boundary.
    Finished,
    /// No packet crossed the proxy for one `udp_session_timeout`.
    IdleTimeout,
    /// The request stream failed under the session. The client reset it or stopped reading it
    /// while the session ran, it took no DATAGRAM capsule for one `udp_session_timeout`, no
    /// acknowledgement of the stream's end arrived for one, or the connection ended.
    ClientAbort,
    /// The target socket failed with an error that ends the session.
    TargetError,
    /// The connection's unanswered packet budget is spent; see [`Amplification`].
    UnansweredBudget,
    /// The client sent what the protocol forbids: a malformed or truncated capsule, or a payload
    /// too large to be a UDP datagram.
    Malformed,
    /// Neither peer ended the session: its task was ended from outside.
    Cut,
}

impl Ended {
    /// The token the close line prints.
    fn token(self) -> &'static str {
        match self {
            Self::Finished => ended::FINISHED,
            Self::IdleTimeout => "idle_timeout",
            Self::ClientAbort => ended::CLIENT_ABORT,
            Self::TargetError => ended::TARGET_ERROR,
            Self::UnansweredBudget => "unanswered_budget",
            Self::Malformed => "malformed",
            Self::Cut => ended::CUT,
        }
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        debug!(
            remote = %self.remote,
            stream_id = self.stream_id,
            quarter_stream_id = self.quarter_stream_id,
            to_target_packets = self.to_target.datagrams,
            to_target_bytes = self.to_target.bytes,
            to_client_packets = self.to_client.datagrams,
            to_client_bytes = self.to_client.bytes,
            life_ms = self.started.elapsed().as_millis(),
            ended = %self.ended.unwrap_or(Ended::Cut).token(),
            "udp session closed"
        );
    }
}

/// Where a UDP session stands against the RFC 9298 §7 amplification limit.
///
/// Until the target answers, a session may be a reflection or a scan, so what it sends is capped.
/// An answer lifts the cap for good, and what the session charged to the connection's total goes
/// back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Amplification {
    /// Packets towards the target are not counted. The operator set
    /// `security.unanswered_packet_budget` to 0, or the target has answered.
    Uncounted,
    /// The target has not answered yet, so each packet towards it is counted.
    Unanswered {
        /// Packets this session may still send before the target answers.
        remaining: u32,
        /// Packets this session has charged to the connection's total so far.
        /// [`super::budget::Unanswered::refund`] returns them when the target first answers, so an
        /// answered session has cost the connection nothing.
        charged: u32,
    },
}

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

/// What a single step of the session loop decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Keep going.
    Continue,
    /// The session is over; close the request stream tidily.
    Stop,
    /// The session is over and the request stream has **already been reset**, with the code carried
    /// here.
    ///
    /// Distinct from [`Step::Stop`] because the tidy close would contradict the reset: telling the
    /// peer "no error" on a stream we just aborted leaves it to guess which signal to believe.
    ///
    /// The code travels with the verdict so that the STOP_SENDING sent on the way out can carry it
    /// too. Only [`Session::abort`] builds this value, and it resets the sending half with the code
    /// first, so the receiving half ends with the same one.
    Aborted(h3api::Code),
}

/// How many events one wake of a session handles from the source that woke it before the session
/// waits again.
///
/// A burst runs from the wait's own event through what the same source already has ready, and the
/// wait comes back after at most this many. That bounds two things. The other two sources are
/// polled again at least once per this many packets, so a target flooding the socket cannot keep
/// the request stream or the inbound queue from being read, and a flooding client cannot do it to
/// the socket. And the idle deadline is read on every wait, by [`before_deadline`], so it is read
/// at least once per this many packets, which is D92's rule for a source the peer can keep ready: a
/// burst of payloads the unanswered budget drops moves no packet and still reaches the clock. 32
/// spreads one wake over a burst of packets and keeps one wake to a few hundred microseconds of
/// work.
const BURST: usize = 32;

/// Whether a burst that has handled `handled` events, the last ending in `step`, may take another.
///
/// Any step but [`Step::Continue`] ends it at once: the session is over.
fn burst_continues(handled: usize, step: Step) -> bool {
    step == Step::Continue && handled < BURST
}

/// A source a burst can take more from without waiting.
#[derive(Debug, Clone, Copy)]
enum Source {
    /// The inbound datagram queue.
    Inbound,
    /// The target socket.
    Socket,
}

/// Which of a session's three sources produced work, or that the response direction ended, before
/// it is handled.
///
/// Exists so the idle timeout can cover the *waiting* and nothing else; see [`Session::run`].
enum Event {
    /// A payload the connection's datagram router decoded for this session, or `None` if it will
    /// send nothing further.
    Inbound(Option<Bytes>),
    /// A packet read from the target socket into the session's [`PacketBlock`], with its length, or
    /// the error that ended it.
    Socket(std::io::Result<usize>),
    /// A chunk of the request stream's capsule sequence, its end, or its error.
    Stream(Result<Option<Bytes>, h3api::StreamError>),
    /// What [`Writer::stopped`] resolved to: the client's STOP_SENDING, or the end of the
    /// connection under the stream. Not a source of work, and it comes once.
    Stopped(h3api::StreamError),
}

/// Waits for `work`, unless the idle deadline has been reached already.
///
/// `None` is "this session is idle": the deadline is behind us, and whatever the peer still has
/// queued does not change that.
///
/// # Why the clock is read as well as awaited
///
/// `tokio::time::timeout_at` polls the future it wraps **first** and returns its value without
/// consulting the clock, so a lapsed deadline is only noticed on a poll where the inner future was
/// not already ready. Two of a session's three sources are things a peer can keep ready for as long
/// as it likes without a single packet crossing the proxy: bytes that finish no capsule, and
/// payloads the unanswered-packet budget drops. The second of those, sent fast enough, keeps the
/// loop supplied so that the deadline is never measured (D92 records how late it ran). This is the
/// only bound an authenticated peer's session is under, since D76's covers connections that never
/// authenticated.
///
/// So the clock is read before each wait (D92), at the cost of one `Instant::now()` per wait.
///
/// # Why the timer is the caller's
///
/// `timer` is one [`tokio::time::Sleep`] the session keeps for its whole life. A timer made for
/// each wait, as `timeout_at` makes one, enters tokio's timer wheel when the wait finds nothing and
/// leaves it when the work arrives, which is twice per packet for a session that waits for every
/// packet. A kept timer enters the wheel once and stays.
///
/// The deadline moves with every packet and the timer does not follow it. When the timer fires, the
/// clock decides: at or past `deadline` the session is idle, and before it the timer is set to
/// `deadline` and the wait goes on. So the timer is set once per idle timeout of traffic, not once
/// per packet. A timer found set later than `deadline` is set back before the wait, so the bound
/// holds for any timer and does not rest on the deadline only moving forward.
///
/// `work` is polled before the timer, as `timeout_at` polls it.
async fn before_deadline<T>(
    deadline: tokio::time::Instant,
    mut timer: Pin<&mut tokio::time::Sleep>,
    work: impl Future<Output = T>,
) -> Option<T> {
    if tokio::time::Instant::now() >= deadline {
        return None;
    }
    if timer.deadline() > deadline {
        timer.as_mut().reset(deadline);
    }

    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            value = &mut work => return Some(value),
            () = timer.as_mut() => {
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
                timer.as_mut().reset(deadline);
            }
        }
    }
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
                budget => Amplification::Unanswered {
                    remaining: budget,
                    charged: 0,
                },
            },
            datagrams: ctx
                .quic
                .max_datagram_size()
                .map(|limit| DatagramPath::new(stream_id, quarter_stream_id, limit)),
            deadline: tokio::time::Instant::now() + ctx.stall_budget,
            record: Record {
                remote: ctx.remote,
                stream_id,
                quarter_stream_id,
                started: tokio::time::Instant::now(),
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
        let mut packets = if self.datagrams.is_some() && self.ctx.datagrams_allowed() {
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

        // The idle timer, kept across waits: [`before_deadline`] says why.
        let idle = tokio::time::sleep_until(self.deadline);
        tokio::pin!(idle);

        loop {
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

            let Some(event) = before_deadline(self.deadline, idle.as_mut(), sources).await else {
                debug!(
                    stream_id,
                    timeout_secs = self.ctx.stall_budget.as_secs(),
                    "udp session idle timeout"
                );
                self.record.ended = Some(Ended::IdleTimeout);
                break;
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

            let mut step = self.handle(event, &mut packets).await;
            let mut handled = 1;
            while let Some(source) = source
                && burst_continues(handled, step)
            {
                let Some(event) = self.ready(source, &mut packets) else {
                    break;
                };
                step = self.handle(event, &mut packets).await;
                handled += 1;
            }

            match step {
                Step::Continue => {}
                Step::Stop => break,
                // Stop the receiving half with the code the sending half was reset with. Dropping
                // the `Reader` would send code 0, which is no HTTP/3 error code, and RFC 9114 §8
                // says: "Because new error codes can be defined without negotiation (see Section
                // 9), use of an error code in an unexpected context or receipt of an unknown error
                // code MUST be treated as equivalent to H3_NO_ERROR."
                Step::Aborted(code) => {
                    self.reader.stop_receiving(code);
                    return;
                }
            }
        }

        // RFC 9298 §3.1: closing the UDP socket and closing the request stream go together. The
        // socket closes when `self` drops; the stream needs saying explicitly.
        self.reader.stop_receiving(h3api::Code::H3_NO_ERROR);
        if let Err(error) = self.writer.finish() {
            debug!(stream_id, %error, "failed to finish the connect-udp stream");
            return;
        }
        self.until_delivered().await;
    }

    /// Waits until the client has acknowledged the request stream that was just finished, or until
    /// a whole `udp_session_timeout` has passed in which no acknowledgement arrived from the
    /// client.
    ///
    /// `finish` only queues the FIN. What the stream still holds, the FIN and on the capsule path
    /// the last DATAGRAM capsules, is the transport's to deliver, and the transport sends nothing
    /// more once the connection is closed. A drain closes the connection as soon as its last
    /// session ends, so a session that ended at the `finish` could lose the end of what it sent.
    /// The TCP relay waits the same way (`tcp::relay::until_delivered`).
    ///
    /// A fresh `stopped` rather than the one `run` keeps, which may have resolved already, and a
    /// resolved future is not polled again. Any ending of it ends the wait: an acknowledgement, the
    /// client's STOP_SENDING, or the end of the connection. The bound is silence on the connection,
    /// as in the TCP relay, and `tunnel::progress` gives the signal and what it does in each case.
    /// It is a bound on silence rather than on the wait's length because the capsule path can leave
    /// as much in the stream as the client's credit allowed. A lapsed wait is reset as a lapsed
    /// capsule write is.
    ///
    /// The acknowledgement and the client's STOP_SENDING keep the session's ending. After the end
    /// of the session the server owes the client nothing but the end of the stream, so a client
    /// that stops reading there has lost nothing, and `bauta` ends every flow that way. The silence
    /// bound and the end of the connection replace the ending with the client abort, the one a
    /// lapsed capsule write records: the client did not take the end of the session. The ending is
    /// held back meanwhile, so that a task ended from outside during the wait is reported as cut,
    /// as a TCP tunnel's is.
    async fn until_delivered(&mut self) {
        let ended = self.record.ended.take();
        let delivered = self.writer.stopped();
        let silent = progress::silent_for(&self.ctx.quic, self.ctx.stall_budget);
        tokio::select! {
            biased;
            error = delivered => {
                // `Local` is what `Writer::stopped` makes of a finished stream that the client
                // acknowledged whole. `RemoteTerminate` is the client's STOP_SENDING, which after
                // the session's end gives up nothing but the end of the stream.
                if matches!(
                    error,
                    h3api::StreamError::Local(_) | h3api::StreamError::RemoteTerminate { .. }
                ) {
                    self.record.ended = ended;
                    return;
                }
                debug!(
                    stream_id = self.stream_id,
                    %error,
                    "the connect-udp stream ended before its end was acknowledged"
                );
            }
            () = silent => {
                debug!(
                    stream_id = self.stream_id,
                    timeout_secs = self.ctx.stall_budget.as_secs(),
                    "nothing reached the client of the end of the connect-udp stream, resetting it"
                );
                self.writer.reset(h3api::Code::H3_REQUEST_CANCELLED);
            }
        }
        self.record.ended = Some(Ended::ClientAbort);
    }

    /// Handles one event from one of the three sources, or the stop.
    ///
    /// Every rule that applies to a packet is applied here, one packet at a time, whether the event
    /// came from the wait or from a burst.
    async fn handle(&mut self, event: Event, packets: &mut PacketBlock) -> Step {
        match event {
            Event::Inbound(Some(payload)) => self.forward_to_target(payload).await,
            // Unreachable: `DatagramReceiver::recv` does not return `None` while the receiver
            // exists, and the session owns `inbound`. Handled rather than asserted, as an ending
            // neither peer chose, so the record calls it a cut.
            Event::Inbound(None) => {
                self.record.ended = Some(Ended::Cut);
                Step::Stop
            }
            Event::Socket(Ok(len)) => self.forward_to_client(packets, len).await,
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
                    self.record.ended = Some(Ended::TargetError);
                    Step::Stop
                }
            }
            Event::Stream(chunk) => self.handle_stream_chunk(chunk).await,
            // Our rule: a client that aborts reading the response has cancelled the request,
            // whatever it does with its own half. RFC 9114 §4.1.1: "Clients cancel requests if the
            // response is no longer of interest". The session ends as it does for the client's
            // reset, and both halves carry the client's code: quinn answers the STOP_SENDING with a
            // reset of the sending half under that code, and `abort` stops the receiving half with
            // it.
            Event::Stopped(h3api::StreamError::RemoteTerminate { code, .. }) => {
                // A client that lets go of both halves at once, as `bauta` does at the end of an
                // association, finishes its half and stops reading in one packet, and which of the
                // two the wait reports first is chance. That ending is the FIN's. So what the
                // request stream already holds is handled first, and the stop is the ending only if
                // the stream has not ended by then. At most `BURST` chunks, so a client that keeps
                // the stream ready cannot hold the session here.
                for _ in 0..BURST {
                    let ready = tokio::select! {
                        biased;
                        chunk = self.reader.recv_data() => Some(chunk),
                        () = std::future::ready(()) => None,
                    };
                    let Some(chunk) = ready else { break };
                    let step = self.handle_stream_chunk(chunk).await;
                    if step != Step::Continue {
                        return step;
                    }
                }
                debug!(
                    stream_id = self.stream_id,
                    code = code.value(),
                    "client stopped reading the connect-udp stream"
                );
                self.record.ended = Some(Ended::ClientAbort);
                self.abort(code)
            }
            // The connection ended under the stream. The stream read reports the same ending;
            // whichever arm the wait takes, the record is the same.
            Event::Stopped(error) => {
                debug!(stream_id = self.stream_id, %error, "connect-udp stream failed");
                self.record.ended = Some(Ended::ClientAbort);
                Step::Stop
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
                if self.datagrams.is_none() || !self.ctx.datagrams_allowed() {
                    return None;
                }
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

    /// Resets the sending half with `code` and ends the session with [`Step::Aborted`] carrying the
    /// same code.
    fn abort(&mut self, code: h3api::Code) -> Step {
        self.writer.reset(code);
        Step::Aborted(code)
    }

    /// Pushes the idle deadline out by one timeout from now.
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
    fn touch(&mut self) {
        self.deadline = tokio::time::Instant::now() + self.ctx.stall_budget;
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
        self.record.ended = Some(Ended::Malformed);
        self.abort(h3api::Code::H3_DATAGRAM_ERROR)
    }

    /// Forwards a payload received from the client to the target.
    async fn forward_to_target(&mut self, payload: Bytes) -> Step {
        // The capsule reader applies this rule to a capsule; this is the same rule for a QUIC
        // datagram.
        if payload.len() > MAX_UDP_PAYLOAD {
            return self.oversized(payload.len());
        }

        // RFC 9298 §7. The packet is dropped rather than the session closed: a legitimate flow
        // whose target is merely slow to answer must be able to recover once a reply arrives, and
        // UDP loss is not an error condition.
        if let Amplification::Unanswered { remaining, charged } = &mut self.amplification {
            if *remaining == 0 {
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
                self.record.ended = Some(Ended::UnansweredBudget);
                return self.abort(h3api::Code::H3_REQUEST_CANCELLED);
            }

            *remaining -= 1;
            *charged += 1;
        }

        match self.socket.send(&payload).await {
            Ok(_) => {
                self.record.to_target.add(payload.len());
                self.touch();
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
                self.record.ended = Some(Ended::TargetError);
                Step::Stop
            }
        }
    }

    /// Forwards the packet in `packets`, of `len` payload bytes, to the client.
    async fn forward_to_client(&mut self, packets: &mut PacketBlock, len: usize) -> Step {
        // The socket is connected, so this is the target answering: the cap is lifted and what this
        // session charged goes back (RFC 9298 §7).
        if let Amplification::Unanswered { charged, .. } =
            std::mem::replace(&mut self.amplification, Amplification::Uncounted)
        {
            self.ctx.unanswered.refund(charged);
        }
        self.touch();

        // Both halves of the datagram path must be present: SETTINGS_H3_DATAGRAM (RFC 9297 §2.1.1)
        // and the peer's `max_datagram_frame_size` (RFC 9221 §3). See `Session::datagrams`.
        if self.ctx.datagrams_allowed()
            && let Some(datagrams) = self.datagrams.as_mut()
        {
            if datagrams.send(self.ctx, packets) {
                self.record.to_client.add(len);
            }
            return Step::Continue;
        }

        // No datagram path, so capsules are the channel. This is not the RFC 9298 §6.1 oversize
        // case, where a datagram path exists. The capsule header is written into the room in front
        // of the packet.
        let frame = packets.take_capsule();

        // The one write in this session that can block for as long as the peer likes:
        // `send_data_in_place` applies the peer's flow control, so a client that stops reading the
        // stream parks it indefinitely. A write that has not completed within a whole idle timeout
        // is treated as that client. The bound is on the write finishing, not on progress inside
        // it, as with the TCP half-close bound that uses the same knob.
        //
        // `send_data_in_place` is not cancel-safe (see its rustdoc), so an expired write resets the
        // stream instead of finishing it.
        let sent = self.writer.send_data_in_place(frame);
        match tokio::time::timeout(self.ctx.stall_budget, sent).await {
            Ok(Ok(())) => {
                self.record.to_client.add(len);
                // The packet has crossed now. The `touch` above counted its arrival; this one keeps
                // the write's own time out of the next wait's budget.
                self.touch();
                Step::Continue
            }
            Ok(Err(error)) => {
                debug!(
                    stream_id = self.stream_id,
                    quarter_stream_id = self.quarter_stream_id,
                    %error,
                    "failed to send a DATAGRAM capsule"
                );
                self.record.ended = Some(Ended::ClientAbort);
                Step::Stop
            }
            Err(_elapsed) => {
                debug!(
                    quarter_stream_id = self.quarter_stream_id,
                    timeout_secs = self.ctx.stall_budget.as_secs(),
                    "client stopped reading the capsule stream, resetting it"
                );
                self.record.ended = Some(Ended::ClientAbort);
                self.abort(h3api::Code::H3_REQUEST_CANCELLED)
            }
        }
    }

    /// Handles bytes, EOF or an error on the request stream.
    ///
    /// The body is a capsule sequence. A DATAGRAM capsule carries a UDP payload the client chose to
    /// send reliably instead of in a QUIC datagram, and is forwarded exactly the same way.
    async fn handle_stream_chunk(
        &mut self,
        chunk: Result<Option<Bytes>, h3api::StreamError>,
    ) -> Step {
        let stream_id = self.stream_id;

        match chunk {
            Ok(Some(data)) => {
                self.decoder.push(data);

                loop {
                    match self.decoder.next_udp_capsule() {
                        Ok(Some(UdpCapsule::Payload(payload))) => {
                            match self.forward_to_target(payload).await {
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
                            self.record.ended = Some(Ended::Malformed);
                            // `capsule::Error` says which code each error draws, and why.
                            return self.abort(error.code());
                        }
                    }
                }
            }
            // RFC 9298 §3.1: the client closing the stream ends the session.
            Ok(None) => {
                if self.decoder.at_capsule_boundary() {
                    debug!(stream_id, "client closed the connect-udp stream");
                    self.record.ended = Some(Ended::Finished);
                    Step::Stop
                } else {
                    // RFC 9297 §3.3: a stream carrying capsules that "is terminated cleanly [...]
                    // and the last Capsule on the stream was truncated [...] MUST be treated as if
                    // it were a malformed or incomplete message", and the same section sends HTTP/3
                    // to RFC 9114 §4.1.2, where a malformed message "MUST be treated as a stream
                    // error of type H3_MESSAGE_ERROR".
                    debug!(stream_id, "connect-udp stream ended mid-capsule");
                    self.record.ended = Some(Ended::Malformed);
                    self.abort(h3api::Code::H3_MESSAGE_ERROR)
                }
            }
            Err(error) => {
                match h3api::peer_reset_code(&error) {
                    Some(code) => debug!(stream_id, code, "client reset the connect-udp stream"),
                    None => debug!(stream_id, %error, "connect-udp stream failed"),
                }
                self.record.ended = Some(Ended::ClientAbort);
                Step::Stop
            }
        }
    }
}

/// Whether a target-socket failure affects only this packet.
///
/// RFC 9298 draws the line in two places. §3.1 requires the request stream to be closed when "a UDP
/// proxy is notified by its operating system that its socket is no longer usable". ECONNREFUSED
/// from an ICMP port-unreachable is that case. §5, on the other hand, says a proxy that "can only
/// send out UDP packets of a certain length due to its underlying link MTU [...] has no choice but
/// to discard incoming HTTP Datagrams" longer than that. Discard means discard: the session
/// survives.
///
/// The errors below are per-packet verdicts, not verdicts on the socket:
///
/// * `EMSGSIZE`: the direct consequence of the DF bit [`crate::net`] sets on Linux
///   (`IP_PMTUDISC_DO`), raised for every payload above the path MTU. Linux also hands a queued
///   ICMP-derived error to the next syscall, so a `recv` waiting for the target sees an ICMP
///   fragmentation-needed answer as `EMSGSIZE` too (D89).
/// * `EPERM` / `EACCES`: a local firewall rejecting individual packets.
/// * `ENOBUFS`: the kernel's send buffer momentarily full. The socket is still usable, the shortage
///   is local and transient, and dropping the packet is what the network would have done with it
///   (D89: a local shortage is not a verdict on the peer).
///
/// Both directions grade errors with this one rule. A read that is forgiven does not
/// call [`Session::touch`]: nothing crossed the proxy, so the session still ends at its idle
/// deadline if the target never answers.
///
/// Kept as a plain function over the OS error number because `std` maps none of these onto a stable
/// `ErrorKind`.
pub(super) fn is_per_packet_error(error: &std::io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(Errno::MSGSIZE | Errno::PERM | Errno::ACCESS | Errno::NOBUFS)
    )
}

#[cfg(test)]
mod tests;
