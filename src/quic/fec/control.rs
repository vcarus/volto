//! The extension that turns the layer on for one connection (D150): the request `bauta` sends, the
//! server's answer, and the loop each end runs on the request's stream for as long as it is open.
//!
//! The extension needs three things at once (D139): the server's `[server] fec`, our own SETTINGS
//! identifier from both ends, and an authenticated request. `bauta` sends the request once the
//! server's SETTINGS carry the identifier; the server routes it here only when its own key is on and
//! the client's SETTINGS carry it too. The server answers 200 and names the flow and its salt in the
//! first capsule ([`Message::Flow`]); the client registers the flow under that number and salt. The
//! capsule travels on the request stream, inside QUIC, so only the two ends know the salt.
//!
//! # The loop
//!
//! On each tick an end gives its flow the connection's smoothed round trip time, which sets how far
//! back its repairs reach ([`Flow::set_age`]), and the connection's remote address, at once at the
//! start and again whenever it changed. It sends a [`Message::Report`] when its rule's answer
//! ([`Flow::reading`]) changed. The first tick is at once and the second [`SETTLING_PERIOD`]
//! later. Each one after is [`SETTLING_PERIOD`] later while the rule has not yet answered and the
//! peer's newest source advanced since the tick before by [`SETTLING_SOURCES`] or more for each
//! [`SETTLING_PERIOD`] between the two, and [`PERIOD`] later otherwise. So a flow is read every
//! [`SETTLING_PERIOD`] only while its peer sends fast enough for the rule to answer within
//! seconds, and only until it first answers. An idle flow, a sparse one, and one whose rule
//! answered wake once a [`PERIOD`]. The rule is read on the tick and never from the receive path,
//! which stays free of the stream.
//!
//! The client's first REPORT goes at once, with the count its table remembers ([`Flow::first_ask`])
//! and the ceiling it asks for what it receives. The server remembers nothing of a client. The
//! client holds the flow when it sends that REPORT, so the server gives its flow the address only
//! from that REPORT on, at once when it arrives: until the client holds the flow, its layer hands a
//! framed datagram up with its trailer, and its QUIC discards it. A REPORT that arrives sets the
//! repairs this end plans, and on the server the ceiling, clamped to [`MOST_DEPTH`] and
//! [`MOST_RATE`]. A capsule of another type is skipped, and a message whose value is too short for
//! its fields is ignored. The loop ends when the stream ends in either direction, when a write on
//! it fails or takes longer than [`PATIENCE`], or when the connection ends. The flow is dropped
//! with it, and the connection and its tunnels go on unprotected.

use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, Interval, MissedTickBehavior};
use tracing::{debug, info};

use super::ceiling::{MOST_DEPTH, MOST_RATE};
use super::flows::{Flow, Flows};
use super::message::{Ceiling, Message, TYPES};
use crate::capsule::CapsuleDecoder;
use crate::h3api::{ClientConnection, Code, Fields, Reader, StreamError, Writer};
use crate::quicapi;

pub(crate) use super::message::PROTOCOL;

/// How often a loop reads the round trip time, the remote address and its rule's answer, unless
/// [`SETTLING_PERIOD`] applies.
const PERIOD: Duration = Duration::from_secs(1);

/// How often a loop reads them while its rule has not yet answered and the peer's sources arrive
/// at [`SETTLING_SOURCES`] a period or faster. It bounds the time from the rule's first answer to
/// the REPORT that carries it: at 700 datagrams a second, at most 70 datagrams on a flow that was
/// already receiving, and at most one [`PERIOD`] more when the traffic began after a silence. A
/// flow whose peer sends fewer is read once a [`PERIOD`], however long its rule takes.
const SETTLING_PERIOD: Duration = Duration::from_millis(100);

/// The fewest of the peer's sources per [`SETTLING_PERIOD`] that keep a loop at that period. The
/// rule answers from 512 settled fates (`MIN_FATES` of `crate::fec`'s rule), which at this rate
/// take 6.4 seconds and settle within about 7. So the rule of a flow below it needs more than six
/// seconds, and a tick a [`PERIOD`] delays its first answer by under a sixth of that.
const SETTLING_SOURCES: u32 = 8;

/// How long an end waits for a write of a message, and the client for the server's FLOW. A message
/// is a few bytes, so a peer that takes none in this time is not reading the stream.
const PATIENCE: Duration = Duration::from_secs(10);

/// The request stream's path. The codec requires one of an extended CONNECT, and the server reads
/// none.
const PATH: &str = "/";

/// Which end runs a loop.
#[derive(Clone, Copy)]
enum End {
    /// The server, which takes the ceiling from each of the client's REPORTs.
    Server,
    /// `bauta`, whose REPORTs carry the ceiling it asks for what it receives.
    Client(Ceiling),
}

impl End {
    /// The ceiling this end's REPORTs carry.
    fn ceiling(self) -> Option<Ceiling> {
        match self {
            End::Server => None,
            End::Client(ceiling) => Some(ceiling),
        }
    }
}

/// The server's half, after its 200: names `flow` and its salt in the first capsule, then runs the
/// loop on the stream's two halves until it ends.
pub(crate) async fn serve(
    flow: Flow,
    mut writer: Writer,
    mut reader: Reader,
    quic: &quicapi::Connection,
) {
    let mut stream = Control::new(&mut writer, &mut reader, quic);
    let first = Message::Flow {
        number: u64::from(flow.number()),
        salt: flow.salt(),
    };
    let ended = match stream.send(first).await {
        Ok(()) => stream.run(End::Server, &flow).await,
        Err(ended) => ended,
    };
    debug!(remote = %quic.remote_address(), flow = flow.number(), ended, "fec flow ended");
}

/// `bauta`'s half on `connection`, whose QUIC connection is `quic`: the request to `authority`
/// with `fields`, once the server's SETTINGS offer the extension, then the flow under the number
/// the server gives, with `ceiling` on what this end sends, and the loop. Writes the flow's counts
/// when it ends.
///
/// The connection is held only until the response, so a connection that received GOAWAY is still
/// closed by its last tunnel.
pub(crate) async fn protect(
    connection: std::sync::Arc<ClientConnection>,
    quic: quicapi::Connection,
    flows: Flows,
    ceiling: Ceiling,
    authority: String,
    fields: Fields,
) {
    let settings = connection.peer_settings();
    settings.read().await;
    if !settings.fec() {
        debug!(
            remote = %quic.remote_address(),
            "the server does not offer fec; the connection is not protected"
        );
        return;
    }
    let request = connection
        .extended_connect(PROTOCOL, &authority, PATH, &fields)
        .await;
    drop(connection);
    let (mut writer, response) = match request {
        Ok(request) => (request.writer, request.response),
        Err(error) => {
            debug!(%error, "the fec request could not be sent");
            return;
        }
    };
    let mut reader = match response.response().await {
        Ok(answered) => match answered.tunnel {
            Some(reader) => reader,
            None => {
                debug!(
                    status = answered.status.as_str(),
                    "the server refused the fec request"
                );
                writer.reset(Code::H3_REQUEST_CANCELLED);
                return;
            }
        },
        Err(error) => {
            debug!(%error, "the fec request has no response");
            writer.reset(Code::H3_REQUEST_CANCELLED);
            return;
        }
    };
    let mut stream = Control::new(&mut writer, &mut reader, &quic);
    let Some(flow) = stream.flow(&flows).await else {
        return;
    };
    flow.set_ceiling(ceiling.depth, ceiling.rate);
    let ended = stream.run(End::Client(ceiling), &flow).await;
    let counts = flow.tally().counts();
    info!(
        log_id = "fq3c8x1e",
        remote = %quic.remote_address(),
        flow = flow.number(),
        ended,
        fec_sent = counts.sources_sent,
        fec_protected = counts.sources_protected,
        fec_over = counts.sources_over,
        fec_bursts = counts.bursts_closed,
        fec_repairs_sent = counts.repairs_sent,
        fec_repairs_extra = counts.repairs_extra,
        fec_repairs_refused = counts.repairs_refused,
        fec_covered = counts.covered,
        fec_arrived = counts.sources_arrived,
        fec_lost = counts.sources_lost,
        fec_recovered = counts.recovered,
        fec_repairs_received = counts.repairs_received,
        fec_asked = counts.asked,
        fec_asked_most = counts.asked_most,
        "fec flow ended"
    );
}

/// The extension's request stream, from either end.
struct Control<'a> {
    writer: &'a mut Writer,
    reader: &'a mut Reader,
    quic: &'a quicapi::Connection,
    /// The stream's capsules, of which it keeps the two types of [`Message`]. What it holds between
    /// reads is bounded by `crate::capsule::MAX_KEPT_VALUE`.
    decoder: CapsuleDecoder,
}

impl<'a> Control<'a> {
    fn new(writer: &'a mut Writer, reader: &'a mut Reader, quic: &'a quicapi::Connection) -> Self {
        Self {
            writer,
            reader,
            quic,
            decoder: CapsuleDecoder::keeping(TYPES),
        }
    }

    /// Writes `message`, within [`PATIENCE`]. The error is the reason the stream ended.
    async fn send(&mut self, message: Message) -> Result<(), &'static str> {
        match tokio::time::timeout(PATIENCE, self.writer.send_data_in_place(message.encode())).await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("write_failed"),
            Err(_elapsed) => {
                self.end(Code::H3_REQUEST_CANCELLED);
                Err("write_expired")
            }
        }
    }

    /// The client's wait for the server's first message, which names the flow: the flow joined
    /// under that number and salt, or `None` when the stream ends first, the message is not a FLOW,
    /// or the number cannot be joined. Each `None` is logged.
    async fn flow(&mut self, flows: &Flows) -> Option<Flow> {
        let first = tokio::time::timeout(PATIENCE, async {
            loop {
                if let Some(message) = self.next_message() {
                    return Ok(message);
                }
                self.read().await?;
            }
        })
        .await;
        let joined = match first {
            Ok(Ok(Message::Flow { number, salt })) => u16::try_from(number)
                .ok()
                .and_then(|number| flows.join(number, salt))
                .ok_or("not_joined"),
            Ok(Ok(Message::Report { .. })) => Err("no_flow"),
            Ok(Err(ended)) => Err(ended),
            Err(_elapsed) => Err("no_flow"),
        };
        joined
            .inspect_err(|&ended| {
                self.end(Code::H3_REQUEST_CANCELLED);
                debug!(ended, "the server named no flow this end could join");
            })
            .ok()
    }

    /// The loop of the module documentation, for `end`'s side of `flow`. Returns why it ended.
    async fn run(&mut self, end: End, flow: &Flow) -> &'static str {
        let mut asked = None;
        if let End::Client(_) = end
            && let Err(ended) = self.report(end, flow, flow.first_ask(), &mut asked).await
        {
            return ended;
        }
        let closed = self.quic.closed();
        tokio::pin!(closed);
        let stopped = self.writer.stopped();
        tokio::pin!(stopped);
        let mut tick = ticks(Instant::now(), PERIOD);
        // Whether the rule has answered, and the time and the newest source of the last tick:
        // `None` before the first tick, so the loop starts fast.
        let (mut answered, mut last) = (false, None);
        let mut peer = None;
        // Whether the client holds the flow: on the server, from the client's first REPORT on.
        let mut held = matches!(end, End::Client(_));
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    flow.set_age(self.quic.rtt());
                    if held {
                        self.follow(flow, &mut peer);
                    }
                    let reading = flow.reading();
                    answered |= reading.repairs.is_some();
                    let now = Instant::now();
                    let fast = last.is_none_or(|(at, newest)| {
                        settling(newest, reading.newest, now - at)
                    });
                    let period = if !answered && fast {
                        SETTLING_PERIOD
                    } else {
                        PERIOD
                    };
                    last = Some((now, reading.newest));
                    if period != tick.period() {
                        tick = ticks(now + period, period);
                    }
                    let changed = reading.repairs.filter(|&repairs| asked != Some(repairs));
                    if let Some(repairs) = changed
                        && let Err(ended) = self.report(end, flow, repairs, &mut asked).await
                    {
                        return ended;
                    }
                }
                read = self.read() => {
                    if let Err(ended) = read {
                        return ended;
                    }
                    while let Some(message) = self.next_message() {
                        held |= matches!(message, Message::Report { .. });
                        apply(end, flow, message);
                    }
                    if held {
                        self.follow(flow, &mut peer);
                    }
                }
                _ = &mut stopped => {
                    self.end(Code::H3_REQUEST_CANCELLED);
                    return "stopped";
                }
                _ = &mut closed => return "connection_closed",
            }
        }
    }

    /// Asks the peer for `repairs` per full burst in a REPORT from `end`'s side of `flow`, and
    /// records it in `flow` and in `asked`. The error is the reason the stream ended.
    async fn report(
        &mut self,
        end: End,
        flow: &Flow,
        repairs: u8,
        asked: &mut Option<u8>,
    ) -> Result<(), &'static str> {
        let ceiling = end.ceiling();
        self.send(Message::Report { repairs, ceiling }).await?;
        flow.asked(repairs);
        *asked = Some(repairs);
        Ok(())
    }

    /// Gives `flow` the connection's remote address when it is not `peer`, the one given last.
    fn follow(&self, flow: &Flow, peer: &mut Option<std::net::SocketAddr>) {
        let remote = self.quic.remote_address();
        if *peer != Some(remote) {
            flow.set_peer(remote);
            *peer = Some(remote);
        }
    }

    /// Reads the next chunk of the stream into the decoder. The error is the reason it ended.
    async fn read(&mut self) -> Result<(), &'static str> {
        match self.reader.recv_data().await {
            Ok(Some(chunk)) => {
                self.decoder.push(chunk);
                Ok(())
            }
            Ok(None) => {
                let _ = self.writer.finish();
                Err("finished")
            }
            Err(StreamError::Connection(_)) => Err("connection_closed"),
            Err(_) => {
                self.end(Code::H3_REQUEST_CANCELLED);
                Err("reset")
            }
        }
    }

    /// The next whole message the decoder holds; a capsule whose value is too short is passed over.
    fn next_message(&mut self) -> Option<Message> {
        std::iter::from_fn(|| self.decoder.next_kept())
            .find_map(|(capsule_type, value): (u64, Bytes)| Message::decode(capsule_type, value))
    }

    /// Ends both directions of the stream with `code`.
    fn end(&mut self, code: Code) {
        self.writer.reset(code);
        self.reader.stop_receiving(code);
    }
}

/// Whether the peer's newest source went from `before` to `after` in `elapsed` at a rate of
/// [`SETTLING_SOURCES`] a [`SETTLING_PERIOD`] or more. A flow's first source is 0, so `None`
/// stands for the number before it; the count is taken modulo the sequence space.
fn settling(before: Option<u32>, after: Option<u32>, elapsed: Duration) -> bool {
    let advanced = match (before, after) {
        (_, None) => 0,
        (None, Some(after)) => after + 1,
        (Some(before), Some(after)) => crate::fec::distance(before, after),
    };
    SETTLING_PERIOD * advanced >= elapsed * SETTLING_SOURCES
}

/// Ticks every `period` from `start`; a late tick moves the ones after it.
fn ticks(start: Instant, period: Duration) -> Interval {
    let mut ticks = tokio::time::interval_at(start, period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticks
}

/// Applies a message that arrived at `end`'s side of `flow`. A FLOW after the first is passed over,
/// and so is a ceiling the server sends. A REPORT from a client without its ceiling leaves the last
/// one in force.
fn apply(end: End, flow: &Flow, message: Message) {
    let Message::Report { repairs, ceiling } = message else {
        return;
    };
    if let (End::Server, Some(ceiling)) = (end, ceiling) {
        flow.set_ceiling(ceiling.depth.min(MOST_DEPTH), ceiling.rate.min(MOST_RATE));
    }
    flow.set_repairs(repairs);
}

#[cfg(test)]
mod tests;
