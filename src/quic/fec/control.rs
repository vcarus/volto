//! The extension that turns the layer on for one connection (D150): the request `bauta` sends, the
//! server's answer, and the loop each end runs on the request's stream for as long as it is open.
//!
//! The extension needs three things at once (D139): the server's `[server] fec`, our own SETTINGS
//! identifier from both ends, and an authenticated request. `bauta` sends the request once the
//! server's SETTINGS carry the identifier; the server routes it here only when its own key is on and
//! the client's SETTINGS carry it too. The server answers 200 and names the flow and its salt in the
//! first capsule ([`Message::Flow`]); the client registers the flow under that number and salt, and
//! sends the request again when its table already holds the number ([`protect`]). The capsule
//! travels on the request stream, inside QUIC, so only the two ends know the salt.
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

use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, Interval, MissedTickBehavior};
use tracing::{debug, info};

use super::ceiling::{MOST_DEPTH, MOST_RATE};
use super::flows::{Flow, Flows};
use super::message::{Ceiling, Framing, Message, TYPES};
use super::trailer::FLOWS;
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

/// The most requests `bauta` sends on one connection while the server names a number the client's
/// table holds. Ours: each request moves the server's number on by at least one, and a client
/// holds few flows of an earlier server process, those of connections whose close was lost.
const TRIES: usize = 4;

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

/// Outgoing wire framing state of one flow when dormant mode is negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SendMode {
    /// Outgoing datagrams carry 14-byte trailers.
    Active,
    /// Outgoing datagrams are unframed (`R = 0`); QUIC path stats detect new packet loss.
    Dormant { base_sent: u64, base_lost: u64 },
    /// Loss was detected while dormant and [`Framing::Wake`] was sent; waiting for
    /// [`Framing::Ready`] before resuming outgoing trailers.
    Waking,
}

/// Pure side-effect action returned by [`LoopState`] when applying an incoming control message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MessageAction {
    None,
    /// Disable outgoing framing and emit `Framing::Paused`.
    PauseSending,
    /// Emit `Framing::Wake` to resume peer receiving before outgoing trailers resume.
    SendWake,
    /// Resume incoming framing (resetting fates and decoder), reset settling tick, and emit
    /// `Framing::Ready`.
    ResumeAndReady,
    /// Re-enable outgoing framing after receiving `Framing::Ready`.
    EnableSending,
}

/// Per-loop control state held across ticks and received messages.
struct LoopState {
    asked: Option<u8>,
    /// `Some` once the client holds the flow: on the client right after the first REPORT goes out,
    /// and on the server from the client's first REPORT on.
    peer: Option<std::net::SocketAddr>,
    dormant_enabled: bool,
    send_mode: SendMode,
    /// Remaining 1 s `PERIOD` ticks before disabling incoming trailer checks after `Paused`.
    pause_drain_ticks: Option<u8>,
    /// Whether the rule has answered since start or last wakeup.
    answered: bool,
    /// Time and newest received source of the last tick; `None` before first tick or after wakeup.
    last: Option<(Instant, Option<u32>)>,
    /// Whether a settled `R = 0` from the rule was sent since start or last wakeup, distinct from
    /// the client's t = 0 setup REPORT and from an ask of 0 made before the wakeup. Either end
    /// sends that REPORT again after a wakeup, so the peer's sender pauses again (D166).
    settled_zero_reported: bool,
    /// On the server, whether the client's initial t = 0 setup REPORT has been processed.
    seen_initial_report: bool,
}

impl LoopState {
    fn new(dormant_enabled: bool) -> Self {
        Self {
            asked: None,
            peer: None,
            dormant_enabled,
            send_mode: SendMode::Active,
            pause_drain_ticks: None,
            answered: false,
            last: None,
            settled_zero_reported: false,
            seen_initial_report: false,
        }
    }

    /// Advances the pause-drain countdown on a `PERIOD` tick, returning `true` when incoming
    /// trailer inspection should be disabled.
    fn on_period_pause_drain(&mut self) -> bool {
        if let Some(left) = &mut self.pause_drain_ticks {
            *left -= 1;
            if *left == 0 {
                self.pause_drain_ticks = None;
                return true;
            }
        }
        false
    }

    /// Evaluates QUIC path packet counters while dormant, transitioning to [`SendMode::Waking`]
    /// and returning `true` when `Framing::Wake` must be sent.
    fn on_dormant_path_stats(&mut self, sent_packets: u64, lost_packets: u64) -> bool {
        let SendMode::Dormant {
            base_sent,
            base_lost,
        } = &mut self.send_mode
        else {
            return false;
        };
        match (
            sent_packets.checked_sub(*base_sent),
            lost_packets.checked_sub(*base_lost),
        ) {
            (Some(d_sent), Some(d_lost)) => {
                if d_lost >= 2 && d_lost.saturating_mul(100) >= d_sent {
                    self.send_mode = SendMode::Waking;
                    return true;
                }
                if d_sent >= 200 {
                    *base_sent = sent_packets;
                    *base_lost = lost_packets;
                }
            }
            _ => {
                *base_sent = sent_packets;
                *base_lost = lost_packets;
            }
        }
        false
    }

    /// Returns the repair count to emit in a `Message::Report` for `reading_repairs`, if any.
    fn report_to_send(&self, reading_repairs: Option<u8>) -> Option<u8> {
        reading_repairs.filter(|&repairs| {
            self.asked != Some(repairs)
                || (self.dormant_enabled && repairs == 0 && !self.settled_zero_reported)
        })
    }

    /// Applies an incoming `Message::Report` to dormant-mode state and returns the action to run.
    fn on_report(
        &mut self,
        is_server: bool,
        repairs: u8,
        dormant: bool,
        path_stats: impl FnOnce() -> (u64, u64),
    ) -> MessageAction {
        let initial_server_setup = is_server && !self.seen_initial_report;
        if initial_server_setup {
            self.seen_initial_report = true;
            if dormant {
                self.dormant_enabled = true;
            }
            return MessageAction::None;
        }
        if !self.dormant_enabled {
            return MessageAction::None;
        }
        if repairs == 0 {
            if matches!(self.send_mode, SendMode::Active | SendMode::Waking) {
                let (base_sent, base_lost) = path_stats();
                self.send_mode = SendMode::Dormant {
                    base_sent,
                    base_lost,
                };
                return MessageAction::PauseSending;
            }
        } else if matches!(self.send_mode, SendMode::Dormant { .. }) {
            self.send_mode = SendMode::Waking;
            return MessageAction::SendWake;
        }
        MessageAction::None
    }

    /// Applies an incoming `Message::Framing` capsule and returns the action to run.
    fn on_framing(&mut self, framing: Framing) -> MessageAction {
        if !self.dormant_enabled {
            return MessageAction::None;
        }
        match framing {
            Framing::Paused => {
                self.pause_drain_ticks = Some(2);
                MessageAction::None
            }
            Framing::Wake => {
                self.pause_drain_ticks = None;
                self.answered = false;
                self.last = None;
                self.settled_zero_reported = false;
                MessageAction::ResumeAndReady
            }
            Framing::Ready => {
                if matches!(self.send_mode, SendMode::Waking) {
                    self.send_mode = SendMode::Active;
                    MessageAction::EnableSending
                } else {
                    MessageAction::None
                }
            }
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
        dormant: true,
    };
    let ended = match stream.send(first).await {
        Ok(()) => stream.run(End::Server, &flow, false).await,
        Err(ended) => ended,
    };
    debug!(remote = %quic.remote_address(), flow = flow.number(), ended, "fec flow ended");
}

/// `bauta`'s half on `connection`: the request to `authority` with `fields`, once the server's
/// SETTINGS offer the extension, then the flow under the number the server gives, with `ceiling`
/// on what this end sends, and the loop. Writes the flow's counts when it ends.
///
/// The table is shared by every connection of the client, and holds a flow until its connection
/// ends, which for a connection whose close was lost is its idle timeout. After a restart of the
/// server the sequence is this. The attempt that opened `connection` made the table forget who
/// holds the server's address ([`Flows::forget_peer`]), so the handshake went out unframed and the
/// new process read it. That process numbers its flows from 0, so it may name a number the table
/// still holds for the old connection. Then the client ends the request in order
/// ([`Control::close`]) and sends it again on the same connection, up to [`TRIES`] requests in
/// all: the server gives each request the next free number from the one it gave last. Any other
/// failure ends the extension at once, and so does a held number on the last try. The flow the
/// table holds stays, since it may be a live flow of another host the server's name answers for.
///
/// The connection is held only to send each request, so a connection that received GOAWAY is
/// still closed by its last tunnel. The task keeps a handle of the QUIC connection for the
/// stream's loop and the log lines, which keeps nothing open: the drop of the last holder of
/// `connection` closes the QUIC connection whatever handles remain.
pub(crate) async fn protect(
    connection: Arc<ClientConnection>,
    flows: Flows,
    ceiling: Ceiling,
    authority: String,
    fields: Fields,
) {
    let quic = connection.quic().clone();
    let settings = connection.peer_settings();
    settings.read().await;
    if !settings.fec() {
        debug!(
            remote = %quic.remote_address(),
            "the server does not offer fec; the connection is not protected"
        );
        return;
    }
    let held = Arc::downgrade(&connection);
    drop(connection);
    for tried in 1..=TRIES {
        let Some((mut writer, mut reader)) = request(&held, &authority, &fields).await else {
            return;
        };
        let mut stream = Control::new(&mut writer, &mut reader, &quic);
        let (flow, server_dormant) = match stream.flow(&flows).await {
            Ok(joined) => joined,
            Err(Unjoined::Held) if tried < TRIES => {
                stream.close().await;
                continue;
            }
            Err(unjoined) => {
                stream.end(Code::H3_REQUEST_CANCELLED);
                let ended = match unjoined {
                    Unjoined::Held => NOT_JOINED,
                    Unjoined::Other(ended) => ended,
                };
                debug!(ended, "the server named no flow this end could join");
                return;
            }
        };
        flow.set_ceiling(ceiling.depth, ceiling.rate);
        let ended = stream
            .run(End::Client(ceiling), &flow, server_dormant)
            .await;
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
        return;
    }
}

/// Sends the request on `connection` while it exists, and waits for the answer: the stream's two
/// halves after a 200, or `None`, logged unless the connection is gone.
async fn request(
    connection: &Weak<ClientConnection>,
    authority: &str,
    fields: &Fields,
) -> Option<(Writer, Reader)> {
    let request = connection
        .upgrade()?
        .extended_connect(PROTOCOL, authority, PATH, fields)
        .await;
    let (mut writer, response) = match request {
        Ok(request) => (request.writer, request.response),
        Err(error) => {
            debug!(%error, "the fec request could not be sent");
            return None;
        }
    };
    match response.response().await {
        Ok(answered) => match answered.tunnel {
            Some(reader) => return Some((writer, reader)),
            None => debug!(
                status = answered.status.as_str(),
                "the server refused the fec request"
            ),
        },
        Err(error) => debug!(%error, "the fec request has no response"),
    }
    writer.reset(Code::H3_REQUEST_CANCELLED);
    None
}

/// Why the server's first message on a request gave the client no flow.
enum Unjoined {
    /// The number is below 2048 and the client's table holds it, for a flow of another connection.
    Held,
    /// Any other reason, as the log names it.
    Other(&'static str),
}

/// The log's reason for a number the client cannot join.
const NOT_JOINED: &str = "not_joined";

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
    /// under that number and salt, and whether the server advertised dormant framing support. The
    /// error says why there is none: the number is one the table holds, or the stream ended first,
    /// the message is not a FLOW within [`PATIENCE`], or the number is 2048 or more.
    async fn flow(&mut self, flows: &Flows) -> Result<(Flow, bool), Unjoined> {
        let first = tokio::time::timeout(PATIENCE, async {
            loop {
                if let Some(message) = self.next_message() {
                    return Ok(message);
                }
                self.read().await?;
            }
        })
        .await;
        match first {
            Ok(Ok(Message::Flow {
                number,
                salt,
                dormant,
            })) => match u16::try_from(number) {
                Ok(number) if number < FLOWS => flows
                    .join(number, salt)
                    .map(|flow| (flow, dormant))
                    .ok_or(Unjoined::Held),
                _ => Err(Unjoined::Other(NOT_JOINED)),
            },
            Ok(Ok(Message::Report { .. } | Message::Framing(_))) | Err(_) => {
                Err(Unjoined::Other("no_flow"))
            }
            Ok(Err(ended)) => Err(Unjoined::Other(ended)),
        }
    }

    /// Ends the client's request in order: finishes this end's half and reads until the server's
    /// half ends, within [`PATIENCE`]. The server ends its half when it reads the end of the
    /// client's, and in the same step drops the flow and frees the connection's one flow, so the
    /// next request is not refused as a second flow while the server still holds this one.
    async fn close(&mut self) {
        let _ = self.writer.finish();
        let ended = tokio::time::timeout(PATIENCE, async { while self.read().await.is_ok() {} });
        if ended.await.is_err() {
            self.end(Code::H3_REQUEST_CANCELLED);
        }
    }

    /// The loop of the module documentation, for `end`'s side of `flow`. Returns why it ended.
    async fn run(&mut self, end: End, flow: &Flow, dormant_enabled: bool) -> &'static str {
        let mut state = LoopState::new(dormant_enabled);
        let mut tick = ticks(Instant::now(), PERIOD);
        if let End::Client(_) = end {
            if let Err(ended) = self
                .report(end, flow, flow.first_ask(), &mut state.asked)
                .await
            {
                return ended;
            }
            if let Err(ended) = self.drain_messages(end, flow, &mut state, &mut tick).await {
                return ended;
            }
            self.follow(flow, &mut state.peer);
        }
        let closed = self.quic.closed();
        tokio::pin!(closed);
        let stopped = self.writer.stopped();
        tokio::pin!(stopped);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    flow.set_age(self.quic.rtt());
                    if state.peer.is_some() {
                        self.follow(flow, &mut state.peer);
                    }
                    if tick.period() == PERIOD && state.on_period_pause_drain() {
                        flow.set_receiving_framed(false);
                    }
                    if matches!(state.send_mode, SendMode::Dormant { .. }) {
                        let path = self.quic.stats().path;
                        if state.on_dormant_path_stats(path.sent_packets, path.lost_packets)
                            && let Err(ended) =
                                self.send(Message::Framing(Framing::Wake)).await
                        {
                            return ended;
                        }
                    }
                    let reading = flow.reading();
                    state.answered |= reading.repairs.is_some();
                    let now = Instant::now();
                    let fast = state.last.is_none_or(|(at, newest)| {
                        settling(newest, reading.newest, now - at)
                    });
                    let period = if !state.answered && fast {
                        SETTLING_PERIOD
                    } else {
                        PERIOD
                    };
                    state.last = Some((now, reading.newest));
                    if period != tick.period() {
                        tick = ticks(now + period, period);
                    }
                    if let Some(repairs) = state.report_to_send(reading.repairs) {
                        if let Err(ended) =
                            self.report(end, flow, repairs, &mut state.asked).await
                        {
                            return ended;
                        }
                        state.settled_zero_reported = repairs == 0;
                    }
                }
                read = self.read() => {
                    if let Err(ended) = read {
                        return ended;
                    }
                    if let Err(ended) =
                        self.drain_messages(end, flow, &mut state, &mut tick).await
                    {
                        return ended;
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

    /// Applies every complete message currently buffered in `self.decoder`, handles dormant mode
    /// transitions, and updates `state.peer` once the flow is held.
    async fn drain_messages(
        &mut self,
        end: End,
        flow: &Flow,
        state: &mut LoopState,
        tick: &mut Interval,
    ) -> Result<(), &'static str> {
        let mut reported = false;
        while let Some(message) = self.next_message() {
            match message {
                Message::Flow { .. } => {}
                Message::Report {
                    repairs,
                    ceiling,
                    dormant,
                } => {
                    reported = true;
                    apply(end, flow, repairs, ceiling);
                    match state.on_report(matches!(end, End::Server), repairs, dormant, || {
                        let path = self.quic.stats().path;
                        (path.sent_packets, path.lost_packets)
                    }) {
                        MessageAction::PauseSending => {
                            flow.set_sending_framed(false);
                            self.send(Message::Framing(Framing::Paused)).await?;
                        }
                        MessageAction::SendWake => {
                            self.send(Message::Framing(Framing::Wake)).await?;
                        }
                        MessageAction::None
                        | MessageAction::ResumeAndReady
                        | MessageAction::EnableSending => {}
                    }
                }
                Message::Framing(framing) => match state.on_framing(framing) {
                    MessageAction::ResumeAndReady => {
                        flow.resume_receiving();
                        *tick = ticks(Instant::now() + SETTLING_PERIOD, SETTLING_PERIOD);
                        // The count stays what the rule last asked until the reset window answers
                        // again. A fixed count here outvoted the rule and stayed in the client's
                        // table as the next flow's first ask (D166 addendum 2026-12-24).
                        self.send(Message::Framing(Framing::Ready)).await?;
                    }
                    MessageAction::EnableSending => {
                        flow.set_sending_framed(true);
                    }
                    MessageAction::None | MessageAction::PauseSending | MessageAction::SendWake => {
                    }
                },
            }
        }
        if reported || state.peer.is_some() {
            self.follow(flow, &mut state.peer);
        }
        Ok(())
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
        let dormant = ceiling.is_some();
        self.send(Message::Report {
            repairs,
            ceiling,
            dormant,
        })
        .await?;
        flow.asked(repairs);
        *asked = Some(repairs);
        Ok(())
    }

    /// Gives `flow` the connection's remote address when it is not `peer`, the one given last, and
    /// attaches the current path's congestion-controller watch for ceiling cutoffs (D150).
    fn follow(&self, flow: &Flow, peer: &mut Option<std::net::SocketAddr>) {
        let remote = self.quic.remote_address();
        if *peer != Some(remote) {
            flow.set_watch(crate::congestion::watch_of(self.quic));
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

/// Applies a REPORT that arrived at `end`'s side of `flow`. A ceiling the server sends is passed
/// over, and a REPORT from a client without its ceiling leaves the last one in force.
fn apply(end: End, flow: &Flow, repairs: u8, ceiling: Option<Ceiling>) {
    if let (End::Server, Some(ceiling)) = (end, ceiling) {
        flow.set_ceiling(ceiling.depth.min(MOST_DEPTH), ceiling.rate.min(MOST_RATE));
    }
    flow.set_repairs(repairs);
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod formal_tests {
    use std::collections::{BTreeSet, VecDeque};

    use super::*;

    const MAX_CHAN: usize = 3;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum S2R {
        Paused,
        Wake,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum R2S {
        Report(u8),
        Ready,
    }

    /// Canonical snapshot of one coupled sender/receiver pair driven by the real [`LoopState`]
    /// transition helpers (D166, D169).
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct PairState {
        send_mode: SendMode,
        sending_framed: bool,
        receiving_framed: bool,
        pause_drain_ticks: Option<u8>,
        asked: Option<u8>,
        settled_zero_reported: bool,
        /// In-flight FIFO capsules from sender to receiver.
        s_to_r: Vec<S2R>,
        /// In-flight FIFO capsules from receiver to sender.
        r_to_s: Vec<R2S>,
    }

    impl PairState {
        fn to_loops(&self) -> (LoopState, LoopState) {
            let mut sender = LoopState::new(true);
            sender.seen_initial_report = true;
            sender.send_mode = self.send_mode;

            let mut receiver = LoopState::new(true);
            receiver.seen_initial_report = true;
            receiver.pause_drain_ticks = self.pause_drain_ticks;
            receiver.asked = self.asked;
            receiver.settled_zero_reported = self.settled_zero_reported;
            (sender, receiver)
        }

        fn from_loops(
            sender: &LoopState,
            receiver: &LoopState,
            sending_framed: bool,
            receiving_framed: bool,
            s_to_r: Vec<S2R>,
            r_to_s: Vec<R2S>,
        ) -> Self {
            Self {
                send_mode: sender.send_mode,
                sending_framed,
                receiving_framed,
                pause_drain_ticks: receiver.pause_drain_ticks,
                asked: receiver.asked,
                settled_zero_reported: receiver.settled_zero_reported,
                s_to_r,
                r_to_s,
            }
        }

        fn assert_invariants(&self) {
            assert_eq!(self.sending_framed, self.send_mode == SendMode::Active);
            // A Paused capsule at the head of `s_to_r` (not preceded by a Wake from a Waking ->
            // Dormant abort) means the sender may have just left Active; together with Active and
            // an active 2-tick pause drain, the receiver must still be inspecting trailers.
            let active_paused_in_flight = matches!(self.s_to_r.first(), Some(S2R::Paused));
            if self.send_mode == SendMode::Active
                || active_paused_in_flight
                || self.pause_drain_ticks.is_some()
            {
                assert!(
                    self.receiving_framed,
                    "framing safety violation: receiver disabled trailers while sender is active, \
                     Paused is in flight, or drain ticks remain: {self:?}"
                );
            }
        }
    }

    fn bfs_direction(sender_is_server: bool) -> (usize, usize) {
        let init = PairState {
            send_mode: SendMode::Active,
            sending_framed: true,
            receiving_framed: true,
            pause_drain_ticks: None,
            asked: Some(0),
            settled_zero_reported: false,
            s_to_r: Vec::new(),
            r_to_s: Vec::new(),
        };

        let mut visited: BTreeSet<PairState> = BTreeSet::new();
        let mut queue: VecDeque<PairState> = VecDeque::new();
        visited.insert(init.clone());
        queue.push_back(init);

        let mut transitions = 0usize;

        while let Some(state) = queue.pop_front() {
            state.assert_invariants();

            let mut push_next = |next: PairState| {
                next.assert_invariants();
                transitions += 1;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            };

            // 1. Deliver front sender -> receiver framing capsule.
            if !state.s_to_r.is_empty() {
                let (sender, mut receiver) = state.to_loops();
                let mut s_to_r = state.s_to_r.clone();
                let mut r_to_s = state.r_to_s.clone();
                let mut receiving_framed = state.receiving_framed;
                match s_to_r.remove(0) {
                    S2R::Paused => {
                        assert_eq!(receiver.on_framing(Framing::Paused), MessageAction::None);
                    }
                    S2R::Wake => {
                        let action = receiver.on_framing(Framing::Wake);
                        assert_eq!(action, MessageAction::ResumeAndReady);
                        receiving_framed = true;
                        assert!(receiver.pause_drain_ticks.is_none());
                        // D166 post-wake re-pause invariant: Wake clears settled_zero_reported
                        // so a settled R = 0 reading always emits Report(0) even when asked ==
                        // Some(0).
                        assert!(!receiver.settled_zero_reported);
                        assert_eq!(receiver.report_to_send(Some(0)), Some(0));
                        r_to_s.push(R2S::Ready);
                    }
                }
                push_next(PairState::from_loops(
                    &sender,
                    &receiver,
                    state.sending_framed,
                    receiving_framed,
                    s_to_r,
                    r_to_s,
                ));
            }

            // 2. Deliver front receiver -> sender message.
            if !state.r_to_s.is_empty() {
                let (mut sender, receiver) = state.to_loops();
                let mut s_to_r = state.s_to_r.clone();
                let mut r_to_s = state.r_to_s.clone();
                let mut sending_framed = state.sending_framed;
                match r_to_s.remove(0) {
                    R2S::Report(repairs) => {
                        let was_waking = sender.send_mode == SendMode::Waking;
                        let action =
                            sender
                                .on_report(sender_is_server, repairs, !sender_is_server, || (0, 0));
                        if was_waking {
                            assert_ne!(
                                sender.send_mode,
                                SendMode::Active,
                                "Waking may never transition to Active on a Report"
                            );
                        }
                        match action {
                            MessageAction::PauseSending => {
                                sending_framed = false;
                                s_to_r.push(S2R::Paused);
                            }
                            MessageAction::SendWake => {
                                s_to_r.push(S2R::Wake);
                            }
                            MessageAction::None
                            | MessageAction::ResumeAndReady
                            | MessageAction::EnableSending => {}
                        }
                    }
                    R2S::Ready => {
                        let action = sender.on_framing(Framing::Ready);
                        if action == MessageAction::EnableSending {
                            assert!(
                                state.receiving_framed,
                                "sender became Active on Ready while receiver was not framed"
                            );
                            sending_framed = true;
                        }
                    }
                }
                push_next(PairState::from_loops(
                    &sender,
                    &receiver,
                    sending_framed,
                    state.receiving_framed,
                    s_to_r,
                    r_to_s,
                ));
            }

            // 3. Receiver rule tick producing a settled Report(0) or Report(4). Bounding total
            // in-flight capsules across both directions to `MAX_CHAN` keeps the state graph finite
            // because delivery steps pop one capsule and push at most one in response.
            if state.receiving_framed && state.s_to_r.len() + state.r_to_s.len() < MAX_CHAN {
                for reading in [0u8, 4u8] {
                    let (sender, mut receiver) = state.to_loops();
                    if let Some(repairs) = receiver.report_to_send(Some(reading)) {
                        receiver.asked = Some(repairs);
                        receiver.settled_zero_reported = repairs == 0;
                        let mut r_to_s = state.r_to_s.clone();
                        r_to_s.push(R2S::Report(repairs));
                        push_next(PairState::from_loops(
                            &sender,
                            &receiver,
                            state.sending_framed,
                            state.receiving_framed,
                            state.s_to_r.clone(),
                            r_to_s,
                        ));
                    }
                }
            }

            // 4. Sender dormant QUIC path-loss wake event (runs on a 1 s PERIOD tick, once prior
            // control capsules have settled within 1 RTT < PERIOD).
            if matches!(state.send_mode, SendMode::Dormant { .. })
                && state.s_to_r.is_empty()
                && state.r_to_s.is_empty()
            {
                let (mut sender, receiver) = state.to_loops();
                assert!(sender.on_dormant_path_stats(100, 2));
                assert_eq!(sender.send_mode, SendMode::Waking);
                push_next(PairState::from_loops(
                    &sender,
                    &receiver,
                    state.sending_framed,
                    state.receiving_framed,
                    vec![S2R::Wake],
                    Vec::new(),
                ));
            }

            // 5. Receiver 1 s PERIOD tick (control-stream delivery latency < PERIOD = 1 s is the
            // timing assumption under which D166's 2-tick pause drain operates).
            if state.s_to_r.is_empty() && state.r_to_s.is_empty() {
                let (sender, mut receiver) = state.to_loops();
                let mut receiving_framed = state.receiving_framed;
                if receiver.on_period_pause_drain() {
                    receiving_framed = false;
                }
                push_next(PairState::from_loops(
                    &sender,
                    &receiver,
                    state.sending_framed,
                    receiving_framed,
                    Vec::new(),
                    Vec::new(),
                ));
            }
        }

        (visited.len(), transitions)
    }

    /// Exhaustively model-checks the coupled Client/Server `LoopState` dormant framing protocol
    /// across both directions (`Client -> Server` and `Server -> Client`), verifying framing
    /// safety, `Waking -> Active` ordering, initial server setup non-pausing, and the `D166`
    /// post-wake re-pause invariant (D166, D169).
    #[test]
    fn model_check_dormant_framing_protocol() {
        // Initial server setup REPORT must negotiate dormant mode without pausing on R = 0.
        for initial_repairs in [0u8, 4u8] {
            let mut server = LoopState::new(false);
            assert_eq!(
                server.on_report(true, initial_repairs, true, || (0, 0)),
                MessageAction::None
            );
            assert!(server.dormant_enabled);
            assert!(server.seen_initial_report);
            assert_eq!(server.send_mode, SendMode::Active);
        }

        let (c2s_states, c2s_edges) = bfs_direction(false);
        let (s2c_states, s2c_edges) = bfs_direction(true);
        assert!(
            c2s_states >= 90 && c2s_edges >= 180 && s2c_states >= 90 && s2c_edges >= 180,
            "unexpectedly small dormant protocol graph: c2s=({c2s_states},{c2s_edges}) \
             s2c=({s2c_states},{s2c_edges})"
        );
    }
}
