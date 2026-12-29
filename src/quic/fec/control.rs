//! The extension that turns the layer on for one connection (D150): the request `bauta` sends, the
//! server's answer, and the loop each end runs on the request's stream for as long as it is open.
//!
//! The extension needs three things at once (D139): the server's `[server] fec`, our own SETTINGS
//! identifier from both ends, and an authenticated request. `bauta` sends the request once the
//! server's SETTINGS carry the identifier; the server routes it here only when its own key is on
//! and the client's SETTINGS carry it too. The server answers 200 and names the flow and its salt
//! in the first capsule ([`Message::Flow`]); the client registers the flow under that number and
//! salt, and sends the request again when its table already holds the number ([`protect`]). The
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

mod state;

use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, Interval, MissedTickBehavior};
use tracing::{debug, info};

use super::ceiling::{MOST_DEPTH, MOST_RATE};
use super::flows::{Flow, Flows};
pub(crate) use super::message::PROTOCOL;
use super::message::{Ceiling, Framing, Message, PeerCounts, TYPES};
use super::trailer::FLOWS;
use crate::capsule::CapsuleDecoder;
use crate::h3api::{ClientConnection, Code, Fields, Reader, StreamError, Writer};
use crate::quicapi;
#[cfg(any(test, kani))]
#[allow(unused_imports)]
pub(crate) use state::{
    Dormancy, Epoch, POLICER_COOLDOWN_SOURCES, POLICER_EXOGENOUS_CAP_R, POLICER_WINDOW,
    PolicerGuard, RecvMode, SendMode, dormant_path_stats_step, settling,
};
pub(crate) use state::{FramingAction, LoopState, ReportAction};

/// How often a loop reads the round trip time, the remote address and its rule's answer, unless
/// [`SETTLING_PERIOD`] applies.
pub(crate) const PERIOD: Duration = Duration::from_secs(1);

/// How often a loop reads them while its rule has not yet answered and the peer's sources arrive
/// at [`SETTLING_SOURCES`] a period or faster. It bounds the time from the rule's first answer to
/// the REPORT that carries it: at 700 datagrams a second, at most 70 datagrams on a flow that was
/// already receiving, and at most one [`PERIOD`] more when the traffic began after a silence. A
/// flow whose peer sends fewer is read once a [`PERIOD`], however long its rule takes.
pub(crate) const SETTLING_PERIOD: Duration = Duration::from_millis(100);

/// The fewest of the peer's sources per [`SETTLING_PERIOD`] that keep a loop at that period. The
/// rule answers from 512 settled fates (`MIN_FATES` of `crate::fec`'s rule), which at this rate
/// take 6.4 seconds and settle within about 7. So the rule of a flow below it needs more than six
/// seconds, and a tick a [`PERIOD`] delays its first answer by under a sixth of that.
pub(crate) const SETTLING_SOURCES: u32 = 8;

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
    /// The stream's capsules, of which it keeps the three types of [`Message`]. What it holds
    /// between reads is bounded by `crate::capsule::MAX_KEPT_VALUE`.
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
        let mut state = match end {
            End::Server => LoopState::server(),
            End::Client(_) => LoopState::client(dormant_enabled),
        };
        let mut tick = ticks(Instant::now(), PERIOD);
        if let End::Client(_) = end {
            if let Err(ended) = self.report(end, flow, flow.first_ask(), &mut state).await {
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
                    if state.is_sending_dormant()
                        && let Some(stats) = crate::congestion::stats_if_no_open_ticket(self.quic)
                        && state.on_dormant_path_stats(
                            stats.path.sent_packets,
                            stats.path.lost_packets,
                        )
                        && let Err(ended) =
                            self.send(Message::Framing(Framing::Wake)).await
                    {
                        return ended;
                    }
                    if state.is_receiving_framed() {
                        let (arrived, lost, recovered, repairs_received) = flow.recv_counters();
                        let mut sent_report = false;
                        if let Some(cap_r) =
                            state.observe_policer(arrived, lost, recovered, repairs_received)
                        {
                            flow.reset_fates_window();
                            if tick.period() != PERIOD {
                                let now = Instant::now();
                                tick = ticks(saturating_add_instant(now, PERIOD), PERIOD);
                            }
                            if state.asked.is_some_and(|asked| asked > cap_r) {
                                if let Err(ended) =
                                    self.report(end, flow, cap_r, &mut state).await
                                {
                                    return ended;
                                }
                                state.note_settled_report(cap_r);
                                sent_report = true;
                            }
                        } else {
                            let reading = flow.reading();
                            let clamped = reading.repairs.map(|r| state.clamp_repairs(r));
                            let now = Instant::now();
                            let period = state.tick_period(clamped, reading.newest, now);
                            if period != tick.period() {
                                tick = ticks(saturating_add_instant(now, period), period);
                            }
                            if let Some(repairs) = state.report_to_send(clamped) {
                                if let Err(ended) =
                                    self.report(end, flow, repairs, &mut state).await
                                {
                                    return ended;
                                }
                                state.note_settled_report(repairs);
                                sent_report = true;
                            }
                        }
                        if matches!(end, End::Client(_))
                            && tick.period() == PERIOD
                            && !sent_report
                            && let Some(repairs) = state.poll_peer_counts_flush(lost, recovered)
                            && let Err(ended) = self.report(end, flow, repairs, &mut state).await
                        {
                            return ended;
                        }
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
                    peer_counts,
                } => {
                    reported = true;
                    apply(end, flow, repairs, ceiling);
                    if let (End::Server, Some(peer)) = (end, peer_counts) {
                        flow.record_peer_counts(peer.lost, peer.recovered);
                    }
                    match state.on_report(repairs, dormant, || {
                        crate::congestion::stats_if_no_open_ticket(self.quic)
                            .map_or((u64::MAX, u64::MAX), |stats| {
                                (stats.path.sent_packets, stats.path.lost_packets)
                            })
                    }) {
                        ReportAction::PauseSending => {
                            flow.set_sending_framed(false);
                            self.send(Message::Framing(Framing::Paused)).await?;
                        }
                        ReportAction::SendWake => {
                            self.send(Message::Framing(Framing::Wake)).await?;
                        }
                        ReportAction::None => {}
                    }
                }
                Message::Framing(framing) => match state.on_framing(framing) {
                    FramingAction::ResumeAndReady => {
                        flow.resume_receiving();
                        *tick = ticks(
                            saturating_add_instant(Instant::now(), SETTLING_PERIOD),
                            SETTLING_PERIOD,
                        );
                        // The count stays what the rule last asked until the reset window answers
                        // again. A fixed count here outvoted the rule and stayed in the client's
                        // table as the next flow's first ask (D166 addendum 2026-12-24).
                        self.send(Message::Framing(Framing::Ready)).await?;
                    }
                    FramingAction::EnableSending => {
                        flow.set_sending_framed(true);
                    }
                    FramingAction::None => {}
                },
            }
        }
        if reported || state.peer.is_some() {
            self.follow(flow, &mut state.peer);
        }
        Ok(())
    }

    /// Asks the peer for `repairs` per full burst in a REPORT from `end`'s side of `flow`, and
    /// records it in `flow` and in `state`. On the client side, also piggybacks cumulative
    /// downlink `(lost, recovered)` counts so the server's close log records what the client
    /// experienced (D171). The error is the reason the stream ended.
    async fn report(
        &mut self,
        end: End,
        flow: &Flow,
        repairs: u8,
        state: &mut LoopState,
    ) -> Result<(), &'static str> {
        let ceiling = end.ceiling();
        let dormant = ceiling.is_some();
        let peer_counts = ceiling.map(|_| {
            let (_, lost, recovered, _) = flow.recv_counters();
            PeerCounts { lost, recovered }
        });
        self.send(Message::Report {
            repairs,
            ceiling,
            dormant,
            peer_counts,
        })
        .await?;
        let remember = state.asked.is_some() && state.asked != Some(repairs);
        flow.asked(repairs, remember);
        state.asked = Some(repairs);
        if let Some(peer) = peer_counts {
            state.note_peer_counts_reported(peer.lost, peer.recovered);
        }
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

/// Adds `delta` to `now`, clamping by halving `delta` on overflow so `overflow-checks = true`
/// never panics and a saturated deadline stays far in the future instead of firing at `now`.
fn saturating_add_instant(now: Instant, mut delta: Duration) -> Instant {
    if let Some(target) = now.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = now.checked_add(delta) {
            return target;
        }
    }
    now
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod deadline_tests {
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{SETTLING_PERIOD, saturating_add_instant};

    #[test]
    fn fec_control_deadline_saturates_duration_max_without_panicking() {
        let now = Instant::now();
        assert!(saturating_add_instant(now, Duration::MAX) > now);
        assert_eq!(
            saturating_add_instant(now, SETTLING_PERIOD),
            now.checked_add(SETTLING_PERIOD).unwrap()
        );
    }
}
