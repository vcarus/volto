//! Forward error correction on the wire between `bauta` and the server: the socket layer that
//! frames the datagrams of protected flows, sends repairs for them, and recovers what the path
//! lost.
//!
//! The layer sits under the mask of `super::obfuscation`, on both ends. Under it is the layer of
//! `super::unbatch` where the socket joins datagrams (Linux with GRO), and the socket itself where
//! it joins none (macOS), so it receives one datagram per buffer. The mask holds it and hands it
//! every transmit it masked and no other, so on the server a datagram for a client that is not
//! `bauta` never reaches it, whatever its address. It sees the datagrams as they go on the wire and
//! knows nothing of QUIC. The code itself, its encoding window and the rule for how many repairs to
//! ask for are `crate::fec`.
//!
//! # On the wire
//!
//! Every datagram of a protected flow ends in a trailer of [`TRAILER_LEN`] bytes: eight masked
//! bytes, then six bytes of check. Before masking, the eight are two bytes that are zero in a
//! source and hold a repair's length field, then one big-endian 48-bit number: a type bit (0
//! source, 1 repair), the flow number (11 bits), the sequence number (25 bits), then 11 bits that
//! are zero in a source and in a repair hold the size of its encoding window - 1 (6 bits) and its
//! index in its burst (5 bits). A source's sequence number is its own, a repair's that of the
//! first source of its window. They are XORed with the first eight bytes of the AES-256-CTR
//! keystream whose IV is the nonce, the [`NONCE_LEN`] bytes before the trailer, under the fields
//! key. The check is the first six bytes of the keystream, under the check key of the flow and the
//! sending end, whose IV is the nonce XORed with the eight plain bytes followed by eight zero
//! bytes. Every key is derived from the obfuscation key by HKDF, with labels of their own. The
//! fields key is one for every flow, since the receiver reads the flow number before it knows the
//! flow. The check key and the body key below are the flow's own, for each end: they are expanded
//! with a salt the server draws for the flow and sends with its number ([`trailer::Direction`]).
//!
//! A source on the wire is the datagram the layer above sent, then its trailer. A repair is its
//! symbol without the length field (as long as the longest source of its window), masked under the
//! body key of its flow and end ([`trailer::mask_body`] says why), then a trailer that carries the
//! length field. So a repair is exactly as long on the wire as the longest source of its window:
//! the path is validated only for the sizes of sources, and a repair one byte longer could be lost
//! wherever the path limits the size. A datagram shorter than `NONCE_LEN + TRAILER_LEN` bytes has
//! no trailer.
//!
//! While a flow is registered, the receiver reads the fields of every datagram it receives under
//! the fields key. When they name a registered flow, it verifies the check under that flow's key
//! for what the peer sends. A datagram whose fields name no registered flow, or whose check fails,
//! is not framed and goes up unchanged, so a client without a flow, or another client on the
//! server's port, sees the layer as absent; a random datagram passes the check once in 2^48. A
//! datagram of another flow, of an earlier flow under the same number, of this end's own direction
//! sent back, or from a holder of the obfuscation key alone, fails it, and never reaches a decoder
//! or the fates. A source that passes goes up without its trailer. A repair that passes goes up as
//! an entry of no bytes, whose slot a recovered datagram may take.
//!
//! So a framed datagram whose flow this end does not hold goes up with its trailer, and the QUIC
//! above discards it. The order of registration keeps that from happening as a flow starts: the
//! server registers its flow before it answers, and frames nothing before the client's first
//! REPORT, which the client sends once it holds the flow (`control`). As a flow ends the peer may
//! frame for a moment longer, and those datagrams are lost to QUIC's own recovery.
//!
//! # Flows
//!
//! A flow is one protected connection, both directions. The caller registers it after an
//! authenticated request ([`Flows::assign`] on the server, which picks the number and draws the
//! salt, and [`Flows::join`] on the client, under the number and the salt the server gave) and
//! holds a [`Flow`], whose drop ends it. The table is shared by every layer over a socket of the
//! endpoint, so a flow outlives a move of the client's endpoint to a new socket. The send path
//! finds a flow by the destination of a transmit alone, which is the peer address the caller set
//! ([`Flow::set_peer`]); the receive path finds it by the flow number in the trailer. So two
//! connections to one address send under one flow, the one that set the address last, and a peer
//! that holds both flows reads both; that flow's fates and repairs then cover both connections. A
//! flow that lost its address to a later one sends unframed once the later one ends, and still
//! receives.
//!
//! `bauta` makes the table forget who holds an address before each connection attempt to it
//! ([`Flows::forget_peer`]). The flow there may belong to a connection whose close was lost, to a
//! server process that started since and does not hold it; that process would read nothing of the
//! new connection's handshake framed under it. Every connection to the address then sends
//! unframed, which every server process reads, until the new connection's flow sets it.
//!
//! A client's table remembers the repairs per full burst its last flow asked of the server and
//! those the server asked of it, and a flow it joins starts with both, since a new connection of
//! `bauta` runs on the line of the one before it. The cost: on a line that turned clean, a new flow
//! asks for and sends those repairs, within the ceiling, until its rule answers again, and a flow
//! too sparse for the rule keeps them, as a flow keeps its counts while its rule cannot judge. The
//! server's table remembers nothing, since a server has no identity for a client's line.
//!
//! A flow's state is two halves, each under its own lock: the sender's (the next sequence number,
//! the encoder, the open burst or the repairs its close left for the flow going quiet, the
//! ceiling, R and the age) and the receiver's (the decoder, the fates and the counts). A close
//! computes its repairs and sends them under the sender's lock alone. The receive path takes only
//! the receiver's, so a datagram that arrives during a close, on any connection, is not held up by
//! it. No path holds both locks.
//!
//! The locks a masked send takes, in order: the mask's spare buffer's, only to take the buffer out
//! and then to put it back; the table's, only to find the flow of the destination; then, for a
//! framed send, the flow's sender lock, from before the first sequence number is read until the
//! sources are counted and any close they bring is done. No two are held at once, so a close holds
//! only its own flow's sender lock, and a send to another flow or to an address with no flow, and
//! every receive, goes on meanwhile.
//!
//! # The sender
//!
//! A transmit to a flow's peer has every segment framed with the next sequence number, and goes out
//! as one transmit with segments [`TRAILER_LEN`] bytes longer. Only once the inner socket took it
//! are the sequence numbers consumed and the segments counted against the ceiling and added to the
//! open burst, so a refused transmit that quinn sends again carries the same numbers. A transmit
//! with a segment shorter than [`NONCE_LEN`], or one that the trailer would bring over the largest
//! datagram the end puts on the wire ([`Flows::new`]), goes out unframed: the server's
//! `mtu_upper_bound`, and on `bauta` the bound its packets were lowered from by the trailer.
//!
//! What remains of the size: quinn's search for the path's MTU may validate a size before the flow
//! is registered, and the same packets are [`TRAILER_LEN`] bytes longer once framed. On a path
//! whose limit lies within those bytes, full-size datagrams are lost until quinn's black-hole
//! detection lowers the size.
//!
//! On the server, what the mask masked is every datagram whose first packet is addressed to one of
//! `bauta`'s connection IDs, so a client that asked for no extension is never framed. What remains:
//! another `bauta`, which holds the key and whose connection IDs pass the same test, that reaches
//! the server from the address of a flow whose connection died without a close gets framed
//! datagrams it cannot read until the dead connection reaches its idle timeout and drops the flow.
//!
//! A burst exists only while it is protected. A source opens one when no burst is open, the repair
//! count R that the peer asked for, or on a joined flow at first the one the client's table
//! remembers, is above 0, and the flow's own rate is not over its ceiling ([`ceiling`], set per
//! flow by [`Flow::set_ceiling`]); any other source takes its sequence number and nothing else. An
//! open burst takes every source until it holds 32 or [`BURST_TIME`](flows::BURST_TIME) has passed
//! since its first, whatever the ceiling does meanwhile; a tokio task per flow, woken when a burst
//! opens, closes it on time. [`Counts`] says how many sources went into bursts and how many were
//! over the ceiling. A closed burst of k sources sends `ceil(R * k / 32)` repairs at once through
//! the socket that carried its last source. A burst whose window holds only its own sources sends
//! need(k, R) instead, the larger count a block of k sources needs at the loss that R stands for
//! (`crate::fec`): a lone datagram at R = 32 gets 4. A repair the socket refuses is dropped and
//! counted, and never holds up a source.
//!
//! A close whose window reaches back sends only that share, since the repairs of later closes also
//! cover its sources. The last burst before the flow goes quiet has no later close. So when no
//! source of the flow is sent for the age the close used, the same task sends up to two more
//! repairs over that close's window, with the burst's next indexes, through the same socket. A
//! source sent before then cancels them. [`Counts`] counts them as `repairs_extra`, with the
//! repairs that need(k, R) adds. A burst sends at most R repairs, at a close and after it together.
//! The repairs of a burst, at its close and after it, drain the ceiling by the bytes they take
//! beyond those of the burst's own sources.
//!
//! Every repair of a close covers the same encoding window: the burst's own sources, and before
//! them the earlier sources of bursts, newest first, while each was sent at most the flow's age
//! bound before the close ([`Flow::set_age`], three quarters of the round trip time), the
//! sequence numbers run without a gap, and the window holds at most 64. A source sent outside any
//! burst is not kept and ends the reach back. So a source lost with its own burst's repairs can
//! still be recovered by the repairs of the next burst.
//!
//! # The receiver
//!
//! A source of a registered flow goes to the flow's decoder, and its sequence number to the fates
//! the rule reads ([`Flow::reading`]). A repair goes to the decoder, which recovers a missing
//! source as soon as the repairs it holds and the sources that arrived determine it. A recovered
//! datagram goes up as if it had arrived with the datagram whose arrival recovered it, from the
//! same address and to the same local address. The fates also give [`Counts`] the peer's sources
//! that arrived and those lost, so the close of a connection can report the line's loss and what
//! repair left of it.
//!
//! What a datagram costs the receive path while a flow is registered: one AES block for the fields;
//! when they unpack, which a random datagram's do about half the time, the table's lock to look the
//! number up; and when the number is registered, a second block for the check. A receive call reads
//! the clock at most once, the first time a framed source needs it. With no flow registered it
//! costs nothing. The decoder's work for a datagram of a flow is bounded by the held equations:
//! `crate::fec::Decoder` gives the figures. A repair takes an entry, and counts as one item of
//! quinn's receive work limit, as every entry does.
//!
//! While a flow is registered, when every caller buffer holds at least [`Flows::receive_slot`]
//! bytes, the inner socket reads straight into the caller's buffers with no buffer allocation and
//! no copy. That is always true on the server, whose 1472-byte endpoint buffers hold
//! `mtu_upper_bound` (1436 by default and at most 1472). On `bauta`, whose endpoint sizes its
//! buffers for the packets it asked the server for without the trailer
//! (`super::client::client_endpoint`, 1422 bytes or 1342 behind `socks5_proxy`), the inner socket
//! reads into the layer's own buffers of [`SLOT`] bytes each and copies what it keeps up into the
//! caller's buffer. A datagram longer than [`SLOT`] is cut to it first by `super::unbatch` on
//! Linux and by the kernel on macOS; a framed source whose body does not fit the caller's buffer
//! goes up as an entry of no bytes, since its peer was told to send no packet longer than that
//! buffer; any other datagram that does not fit is cut to the caller's buffer, as the socket under
//! the layer cuts it while no flow is registered. So what a peer that asked for no extension meets
//! does not depend on another peer's flow. With no flow registered the inner socket reads into the
//! caller's buffers, and nothing is copied.
//!
//! Every buffer holds one datagram and is one entry. A source of a registered flow goes up without
//! its trailer, and a repair goes up as an entry of no bytes. Every recovered datagram waits in a
//! queue ([`queue::Queue`]) and goes up one per slot: in a slot of the same call that holds an
//! entry of no bytes, whatever left it so, or that the socket did not fill, or at the start of the
//! next call, before the inner socket is polled. A datagram that is not framed for a registered
//! flow goes up with its bytes as they arrived, cut only where it does not fit the caller's buffer.
//!
//! # Bounds
//!
//! At most 2048 flows, and one per connection. Each holds a decoder (`crate::fec::Decoder`: a ring
//! of 128 sources and the buffers of 128 equations, each of at most 1502 bytes, and 128
//! coefficients per equation, about 400 KiB), an encoder (64 source symbols and 32 repair symbols
//! of at most 1502 bytes, about 141 KiB, grown only by protected bursts), the buffer a close frames
//! its repairs in (up to 32 repairs of 1514 bytes with their trailers, which the vector's doubling
//! leaves at 96,000 bytes, about 94 KiB), the fates (`crate::fec::Fates`: 2048 fates of a byte and
//! up to 2048 batches of 24 bytes, up to about 104 KiB as the queues grow) and one task: 763,472
//! bytes once every one of those buffers is at its largest. A close that grows its framing buffer
//! from 48,000 to 96,000 bytes while the rest is at its largest holds both blocks for that moment
//! if the allocator moves the block: about 800 KiB at most. `tests/it_weights.rs` weighs a flow
//! filled in both orders, at a peak of 763,472 bytes with the encoder filled first and 811,472 with
//! the decoder first. Those figures are requested bytes, from one run on macOS with the system
//! allocator; the test asserts the 800 KiB stated here. Nothing is allocated for a number that is
//! not registered. The queue holds at most [`queue::RECOVERED`] recovered datagrams. The layer's
//! own receive buffers are allocated only by the first receive while a flow is registered whose
//! caller buffers are shorter than [`Flows::receive_slot`], and kept: [`BATCH_SIZE`] buffers of
//! [`SLOT`] bytes, about 48 KiB on Linux. On the server they are never allocated.

mod ceiling;
mod control;
mod flows;
mod message;
mod queue;
mod seam;
mod sender;
mod trailer;

use std::io::{self, IoSliceMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Instant;

use crate::fec::MAX_DATAGRAM;
use crate::quicapi::AsyncUdpSocket;
use crate::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
#[cfg(test)]
pub(crate) use ceiling::Bucket;
pub(crate) use ceiling::{DEPTH, MOST_DEPTH, MOST_RATE, RATE};
#[cfg(any(test, kani))]
#[allow(unused_imports)]
pub(crate) use control::{
    Dormancy, Epoch, FramingAction, LoopState, PERIOD, POLICER_COOLDOWN_SOURCES,
    POLICER_EXOGENOUS_CAP_R, POLICER_WINDOW, PolicerGuard, RecvMode, ReportAction, SETTLING_PERIOD,
    SETTLING_SOURCES, SendMode, dormant_path_stats_step, settling,
};
pub(crate) use control::{PROTOCOL, protect, serve};
#[cfg(doc)]
use flows::Flow;
#[cfg(any(test, kani))]
#[allow(unused_imports)]
pub(crate) use flows::{AGES, bounded_age};
pub(crate) use flows::{Counts, Flows, Tally};
use flows::{Receiver, Shared};
pub(crate) use message::Ceiling;
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use message::Framing;
#[doc(hidden)]
pub use message::fec_messages;
#[cfg(not(test))]
use queue::Queue;
#[cfg(test)]
pub(crate) use queue::Queue;
#[doc(hidden)]
pub use seam::{FecFlow, FecReceiving, FecRoom};
use sender::RouteRef;
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use sender::note_ceiling_over;
#[cfg(kani)]
pub(crate) use trailer::{FLOWS as TRAILER_FLOWS, Fields as TrailerFields, Kind as TrailerKind};
use trailer::{Fields, Kind, ParsedTrailer, read_parsed};
pub(crate) use trailer::{NONCE_LEN, TRAILER_LEN};
#[cfg(test)]
use trailer::{read, verify};

/// The flow number in the trailer of `datagram` as it is on the wire, read under the fields key
/// of `keys`, when it reads as a source's; see `crate::quic::fec_flow`.
///
/// The check is under the flow's own keys, which a reader of the wire does not have, so this
/// reads the masked bytes alone. A source's fields have 27 bits that must be zero, so a datagram
/// without a trailer reads as one about once in 2^27; a repair's fields have none.
pub(super) fn flow_of(keys: &crate::quic::obfuscation::Keys, datagram: &[u8]) -> Option<u16> {
    read_parsed(keys, datagram)
        .filter(|parsed| parsed.fields.kind == Kind::Source)
        .map(|parsed| parsed.fields.flow)
}

/// Returns whether a transmit of `len` bytes split into `segment`-byte chunks has at least one
/// chunk and every chunk falls in `NONCE_LEN..=largest`.
pub(crate) fn segments_fit(len: usize, segment: usize, largest: usize) -> bool {
    if len == 0 || segment == 0 {
        return false;
    }
    let first = segment.min(len);
    let rem = len % segment;
    let last = if rem == 0 { first } else { rem };
    (NONCE_LEN..=largest).contains(&first) && (NONCE_LEN..=largest).contains(&last)
}

/// The layer's clock: tokio's, which is std's `Instant` except under a paused test runtime.
fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// The layer of forward error correction over a UDP socket, which the mask holds
/// (`super::obfuscation::Obfuscated`) and hands only what it masks; the module documentation says
/// what it does.
///
/// A send holds none of the layer's locks: it writes into a buffer the caller lends it, and the
/// lock it holds is that of the destination's flow ([`Protected::try_send`]).
pub(crate) struct Protected {
    inner: Arc<dyn AsyncUdpSocket>,
    flows: Flows,
    /// Taken by the receive path alone, which quinn polls from one task.
    receiving: Mutex<Receiving>,
    /// Mirror of `!receiving.queue.is_empty()` so idle receives skip `receiving.lock()` without
    /// stranding recovered datagrams queued before the last flow stopped receiving.
    has_queued: AtomicBool,
}

/// Keeps [`Protected::has_queued`] synchronized with `!queue.is_empty()` across every exit path
/// of [`Protected::poll_recv`], including `Poll::Pending` and I/O errors.
struct QueueFlagGuard<'a> {
    flag: &'a AtomicBool,
    queue: &'a mut Queue,
}

impl Drop for QueueFlagGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(!self.queue.is_empty(), Ordering::Release);
    }
}

/// One of the buffers the inner socket reads into while a flow is registered: the largest datagram
/// the layer frames, with its trailer.
const SLOT: usize = MAX_DATAGRAM + TRAILER_LEN;

/// What the receive path keeps between calls.
#[derive(Default)]
struct Receiving {
    /// The buffers the inner socket reads into while a flow is registered and the caller's buffers
    /// are shorter than [`Flows::receive_slot`], grown once to [`BATCH_SIZE`] of [`SLOT`] bytes.
    buffers: Vec<u8>,
    queue: Queue,
}

impl Protected {
    /// `inner`, protecting the flows of `flows`. `inner` puts one datagram in each buffer: the
    /// layer of `super::unbatch` over a socket that joins datagrams, or one that joins none.
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>, flows: Flows) -> Self {
        debug_assert_eq!(
            inner.max_receive_segments(),
            1,
            "the layer receives one datagram per buffer"
        );
        Self {
            inner,
            flows,
            receiving: Mutex::default(),
            has_queued: AtomicBool::new(false),
        }
    }

    /// Sends `transmit`, which the mask is to mask, framed, when its destination is a flow's peer
    /// and every segment is at least [`NONCE_LEN`] bytes and fits the end's largest datagram with
    /// the trailer ([`Flows::largest_source`]). Otherwise `None`, with nothing sent and `buf`
    /// untouched: the caller masks and sends it unframed, and no sequence number is taken.
    ///
    /// Each segment is copied into `buf` once, masked there by `mask` and framed in place. The
    /// flow's sender lock is held from the first sequence number read until the sources are
    /// counted, so the numbers are consumed only once the inner socket took the transmit, and a
    /// burst they fill is closed under the same hold. That lock is the only one held: `buf` is the
    /// caller's, and the table's lock is released once the flow is found.
    pub(super) fn try_send(
        &self,
        transmit: &Transmit,
        mask: impl Fn(&mut [u8]),
        buf: &mut Vec<u8>,
    ) -> Option<io::Result<()>> {
        if !self.flows.any_sending() {
            return None;
        }
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let largest = self.flows.largest_source();
        // Check segment bounds before touching the flow table so oversized DPLPMTUD probes and
        // short datagrams skip the `Flows` mutex and `Arc` clone completely.
        if !segments_fit(transmit.contents.len(), segment, largest) {
            return None;
        }
        let flow = self.flows.by_peer(transmit.destination)?;
        // Skip the per-flow sender mutex when this flow is dormant (D166) while sibling flows on
        // the same endpoint keep `any_sending()` true; recheck `sender.framing` after locking so a
        // concurrent `set_sending_framed(false)` transition stays race-free.
        if !flow.is_sending_framed() {
            return None;
        }
        let mut sender = flow.sender();
        if !sender.framing {
            return None;
        }
        if sender.is_startup_overshoot() {
            buf.clear();
            buf.extend_from_slice(transmit.contents);
            for datagram in buf.chunks_mut(segment) {
                mask(datagram);
            }
            let masked = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: buf,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            if let Err(error) = self.inner.try_send(&masked) {
                return Some(Err(error));
            }
            sender.skip_startup_overshoot(transmit.contents.chunks(segment), now());
            return Some(Ok(()));
        }
        buf.clear();
        let segments = transmit.contents.len().div_ceil(segment);
        buf.reserve(
            transmit
                .contents
                .len()
                .saturating_add(segments.saturating_mul(TRAILER_LEN)),
        );
        for (n, datagram) in (0..).zip(transmit.contents.chunks(segment)) {
            let start = buf.len();
            buf.extend_from_slice(datagram);
            mask(&mut buf[start..]);
            sender.frame_source(n, buf, start);
        }
        let framed = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: buf,
            segment_size: transmit
                .segment_size
                .map(|size| size.saturating_add(TRAILER_LEN)),
            src_ip: transmit.src_ip,
        };
        if let Err(error) = self.inner.try_send(&framed) {
            return Some(Err(error));
        }
        let route = RouteRef {
            socket: &self.inner,
            destination: transmit.destination,
            src_ip: transmit.src_ip,
        };
        let sources = buf
            .chunks(segment.saturating_add(TRAILER_LEN))
            .map(|framed| &framed[..framed.len().saturating_sub(TRAILER_LEN)]);
        if sender.sent(sources, route, now()) {
            flow.opened();
        }
        Some(Ok(()))
    }

    /// Receives from the inner socket into `bufs` and `metas`, as `AsyncUdpSocket::poll_recv` does,
    /// with the trailers taken off and the recovered datagrams added.
    ///
    /// The inner socket puts one datagram in each buffer (`super::unbatch`, or a socket that joins
    /// none), so every buffer is one datagram and one entry. The clock is read at most once per
    /// call, the first time a framed source needs it, and that one reading serves every datagram of
    /// the call: they arrived within a moment of each other, from one receive call of the kernel or
    /// two.
    pub(super) fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Check `any_receiving` before `has_queued` so recovered datagrams queued before the last
        // receiving flow unregistered are never bypassed.
        if !self.flows.any_receiving() && !self.has_queued.load(Ordering::Acquire) {
            return self.inner.poll_recv(cx, bufs, metas);
        }
        // The queue goes first and alone: quinn calls again after every `Ready`, and the inner
        // socket is polled only once the queue is empty, which bounds what can join it.
        let mut receiving = self
            .receiving
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Receiving { buffers, queue } = &mut *receiving;
        let queue_guard = QueueFlagGuard {
            flag: &self.has_queued,
            queue,
        };
        if !queue_guard.queue.is_empty() {
            let delivered = queue_guard.queue.deliver(bufs, metas, 0);
            if delivered > 0 {
                return Poll::Ready(Ok(delivered));
            }
        }
        if !self.flows.any_receiving() {
            drop(queue_guard);
            drop(receiving);
            return self.inner.poll_recv(cx, bufs, metas);
        }
        let slots = bufs.len().min(metas.len()).min(BATCH_SIZE);
        if slots == 0 {
            return Poll::Ready(Ok(0));
        }
        let needed = self.flows.receive_slot();
        if bufs[..slots].iter().all(|buf| buf.len() >= needed) {
            let count = std::task::ready!(self.inner.poll_recv(
                cx,
                &mut bufs[..slots],
                &mut metas[..slots],
            ))?
            .min(slots);
            receive_batch(
                &self.flows,
                queue_guard.queue,
                &bufs[..count],
                &mut metas[..count],
                |_, _, _| {},
            );
            return Poll::Ready(Ok(queue_guard.queue.deliver(
                &mut bufs[..slots],
                &mut metas[..slots],
                count,
            )));
        }
        // A framed datagram is longer than what the layer above takes by the trailer, so caller
        // buffers shorter than `needed` cannot hold it: the inner socket reads into the layer's
        // own `SLOT`-byte buffers and copies up.
        if buffers.len() < SLOT.saturating_mul(slots) {
            buffers.resize(SLOT.saturating_mul(BATCH_SIZE), 0);
        }
        let mut chunks = buffers.chunks_mut(SLOT);
        let mut owned: [IoSliceMut<'_>; BATCH_SIZE] =
            std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or_default()));
        let owned = &mut owned[..slots];
        let count =
            std::task::ready!(self.inner.poll_recv(cx, owned, &mut metas[..slots]))?.min(slots);
        receive_batch(
            &self.flows,
            queue_guard.queue,
            &owned[..count],
            &mut metas[..count],
            |i, meta, framed| hand_up(meta, &owned[i], &mut bufs[i], framed),
        );
        Poll::Ready(Ok(queue_guard.queue.deliver(
            &mut bufs[..slots],
            &mut metas[..slots],
            count,
        )))
    }

    /// Capacity of the layer's scratch receive buffers, for tests asserting the in-place path
    /// allocates none.
    #[cfg(test)]
    fn receive_buffer_capacity(&self) -> usize {
        self.receiving
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .buffers
            .capacity()
    }
}

/// Judges the one datagram that `meta` says `datagram` holds, as the module documentation says,
/// and rewrites `meta` only if it is framed: a source keeps its length less the trailer, and a
/// repair becomes an entry of no bytes, whose slot a recovered datagram may take. Returns whether
/// it was framed for a registered flow.
///
/// `clock` is the time of the call, read the first time a source needs it. A recovered datagram
/// goes up as from the address and to the local address of the datagram that completed it, which
/// is the flow's own peer's, so it follows a migration as soon as the datagrams that arrive do.
fn receive(
    flows: &Flows,
    queue: &mut Queue,
    meta: &mut RecvMeta,
    datagram: &[u8],
    clock: &mut Option<Instant>,
) -> bool {
    receive_cached(flows, queue, meta, datagram, clock, &mut None)
}

/// Resolves and verifies the flow for `parsed`, reusing `cached` on a flow-number hit and skipping
/// re-verification if `flows.by_number` returns the same instance that just failed.
///
/// Callers must not hold any `Receiver` lock when calling this function, because `by_number` locks
/// the flow registry.
fn resolve_flow(
    flows: &Flows,
    parsed: &ParsedTrailer,
    cached: &mut Option<(u16, Arc<Shared>)>,
) -> bool {
    let hit = cached.as_ref().is_some_and(|(number, flow)| {
        *number == parsed.fields.flow && parsed.verify(flow.receiving())
    });
    if hit {
        return true;
    }
    let Some(flow) = flows.by_number(parsed.fields.flow) else {
        return false;
    };
    // Skip re-verifying the same flow instance that just failed verification above.
    if cached
        .as_ref()
        .is_some_and(|(_, old)| Arc::ptr_eq(old, &flow))
        || !parsed.verify(flow.receiving())
    {
        return false;
    }
    *cached = Some((parsed.fields.flow, flow));
    true
}

/// Feeds one verified framed datagram to an already-locked [`Receiver`] and updates `meta` in
/// place.
fn apply_received(
    flow: &Shared,
    receiver: &mut Receiver,
    queue: &mut Queue,
    meta: &mut RecvMeta,
    datagram: &[u8],
    fields: Fields,
    clock: &mut Option<Instant>,
) {
    let body = &datagram[..datagram.len() - TRAILER_LEN];
    let from = RecvMeta { ecn: None, ..*meta };
    let recovered = |datagram: &[u8]| queue.recovered(from, datagram);
    meta.len = match fields.kind {
        Kind::Source => {
            receiver.source(fields.seq, body, *clock.get_or_insert_with(now), recovered);
            body.len()
        }
        Kind::Repair { .. } => {
            receiver.repair(flow.receiving(), fields, body, recovered);
            0
        }
    };
    meta.stride = meta.len;
}

/// Processes one `poll_recv` batch of `sources` and `metas`, holding a flow's `Receiver` lock
/// across contiguous datagrams verified for that same flow and dropping it before any
/// [`Flows::by_number`] registry lookup so the two locks are never held together.
fn receive_batch(
    flows: &Flows,
    queue: &mut Queue,
    sources: &[IoSliceMut<'_>],
    metas: &mut [RecvMeta],
    mut on_done: impl FnMut(usize, &mut RecvMeta, bool),
) {
    let count = sources.len().min(metas.len());
    let mut clock = None;
    let mut cached: Option<(u16, Arc<Shared>)> = None;
    let mut i = 0;
    while i < count {
        // Resolve the next verified framed datagram without holding any `Receiver` lock.
        let (parsed, flow_number, flow) = loop {
            if i >= count {
                return;
            }
            let meta = &mut metas[i];
            let src: &[u8] = &sources[i];
            meta.len = meta.len.min(src.len());
            let datagram = &src[..meta.len];
            let Some(parsed) = read_parsed(flows.keys(), datagram) else {
                on_done(i, meta, false);
                i += 1;
                continue;
            };
            if !resolve_flow(flows, &parsed, &mut cached) {
                on_done(i, meta, false);
                i += 1;
                continue;
            }
            let (flow_number, flow) = cached.as_ref().expect("cached verified above");
            break (parsed, *flow_number, Arc::clone(flow));
        };

        // Hold one `Receiver` lock across contiguous datagrams of `flow`, then drop it before any
        // flow-number miss can touch `flows.registry()`.
        let mut receiver = flow.receiver();
        {
            let meta = &mut metas[i];
            let datagram = &sources[i][..meta.len];
            apply_received(
                &flow,
                &mut receiver,
                queue,
                meta,
                datagram,
                parsed.fields,
                &mut clock,
            );
            on_done(i, meta, true);
            i += 1;
        }
        while i < count {
            let meta = &mut metas[i];
            let src: &[u8] = &sources[i];
            meta.len = meta.len.min(src.len());
            let datagram = &src[..meta.len];
            let Some(next) = read_parsed(flows.keys(), datagram) else {
                on_done(i, meta, false);
                i += 1;
                continue;
            };
            if next.fields.flow == flow_number && next.verify(flow.receiving()) {
                apply_received(
                    &flow,
                    &mut receiver,
                    queue,
                    meta,
                    datagram,
                    next.fields,
                    &mut clock,
                );
                on_done(i, meta, true);
                i += 1;
            } else {
                break;
            }
        }
        drop(receiver);
    }
}

/// [`receive`] with a batch-local `cached` flow to avoid repeated registry lookups within one
/// `poll_recv` call.
fn receive_cached(
    flows: &Flows,
    queue: &mut Queue,
    meta: &mut RecvMeta,
    datagram: &[u8],
    clock: &mut Option<Instant>,
    cached: &mut Option<(u16, Arc<Shared>)>,
) -> bool {
    meta.len = meta.len.min(datagram.len());
    let datagram = &datagram[..meta.len];
    let Some(parsed) = read_parsed(flows.keys(), datagram) else {
        return false;
    };
    if !resolve_flow(flows, &parsed, cached) {
        return false;
    }
    let flow = &cached.as_ref().expect("cached verified above").1;
    let mut receiver = flow.receiver();
    apply_received(
        flow,
        &mut receiver,
        queue,
        meta,
        datagram,
        parsed.fields,
        clock,
    );
    true
}

/// Copies what `receive` left in `own` into the caller's `buf`.
///
/// What does not fit there is cut to it when it was not `framed`, as the socket under the layer
/// cuts a datagram to the caller's buffer while no flow is registered, so what a peer that asked
/// for no extension meets does not depend on another peer's flow. A framed source that does not
/// fit becomes an entry of no bytes, as the queue drops a recovered datagram longer than its slot:
/// its peer was told to send no packet longer than the endpoint's buffer.
fn hand_up(meta: &mut RecvMeta, own: &[u8], buf: &mut [u8], framed: bool) {
    if meta.len > buf.len() {
        meta.len = if framed { 0 } else { buf.len() };
        meta.stride = meta.len;
    }
    buf[..meta.len].copy_from_slice(&own[..meta.len]);
}

#[cfg(test)]
mod tests;
