//! Forward error correction on the wire between `bauta` and the server: the socket layer that
//! frames the datagrams of protected flows, sends repairs for them, and recovers what the path
//! lost.
//!
//! The layer sits on the runtime's socket, under the mask of `super::obfuscation`, on both ends.
//! The mask holds it and hands it every transmit it masked and no other, so on the server a
//! datagram for a client that is not `bauta` never reaches it, whatever its address. It sees the
//! datagrams as they go on the wire and knows nothing of QUIC. The code itself, its encoding window
//! and the rule for how many repairs to ask for are `crate::fec`.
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
//! with a salt the server draws for the flow and sends with its number
//! ([`trailer::Direction`]).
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
//! or the fates. A source that passes goes up without its trailer. A repair that passes never goes
//! up.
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
//! What a datagram costs the receive path while a flow is registered: one AES block for the
//! fields; when they unpack, which a random datagram's do about half the time, the table's lock to
//! look the number up; and when the number is registered, a second block for the check. With no
//! flow registered it costs nothing. The decoder's work for a datagram of a flow is
//! bounded by the held equations: `crate::fec::Decoder` gives the figures.
//!
//! While a flow is registered the inner socket reads into the layer's own buffers, since a framed
//! datagram is longer by the trailer than what the layer above takes, and `bauta`'s endpoint sizes
//! its buffers for the packets it asked the server for (`super::client::client_endpoint`). Each of
//! them holds as many framed datagrams of the largest size the layer frames as the inner socket
//! delivers in one buffer. What the layer keeps is copied up into the caller's buffers in the
//! shape it has, and a datagram that does not fit there is dropped. With no flow registered the
//! inner socket reads into the caller's buffers, and nothing is copied.
//!
//! What goes up does not always keep the shape of the buffers it arrived in: quinn's receive call
//! has a fixed number of slots, and a slot's datagrams are of one size but the last. A buffer keeps
//! in place every datagram up to the first that breaks that shape, so a buffer of sources of one
//! size stays one buffer with a shorter stride. The rest, and every recovered datagram, wait in a
//! queue ([`queue::Queue`]) and go up one per slot: in free slots of the same call, or at the start
//! of the next call, before the inner socket is polled. A batch with no framed datagram goes up
//! untouched.
//!
//! # Bounds
//!
//! At most 2048 flows. Each holds a decoder (`crate::fec::Decoder`: a ring of 128 sources and
//! fewer than 128 equations, each of at most 1502 bytes and 128 coefficients, about 400 KiB), an
//! encoder (64 source symbols and 32 repair symbols of at most 1502 bytes, about 141 KiB, grown
//! only by protected bursts), the fates (`crate::fec::Fates`: 2048 fates of a byte and up to 2048
//! batches of 24 bytes, up to about 104 KiB as the queues grow) and one task: about 650 KiB at
//! most. Nothing is allocated for a number that is not registered. The queue holds at most
//! [`queue::RECOVERED`] recovered datagrams, and datagrams that arrived only as many as one receive
//! call held. The layer's own receive buffers are allocated by the first receive while a flow is
//! registered, and kept: [`BATCH_SIZE`] buffers of 1514 bytes for every datagram the inner socket
//! delivers in one.

mod ceiling;
mod control;
mod flows;
mod message;
mod queue;
mod seam;
mod trailer;

use std::io::{self, IoSliceMut};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Instant;

use crate::fec::MAX_DATAGRAM;
use crate::quicapi::AsyncUdpSocket;
use crate::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
pub(crate) use ceiling::{DEPTH, MOST_DEPTH, MOST_RATE, RATE};
pub(crate) use control::{PROTOCOL, protect, serve};
#[cfg(doc)]
use flows::Flow;
use flows::Route;
pub(crate) use flows::{Counts, Flows, Tally};
pub(crate) use message::Ceiling;
#[doc(hidden)]
pub use message::fec_messages;
use queue::Queue;
#[doc(hidden)]
pub use seam::FecReceiving;
pub(crate) use trailer::TRAILER_LEN;
use trailer::{Fields, Kind, NONCE_LEN, frame_from, read, verify};

/// The flow number in the trailer of `datagram` as it is on the wire, read under the fields key
/// of `keys`, when it reads as a source's; see `crate::quic::fec_flow`.
///
/// The check is under the flow's own keys, which a reader of the wire does not have, so this
/// reads the masked bytes alone. A source's fields have 27 bits that must be zero, so a datagram
/// without a trailer reads as one about once in 2^27; a repair's fields have none.
pub(super) fn flow_of(keys: &crate::quic::obfuscation::Keys, datagram: &[u8]) -> Option<u16> {
    read(keys, datagram)
        .filter(|fields| fields.kind == Kind::Source)
        .map(|fields| fields.flow)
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
}

/// What the receive path keeps between calls.
#[derive(Default)]
struct Receiving {
    /// The buffers the inner socket reads into while a flow is registered, grown once to
    /// [`BATCH_SIZE`] of the largest a received buffer can be ([`Protected::slot`]).
    buffers: Vec<u8>,
    queue: Queue,
}

impl Protected {
    /// `inner`, protecting the flows of `flows`.
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>, flows: Flows) -> Self {
        Self {
            inner,
            flows,
            receiving: Mutex::default(),
        }
    }

    /// The largest buffer the inner socket can deliver: as many framed datagrams of the largest
    /// size the layer frames as it joins in one buffer.
    fn slot(&self) -> usize {
        (MAX_DATAGRAM + TRAILER_LEN) * self.inner.max_receive_segments().max(1)
    }

    /// Sends `transmit`, which the mask is to mask, framed, when its destination is a flow's peer
    /// and every segment is at least [`NONCE_LEN`] bytes and fits the end's largest datagram with
    /// the trailer ([`Flows::largest_source`]). Otherwise `None`, with nothing sent and `buf`
    /// untouched: the caller masks and sends it unframed, and no sequence number is taken.
    ///
    /// Each segment is copied into `buf` once, masked there by `mask` and framed in place. The flow's
    /// sender lock is held from the first sequence number read until the sources are counted, so
    /// the numbers are consumed only once the inner socket took the transmit, and a burst they fill
    /// is closed under the same hold. That lock is the only one held: `buf` is the caller's, and
    /// the table's lock is released once the flow is found.
    pub(super) fn try_send(
        &self,
        transmit: &Transmit,
        mask: impl Fn(&mut [u8]),
        buf: &mut Vec<u8>,
    ) -> Option<io::Result<()>> {
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let frames = || {
            let largest = self.flows.largest_source();
            !transmit.contents.is_empty()
                && transmit
                    .contents
                    .chunks(segment)
                    .all(|datagram| (NONCE_LEN..=largest).contains(&datagram.len()))
        };
        let flow = self
            .flows
            .by_peer(transmit.destination)
            .filter(|_| frames())?;
        let mut sender = flow.sender();
        buf.clear();
        for (n, datagram) in (0..).zip(transmit.contents.chunks(segment)) {
            let fields = Fields {
                flow: flow.number(),
                seq: crate::fec::add(sender.next, n),
                kind: Kind::Source,
            };
            let start = buf.len();
            buf.extend_from_slice(datagram);
            mask(&mut buf[start..]);
            frame_from(self.flows.keys(), flow.sending(), buf, start, fields);
        }
        let framed = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: buf,
            segment_size: transmit.segment_size.map(|size| size + TRAILER_LEN),
            src_ip: transmit.src_ip,
        };
        if let Err(error) = self.inner.try_send(&framed) {
            return Some(Err(error));
        }
        let route = Route {
            socket: self.inner.clone(),
            destination: transmit.destination,
            src_ip: transmit.src_ip,
        };
        let sources = buf
            .chunks(segment + TRAILER_LEN)
            .map(|framed| &framed[..framed.len() - TRAILER_LEN]);
        flow.sent(&mut sender, sources, &route, now());
        Some(Ok(()))
    }

    /// Receives from the inner socket into `bufs` and `metas`, as `AsyncUdpSocket::poll_recv` does,
    /// with the trailers taken off and the recovered datagrams added.
    pub(super) fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // The queue goes first and alone: quinn calls again after every `Ready`, and the inner
        // socket is polled only once the queue is empty, which bounds what can join it.
        let mut receiving = self
            .receiving
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Receiving { buffers, queue } = &mut *receiving;
        if !queue.is_empty() {
            let delivered = queue.deliver(bufs, metas, 0);
            if delivered > 0 {
                return Poll::Ready(Ok(delivered));
            }
        }
        if !self.flows.any() {
            drop(receiving);
            return self.inner.poll_recv(cx, bufs, metas);
        }
        // A framed datagram is longer than what the layer above takes by the trailer, so the
        // caller's buffers may have no room for it: the inner socket reads into the layer's own.
        let slot = self.slot();
        let slots = bufs.len().min(BATCH_SIZE);
        if buffers.len() < slot * slots {
            buffers.resize(slot * BATCH_SIZE, 0);
        }
        let mut chunks = buffers.chunks_mut(slot);
        let mut owned: [IoSliceMut<'_>; BATCH_SIZE] =
            std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or_default()));
        let owned = &mut owned[..slots];
        let count = std::task::ready!(self.inner.poll_recv(cx, owned, metas))?;
        for ((meta, own), buf) in metas
            .iter_mut()
            .zip(owned.iter_mut())
            .zip(bufs.iter_mut())
            .take(count)
        {
            receive(&self.flows, queue, meta, own);
            hand_up(meta, own, buf);
        }
        Poll::Ready(Ok(queue.deliver(bufs, metas, count)))
    }
}

/// Judges every datagram of one received buffer, `meta.stride` bytes apart, as the module
/// documentation says, and rewrites the buffer and `meta` only if one of them was framed.
///
/// What stays is compacted towards the start of the buffer. A datagram is written only over bytes
/// already judged, since everything kept before it is no longer than what it came from. The clock
/// is read once a buffer holds a framed source, so a buffer with none costs no reading. A recovered
/// datagram goes up as from the address and to the local address of the datagram that completed
/// it, which is the flow's own peer's, so it follows a migration as soon as the datagrams that
/// arrive do.
fn receive(flows: &Flows, queue: &mut Queue, meta: &mut RecvMeta, buf: &mut [u8]) {
    let len = meta.len.min(buf.len());
    let stride = meta.stride.max(1);
    let (mut start, mut kept, mut framed, mut clock) = (0, 0, false, None);
    // The length of the first datagram kept in place, and whether the next may join it.
    let (mut shape, mut open_shape) = (None, true);
    while start < len {
        let end = (start + stride).min(len);
        let datagram = &buf[start..end];
        let opened = read(flows.keys(), datagram).and_then(|fields| {
            let flow = flows.by_number(fields.flow)?;
            verify(flow.receiving(), datagram, fields).then_some((flow, fields))
        });
        framed |= opened.is_some();
        let keep = match opened {
            None => start..end,
            Some((flow, fields)) => {
                let body = start..end - TRAILER_LEN;
                let mut receiver = flow.receiver();
                let from = RecvMeta { ecn: None, ..*meta };
                let recovered = |datagram: &[u8]| queue.recovered(from, datagram);
                match fields.kind {
                    Kind::Source => {
                        let now = *clock.get_or_insert_with(now);
                        receiver.source(fields.seq, &buf[body.clone()], now, recovered);
                        body
                    }
                    Kind::Repair { .. } => {
                        receiver.repair(flow.receiving(), fields, &buf[body], recovered);
                        start = end;
                        continue;
                    }
                }
            }
        };
        let size = keep.len();
        if open_shape && shape.is_none_or(|shape| size <= shape) {
            if keep.start != kept {
                buf.copy_within(keep, kept);
            }
            kept += size;
            open_shape = size == *shape.get_or_insert(size);
        } else {
            open_shape = false;
            queue.arrived(meta, &buf[keep]);
        }
        start = end;
    }
    if framed {
        meta.len = kept;
        meta.stride = shape.unwrap_or(stride);
    }
}

/// Copies what `receive` kept in `own` into the caller's `buf`, in the same shape. Datagrams that do
/// not fit are dropped from the end, as the queue drops one longer than its slot: the layer above
/// would have taken no datagram longer than its buffer.
fn hand_up(meta: &mut RecvMeta, own: &[u8], buf: &mut [u8]) {
    if meta.len > buf.len() {
        let stride = meta.stride.max(1);
        meta.len = buf.len() / stride * stride;
    }
    buf[..meta.len].copy_from_slice(&own[..meta.len]);
}

#[cfg(test)]
mod tests;
