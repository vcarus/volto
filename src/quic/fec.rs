//! Forward error correction on the wire between `bauta` and the server: the socket layer that
//! frames the datagrams of protected flows, sends repairs for them, and recovers what the path
//! lost.
//!
//! The layer sits on the runtime's socket, under the mask of `super::obfuscation`, on both ends. It
//! sees the datagrams as they go on the wire and knows nothing of QUIC. The code itself, its
//! encoding window and the rule for how many repairs to ask for are `crate::fec`.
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
//! keystream whose IV is the nonce, the [`NONCE_LEN`] bytes before the trailer. The check is the
//! first six bytes of the keystream, under a second key, whose IV is the nonce XORed with the
//! eight plain bytes followed by eight zero bytes. The keys are derived from the obfuscation key by
//! HKDF, with labels of their own.
//!
//! A source on the wire is the datagram the layer above sent, then its trailer. A repair is its
//! symbol without the length field (as long as the longest source of its window), masked under a
//! third key ([`trailer::mask_body`] says why), then a trailer that carries the length field. So a
//! repair is exactly as long on the wire as the longest source of its window: the path is
//! validated only for the sizes of sources, and a repair one byte longer could be lost wherever
//! the path limits the size. A datagram shorter than `NONCE_LEN + TRAILER_LEN` bytes has no
//! trailer.
//!
//! The receiver tells a framed datagram by its check alone, for every datagram it receives while a
//! flow is registered. A datagram whose check fails is not framed and goes up unchanged, so a
//! client without a flow, or another client on the server's port, sees the layer as absent; a
//! random datagram passes the check once in 2^48. A source that passes goes up without its trailer,
//! whether or not its flow number is registered, since the two ends register a flow at slightly
//! different moments. A source whose first two masked bytes or low 11 bits are not zero is not
//! framed. A repair that passes never goes up.
//!
//! # Flows
//!
//! A flow is one protected connection, both directions. The caller registers it after an
//! authenticated request ([`Flows::assign`] on the server, which picks the number, and
//! [`Flows::join`] on the client, under the number the server gave) and holds a [`Flow`], whose
//! drop ends it. The table is shared by every layer over a socket of the endpoint, so a flow
//! outlives a move of the client's endpoint to a new socket. The send path finds a flow by the
//! destination of a transmit, which is the peer address the caller set; the receive path finds it
//! by the flow number in the trailer. Two connections on one address pair share that address, and
//! it belongs to the flow that set it last: the other sends unframed and still receives.
//!
//! A flow's state is two halves, each under its own lock: the sender's (the next sequence number,
//! the encoder, the open burst, the ceiling, R and the age) and the receiver's (the decoder, the
//! fates and the peer's address). A close computes its repairs and sends them under the sender's
//! lock alone, and no lock of the layer's. The receive path takes only the receiver's, so a
//! datagram that arrives during a close, on any connection, is not held up by it, nor is a send of
//! another flow. No path holds both locks.
//!
//! # The sender
//!
//! A transmit to a flow's peer has every segment framed with the next sequence number, and goes out
//! as one transmit with segments [`TRAILER_LEN`] bytes longer. Only once the inner socket took it
//! are the sequence numbers consumed and the segments counted against the ceiling and added to the
//! open burst, so a refused transmit that quinn sends again carries the same numbers. A transmit
//! with a segment shorter than [`NONCE_LEN`] or longer than 1500 bytes goes out unframed.
//!
//! A burst exists only while it is protected. A source opens one when no burst is open, the repair
//! count R that the peer asked for is above 0, and the flow's own rate is not over its ceiling
//! ([`ceiling`], set per flow by [`Flow::set_ceiling`]); any other source takes its sequence number
//! and nothing else. An open burst takes every source until it holds 32 or
//! [`BURST_TIME`](flows::BURST_TIME) has passed since its first, whatever the ceiling does
//! meanwhile; a tokio task per flow, woken when a burst opens, closes it on time. [`Counts`] says
//! how many sources went into bursts and how many were over the ceiling. A closed burst of k
//! sources sends `ceil(R * k / 32)` repairs at once through the socket that carried its last
//! source. A repair the socket refuses is dropped and counted, and never holds up a source.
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
//! the rule reads ([`Flow::wanted`]). A repair goes to the decoder, which recovers a missing source
//! as soon as the repairs it holds and the sources that arrived determine it. A recovered datagram
//! goes up as if it had arrived from the flow's peer address. The fates also give [`Counts`] the
//! peer's sources that arrived and those lost, so the close of a connection can report the line's
//! loss and what repair left of it.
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
//! At most 2048 flows. Each holds a decoder (`crate::fec::Decoder`: 128 sources and fewer than 128
//! equations, each of at most 1502 bytes), an encoder (64 source symbols and 32 repair symbols of
//! at most 1502 bytes, grown only by protected bursts), the fates of 2048 sequence numbers and one
//! task. Nothing is allocated for a number that is not registered. The queue holds at most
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

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Instant;

use crate::fec::MAX_DATAGRAM;
use crate::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};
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

/// The flow number in the trailer of `datagram` under `keys`; `None` when it carries no trailer.
/// See `crate::quic::fec_flow`.
pub(super) fn flow_of(keys: &crate::quic::obfuscation::Keys, datagram: &[u8]) -> Option<u16> {
    open(keys, datagram).map(|fields| fields.flow)
}
use trailer::{Fields, Kind, NONCE_LEN, frame, open};

/// The layer's clock: tokio's, which is std's `Instant` except under a paused test runtime.
fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// A UDP socket with forward error correction for the registered flows between it and the layers
/// above; the module documentation says what it does.
///
/// Everything but sending and receiving is passed to the inner socket, including the capability
/// answers, for the reason `crate::gate::Gate` gives.
pub(crate) struct Protected {
    inner: Arc<dyn AsyncUdpSocket>,
    flows: Flows,
    /// The framed copy of a transmit, kept so that a send allocates nothing once it has grown to
    /// the largest transmit.
    scratch: Mutex<Vec<u8>>,
    /// The buffers the inner socket reads into while a flow is registered, grown once to
    /// [`BATCH_SIZE`] of the largest a received buffer can be ([`Protected::slot`]).
    received: Mutex<Vec<u8>>,
    queue: Mutex<Queue>,
}

impl Protected {
    /// `inner`, protecting the flows of `flows`.
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>, flows: Flows) -> Self {
        Self {
            inner,
            flows,
            scratch: Mutex::default(),
            received: Mutex::default(),
            queue: Mutex::default(),
        }
    }

    /// The largest buffer the inner socket can deliver: as many framed datagrams of the largest
    /// size the layer frames as it joins in one buffer.
    fn slot(&self) -> usize {
        (MAX_DATAGRAM + TRAILER_LEN) * self.inner.max_receive_segments().max(1)
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Names the inner socket.
impl fmt::Debug for Protected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Protected")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Protected {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let frames = || {
            !transmit.contents.is_empty()
                && transmit
                    .contents
                    .chunks(segment)
                    .all(|datagram| (NONCE_LEN..=MAX_DATAGRAM).contains(&datagram.len()))
        };
        let Some(flow) = self
            .flows
            .by_peer(transmit.destination)
            .filter(|_| frames())
        else {
            return self.inner.try_send(transmit);
        };
        let mut sender = flow.sender();
        let mut scratch = self.scratch.lock().unwrap_or_else(PoisonError::into_inner);
        scratch.clear();
        for (n, datagram) in (0..).zip(transmit.contents.chunks(segment)) {
            let fields = Fields {
                flow: flow.number(),
                seq: crate::fec::add(sender.next, n),
                kind: Kind::Source,
            };
            frame(self.flows.keys(), datagram, fields, &mut scratch);
        }
        self.inner.try_send(&Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &scratch,
            segment_size: transmit.segment_size.map(|size| size + TRAILER_LEN),
            src_ip: transmit.src_ip,
        })?;
        // The scratch buffer is the layer's, shared by every flow, and `sent` may close a burst.
        drop(scratch);
        let route = Route {
            socket: self.inner.clone(),
            destination: transmit.destination,
            src_ip: transmit.src_ip,
        };
        flow.sent(
            &mut sender,
            transmit.contents.chunks(segment),
            &route,
            now(),
        );
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // The queue goes first and alone: quinn calls again after every `Ready`, and the inner
        // socket is polled only once the queue is empty, which bounds what can join it.
        let mut queue = self.queue();
        if !queue.is_empty() {
            let delivered = queue.deliver(bufs, metas, 0);
            if delivered > 0 {
                return Poll::Ready(Ok(delivered));
            }
        }
        drop(queue);
        if !self.flows.any() {
            return self.inner.poll_recv(cx, bufs, metas);
        }
        // A framed datagram is longer than what the layer above takes by the trailer, so the
        // caller's buffers may have no room for it: the inner socket reads into the layer's own.
        let slot = self.slot();
        let slots = bufs.len().min(BATCH_SIZE);
        let mut received = self.received.lock().unwrap_or_else(PoisonError::into_inner);
        if received.len() < slot * slots {
            received.resize(slot * BATCH_SIZE, 0);
        }
        let mut chunks = received.chunks_mut(slot);
        let mut owned: [IoSliceMut<'_>; BATCH_SIZE] =
            std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or_default()));
        let owned = &mut owned[..slots];
        let count = std::task::ready!(self.inner.poll_recv(cx, owned, metas))?;
        let mut queue = self.queue();
        for ((meta, own), buf) in metas
            .iter_mut()
            .zip(owned.iter_mut())
            .zip(bufs.iter_mut())
            .take(count)
        {
            receive(&self.flows, &mut queue, meta, own);
            hand_up(meta, own, buf);
        }
        Poll::Ready(Ok(queue.deliver(bufs, metas, count)))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Judges every datagram of one received buffer, `meta.stride` bytes apart, as the module
/// documentation says, and rewrites the buffer and `meta` only if one of them was framed.
///
/// What stays is compacted towards the start of the buffer. A datagram is written only over bytes
/// already judged, since everything kept before it is no longer than what it came from. The clock
/// is read once a buffer holds a framed source, so a buffer with none costs no reading.
fn receive(flows: &Flows, queue: &mut Queue, meta: &mut RecvMeta, buf: &mut [u8]) {
    let len = meta.len.min(buf.len());
    let stride = meta.stride.max(1);
    let (mut start, mut kept, mut framed, mut clock) = (0, 0, false, None);
    // The length of the first datagram kept in place, and whether the next may join it.
    let (mut shape, mut open_shape) = (None, true);
    while start < len {
        let end = (start + stride).min(len);
        let fields = open(flows.keys(), &buf[start..end]);
        framed |= fields.is_some();
        let keep = match fields {
            None => start..end,
            Some(fields) => {
                let body = start..end - TRAILER_LEN;
                judge(flows, queue, meta, fields, &buf[body.clone()], &mut clock);
                match fields.kind {
                    Kind::Source => body,
                    Kind::Repair { .. } => {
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

/// Gives a framed datagram's body to its flow, if the flow is registered, and queues what that
/// recovered. `clock` is the time of the buffer, read by the first source that needs it.
fn judge(
    flows: &Flows,
    queue: &mut Queue,
    meta: &RecvMeta,
    fields: Fields,
    body: &[u8],
    clock: &mut Option<Instant>,
) {
    let Some(flow) = flows.by_number(fields.flow) else {
        return;
    };
    let mut receiver = flow.receiver();
    let from = RecvMeta {
        addr: receiver.peer.unwrap_or(meta.addr),
        ecn: None,
        ..*meta
    };
    let recovered = |datagram: &[u8]| queue.recovered(from, datagram);
    match fields.kind {
        Kind::Source => {
            let now = *clock.get_or_insert_with(now);
            receiver.source(fields.seq, body, now, recovered);
        }
        Kind::Repair { .. } => receiver.repair(flows.keys(), fields, body, recovered),
    }
}

#[cfg(test)]
mod tests;
