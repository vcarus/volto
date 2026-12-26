//! The receive block of a UDP session: the block each target packet lands in, behind room for what
//! it is sent with.

use std::cell::RefCell;
use std::io::{IoSliceMut, Read};

use bytes::{Buf, Bytes, BytesMut};
use socket2::SockRef;
use tokio::net::UdpSocket;

use crate::capsule;
use crate::datagram::{self, MAX_UDP_PAYLOAD};
use crate::h3api;

/// Bytes of block each receive from the target is offered behind the room in front of it.
///
/// Every packet the QUIC datagram path can carry fits in it: a QUIC datagram travels inside one
/// QUIC packet, and this server never lets a path's MTU exceed `config::MAX_MTU_UPPER_BOUND`, 1472
/// bytes. A longer packet continues into the receiving thread's overflow buffer. On a datagram-only
/// session (`PacketBlock::new`) those overflow bytes are discarded without copying because the
/// datagram path drops the packet anyway; on a capsule-capable session (`with_capsule_room`) the
/// packet is copied out once so the capsule path can deliver it.
const RECV_WINDOW: usize = 2 * 1024;

// Every packet the QUIC datagram path can carry fits in `RECV_WINDOW`, so a datagram-only block
// never needs to retain bytes that overflowed into `OVERFLOW`.
#[allow(clippy::as_conversions)]
const _: () = assert!(crate::config::MAX_MTU_UPPER_BOUND as usize <= RECV_WINDOW);

/// The block a session receives its target's packets into.
///
/// # Why a block
///
/// Each packet is received behind room for what it will be sent with: its datagram prefix, or on
/// the capsule path a DATA frame header and a DATAGRAM capsule header (`CAPSULE_ROOM`). What goes
/// in front is written into that room, and it is cut off the block with the packet and handed to
/// quinn as one chunk, with no copy and no allocation of its own. The pieces quinn holds share the
/// block with the part the session goes on receiving into, so a block is freed only when the last
/// piece cut from it has been sent or evicted.
///
/// # The arithmetic
///
/// A block is replaced only once fewer than the room plus `RECV_WINDOW` bytes are left in it, at
/// most 11 + 2048 = 2059, so at least 14325 bytes of it have been used by then. A packet that is
/// sent uses the room plus its length; one that is dropped uses none, because the next packet is
/// received over it. On the datagram path that is its encoded length, plus up to 9 bytes when the
/// session left `CAPSULE_ROOM` in front of it. quinn counts each queued datagram as its encoded
/// length plus 32 bytes of bookkeeping against `datagram_send_buffer_size`, 1 MiB by default, and
/// sends and evicts in queue order. So the blocks a session's queued pieces keep alive are at most
/// its counted bytes over 14325, plus the oldest block, partly released, plus the one being
/// received into: at most 16384 / 14325 = 1.15 times what quinn counts, plus two blocks per
/// session. On the capsule path a frame uses at most 6 bytes of block more than it puts on the
/// stream, and quinn bounds what it holds of the stream by the connection's send window.
///
/// # What it costs at rest
///
/// Nothing until the target first sends: the block is allocated by the first receive, which runs
/// only once the socket is readable. From then on a session holds one block across every wait, 16
/// KiB. A packet longer than the window is copied out of the overflow buffer, and the copy is let
/// go before the next wait: it is cut off for the capsule path, and dropped with the packet on the
/// datagram path. The overflow buffer is one per runtime thread rather than one per session, 63479
/// bytes, and is allocated by the first receive of any length on that thread, because every receive
/// offers it.
pub const RECV_BLOCK_SIZE: usize = 16 * 1024;

thread_local! {
    /// Where a target packet longer than [`RECV_WINDOW`] continues.
    ///
    /// Together with the window it offers [`MAX_UDP_PAYLOAD`] bytes, so no packet is ever
    /// truncated: a UDP receive cuts a longer packet short without saying so. One per thread is
    /// enough because it is filled and emptied inside one synchronous call, [`PacketBlock::recv`],
    /// so no other session can see its contents.
    static OVERFLOW: RefCell<Box<[u8]>> =
        RefCell::new(vec![0; MAX_UDP_PAYLOAD - RECV_WINDOW].into_boxed_slice());
}

/// Room in front of a packet for what the capsule path sends it with: a DATA frame header and a
/// DATAGRAM capsule header, 5 + 6 = 11 bytes.
///
/// It also holds every datagram prefix, at most 9 bytes, so a session that starts on the capsule
/// path and moves to QUIC datagrams once the peer's SETTINGS arrive keeps its block.
const CAPSULE_ROOM: usize = h3api::DATA_HEADER_ROOM + capsule::UDP_DATAGRAM_HEADER_MAX;

// The largest datagram prefix: an 8-byte Quarter Stream ID varint and the 1-byte Context ID 0.
const _: () = assert!(CAPSULE_ROOM >= 9);

/// The receive side of a session's target socket: each packet lands behind room for its prefix in a
/// [`RECV_BLOCK_SIZE`] block.
///
/// The datagram prefix is the session's Quarter Stream ID and the Context ID 0, so it is the same
/// for every packet. It is written once per piece cut from the block, at the end of the room: a
/// receive that finds nothing, and a packet that is dropped, leave the prefix and the window in
/// place for the next receive. A packet sent as a capsule has its headers written over the prefix
/// instead, and is cut off the block the same way.
///
/// A receive needs initialised bytes to write into, because a safe `IoSliceMut` is a `&mut [u8]`.
/// The block is zero-filled once, when it is allocated or taken back, and the window of each packet
/// is a part of it that is already initialised. Nothing is filled per packet.
pub(super) struct PacketBlock {
    quarter_stream_id: u64,
    prefix_len: usize,
    /// Bytes in front of each packet: `prefix_len` on a session that only sends QUIC datagrams,
    /// [`CAPSULE_ROOM`] on one that may send capsules.
    room: usize,
    /// Whether packets longer than [`RECV_WINDOW`] are copied out of `OVERFLOW` into `spilled`.
    /// `false` on datagram-only sessions (which always drop packets exceeding `RECV_WINDOW`),
    /// `true` on capsule-capable sessions.
    keep_overflow: bool,
    /// What is left of the current block, all of it initialised. A piece is cut off its front by
    /// [`Self::take`] or [`Self::take_capsule`].
    block: BytesMut,
    /// Whether `block` starts with the room and the prefix, so that a packet may land behind them
    /// in the next [`RECV_WINDOW`] bytes.
    prepared: bool,
    /// The packet in hand with its room and prefix, copied out, when it was longer than the window
    /// and `keep_overflow` is true.
    spilled: Option<BytesMut>,
    /// The payload length of the packet in hand.
    len: usize,
}

impl PacketBlock {
    /// An empty receiver for `quarter_stream_id`'s session, for a session that only sends QUIC
    /// datagrams. Allocates nothing.
    pub(super) fn new(quarter_stream_id: u64) -> Self {
        let prefix_len = datagram::udp_payload_prefix_len(quarter_stream_id);
        Self::with_room(quarter_stream_id, prefix_len, false)
    }

    /// [`Self::new`] for a session that may send capsules.
    pub(super) fn with_capsule_room(quarter_stream_id: u64) -> Self {
        Self::with_room(quarter_stream_id, CAPSULE_ROOM, true)
    }

    fn with_room(quarter_stream_id: u64, room: usize, keep_overflow: bool) -> Self {
        let prefix_len = datagram::udp_payload_prefix_len(quarter_stream_id);
        Self {
            quarter_stream_id,
            prefix_len,
            room,
            keep_overflow,
            block: BytesMut::new(),
            prepared: false,
            spilled: None,
            len: 0,
        }
    }

    /// Receives one packet from `socket` without waiting, returning its length.
    ///
    /// The `io::Result` is the socket's own: `WouldBlock` when nothing is queued, which is what
    /// lets tokio's `async_io` and `try_io` drive this, and every other error unchanged for
    /// [`is_per_packet_error`](super::session::is_per_packet_error). A failed receive changes
    /// nothing about the packet in hand.
    pub(super) fn recv(&mut self, socket: &UdpSocket) -> std::io::Result<usize> {
        if !self.prepared {
            self.prepare();
        }

        let room = self.room;
        let keep_overflow = self.keep_overflow;
        let window = &mut self.block[..room + RECV_WINDOW];
        let (len, spilled) = OVERFLOW.with_borrow_mut(|overflow| {
            let len = {
                let socket = SockRef::from(socket);
                let mut parts = [
                    IoSliceMut::new(&mut window[room..]),
                    IoSliceMut::new(overflow),
                ];
                (&*socket).read_vectored(&mut parts)?
            };
            // Copied out before the call returns only when the session can deliver a packet longer
            // than `RECV_WINDOW` (capsules). A datagram-only session drops such packets anyway, so
            // keeping only `len` reports exact `encoded_len` with zero heap allocation or copy.
            let spilled = (keep_overflow && len > RECV_WINDOW).then(|| {
                let mut whole = BytesMut::with_capacity(room + len);
                whole.extend_from_slice(window);
                whole.extend_from_slice(&overflow[..len - RECV_WINDOW]);
                whole
            });
            Ok::<_, std::io::Error>((len, spilled))
        })?;

        self.len = len;
        self.spilled = spilled;
        Ok(len)
    }

    /// Writes the prefix at the end of the room at the front of what is left of the block,
    /// replacing the block first if the room and the window no longer fit.
    ///
    /// Called only while no prefix is in place. The block is cleared before the `reserve`, so no
    /// bytes of the old one are copied. A `reserve` on an empty buffer whose pieces have all been
    /// released takes the whole block back without allocating; one whose pieces quinn still holds
    /// allocates a fresh block. Either way the `resize` zero-fills it, which is the only fill a
    /// block gets.
    fn prepare(&mut self) {
        debug_assert!(!self.prepared, "the prefix is written once");
        if self.block.len() < self.room + RECV_WINDOW {
            self.block.clear();
            self.block.reserve(RECV_BLOCK_SIZE);
            self.block.resize(RECV_BLOCK_SIZE, 0);
        }
        datagram::put_udp_payload_prefix(
            &mut &mut self.block[self.room - self.prefix_len..self.room],
            self.quarter_stream_id,
        );
        self.prepared = true;
    }

    /// The length of the packet in hand as an HTTP Datagram.
    pub(super) fn encoded_len(&self) -> usize {
        self.prefix_len + self.len
    }

    /// The packet in hand, without its prefix.
    fn payload(&self) -> &[u8] {
        self.spilled.as_ref().map_or_else(
            || {
                debug_assert!(
                    self.len <= RECV_WINDOW,
                    "overflow payload was not retained on a datagram-only block"
                );
                &self.block[self.room..self.room + self.len]
            },
            |whole| &whole[self.room..],
        )
    }

    /// The packet in hand with the room in front of it, cut off the block, or the copy of it when
    /// it was longer than the window.
    ///
    /// Called at most once per packet, and only for a packet that is sent: the next receive writes
    /// a fresh prefix behind it. A spilled packet leaves the block as it was, prefix and all.
    fn cut(&mut self) -> BytesMut {
        if let Some(whole) = self.spilled.take() {
            return whole;
        }

        debug_assert!(
            self.len <= RECV_WINDOW,
            "cannot cut an unretained overflow packet"
        );
        self.prepared = false;
        self.block.split_to(self.room + self.len)
    }

    /// Drops the packet in hand without sending it.
    ///
    /// A packet in the block stays where it is, and the next receive lands over it. The copy of a
    /// packet longer than the window is freed here, so that the session does not hold up to 64 KiB
    /// more than its block across the waits until its target next sends. The length goes with it,
    /// so the length is within the window whenever no copy is held.
    pub(super) fn discard(&mut self) {
        self.spilled = None;
        self.len = 0;
    }

    /// The packet in hand as an HTTP Datagram, cut off the block.
    ///
    /// Byte for byte what [`datagram::encode_udp_payload`] makes of [`Self::payload`].
    pub(super) fn take(&mut self) -> Bytes {
        let skip = self.room - self.prefix_len;
        let mut piece = self.cut();
        piece.advance(skip);
        piece.freeze()
    }

    /// The packet in hand as the block
    /// [`Writer::send_data_in_place`](h3api::Writer::send_data_in_place) takes:
    /// [`h3api::DATA_HEADER_ROOM`] bytes of room, then a DATAGRAM capsule with Context ID 0
    /// carrying the packet. The capsule header is written in front of the packet, which is not
    /// copied.
    ///
    /// A session whose block has no capsule room never sends a capsule: see
    /// [`Session::run`](super::session::Session::run). Should one ask, the frame is built in a
    /// buffer of its own, which costs a copy and not the session.
    pub(super) fn take_capsule(&mut self) -> BytesMut {
        let header = capsule::datagram_header_len(datagram::CONTEXT_ID_UDP_PAYLOAD, self.len);
        let front = h3api::DATA_HEADER_ROOM + header;

        let Some(skip) = self.room.checked_sub(front) else {
            let frame = capsule::udp_payload_block(self.payload());
            // The frame is a copy, so the copy of a long packet is not needed.
            self.spilled = None;
            return frame;
        };

        let room = self.room;
        let len = self.len;
        let mut piece = self.cut();
        capsule::put_datagram_header(
            &mut piece[room - header..room],
            datagram::CONTEXT_ID_UDP_PAYLOAD,
            len,
        );
        piece.advance(skip);
        piece
    }

    /// Whether the room and the prefix are in place for the next receive.
    #[cfg(test)]
    pub(super) fn prepared(&self) -> bool {
        self.prepared
    }

    /// Whether a copy of a packet longer than the window is held.
    #[cfg(test)]
    pub(super) fn holds_copy(&self) -> bool {
        self.spilled.is_some()
    }
}

/// Puts `payload` in `packets` as a receive would, without a socket.
#[cfg(test)]
pub(super) fn landed(packets: &mut PacketBlock, payload: &[u8]) {
    if !packets.prepared {
        packets.prepare();
    }
    let room = packets.room;
    packets.block[room..room + payload.len()].copy_from_slice(payload);
    packets.len = payload.len();
    packets.spilled = None;
}

/// A target socket and the socket of the target it is connected to.
#[cfg(test)]
pub(super) async fn socket_pair() -> (UdpSocket, UdpSocket) {
    let ours = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    ours.connect(target.local_addr().expect("address"))
        .await
        .expect("connect");
    target
        .connect(ours.local_addr().expect("address"))
        .await
        .expect("connect");
    (ours, target)
}

/// Sends `payload` from the target and receives it into `packets`, through `async_io` with the
/// interest `UdpSocket::recv` uses, as the session does.
#[cfg(test)]
pub(super) async fn deliver(
    packets: &mut PacketBlock,
    ours: &UdpSocket,
    target: &UdpSocket,
    payload: &[u8],
) {
    target.send(payload).await.expect("send");
    let len = ours
        .async_io(
            tokio::io::Interest::READABLE | tokio::io::Interest::ERROR,
            || packets.recv(ours),
        )
        .await
        .expect("receive");
    assert_eq!(len, payload.len(), "the packet arrived whole");
    if packets.keep_overflow || payload.len() <= RECV_WINDOW {
        assert_eq!(packets.payload(), payload);
    }
}

#[cfg(test)]
mod tests;
