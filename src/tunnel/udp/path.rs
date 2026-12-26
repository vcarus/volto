//! The QUIC datagram path of a UDP session: sending each target packet as a QUIC datagram, and
//! grading the two per-packet conditions it can meet.

use tracing::{debug, info};

use super::block::PacketBlock;
use crate::quicapi;
use crate::tunnel::Context;

/// The QUIC datagram half of a session's target -> client direction.
///
/// Holds what sending a packet as a QUIC datagram needs to remember between packets, so that a
/// packet that fits takes one acquisition of the connection's lock, the one inside `send_datagram`.
/// Asking for the size limit and for the room in the send queue on every packet would take two
/// more.
pub(super) struct DatagramPath {
    stream_id: u64,
    quarter_stream_id: u64,
    /// The largest datagram quinn allowed when it was last asked.
    ///
    /// It moves with the path MTU: discovery raises it and black-hole detection lowers it. A packet
    /// over this reading is held against a fresh one before it is dropped. A packet under it that
    /// meets a lower limit inside quinn comes back as `SendDatagramError::TooLarge`, the same
    /// `len > limit` comparison, and is dropped and reported the same way.
    limit: usize,
    /// How many oversized drops this session has had, on a doubling schedule.
    ///
    /// Per session, so one session cannot spend another's allowance.
    oversize_drops: crate::logfmt::Sampler,
    /// How many send-buffer evictions this session has had, likewise.
    evictions: crate::logfmt::Sampler,
}

impl DatagramPath {
    pub(super) fn new(stream_id: u64, quarter_stream_id: u64, limit: usize) -> Self {
        Self {
            stream_id,
            quarter_stream_id,
            limit,
            oversize_drops: crate::logfmt::Sampler::new(),
            evictions: crate::logfmt::Sampler::new(),
        }
    }

    /// Sends the packet in `packets` as a QUIC datagram, or drops it if it is too large for one.
    ///
    /// The two readings are taken only when the cached answer does not cover the packet. A packet
    /// over the last limit read is checked against a fresh limit, and dropped if it is over that
    /// too. A packet for which [`super::budget::DatagramRoom::claim`] shows no room has the room
    /// read and graded. A packet under the limit with room goes straight to `send_datagram`, and a
    /// limit that has fallen since the last reading is caught there, as `TooLarge`.
    ///
    /// Returns whether quinn took the packet, which is what the session's close line counts (D127).
    /// A packet quinn later evicts from its queue was taken, and is counted.
    ///
    /// # An oversized packet
    ///
    /// The QUIC datagram path. If the packet does not fit, it is dropped. RFC 9298 §6.1: "the UDP
    /// proxy SHOULD NOT send the UDP payload in a DATAGRAM capsule, as that defeats the end-to-end
    /// unreliability characteristic that methods such as Datagram Packetization Layer PMTU
    /// Discovery (DPLPMTUD) depend on". The same paragraph goes on: "the UDP proxy SHOULD drop the
    /// UDP payload and send an ICMP Packet Too Big message to the target". The drop is done. The
    /// ICMP message is not sent, because sending one needs a raw socket, so that half of the SHOULD
    /// is unmet by our choice. An oversized packet is lost the way a UDP packet on a too-small link
    /// would be. What is negotiable is how loudly it is said; see [`Self::report_oversize`].
    ///
    /// # Send-buffer evictions
    ///
    /// quinn's `send_datagram` is `send(data, drop = true)`: when the outgoing queue would grow
    /// past `datagram_send_buffer_size` it silently drops the *oldest* queued datagrams to make
    /// room, saying so only in its own `trace!`. The `Blocked` error that would otherwise report it
    /// is `unreachable!()` on this path, so the `debug!` for a failed send can never see this loss.
    /// The remaining space, read before the send, is the only way to detect it (D72).
    ///
    /// The packet still goes out unchanged: the eviction was decided by how far behind the queue
    /// already is, and holding this packet back would only trade a fresh datagram for a stale one.
    /// The reading only decides what is logged.
    ///
    /// `datagram_send_buffer_space()` already excludes one datagram's own overhead, so `len <=
    /// space` is quinn's own fit test.
    pub(super) fn send(&mut self, ctx: &Context, packets: &mut PacketBlock) -> bool {
        let encoded_len = packets.encoded_len();

        if encoded_len > self.limit {
            // If the packet does not fit, it is dropped, and no capsule or ICMP message carries it;
            // "An oversized packet" above says why.
            self.refresh_limit(ctx);
            if encoded_len > self.limit {
                // Dropped before it is cut off the block, so its bytes go to the next packet. A
                // packet longer than the window always comes here, and its copy is freed now.
                packets.discard();
                self.report_oversize(ctx, encoded_len);
                return false;
            }
        }

        if !ctx.datagram_room.claim(encoded_len) {
            // The remaining space, read before the send, is the only way to detect quinn's silent
            // eviction (D72). It only decides what is logged; "Send-buffer evictions" above says
            // why.
            let space = ctx.quic.datagram_send_buffer_space();
            ctx.datagram_room.reset(space, encoded_len);
            if encoded_len > space {
                match self.evictions.record() {
                    Some(evictions) => info!(
                        log_id = "zh8bm6bi",
                        remote = %ctx.remote,
                        stream_id = self.stream_id,
                        quarter_stream_id = self.quarter_stream_id,
                        space,
                        len = encoded_len,
                        evictions,
                        "QUIC datagram send buffer full, older datagrams evicted; further \
                         evictions on this session are logged at debug level until the \
                         count doubles"
                    ),
                    None => debug!(
                        remote = %ctx.remote,
                        stream_id = self.stream_id,
                        quarter_stream_id = self.quarter_stream_id,
                        space,
                        len = encoded_len,
                        "QUIC datagram send buffer full, older datagrams evicted"
                    ),
                }
            }
        }

        match ctx.quic.send_datagram(packets.take()) {
            Ok(()) => true,
            // The limit fell below the last reading, and quinn compared the packet with the new
            // one. The packet was already cut off the block, which only this case does to a packet
            // that is not sent.
            Err(quicapi::SendDatagramError::TooLarge) => {
                self.refresh_limit(ctx);
                self.report_oversize(ctx, encoded_len);
                false
            }
            Err(error) => {
                debug!(
                    stream_id = self.stream_id,
                    quarter_stream_id = self.quarter_stream_id,
                    %error,
                    "failed to send a QUIC datagram"
                );
                false
            }
        }
    }

    /// Reads the size limit again.
    ///
    /// The transport parameter a `None` would come from does not change, so after the `Some` this
    /// path was built from, quinn does not answer `None`.
    fn refresh_limit(&mut self, ctx: &Context) {
        self.limit = ctx.quic.max_datagram_size().unwrap_or(0);
    }

    /// Counts a packet of `encoded_len` bytes dropped as too large on the session's doubling
    /// schedule, and says so: at `info!` with the count when the schedule gives one, at `debug!`
    /// otherwise.
    ///
    /// A drop logged only at `debug!` is invisible in production, and the condition is not
    /// hypothetical: a large EDNS0 or DNSSEC answer and any QUIC-in-QUIC flow through the tunnel
    /// exceed the limit routinely. So the drops the schedule picks are raised to `info!`, one line
    /// naming the length, the limit, the path MTU and how many drops there have been. The rest stay
    /// at `debug!`, because these arrive per packet and a flood of one benign message hides the
    /// warnings that matter.
    ///
    /// The MTU is on the line because the limit is the smaller of the peer's
    /// `max_datagram_frame_size` bound and what one packet at the current path MTU holds, and
    /// without it a low limit cannot be told from a path that shrank (D48, D81). It is read on a
    /// reported drop only, never per packet.
    fn report_oversize(&self, ctx: &Context, encoded_len: usize) {
        let limit = self.limit;
        match self.oversize_drops.record() {
            Some(drops) => info!(
                log_id = "ybux2nd9",
                remote = %ctx.remote,
                quarter_stream_id = self.quarter_stream_id,
                encoded_len,
                limit,
                mtu = ctx.quic.stats().path.current_mtu,
                drops,
                "target packet too large for a QUIC datagram, dropping; further \
                 drops on this session are logged at debug level until the count \
                 doubles"
            ),
            None => debug!(
                remote = %ctx.remote,
                quarter_stream_id = self.quarter_stream_id,
                encoded_len,
                limit,
                "target packet too large for a QUIC datagram, dropping"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::tunnel::udp::block::{deliver, landed, socket_pair};
    use crate::tunnel::udp::budget::QUEUED_DATAGRAM_COST;

    // -----------------------------------------------------------------------
    // The QUIC datagram path
    // -----------------------------------------------------------------------
    //
    // A real loopback connection, because what is asserted is what quinn's own answers make of each
    // packet. The tests run on the current-thread runtime and do not yield inside a loop of sends,
    // so quinn's driver transmits nothing until a test lets it, and its queue grows exactly by what
    // the test sends.

    /// A context on a loopback connection whose peer accepts QUIC datagrams, and the peer's end of
    /// it, kept open.
    async fn datagram_context() -> (Context, quicapi::Connection) {
        let (peer, ours) = crate::quic::tests::default_loopback_pair().await;
        let ctx = crate::tunnel::lab::test_context(ours, true, "");
        (ctx, peer)
    }

    /// A packet under a limit that has since fallen is refused by quinn as too large, and that
    /// refusal is a drop like any other: counted on the session's schedule, with the limit read
    /// again for the line.
    #[tokio::test]
    async fn a_packet_quinn_refuses_as_too_large_is_a_counted_drop() {
        let (ctx, _peer) = datagram_context().await;
        let limit = ctx
            .quic
            .max_datagram_size()
            .expect("the peer accepts datagrams");
        let mut path = DatagramPath::new(4, 1, limit);
        let mut packets = PacketBlock::new(1);

        // One packet that fits, so the room bound covers the next one and the next one goes
        // straight to quinn.
        landed(&mut packets, &[1; 100]);
        path.send(&ctx, &mut packets);
        assert!(ctx.datagram_room.get() > limit);

        // The reading as it stood before the path MTU fell.
        path.limit = usize::MAX;
        landed(&mut packets, &vec![2; limit - 1]);
        assert_eq!(packets.encoded_len(), limit + 1);
        assert!(
            !path.send(&ctx, &mut packets),
            "a dropped packet is not sent"
        );

        assert_eq!(path.oversize_drops.seen(), 1, "quinn's TooLarge is a drop");
        assert_eq!(path.limit, limit, "the limit is read again for the line");
        assert_eq!(path.evictions.seen(), 0, "a refused packet evicts nothing");
    }

    /// A packet over a limit that has since risen is held against a fresh reading, and sent.
    #[tokio::test]
    async fn a_packet_over_an_old_limit_is_held_against_a_fresh_one() {
        let (ctx, _peer) = datagram_context().await;
        let limit = ctx
            .quic
            .max_datagram_size()
            .expect("the peer accepts datagrams");
        let mut path = DatagramPath::new(4, 1, 0);
        let mut packets = PacketBlock::new(1);

        landed(&mut packets, &vec![3; limit - 2]);
        assert_eq!(packets.encoded_len(), limit);
        assert!(path.send(&ctx, &mut packets), "a packet that fits is sent");

        assert_eq!(path.oversize_drops.seen(), 0, "a packet that fits is sent");
        assert_eq!(path.limit, limit);
        assert!(!packets.prepared(), "the packet was cut off the block");
    }

    /// A packet longer than the window is dropped by the datagram path without allocating a spill
    /// copy on `PacketBlock::new`, while `PacketBlock::with_capsule_room` still retains and
    /// delivers spilled packets (and releases the copy if dropped on the datagram path).
    ///
    /// 8000 bytes stays under the 9216-byte datagram limit macOS applies by default, so the test
    /// runs on both hosts.
    #[tokio::test]
    async fn a_dropped_long_packet_releases_its_copy() {
        let (ctx, _peer) = datagram_context().await;
        let limit = ctx
            .quic
            .max_datagram_size()
            .expect("the peer accepts datagrams");
        let mut path = DatagramPath::new(4, 1, limit);
        let mut packets = PacketBlock::new(1);
        let (ours, target) = socket_pair().await;

        let long = [6u8; 8000];
        deliver(&mut packets, &ours, &target, &long).await;
        assert!(
            !packets.holds_copy(),
            "a datagram-only block must not allocate a spill copy for oversized packets"
        );
        assert_eq!(packets.encoded_len(), 2 + long.len());

        assert!(
            !path.send(&ctx, &mut packets),
            "a packet over the limit is dropped"
        );
        assert_eq!(path.oversize_drops.seen(), 1);
        assert!(!packets.holds_copy());
        assert!(
            packets.prepared(),
            "the block keeps its prefix for the next receive"
        );

        // Capsule-capable blocks still retain spilled packets and deliver them intact, and release
        // the spill copy when dropped on the datagram path.
        let mut capsule_packets = PacketBlock::with_capsule_room(1);
        deliver(&mut capsule_packets, &ours, &target, &long).await;
        assert!(
            capsule_packets.holds_copy(),
            "a capsule-capable block must retain packets longer than the window"
        );
        let frame = capsule_packets.take_capsule();
        assert_eq!(
            &frame[crate::h3api::DATA_HEADER_ROOM..],
            &crate::capsule::encode_datagram(crate::datagram::CONTEXT_ID_UDP_PAYLOAD, &long)[..]
        );
        assert!(!capsule_packets.holds_copy());

        deliver(&mut capsule_packets, &ours, &target, &long).await;
        assert!(capsule_packets.holds_copy());
        assert!(!path.send(&ctx, &mut capsule_packets));
        assert_eq!(path.oversize_drops.seen(), 2);
        assert!(
            !capsule_packets.holds_copy(),
            "the dropped packet's copy is still held"
        );
        assert!(capsule_packets.prepared());
    }

    /// Evictions are graded exactly as a reading before every send grades them, which is what the
    /// session did before the room bound existed.
    ///
    /// Enough packets to fill quinn's 1 MiB queue and evict past it. Before each send the test
    /// reads the room itself and works out what the old code would have said; after it, the bound
    /// must still be below the room.
    #[tokio::test]
    async fn evictions_are_graded_as_a_reading_before_every_send_grades_them() {
        let (ctx, _peer) = datagram_context().await;
        let limit = ctx
            .quic
            .max_datagram_size()
            .expect("the peer accepts datagrams");
        let mut path = DatagramPath::new(4, 1, limit);
        let mut packets = PacketBlock::new(1);
        let payload = vec![4; 1000];
        let mut expected = 0;

        for nth in 0..1200 {
            landed(&mut packets, &payload);
            let space = ctx.quic.datagram_send_buffer_space();
            if packets.encoded_len() > space {
                expected += 1;
            }

            path.send(&ctx, &mut packets);

            assert_eq!(
                path.evictions.seen(),
                expected,
                "packet {nth}: graded differently from a reading of {space}"
            );
            assert!(
                ctx.datagram_room.get() <= ctx.quic.datagram_send_buffer_space(),
                "packet {nth}: the bound passed the room it bounds"
            );
        }

        assert!(
            expected > 100,
            "the queue never filled, so nothing was tested"
        );
    }

    /// A packet the bound covers takes no reading: once quinn has sent what was queued, the bound
    /// still counts it, until a packet it does not cover reads the room again.
    #[tokio::test]
    async fn a_packet_the_room_bound_covers_takes_no_reading() {
        let (ctx, _peer) = datagram_context().await;
        let limit = ctx
            .quic
            .max_datagram_size()
            .expect("the peer accepts datagrams");
        let mut path = DatagramPath::new(4, 1, limit);
        let mut packets = PacketBlock::new(1);
        let payload = vec![5; 1000];
        let cost = 2 + payload.len() + QUEUED_DATAGRAM_COST;

        landed(&mut packets, &payload);
        path.send(&ctx, &mut packets);
        let after_first = ctx.datagram_room.get();

        // Until quinn's driver has sent the one queued datagram, within a bound.
        let sent = tokio::time::timeout(Duration::from_secs(5), async {
            while ctx.quic.datagram_send_buffer_space() <= after_first {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        assert!(
            sent.is_ok(),
            "quinn did not send the first datagram, so nothing tells a reading apart"
        );

        landed(&mut packets, &payload);
        path.send(&ctx, &mut packets);
        assert_eq!(
            ctx.datagram_room.get(),
            after_first - cost,
            "the second packet read the room although the bound covered it"
        );
    }
}
