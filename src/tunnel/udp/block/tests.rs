use super::*;

// -----------------------------------------------------------------------
// The receive block
// -----------------------------------------------------------------------
//
// A pair of connected loopback sockets (`socket_pair`) stands in for a session's target socket and
// the target. The socket is driven the way the session drives it (`deliver`).

/// Payload bytes that differ from packet to packet and within one. `landed` puts the payload where
/// a receive would, behind the room, on a block with capsule room as on one without.
#[test]
fn a_landed_payload_is_the_packet_in_hand() {
    for mut packets in [PacketBlock::new(0x40), PacketBlock::with_capsule_room(0x40)] {
        landed(&mut packets, b"landed payload");
        assert_eq!(PacketBlock::payload(&packets), b"landed payload");
    }
}

fn payload(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((seed * 31 + i) % 251).expect("below 251"))
        .collect()
}

/// Two packets in a row are cut from one block, one right behind the other, and each is the
/// datagram `encode_udp_payload` would have built.
///
/// The Quarter Stream IDs are the edges of the one- and two-byte varints, so the prefix is written
/// at both lengths a real session uses.
#[tokio::test]
async fn consecutive_packets_come_out_of_one_block() {
    for quarter_stream_id in [0, 0x3f, 0x40, 0x3fff] {
        let (ours, target) = socket_pair().await;
        let mut packets = PacketBlock::new(quarter_stream_id);

        let first = payload(1, 100);
        deliver(&mut packets, &ours, &target, &first).await;
        let first_piece = packets.take();

        let second = payload(2, 1200);
        deliver(&mut packets, &ours, &target, &second).await;
        let second_piece = packets.take();

        assert_eq!(
            first_piece,
            datagram::encode_udp_payload(quarter_stream_id, &first)
        );
        assert_eq!(
            second_piece,
            datagram::encode_udp_payload(quarter_stream_id, &second)
        );
        assert!(
            std::ptr::eq(first_piece.as_ptr_range().end, second_piece.as_ptr()),
            "the second datagram of quarter stream id {quarter_stream_id} was not cut \
                 from the block right behind the first"
        );
    }
}

/// A packet that is dropped gives its bytes to the next one.
///
/// The oversize drop never cuts the packet off the block, so the next packet is received over it
/// rather than behind it.
#[tokio::test]
async fn a_dropped_packet_leaves_its_bytes_to_the_next() {
    let (ours, target) = socket_pair().await;
    let mut packets = PacketBlock::new(9);

    deliver(&mut packets, &ours, &target, &payload(1, 1400)).await;
    let dropped_at = packets.payload().as_ptr();

    let kept = payload(2, 64);
    deliver(&mut packets, &ours, &target, &kept).await;
    assert!(
        std::ptr::eq(packets.payload().as_ptr(), dropped_at),
        "the packet after a drop landed somewhere other than where the drop was"
    );
    assert_eq!(packets.take(), datagram::encode_udp_payload(9, &kept));
}

/// A receive that finds nothing leaves the prefix in place, and the next receive does not write it
/// again.
///
/// The session's wait can end in the socket being ready with nothing to read, or in another source
/// winning the `select!`; either way the prepared window is kept, and a second prefix in front of
/// it would put the payload two bytes late.
#[tokio::test]
async fn a_receive_that_finds_nothing_keeps_one_prefix() {
    let (ours, target) = socket_pair().await;
    let mut packets = PacketBlock::new(0x40);

    let nothing = packets.recv(&ours).expect_err("nothing was sent yet");
    assert_eq!(nothing.kind(), std::io::ErrorKind::WouldBlock);

    let sent = payload(3, 500);
    deliver(&mut packets, &ours, &target, &sent).await;
    assert_eq!(packets.take(), datagram::encode_udp_payload(0x40, &sent));
}

/// The window a packet is received into is not filled again: only the prefix is written in front of
/// it.
///
/// The block is zero-filled once, when it is allocated. After the first packet is cut off, the test
/// marks the rest of the block, and the window of the second packet must still carry the mark
/// behind the packet. A fill per packet, of the window or of anything around it, overwrites the
/// mark.
#[tokio::test]
async fn a_window_is_not_filled_per_packet() {
    const MARK: u8 = 0xa5;
    let (ours, target) = socket_pair().await;
    let mut packets = PacketBlock::new(0x40);

    let first = payload(5, 100);
    deliver(&mut packets, &ours, &target, &first).await;
    let first_piece = packets.take();
    packets.block.fill(MARK);

    let second = payload(6, 64);
    deliver(&mut packets, &ours, &target, &second).await;
    let prefix_len = packets.prefix_len;
    let behind = &packets.block[prefix_len + second.len()..prefix_len + RECV_WINDOW];
    assert!(
        behind.iter().all(|&byte| byte == MARK),
        "the window behind the second packet was written before the receive"
    );
    let second_piece = packets.take();

    assert_eq!(second_piece, datagram::encode_udp_payload(0x40, &second));
    assert!(
        std::ptr::eq(first_piece.as_ptr_range().end, second_piece.as_ptr()),
        "the second packet was not received into the same block"
    );
}

/// A packet longer than the window arrives whole on a capsule-capable block, through the overflow,
/// and the packet after it is back in the block. On a datagram-only block (`PacketBlock::new`),
/// the length is recorded without allocating or copying out of the overflow.
///
/// 8000 bytes stays under the 9216-byte datagram limit macOS applies by default, so the test runs
/// on both hosts.
#[tokio::test]
async fn a_packet_longer_than_the_window_arrives_whole() {
    let (ours, target) = socket_pair().await;
    let mut packets = PacketBlock::with_capsule_room(5);

    for len in [RECV_WINDOW, RECV_WINDOW + 1, 8000] {
        let long = payload(len, len);
        deliver(&mut packets, &ours, &target, &long).await;
        assert_eq!(packets.encoded_len(), 2 + len);
        assert_eq!(packets.take(), datagram::encode_udp_payload(5, &long));
    }

    let short = payload(4, 300);
    deliver(&mut packets, &ours, &target, &short).await;
    assert!(packets.spilled.is_none(), "a short packet is not copied");
    assert_eq!(packets.take(), datagram::encode_udp_payload(5, &short));

    // A datagram-only block skips the overflow copy while keeping the exact length for reporting.
    let mut dgram_only = PacketBlock::new(5);
    let long = payload(8000, 8000);
    deliver(&mut dgram_only, &ours, &target, &long).await;
    assert!(!dgram_only.holds_copy());
    assert_eq!(dgram_only.encoded_len(), 2 + 8000);
    dgram_only.discard();
    deliver(&mut dgram_only, &ours, &target, &short).await;
    assert_eq!(dgram_only.take(), datagram::encode_udp_payload(5, &short));
}

/// A packet sent as a capsule is cut off the block with both headers written in front of it, and is
/// not copied.
///
/// The frame is what `Writer::send_data_in_place` takes: the DATA header room, then the capsule
/// `capsule::encode_datagram` would build. The lengths are the edges of the one- and two-byte
/// Capsule Length, and one packet longer than the window, which is copied once on its way in and
/// not again. A QUIC datagram after them comes out of the same block.
#[tokio::test]
async fn a_capsule_is_cut_from_the_block() {
    let (ours, target) = socket_pair().await;
    let mut packets = PacketBlock::with_capsule_room(0x40);

    for len in [1, 62, 63, 1200, 8000] {
        let sent = payload(len, len);
        deliver(&mut packets, &ours, &target, &sent).await;
        let at = packets.payload().as_ptr();
        let spilled = packets.spilled.is_some();

        let frame = packets.take_capsule();
        let header = capsule::datagram_header_len(datagram::CONTEXT_ID_UDP_PAYLOAD, len);
        assert_eq!(
            &frame[h3api::DATA_HEADER_ROOM..],
            &capsule::encode_datagram(datagram::CONTEXT_ID_UDP_PAYLOAD, &sent)[..],
            "{len}"
        );
        assert_eq!(spilled, len > RECV_WINDOW, "{len}");
        assert!(
            std::ptr::eq(frame[h3api::DATA_HEADER_ROOM + header..].as_ptr(), at),
            "the packet of {len} bytes was copied into the frame"
        );
    }

    let last = packets.block.as_ptr();
    let next = payload(9, 100);
    deliver(&mut packets, &ours, &target, &next).await;
    let piece = packets.take();
    assert_eq!(piece, datagram::encode_udp_payload(0x40, &next));
    assert!(
        std::ptr::eq(
            piece.as_ptr(),
            last.wrapping_add(CAPSULE_ROOM - packets.prefix_len)
        ),
        "the datagram after the capsules did not come out of the same block"
    );
}

/// A block with room for the datagram prefix only still sends a capsule correctly, from a copy, and
/// keeps the packet's bytes for the next one.
///
/// No session asks this of such a block; see `Session::run`.
#[tokio::test]
async fn a_capsule_from_a_block_without_room_is_copied() {
    let (ours, target) = socket_pair().await;
    let mut packets = PacketBlock::new(0x40);

    let sent = payload(3, 300);
    deliver(&mut packets, &ours, &target, &sent).await;
    let at = packets.payload().as_ptr();

    let frame = packets.take_capsule();
    assert_eq!(
        &frame[h3api::DATA_HEADER_ROOM..],
        &capsule::encode_datagram(datagram::CONTEXT_ID_UDP_PAYLOAD, &sent)[..]
    );

    let next = payload(4, 100);
    deliver(&mut packets, &ours, &target, &next).await;
    assert!(
        std::ptr::eq(packets.payload().as_ptr(), at),
        "the packet after the copied one landed somewhere other than where it was"
    );
}

/// A packet dropped without being sent leaves no packet in hand: the copy of one longer than the
/// window on a capsule-capable block is freed, and its length goes with it, so the length is
/// within the window whenever no copy is held.
#[tokio::test]
async fn a_discarded_packet_leaves_nothing_in_hand() {
    let (ours, target) = socket_pair().await;
    let mut packets = PacketBlock::with_capsule_room(0x40);
    let prefix_len = datagram::udp_payload_prefix_len(0x40);

    deliver(&mut packets, &ours, &target, &payload(6, 8000)).await;
    assert!(packets.holds_copy(), "a packet past the window is copied");
    assert_eq!(packets.encoded_len(), prefix_len + 8000);

    packets.discard();
    assert!(
        !packets.holds_copy(),
        "the long packet's copy is still held"
    );
    assert_eq!(
        packets.encoded_len(),
        prefix_len,
        "the dropped packet's length is still in hand"
    );
    assert!(packets.payload().is_empty());

    // The next packet lands as if the long one had never come.
    let next = payload(7, 100);
    deliver(&mut packets, &ours, &target, &next).await;
    assert_eq!(packets.payload(), &next[..]);
}

/// The window and the overflow together hold the largest UDP payload, and the window holds every
/// packet the datagram path can carry.
#[test]
fn a_receive_is_offered_a_whole_udp_payload() {
    let overflow = OVERFLOW.with_borrow(|overflow| overflow.len());
    assert_eq!(RECV_WINDOW + overflow, MAX_UDP_PAYLOAD);
    assert!(RECV_WINDOW >= usize::from(crate::config::MAX_MTU_UPPER_BOUND));

    let mut packets = PacketBlock::new(datagram::MAX_QUARTER_STREAM_ID);
    packets.prepare();
    assert_eq!(packets.block.len(), RECV_BLOCK_SIZE);
    assert!(packets.block.capacity() <= RECV_BLOCK_SIZE);
    assert!(packets.block.len() >= 9 + RECV_WINDOW);
}

/// Small packets fill a block before it is replaced, so what a session pins is bounded by the bytes
/// it sent rather than by how small its packets are.
///
/// Every piece is held for the whole run, the way quinn holds a queued datagram, so a `reserve`
/// cannot quietly take a block back. Blocks are counted by the pointer jumping.
#[tokio::test]
async fn a_block_carries_what_its_arithmetic_says() {
    const PACKET: usize = 100;
    const PACKETS: usize = 2000;
    /// What a block must carry before it may be replaced: 16384 less the largest prefix and the
    /// window. Spelled out rather than derived, so that a change to either constant has to change
    /// this as well.
    const CARRIED: usize = 14327;

    let (ours, target) = socket_pair().await;
    let mut packets = PacketBlock::new(1);
    let mut held = Vec::with_capacity(PACKETS);
    let mut blocks = 0usize;
    let mut next = std::ptr::null();

    for seed in 0..PACKETS {
        deliver(&mut packets, &ours, &target, &payload(seed, PACKET)).await;
        let piece = packets.take();
        if !std::ptr::eq(piece.as_ptr(), next) {
            blocks += 1;
        }
        next = piece.as_ptr_range().end;
        held.push(piece);
        assert!(
            packets.block.capacity() <= RECV_BLOCK_SIZE,
            "packet {seed}: a replaced block is larger than {RECV_BLOCK_SIZE} bytes"
        );
    }

    assert_eq!(RECV_BLOCK_SIZE - 9 - RECV_WINDOW, CARRIED);
    let used = PACKETS * (2 + PACKET);
    let ceiling = used / CARRIED + 1;
    assert!(
        blocks <= ceiling,
        "{PACKETS} packets of {PACKET} bytes used {used} bytes of block and took \
             {blocks} blocks, over the {ceiling} that carrying {CARRIED} bytes each allows"
    );
}
