//! Regression tests for `volto::quic::FecReceiving` (`src/quic/fec/seam.rs`), verifying parity
//! with `Protected::poll_recv` (`SLOT` clipping, `hand_up` clipping and drops, `Queue::deliver`
//! empty-slot left-to-right backfill, trailer corruption rejection, and `Drop` task cleanup).

use volto::FecDecoder;
use volto::quic::FecReceiving;

/// Builds a valid single-source repair symbol (`size = 1, index = 0`) for `seq` that recovers a
/// datagram of `len` bytes (`NONCE_LEN <= len <= 255`), returning `(repair_symbol, recovered)`.
fn single_source_repair(seq: u32, len: usize) -> (Vec<u8>, Vec<u8>) {
    assert!((FecReceiving::NONCE_LEN..=255).contains(&len));
    let mut symbol = vec![0x5au8; 2 + len];
    symbol[0] = 0;
    for b1 in 1u8..=255 {
        symbol[1] = b1;
        let mut decoder = FecDecoder::default();
        let recovered: Vec<_> = decoder.repair(seq, 1, 0, &symbol).collect();
        if let [(rseq, datagram)] = recovered.as_slice()
            && *rseq == seq
            && datagram.len() == len
        {
            return (symbol, datagram.to_vec());
        }
    }
    panic!("GF(2^8) multiplication is bijective for nonzero coefficients");
}

/// A multi-datagram batch with an empty repair slot backfills that slot left-to-right via
/// `Queue::deliver`, placing the recovered datagram between the surrounding sources.
#[test]
fn fec_receiving_batch_backfills_empty_repair_slot_left_to_right() {
    let mut layer = FecReceiving::new();
    let src1 = vec![0x11u8; 32];
    let src2 = vec![0x22u8; 40];
    let (rep_sym, recovered) = single_source_repair(100, 48);

    let wire1 = layer.source(101, &src1);
    let wire_rep = layer.repair(100, 1, 0, &rep_sym);
    let wire2 = layer.source(102, &src2);

    let up = layer.receive_batch(&[&wire1, &wire_rep, &wire2], FecReceiving::MAX_DATAGRAM);
    assert_eq!(up, vec![src1, recovered, src2]);
}

/// Oversized datagram parity with `Protected::poll_recv` and `hand_up`:
/// - An unframed datagram longer than `buf_len` is clipped to `buf_len`.
/// - When `buf_len >= SLOT` (in-place path), an unframed datagram fits up to `buf_len` without
///   an extra `SLOT` clip, matching no-flow socket behavior.
/// - A framed source longer than `buf_len` (but within `SLOT`) is dropped by `hand_up` on the
///   scratch path, freeing its batch slot for a recovered datagram to backfill.
/// - A framed source whose wire length exceeds `SLOT` (1514 bytes) is clipped by the inner socket
///   buffer before `receive_cached`, fails trailer verification, and is handed up clipped as
///   unframed.
/// - A recovered datagram longer than `buf_len` is dropped by `Queue::deliver`.
#[test]
fn fec_receiving_oversized_drop_and_clip_parity() {
    let mut layer = FecReceiving::new();

    // Unframed datagram clipped to `buf_len`.
    let raw = vec![0xabu8; 100];
    let up = layer.receive_batch(&[&raw], 64);
    assert_eq!(up, vec![raw[..64].to_vec()]);

    // On the in-place path (`buf_len >= SLOT`), an unframed datagram longer than `SLOT` is
    // clipped only to `buf_len`, matching `Protected::poll_recv` reading directly into caller
    // buffers.
    let huge_raw = vec![0xcdu8; FecReceiving::SLOT + 50];
    let up = layer.receive_batch(&[&huge_raw], FecReceiving::SLOT);
    assert_eq!(up, vec![huge_raw[..FecReceiving::SLOT].to_vec()]);
    let up = layer.receive_batch(&[&huge_raw], FecReceiving::SLOT + 50);
    assert_eq!(up, vec![huge_raw]);

    // Framed source longer than `buf_len` (80 > 64) is dropped, freeing slot 0 for the recovery
    // produced by slot 1's repair (48 <= 64).
    let oversized_src = vec![0x33u8; 80];
    let wire_oversized = layer.source(200, &oversized_src);
    let (rep_sym, recovered) = single_source_repair(201, 48);
    let wire_rep = layer.repair(201, 1, 0, &rep_sym);
    let up = layer.receive_batch(&[&wire_oversized, &wire_rep], 64);
    assert_eq!(up, vec![recovered]);

    // Framed source whose wire length exceeds `SLOT` (1501 + 14 = 1515 > 1514) loses its trailer
    // on the inner-socket read, fails verification, and goes up clipped to `buf_len`.
    let over_slot_body = vec![0x44u8; FecReceiving::MAX_DATAGRAM + 1];
    let wire_over_slot = layer.source(202, &over_slot_body);
    assert_eq!(wire_over_slot.len(), FecReceiving::SLOT + 1);
    let up = layer.receive_batch(&[&wire_over_slot], 1472);
    assert_eq!(up, vec![wire_over_slot[..1472].to_vec()]);

    // Recovered datagram longer than `buf_len` (100 > 64) is dropped by `Queue::deliver`.
    let (big_rep_sym, big_recovered) = single_source_repair(203, 100);
    assert_eq!(big_recovered.len(), 100);
    let wire_big_rep = layer.repair(203, 1, 0, &big_rep_sym);
    let up = layer.receive_batch(&[&wire_big_rep], 64);
    assert!(
        up.is_empty(),
        "oversized recovered datagram must be dropped"
    );
}

/// Both receive branches in `FecReceiving::receive_batch` match `Protected::poll_recv`: the
/// in-place path at `buf_len == SLOT` decodes framed sources, repairs, and queued recoveries and
/// clips an unframed oversized datagram to `SLOT`, while the scratch path at `buf_len == 1422`
/// delivers a 1436-byte framed source (1422-byte body plus 14-byte trailer) whole.
#[test]
fn fec_receiving_in_place_and_scratch_branches() {
    let mut layer = FecReceiving::new();

    // In-place branch (`buf_len == SLOT`): source, repair backfill, and oversized unframed clip.
    let src1 = vec![0x12u8; FecReceiving::MAX_DATAGRAM];
    let wire1 = layer.source(400, &src1);
    assert_eq!(wire1.len(), FecReceiving::SLOT);
    let (rep_sym, recovered) = single_source_repair(401, 64);
    let wire_rep = layer.repair(401, 1, 0, &rep_sym);
    let raw_oversized = vec![0xeeu8; 1600];
    let up = layer.receive_batch(&[&wire1, &wire_rep, &raw_oversized], FecReceiving::SLOT);
    assert_eq!(
        up,
        vec![
            src1,
            recovered,
            raw_oversized[..FecReceiving::SLOT].to_vec()
        ]
    );

    // Scratch branch (`buf_len == 1422 < SLOT`): 1436-byte framed source arrives whole as 1422 B.
    let bauta_body = vec![0x34u8; 1422];
    let wire_bauta = layer.source(402, &bauta_body);
    assert_eq!(wire_bauta.len(), 1422 + FecReceiving::TRAILER_LEN);
    let up = layer.receive_batch(&[&wire_bauta], 1422);
    assert_eq!(up, vec![bauta_body]);
}

/// Flipping a bit in the 6-byte trailer check causes `verify` to reject both framed sources and
/// framed repairs on the registered flow, handing them up unchanged as unframed datagrams without
/// feeding the decoder.
#[test]
fn fec_receiving_rejects_corrupt_trailer_check() {
    let mut layer = FecReceiving::new();

    let src = vec![0x77u8; 32];
    let mut wire_src = layer.source(300, &src);
    *wire_src.last_mut().expect("non-empty") ^= 0x01;
    let up = layer.receive(&wire_src);
    assert_eq!(up, vec![wire_src]);

    let (rep_sym, _) = single_source_repair(301, 32);
    let mut wire_rep = layer.repair(301, 1, 0, &rep_sym);
    *wire_rep.last_mut().expect("non-empty") ^= 0x80;
    let up = layer.receive(&wire_rep);
    assert_eq!(up, vec![wire_rep]);
}

/// Repeatedly creating and dropping `FecReceiving` yields on the shared runtime so aborted flow
/// timer tasks are cleaned up promptly without accumulating or panicking.
#[test]
fn fec_receiving_repeated_drop_cleans_up_shared_runtime() {
    let body = vec![0x99u8; 32];
    for i in 0..200u32 {
        let mut layer = FecReceiving::new();
        let wire = layer.source(i, &body);
        assert_eq!(layer.receive(&wire), vec![body.clone()]);
    }
}
