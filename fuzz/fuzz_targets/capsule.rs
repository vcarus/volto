//! Four modes on the RFC 9297 capsule decoder, chosen by the first byte.
//!
//! Inputs whose two low bits are 2: arbitrary bytes pushed in varying chunks into the decoder that
//! keeps the three control messages of forward error correction, `volto::quic::fec_messages`. The
//! oracle: the messages read, encoded again and read again, give the same encodings, so a message
//! survives its round trip whatever value carried it.
//!
//! Other even inputs: arbitrary bytes pushed in varying chunks and read with either `next_capsule`
//! (bit 2 = 0) or `next_udp_capsule` (bit 2 = 1), which adds RFC 9298 §5's `MAX_UDP_PAYLOAD` rule
//! for Context ID 0; an error ends the stream, as `handle_stream_chunk` in
//! `src/tunnel/udp/session.rs` ends it. A reference single-chunk `CapsuleDecoder` fed the full
//! input at once must yield the exact same capsule sequence, terminal error variant, final
//! `at_capsule_boundary()`, and `buffered_len()`, while every post-drain `buffered_len()` stays
//! bounded by `MAX_DATAGRAM_CAPSULE_VALUE` so huge unknown-type capsules prove O(1) memory.
//!
//! Odd inputs: a round trip through `next_capsule` (bit 2 = 0) or `next_udp_capsule` (bit 2 = 1).
//! A context id and payload are cut from the input, encoded with [`capsule::encode_datagram`],
//! pushed in two arbitrary halves, and the decoder must yield that one capsule (or
//! `Error::PayloadTooLarge` when Context ID 0 exceeds `MAX_UDP_PAYLOAD` under `next_udp_capsule`)
//! and sit at a boundary when accepted.

#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use std::assert_matches;
use volto::capsule::{
    self, Capsule, CapsuleDecoder, Error, MAX_DATAGRAM_CAPSULE_VALUE, UdpCapsule,
};
use volto::datagram::MAX_UDP_PAYLOAD;
use volto::quic::fec_messages;
use volto::varint::{VARINT_MAX, varint_len};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    if mode & 3 == 2 {
        let all = Bytes::copy_from_slice(rest);
        let chunk_len = 1 + usize::from(mode >> 2) % 16;
        let chunks = (0..all.len())
            .step_by(chunk_len)
            .map(|start| all.slice(start..all.len().min(start + chunk_len)));
        let read = fec_messages(chunks);
        assert_eq!(
            fec_messages(read.iter().cloned()),
            read,
            "a message survives its trip"
        );
        return;
    }

    let udp_mode = mode & 4 != 0;

    if mode & 1 == 0 {
        // After draining to `Ok(None)`, `CapsuleDecoder` holds either an incomplete header
        // (< 16 bytes), a partial DATAGRAM value (<= `MAX_DATAGRAM_CAPSULE_VALUE`), or 0 bytes
        // while skipping an unknown capsule type of any declared length.
        let buffered_ceiling = usize::try_from(MAX_DATAGRAM_CAPSULE_VALUE).unwrap();
        let mut decoder = CapsuleDecoder::new();
        let mut chunk_len = 1 + usize::from(mode) % 16;
        // One copy of the input, sliced per chunk, as the frame target does.
        let all = Bytes::copy_from_slice(rest);
        let mut offset = 0;

        if udp_mode {
            let mut chunked_out = Vec::new();
            let mut chunked_err = None;
            while offset < all.len() {
                let take = chunk_len.min(all.len() - offset);
                let chunk = all.slice(offset..offset + take);
                offset += take;
                chunk_len = (chunk_len % 16) + 1;

                decoder.push(chunk);
                loop {
                    match decoder.next_udp_capsule() {
                        Ok(Some(capsule)) => {
                            match &capsule {
                                UdpCapsule::Payload(payload) => {
                                    assert!(payload.len() <= MAX_UDP_PAYLOAD);
                                }
                                UdpCapsule::OtherContext(id) => {
                                    assert_ne!(*id, 0);
                                }
                            }
                            chunked_out.push(capsule);
                        }
                        Ok(None) => {
                            assert!(
                                decoder.buffered_len() <= buffered_ceiling,
                                "buffered_len {} exceeded ceiling {buffered_ceiling}",
                                decoder.buffered_len()
                            );
                            break;
                        }
                        Err(err) => {
                            chunked_err = Some(err);
                            break;
                        }
                    }
                }
                if chunked_err.is_some() {
                    break;
                }
            }

            let mut reference = CapsuleDecoder::new();
            reference.push(all);
            let mut ref_out = Vec::new();
            let mut ref_err = None;
            loop {
                match reference.next_udp_capsule() {
                    Ok(Some(capsule)) => ref_out.push(capsule),
                    Ok(None) => break,
                    Err(err) => {
                        ref_err = Some(err);
                        break;
                    }
                }
            }

            assert_eq!(
                chunked_out, ref_out,
                "chunk-split UDP capsule output mismatch"
            );
            assert_eq!(
                chunked_err, ref_err,
                "chunk-split UDP capsule error mismatch"
            );
            if chunked_err.is_none() {
                assert_eq!(
                    decoder.at_capsule_boundary(),
                    reference.at_capsule_boundary()
                );
                assert_eq!(decoder.buffered_len(), reference.buffered_len());
                assert!(reference.buffered_len() <= buffered_ceiling);
            }
        } else {
            let mut chunked_out = Vec::new();
            let mut chunked_err = None;
            while offset < all.len() {
                let take = chunk_len.min(all.len() - offset);
                let chunk = all.slice(offset..offset + take);
                offset += take;
                chunk_len = (chunk_len % 16) + 1;

                decoder.push(chunk);
                loop {
                    match decoder.next_capsule() {
                        Ok(Some(capsule)) => chunked_out.push(capsule),
                        Ok(None) => {
                            assert!(
                                decoder.buffered_len() <= buffered_ceiling,
                                "buffered_len {} exceeded ceiling {buffered_ceiling}",
                                decoder.buffered_len()
                            );
                            break;
                        }
                        Err(err) => {
                            chunked_err = Some(err);
                            break;
                        }
                    }
                }
                if chunked_err.is_some() {
                    break;
                }
            }

            let mut reference = CapsuleDecoder::new();
            reference.push(all);
            let mut ref_out = Vec::new();
            let mut ref_err = None;
            loop {
                match reference.next_capsule() {
                    Ok(Some(capsule)) => ref_out.push(capsule),
                    Ok(None) => break,
                    Err(err) => {
                        ref_err = Some(err);
                        break;
                    }
                }
            }

            assert_eq!(chunked_out, ref_out, "chunk-split capsule output mismatch");
            assert_eq!(chunked_err, ref_err, "chunk-split capsule error mismatch");
            if chunked_err.is_none() {
                assert_eq!(
                    decoder.at_capsule_boundary(),
                    reference.at_capsule_boundary()
                );
                assert_eq!(decoder.buffered_len(), reference.buffered_len());
                assert!(reference.buffered_len() <= buffered_ceiling);
            }
        }
        return;
    }

    let Some(id_bytes) = rest.get(..8) else {
        return;
    };
    let raw_id = u64::from_le_bytes(id_bytes.try_into().unwrap()) % (VARINT_MAX + 1);
    let context_id = if udp_mode && (mode & 8 != 0) {
        0
    } else {
        raw_id
    };
    let payload = &rest[8..];
    // A value past the decoder's bound is refused by design, so it is no round trip to check.
    if u64::try_from(varint_len(context_id) + payload.len()).unwrap() > MAX_DATAGRAM_CAPSULE_VALUE {
        return;
    }

    let encoded = capsule::encode_datagram(context_id, payload);
    let split = usize::from(mode >> 1) % (encoded.len() + 1);

    let mut decoder = CapsuleDecoder::new();
    decoder.push(encoded.slice(..split));
    if udp_mode {
        match decoder.next_udp_capsule() {
            Ok(None) => {}
            Ok(Some(capsule)) => {
                assert_eq!(split, encoded.len(), "a capsule appeared before its bytes");
                check_udp_round_trip(capsule, context_id, payload);
                assert!(decoder.at_capsule_boundary());
                return;
            }
            Err(Error::PayloadTooLarge { length })
                if split == encoded.len() && context_id == 0 && payload.len() > MAX_UDP_PAYLOAD =>
            {
                assert_eq!(length, payload.len());
                return;
            }
            Err(error) => panic!("{split} of {} bytes failed: {error:?}", encoded.len()),
        }
        decoder.push(encoded.slice(split..));
        match decoder.next_udp_capsule() {
            Ok(Some(capsule)) => {
                check_udp_round_trip(capsule, context_id, payload);
                assert_matches!(decoder.next_udp_capsule(), Ok(None));
                assert!(decoder.at_capsule_boundary(), "nothing may be left over");
            }
            Err(Error::PayloadTooLarge { length })
                if context_id == 0 && payload.len() > MAX_UDP_PAYLOAD =>
            {
                assert_eq!(length, payload.len());
            }
            other => panic!("UDP capsule round trip failed: {other:?}"),
        }
        return;
    }

    // Feeding half a capsule must never error, only ask for more.
    match decoder.next_capsule() {
        Ok(None) => {}
        // A capsule already? Only possible when the split covered the whole encoding, and then
        // nothing may be left over.
        Ok(Some(_)) => {
            assert_eq!(split, encoded.len(), "a capsule appeared before its bytes");
            assert!(decoder.at_capsule_boundary());
            return;
        }
        Err(error) => panic!("{split} of {} bytes failed: {error:?}", encoded.len()),
    }
    decoder.push(encoded.slice(split..));
    match decoder.next_capsule() {
        Ok(Some(Capsule::Datagram {
            context_id: decoded_id,
            payload: decoded_payload,
        })) => {
            assert_eq!(decoded_id, context_id, "context id survives the trip");
            assert_eq!(&decoded_payload[..], payload, "payload survives the trip");
        }
        other => panic!("round trip must yield the capsule, got {other:?}"),
    }
    assert_matches!(decoder.next_capsule(), Ok(None));
    assert!(decoder.at_capsule_boundary(), "nothing may be left over");
});

fn check_udp_round_trip(capsule: UdpCapsule, context_id: u64, payload: &[u8]) {
    if context_id == 0 {
        assert!(payload.len() <= MAX_UDP_PAYLOAD);
        match capsule {
            UdpCapsule::Payload(decoded) => assert_eq!(&decoded[..], payload),
            other => panic!("Context ID 0 must decode as Payload, got {other:?}"),
        }
    } else {
        assert_eq!(capsule, UdpCapsule::OtherContext(context_id));
    }
}
