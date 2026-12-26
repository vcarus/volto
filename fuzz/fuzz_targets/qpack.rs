//! Two modes on the field-section decoder, chosen by the first byte.
//!
//! Even inputs: arbitrary bytes through [`qpack::decode`] and [`qpack::decode_each`] at
//! fuzzer-chosen section-size budgets, small ones included so the size-limit refusals get
//! exercised, not just the parse errors. On every accepted section, checks the RFC 9114 §4.2.2 /
//! RFC 9204 §4.1.1 field-section size formula (`name + value + 32` per field), exact-budget
//! acceptance, `exact - 1` stream-level `H3_EXCESSIVE_LOAD` refusal, canonical re-encode
//! round-trip parity, and streaming [`qpack::decode_each`] parity including early visitor abort.
//!
//! Odd inputs: a round trip. The remaining bytes are cut into name/value pairs, encoded with
//! [`qpack::encode`] and decoded back through both [`qpack::decode`] and [`qpack::decode_each`];
//! the result must be the same fields in the same order. The encoder never sets the Huffman bit
//! and matches the static table byte-exactly, so equality is exact.

#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use volto::h3::error::{Code, Violation};
use volto::h3::qpack;

fn field_section_size(fields: &[qpack::Field]) -> u64 {
    fields
        .iter()
        .map(|f| {
            u64::try_from(f.name.len()).expect("len fits u64")
                + u64::try_from(f.value.len()).expect("len fits u64")
                + 32
        })
        .sum()
}

fn check_early_stop(block: &[u8], budget: u64, expected_prefix: &[qpack::Field], stop_at: usize) {
    let mut prefix = Vec::new();
    let err = qpack::decode_each(block, budget, |field| {
        if prefix.len() == stop_at {
            return Err(Violation::stream(Code::H3_MESSAGE_ERROR, "early stop"));
        }
        prefix.push(field);
        Ok(())
    })
    .expect_err("visitor stop at valid field index must return error");
    assert_eq!(err.code(), Code::H3_MESSAGE_ERROR);
    assert!(!err.is_connection_error());
    assert_eq!(
        prefix, expected_prefix,
        "early-stopped decode_each prefix must match decoded[..stop_at]"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    if mode & 1 == 0 {
        let budget = if mode & 2 == 0 {
            // Tiny budgets: every field risks overshooting.
            u64::from(mode >> 2) * 8
        } else {
            volto::h3::MAX_FIELD_SECTION_SIZE
        };
        let mut streamed = Vec::new();
        let stream_res = qpack::decode_each(rest, budget, |field| {
            streamed.push(field);
            Ok(())
        });
        match qpack::decode(rest, budget) {
            Ok(fields) => {
                assert!(
                    stream_res.is_ok(),
                    "decode_each must succeed whenever decode succeeds"
                );
                assert_eq!(
                    streamed, fields,
                    "decode_each and decode must emit identical field sequences"
                );
                if !fields.is_empty() {
                    let stop_at = usize::from(mode >> 2) % fields.len();
                    check_early_stop(rest, budget, &fields[..stop_at], stop_at);
                }

                let exact = field_section_size(&fields);
                assert!(exact <= budget, "decoded field section exceeded budget");
                assert_eq!(
                    qpack::decode(rest, exact),
                    Ok(fields.clone()),
                    "exact field-section budget must decode identically"
                );
                if exact > 0 {
                    let err = qpack::decode(rest, exact - 1)
                        .expect_err("budget below exact field-section size must fail");
                    assert_eq!(err.code(), Code::H3_EXCESSIVE_LOAD);
                    assert!(!err.is_connection_error());
                }
                let mut reencoded = BytesMut::new();
                qpack::encode(
                    &mut reencoded,
                    fields.iter().map(|f| (f.name.as_ref(), f.value.as_ref())),
                );
                assert_eq!(
                    qpack::decode(&reencoded, exact),
                    Ok(fields),
                    "re-encoded arbitrary field section must round-trip identically"
                );
            }
            Err(err) => {
                let stream_err =
                    stream_res.expect_err("decode_each must fail whenever decode fails");
                assert_eq!(stream_err.code(), err.code());
                assert_eq!(stream_err.is_connection_error(), err.is_connection_error());

                // Early visitor stop on malformed/oversized input must never panic or over-read.
                let stop_at = usize::from(mode >> 2);
                let mut seen = 0usize;
                let _ = qpack::decode_each(rest, budget, |_| {
                    if seen == stop_at {
                        return Err(Violation::stream(Code::H3_MESSAGE_ERROR, "early stop"));
                    }
                    seen += 1;
                    Ok(())
                });

                if err.code() == Code::H3_EXCESSIVE_LOAD && !err.is_connection_error() {
                    if let Ok(full) = qpack::decode(rest, u64::MAX) {
                        assert!(
                            field_section_size(&full) > budget,
                            "H3_EXCESSIVE_LOAD must only fire when section size exceeds budget"
                        );
                    }
                }
            }
        }
        return;
    }

    let mut fields: Vec<(&[u8], &[u8])> = Vec::new();
    let mut cursor = rest;
    while fields.len() < 64 {
        let Some((&name_len, tail)) = cursor.split_first() else {
            break;
        };
        let Some((&value_len, tail)) = tail.split_first() else {
            break;
        };
        let name_len = usize::from(name_len % 24) + 1;
        let value_len = usize::from(value_len % 48);
        let Some(name) = tail.get(..name_len) else {
            break;
        };
        let Some(value) = tail.get(name_len..name_len + value_len) else {
            break;
        };
        fields.push((name, value));
        cursor = &tail[name_len + value_len..];
    }

    let mut block = BytesMut::new();
    qpack::encode(&mut block, fields.iter().copied());
    let decoded = qpack::decode(&block, u64::MAX).expect("round trip must decode");
    assert_eq!(decoded.len(), fields.len(), "field count survives the trip");
    for (field, (name, value)) in decoded.iter().zip(&fields) {
        assert_eq!(field.name.as_ref(), *name, "name survives the trip");
        assert_eq!(field.value.as_ref(), *value, "value survives the trip");
    }

    let mut streamed = Vec::new();
    qpack::decode_each(&block, u64::MAX, |field| {
        streamed.push(field);
        Ok(())
    })
    .expect("streaming round trip must decode");
    assert_eq!(
        streamed, decoded,
        "decode_each and decode must agree on encoded round trips"
    );
    if !decoded.is_empty() {
        let stop_at = usize::from(mode >> 1) % decoded.len();
        check_early_stop(&block, u64::MAX, &decoded[..stop_at], stop_at);
    }
});
