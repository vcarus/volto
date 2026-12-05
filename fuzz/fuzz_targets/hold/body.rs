//! The body of the fuzz target `hold`: the run of an input's records through
//! `volto::gate::Screening`, and the oracles. The format and the oracles are
//! in the module documentation of `fuzz_targets/hold.rs`, which runs [`run`]
//! under libFuzzer. `tests/it_gate_shapes/seeds.rs` runs this same file on
//! stable, on the seeds it writes, so an oracle that is wrong for an ordinary input
//! fails there before it fails in CI.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};

use rustls::Side;
use rustls::quic::{DirectionalKeys, Keys, Version};
use volto::gate::{
    self, HOLD_FLIGHTS, HOLD_HELLO_BYTES, HOLD_TOTAL_BYTES, HoldInput, HoldStep, Names,
    REPLAY_ENTRIES, Screened, Screening, Verdict,
};
use volto::hello::{self, Ech};
use volto::tls::EchKey;

/// The current key, built once.
static KEY: LazyLock<Arc<EchKey>> = LazyLock::new(|| Arc::new(gate::hold_input_key()));

/// The previous key, built once.
static PREVIOUS: LazyLock<Arc<EchKey>> =
    LazyLock::new(|| Arc::new(gate::hold_input_previous_key()));

/// Header Form bit of a first byte: set on a long header (RFC 9000 §17.2).
const LONG_HEADER_FORM: u8 = 0x80;

/// The Long Packet Type bits of a first byte (RFC 9000 §17.2).
const LONG_PACKET_TYPE: u8 = 0x30;

/// The Long Packet Type of an Initial and of a Retry (RFC 9000 §17.2).
const INITIAL_TYPE: u8 = 0x00;
const RETRY_TYPE: u8 = 0x30;

/// The two Reserved Bits of a long header's first byte (RFC 9000 §17.2).
const RESERVED_BITS: u8 = 0x0c;

/// The version field of QUIC version 1.
const QUIC_V1: [u8; 4] = [0, 0, 0, 1];

/// The longest connection ID QUIC version 1 allows (RFC 9000 §17.2). A long
/// header with a longer one does not parse, for the gate (`parse_long` in
/// `src/gate/initial.rs`) or for quinn-proto (`ConnectionId::decode_long`),
/// and both stop reading the datagram there.
const MAX_CONNECTION_ID: usize = 20;

/// How many packet numbers below the largest one quinn-proto's duplicate
/// window tells apart; anything lower counts as a duplicate.
const DEDUP_WINDOW: u64 = 128;

/// Checks that the flight whose released datagrams are `flight` is one the
/// rule table admits, reading its ClientHello again from their CRYPTO frames,
/// and that quinn would read every Initial packet of it as the hold read it.
///
/// The reassembly here is a plain vector of optional bytes, not the hold's
/// stream and bitmap, and the rules are written out from the table in the
/// gate's module documentation rather than called, so the hold's own
/// judgement is not the oracle. The replay rule is not checked: a replay is a
/// drop, and this looks only at what was admitted.
fn admitted_by_the_rules(
    flight: &[(SocketAddr, Vec<u8>)],
    keys: &[&EchKey],
    require_ech: bool,
    names: &[String],
) {
    read_alike_by_quinn(flight);
    let mut stream: Vec<Option<u8>> = Vec::new();
    for (_, datagram) in flight {
        let fragments =
            gate::held_fragments(datagram).expect("a released datagram is one the hold read");
        for (offset, bytes) in fragments {
            if bytes.is_empty() {
                continue;
            }
            let start = usize::try_from(offset).expect("an offset the hold accepted");
            let end = start + bytes.len();
            assert!(
                end <= HOLD_HELLO_BYTES,
                "a released flight reaches past the limit"
            );
            if stream.len() < end {
                stream.resize(end, None);
            }
            for (slot, byte) in stream[start..end].iter_mut().zip(bytes) {
                assert!(
                    slot.is_none_or(|held| held == byte),
                    "a released flight carries two values at one offset"
                );
                *slot = Some(byte);
            }
        }
    }
    let contiguous: Vec<u8> = stream.iter().map_while(|byte| *byte).collect();
    let body =
        hello::client_hello_body(&contiguous).expect("a released flight holds a whole ClientHello");
    assert!(
        body.len() + 4 <= HOLD_HELLO_BYTES,
        "a released ClientHello past the limit"
    );
    match hello::ech(body) {
        Some(Ech::Outer(outer)) => assert!(
            keys.iter().any(|key| key.opens(body, &outer)),
            "a released ECH that none of the input's keys opens"
        ),
        Some(Ech::Absent) => {
            assert!(
                !require_ech,
                "a flight without ECH released under require_ech"
            );
            if !names.is_empty() {
                let name =
                    hello::server_name(body).expect("a released flight without ECH names a host");
                let text = std::str::from_utf8(name).expect("a released name is text");
                let relative = text.strip_suffix('.').unwrap_or(text);
                assert!(
                    names.iter().any(|held| held.eq_ignore_ascii_case(relative)),
                    "a released flight names {text:?}, off the list {names:?}"
                );
            }
        }
        other => panic!("a released flight whose ECH is {other:?}"),
    }
}

/// One long-header packet at the start of a slice, as its header reads in
/// the clear (RFC 9000 §17.2).
struct LongPacket {
    /// The Long Packet Type bits of the first byte.
    kind: u8,
    dcid: std::ops::Range<usize>,
    scid: std::ops::Range<usize>,
    /// Empty for a packet type that carries no token.
    token: std::ops::Range<usize>,
    /// Where the Packet Number field begins.
    number_at: usize,
    /// Where the packet ends, by its Length field.
    end: usize,
}

/// A QUIC variable-length integer at `at` (RFC 9000 §16), and where it ends.
fn varint(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let first = *bytes.get(at)?;
    let size = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for byte in bytes.get(at + 1..at + size)? {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, at + size))
}

/// The version 1 long header at the start of `packet`, or `None` where
/// quinn-proto's decode of a datagram stops: a short header, another version,
/// a Retry, a connection ID longer than [`MAX_CONNECTION_ID`], or a header or
/// Length that runs past the end.
fn long_packet(packet: &[u8]) -> Option<LongPacket> {
    let first = *packet.first()?;
    let kind = first & LONG_PACKET_TYPE;
    if first & LONG_HEADER_FORM == 0 || packet.get(1..5)? != QUIC_V1 || kind == RETRY_TYPE {
        return None;
    }
    let dcid_len = usize::from(*packet.get(5)?);
    if dcid_len > MAX_CONNECTION_ID {
        return None;
    }
    let dcid = 6..6 + dcid_len;
    let scid_len = usize::from(*packet.get(dcid.end)?);
    if scid_len > MAX_CONNECTION_ID {
        return None;
    }
    let scid = dcid.end + 1..dcid.end + 1 + scid_len;
    let mut at = scid.end;
    let token = if kind == INITIAL_TYPE {
        let (length, after) = varint(packet, at)?;
        let end = after.checked_add(usize::try_from(length).ok()?)?;
        at = end;
        after..end
    } else {
        at..at
    };
    let (length, number_at) = varint(packet, at)?;
    let end = number_at.checked_add(usize::try_from(length).ok()?)?;
    (end <= packet.len()).then_some(LongPacket {
        kind,
        dcid,
        scid,
        token,
        number_at,
        end,
    })
}

/// What an opened Initial packet carries that quinn-proto checks before it
/// reads the packet's frames.
struct Read {
    reserved: u8,
    number: u64,
    number_length: usize,
}

/// Removes the header protection and the packet protection of the Initial
/// `packet` under the client's Initial keys `keys`, with rustls's code, and
/// opens it under the number its Packet Number field holds, as the hold
/// does. `None` if it does not open.
fn open(keys: &DirectionalKeys, packet: &[u8], header: &LongPacket) -> Option<Read> {
    let sample_at = header.number_at + 4;
    let sample = packet.get(sample_at..sample_at + keys.header.sample_len())?;
    let mut first = packet[0];
    let mut number_bytes = packet.get(header.number_at..header.number_at + 4)?.to_vec();
    keys.header
        .decrypt_in_place(sample, &mut first, &mut number_bytes)
        .ok()?;
    let number_length = usize::from(first & 0x03) + 1;
    let number = number_bytes[..number_length]
        .iter()
        .fold(0u64, |number, byte| (number << 8) | u64::from(*byte));
    let payload_at = header.number_at + number_length;
    let mut aad = packet[..payload_at].to_vec();
    aad[0] = first;
    aad[header.number_at..].copy_from_slice(&number_bytes[..number_length]);
    let mut payload = packet.get(payload_at..header.end)?.to_vec();
    keys.packet
        .decrypt_in_place(number, &aad, &mut payload)
        .ok()?;
    Some(Read {
        reserved: first & RESERVED_BITS,
        number,
        number_length,
    })
}

/// quinn-proto's `PacketNumber::expand`, written out from RFC 9000
/// Appendix A.3: the number closest to `expected` whose last `length` bytes
/// are `truncated`.
fn expand(truncated: u64, length: usize, expected: u64) -> u64 {
    let win = 1u64 << (8 * length);
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + hwin <= expected && candidate < (1 << 62) - win {
        candidate + win
    } else if candidate > expected + hwin && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Checks that quinn-proto 0.11.19 reads every Initial packet of the released
/// `flight` as the hold read it, which is what `read_alike` in the hold
/// promises: no Reserved Bits, the Source Connection ID and the token of the
/// flight's first packet, and a packet number quinn opens the packet under
/// and does not discard.
///
/// A datagram the flight already held byte for byte is skipped: quinn reads
/// the same bytes from it again or discards it. The walk of each datagram
/// stops where quinn's does, and skips a Handshake or 0-RTT packet by its
/// Length. Every Initial in a released datagram is addressed to the flight's
/// first connection ID and opens under its keys, or the hold would not have
/// read the datagram.
fn read_alike_by_quinn(flight: &[(SocketAddr, Vec<u8>)]) {
    let Some((_, first)) = flight.first() else {
        return;
    };
    let header = long_packet(first).expect("a released datagram starts with a long header");
    let dcid = first[header.dcid.clone()].to_vec();
    let scid = first[header.scid.clone()].to_vec();
    let token = first[header.token.clone()].to_vec();
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("a TLS 1.3 suite");
    let keys = Keys::initial(
        Version::V1,
        suite,
        suite.quic.expect("a QUIC suite"),
        &dcid,
        Side::Server,
    )
    .remote;

    let mut first_number = None;
    let mut largest = 0;
    let mut recorded = BTreeSet::new();
    let mut seen: Vec<&[u8]> = Vec::new();
    for (_, datagram) in flight {
        if seen.contains(&&datagram[..]) {
            continue;
        }
        seen.push(datagram);
        let mut at = 0;
        while let Some(header) = datagram.get(at..).and_then(long_packet) {
            let packet = &datagram[at..at + header.end];
            at += header.end;
            if header.kind != INITIAL_TYPE {
                continue;
            }
            assert_eq!(
                packet[header.dcid.clone()],
                dcid[..],
                "a released Initial addressed to another connection ID"
            );
            let read = open(&keys, packet, &header)
                .expect("a released Initial opens under its flight's keys");
            assert_eq!(
                read.reserved, 0,
                "a released Initial with Reserved Bits set"
            );
            assert_eq!(
                packet[header.scid.clone()],
                scid[..],
                "a released Initial with another Source Connection ID"
            );
            assert_eq!(
                packet[header.token.clone()],
                token[..],
                "a released Initial with another token"
            );
            let Some(first) = first_number else {
                first_number = Some(read.number);
                largest = read.number;
                continue;
            };
            assert_eq!(
                expand(read.number, read.number_length, largest + 1),
                read.number,
                "a released Initial quinn opens under another number"
            );
            assert_ne!(
                read.number, first,
                "a released Initial repeats the first number"
            );
            let below_the_largest_recorded = recorded
                .last()
                .is_some_and(|&top: &u64| top >= read.number && top - read.number > DEDUP_WINDOW);
            assert!(
                !below_the_largest_recorded && recorded.insert(read.number),
                "a released Initial quinn discards as a duplicate"
            );
            largest = largest.max(read.number);
        }
    }
}

/// Runs one input: the records of `data` through `Screening`, with every
/// oracle after every record.
pub fn run(data: &[u8]) {
    let Some(input) = HoldInput::new(data) else {
        return;
    };
    let mut policy = input.policy.clone();
    let keep_released = input.keep_released;
    let mut list = Names::new(&policy.names);
    let mut screening = Screening::new(policy.policy(&KEY, &PREVIOUS));

    let mut held: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    let mut admitted = 0usize;
    for step in input {
        let record = match step {
            HoldStep::Datagram(record) => record,
            HoldStep::Reload(new) => {
                screening.set(new.policy(&KEY, &PREVIOUS));
                policy = new;
                list = Names::new(&policy.names);
                if policy.keys(&KEY, &PREVIOUS).is_empty() {
                    assert_eq!(screening.flights(), 0, "no key, nothing held");
                }
                assert_eq!(
                    screening.recounted_bytes(),
                    screening.held_bytes(),
                    "the byte count after a reload"
                );
                assert!(
                    screening.replay_entries() <= admitted,
                    "a reload adds nothing to the replay record"
                );
                continue;
            }
        };
        let (after, from, datagram) = (record.after, record.from, record.datagram);

        let (screened, _drops) = screening.receive(after, from, &datagram);
        match &screened {
            Screened::Passed => assert_eq!(gate::judgement(&datagram, &list), Verdict::Pass),
            Screened::Refused(refusal) => assert_eq!(
                gate::judgement(&datagram, &list),
                Verdict::Refuse(refusal.clone())
            ),
            Screened::Held | Screened::Released => held.push((from, datagram.clone())),
            Screened::Dropped => {}
        }
        if screened == Screened::Released {
            admitted += 1;
        }

        assert_eq!(
            screening.recounted_bytes(),
            screening.held_bytes(),
            "the byte count is what the hold holds"
        );
        if !keep_released {
            let released = screening.released();
            if screened == Screened::Released {
                let keys: Vec<&EchKey> = policy
                    .keys(&KEY, &PREVIOUS)
                    .into_iter()
                    .map(|key| &**key)
                    .collect();
                admitted_by_the_rules(&released, &keys, policy.require_ech, &policy.names);
            } else {
                assert!(
                    released.is_empty(),
                    "datagrams released by a record that released nothing"
                );
            }
            take_held(&mut held, released);
        }

        assert!(screening.flights() <= HOLD_FLIGHTS, "the table bound");
        assert!(screening.held_bytes() <= HOLD_TOTAL_BYTES, "the byte bound");
        assert_eq!(
            screening.recounted_bytes(),
            screening.held_bytes(),
            "the byte count after the release"
        );
        assert!(
            screening.replay_entries() <= REPLAY_ENTRIES,
            "the replay bound"
        );
        assert!(
            screening.replay_entries() <= admitted,
            "only an admitted flight adds to the replay record"
        );
    }

    if keep_released {
        let released = screening.released();
        take_held(&mut held, released);
        assert_eq!(
            screening.recounted_bytes(),
            screening.held_bytes(),
            "the byte count once the waiting datagrams are taken"
        );
    }
}

/// Removes each of `released` from `held`, where it has to be: a released
/// datagram is one the hold kept, from the address it came from.
fn take_held(held: &mut Vec<(SocketAddr, Vec<u8>)>, released: Vec<(SocketAddr, Vec<u8>)>) {
    for released in released {
        let Some(at) = held.iter().position(|entry| *entry == released) else {
            panic!("a released datagram was never held from that address");
        };
        held.swap_remove(at);
    }
}
