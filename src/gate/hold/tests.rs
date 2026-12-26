use super::*;

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
}

/// Hands `memory` one datagram from `from`, addressed to `dcid`, and says whether the hold kept
/// it and which flights it dropped on the way.
fn take_one(
    memory: &mut Memory,
    from: SocketAddr,
    dcid: u8,
    datagram: &[u8],
    fragments: Result<&[(u64, &[u8])], Dropped>,
) -> (bool, Vec<(SocketAddr, Dropped)>) {
    let mut drops = Vec::new();
    let first = Packet {
        number: 0,
        number_length: 1,
        reserved: 0,
        scid: 0..0,
        token: 0..0,
    };
    let arrival = Arrival {
        now: Instant::now(),
        meta: RecvMeta {
            addr: from,
            ..RecvMeta::default()
        },
        datagram,
        dcid: ConnectionId::new(&[dcid; 8]),
        first: &first,
        more: &[],
    };
    let screened = memory.take(&arrival, fragments, &mut |from, why| {
        drops.push((from, why));
    });
    (screened != Screened::Dropped, drops)
}

/// A datagram that starts a new flight and is dropped for what it carries evicts no other
/// flight, even with the table full: the drop is found before the table makes room.
#[test]
fn a_new_flight_the_hold_drops_evicts_nothing() {
    let mut memory = Memory::new(Arc::new(Policy::new(
        super::super::Names::new(&[]),
        None,
        false,
    )));
    let datagram = vec![0u8; 1200];
    // The start of a ClientHello whose declared length has not arrived.
    let start: &[(u64, &[u8])] = &[(0, &[1, 0, 0, 10])];
    for index in 0..HOLD_FLIGHTS {
        let port = u16::try_from(index).expect("small");
        let (kept, drops) = take_one(&mut memory, addr(port), 1, &datagram, Ok(start));
        assert!(kept && drops.is_empty(), "flight {index} is held");
    }
    assert_eq!(memory.hold.flights(), HOLD_FLIGHTS);

    let past: &[(u64, &[u8])] = &[(u64::try_from(HOLD_HELLO_BYTES).expect("small"), b"x")];
    let large = vec![0u8; HOLD_FLIGHT_BYTES + 1];
    for (what, datagram, fragments, why) in [
        (
            "frames that do not parse",
            &datagram,
            Err(Dropped::Frames),
            Dropped::Frames,
        ),
        (
            "an Initial of another connection ID",
            &datagram,
            Err(Dropped::Unmatched),
            Dropped::Unmatched,
        ),
        (
            "CRYPTO past the limit",
            &datagram,
            Ok(past),
            Dropped::TooLong,
        ),
        (
            "a datagram past the flight bound",
            &large,
            Ok(start),
            Dropped::TooBig,
        ),
    ] {
        let (kept, drops) = take_one(&mut memory, addr(9999), 2, datagram, fragments);
        assert!(!kept, "{what}: dropped");
        assert_eq!(
            drops,
            vec![(addr(9999), why)],
            "{what}: only its own flight"
        );
        assert_eq!(
            memory.hold.flights(),
            HOLD_FLIGHTS,
            "{what}: nothing evicted"
        );
        assert_eq!(memory.hold.bytes(), memory.hold.recount(), "{what}");
    }
}

/// Builds a minimal well-formed TLS 1.3 ClientHello carrying one `server_name` extension.
fn client_hello_with_sni(name: &str) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let list_len = u16::try_from(1 + 2 + name_bytes.len()).expect("short");
    let ext_data_len = list_len + 2;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0u8; 32]); // random
    body.push(0); // session_id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods
    let exts_len = 4 + ext_data_len;
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]); // server_name extension type
    body.extend_from_slice(&ext_data_len.to_be_bytes());
    body.extend_from_slice(&list_len.to_be_bytes());
    body.push(0x00); // host_name type
    body.extend_from_slice(
        &u16::try_from(name_bytes.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend_from_slice(name_bytes);

    let [_, b1, b2, b3] = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut msg = vec![hello::CLIENT_HELLO, b1, b2, b3];
    msg.extend_from_slice(&body);
    msg
}

/// With 64 multi-packet flights held, single-packet rejected probes (`NotClientHello`,
/// `OtherName`, `EchRequired`) evict nothing, and a valid single-packet ClientHello releases
/// directly without evicting any of the 64 held flights.
#[test]
fn single_packet_fast_path_evicts_nothing_when_table_is_full() {
    let allowed = client_hello_with_sni("allowed.example");
    let wrong = client_hello_with_sni("other.example");
    let datagram = vec![0u8; 1200];
    let start: &[(u64, &[u8])] = &[(0, &[hello::CLIENT_HELLO, 0, 0, 10])];

    // Part 1: rejected probes under `require_ech = false` and valid 1-packet release.
    let mut memory = Memory::new(Arc::new(Policy::new(
        super::super::Names::new(&["allowed.example".to_owned()]),
        None,
        false,
    )));
    for index in 0..HOLD_FLIGHTS {
        let port = u16::try_from(index).expect("small");
        let (kept, drops) = take_one(&mut memory, addr(port), 1, &datagram, Ok(start));
        assert!(kept && drops.is_empty(), "flight {index} is held");
    }
    assert_eq!(memory.hold.flights(), HOLD_FLIGHTS);

    for (what, crypto, why) in [
        (
            "not a ClientHello",
            &[2u8, 0, 0, 0][..],
            Dropped::NotClientHello,
        ),
        (
            "wrong server_name",
            wrong.as_slice(),
            Dropped::OtherName(b"other.example".to_vec()),
        ),
    ] {
        let frags: &[(u64, &[u8])] = &[(0, crypto)];
        let (kept, drops) = take_one(&mut memory, addr(9000), 2, &datagram, Ok(frags));
        assert!(!kept, "{what}: dropped");
        assert_eq!(drops, vec![(addr(9000), why)], "{what}");
        assert_eq!(memory.hold.flights(), HOLD_FLIGHTS, "{what}: no eviction");
        assert_eq!(memory.hold.bytes(), memory.hold.recount(), "{what}");
    }

    // A valid 1-packet ClientHello releases directly without evicting any held flight.
    let frags: &[(u64, &[u8])] = &[(0, allowed.as_slice())];
    let mut drops = Vec::new();
    let first = Packet {
        number: 0,
        number_length: 1,
        reserved: 0,
        scid: 0..0,
        token: 0..0,
    };
    let arrival = Arrival {
        now: Instant::now(),
        meta: RecvMeta {
            addr: addr(9001),
            ..RecvMeta::default()
        },
        datagram: &datagram,
        dcid: ConnectionId::new(&[3u8; 8]),
        first: &first,
        more: &[],
    };
    let screened = memory.take(&arrival, Ok(frags), &mut |from, why| {
        drops.push((from, why));
    });
    assert_eq!(screened, Screened::Released);
    assert!(drops.is_empty(), "direct release must evict nothing");
    assert_eq!(memory.hold.flights(), HOLD_FLIGHTS);
    assert_eq!(memory.hold.released.len(), 1);
    assert_eq!(memory.hold.bytes(), memory.hold.recount());

    // Part 2: `EchRequired` probe against a full 64-flight table evicts nothing.
    let mut ech_memory = Memory::new(Arc::new(Policy::new(
        super::super::Names::new(&[]),
        None,
        true,
    )));
    for index in 0..HOLD_FLIGHTS {
        let port = u16::try_from(index).expect("small");
        let (kept, drops) = take_one(&mut ech_memory, addr(port), 1, &datagram, Ok(start));
        assert!(kept && drops.is_empty(), "flight {index} is held");
    }
    let frags: &[(u64, &[u8])] = &[(0, allowed.as_slice())];
    let (kept, drops) = take_one(&mut ech_memory, addr(9002), 4, &datagram, Ok(frags));
    assert!(!kept);
    assert_eq!(drops, vec![(addr(9002), Dropped::EchRequired)]);
    assert_eq!(ech_memory.hold.flights(), HOLD_FLIGHTS);
    assert_eq!(ech_memory.hold.bytes(), ech_memory.hold.recount());
}

/// Builds a real single-packet ECH ClientHello encrypted to `key`.
fn ech_client_hello(key: &crate::tls::EchKey) -> Vec<u8> {
    use rustls::client::{EchConfig, EchMode};
    use rustls::crypto::aws_lc_rs::{self as provider, hpke};
    use rustls::pki_types::{EchConfigListBytes, ServerName};

    let mode = EchMode::from(
        EchConfig::new(
            EchConfigListBytes::from(key.config_list()),
            hpke::ALL_SUPPORTED_SUITES,
        )
        .expect("valid ECHConfigList"),
    );
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
            .with_ech(mode)
            .expect("ECH with TLS 1.3")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    let mut client = rustls::quic::ClientConnection::new(
        Arc::new(config),
        rustls::quic::Version::V1,
        ServerName::try_from("localhost").expect("valid SNI"),
        vec![0x01, 0x01, 0x00],
    )
    .expect("start client");
    let mut hello = Vec::new();
    let _ = client.write_hs(&mut hello);
    assert!(
        hello::client_hello_body(&hello).is_some(),
        "client must emit a complete ClientHello"
    );
    hello
}

/// Evicting an admitted single-packet ECH flight when `released` leaves no byte room does not
/// burn its replay token; once room frees up, the original sender admits once, retransmits
/// idempotently without growing the replay table, and another address is rejected as replayed.
#[test]
fn single_packet_ech_eviction_preserves_replay_token_and_retransmit_is_idempotent() {
    let key = Arc::new(crate::tls::EchKey::generate("public.example", 7, 32).expect("ECH key"));
    let ech_hello = ech_client_hello(&key);
    let plain_hello = client_hello_with_sni("allowed.example");
    let policy = Arc::new(Policy::new(
        super::super::Names::new(&["allowed.example".to_owned()]),
        Some(Arc::new(crate::tls::EchKeySet::new(key))),
        false,
    ));
    let datagram = vec![0u8; 1200];
    let mut memory = Memory::with_limits_for_tests(
        policy,
        HoldLimits {
            max_flights: 4,
            max_flight_bytes: 8 * 1024,
            max_total_bytes: datagram.len(),
        },
    );

    // Fill the entire byte budget with one released plaintext datagram so `flights` is empty
    // and the next direct release cannot secure room.
    let plain_frags: &[(u64, &[u8])] = &[(0, plain_hello.as_slice())];
    let (kept, drops) = take_one(&mut memory, addr(100), 1, &datagram, Ok(plain_frags));
    assert!(kept && drops.is_empty());
    assert_eq!(memory.hold.released_len(), 1);
    assert_eq!(memory.replay.len(), 0);

    // Single-packet ECH flight hits `Dropped::Evicted` and must not consume its replay token.
    let ech_frags: &[(u64, &[u8])] = &[(0, ech_hello.as_slice())];
    let (kept, drops) = take_one(&mut memory, addr(200), 2, &datagram, Ok(ech_frags));
    assert!(!kept);
    assert_eq!(drops, vec![(addr(200), Dropped::Evicted)]);
    assert_eq!(
        memory.replay.len(),
        0,
        "Dropped::Evicted must not burn the client's ECH replay token"
    );

    // Free room: the same client now admits on first try, recording one replay entry.
    assert!(memory.hold.pop_released().is_some());
    let (kept, drops) = take_one(&mut memory, addr(200), 2, &datagram, Ok(ech_frags));
    assert!(kept && drops.is_empty());
    assert_eq!(memory.replay.len(), 1);

    // Same-address retransmit admits idempotently without growing the replay table.
    assert!(memory.hold.pop_released().is_some());
    let (kept, drops) = take_one(&mut memory, addr(200), 2, &datagram, Ok(ech_frags));
    assert!(kept && drops.is_empty());
    assert_eq!(memory.replay.len(), 1);

    // Cross-address copy is rejected as `Dropped::Replayed` without mutating the table.
    assert!(memory.hold.pop_released().is_some());
    let (kept, drops) = take_one(&mut memory, addr(201), 3, &datagram, Ok(ech_frags));
    assert!(!kept);
    assert_eq!(drops, vec![(addr(201), Dropped::Replayed)]);
    assert_eq!(memory.replay.len(), 1);
    assert_eq!(memory.hold.bytes(), memory.hold.recount());
}
