//! The client's TLS (`tls::awslc`, D139): CRYPTO bytes a server chose, at the Initial, Handshake,
//! and 1-RTT levels, into a client session on AWS-LC's libssl, configured as `bauta` configures
//! one.
//!
//! Initial keys derive from values on the wire, so the Initial bytes here are what any sender on
//! the path can forge. The Handshake and 1-RTT bytes are what the server the client reached can
//! send. The first input byte, modulo 10, picks a mode:
//!
//! * 0 and 1: arbitrary bytes at the Initial level, cut into fuzzer-chosen chunks, into a client
//!   without and with ECH.
//! * 2 to 5: a real first flight of this crate's server, the ServerHello at the Initial level and
//!   EncryptedExtensions, Certificate, CertificateVerify and Finished at the Handshake level, with
//!   fuzzer-chosen bytes flipped. The client pins the classical leaf (2), pins the ML-DSA leaf and
//!   offers ML-DSA alone (3), pins the classical leaf and offers ECH for the server's key (4), or
//!   pins the ML-DSA leaf and offers the default signature algorithms (5), which the server answers
//!   with the classical chain (D146), a certificate that is not the pinned one.
//! * 6: a real ServerHello, then arbitrary bytes at the Handshake level.
//! * 7: a completed handshake with the server, then arbitrary bytes at the 1-RTT level, where
//!   post-handshake messages belong.
//! * 8: single-algorithm ML-DSA-44 pin with randomized ClientHello padding against the plain
//!   server, with fuzzer-chosen bytes flipped in the server's flight.
//! * 9: classical pin with ECH and randomized ClientHello padding against the ECH server, with
//!   fuzzer-chosen bytes flipped in the server's flight.
//!
//! The server answers each input's own ClientHello: a client draws fresh key shares for every
//! session, and a flight completes only the handshake whose ClientHello it answers. The bytes are
//! handshake messages with no packet protection, so a flipped byte reaches libssl's readers as it
//! is. No mode draws a HelloRetryRequest. The client sends a key share for the first group it
//! offers, and this crate's server accepts that group, so the server never asks for another share.
//!
//! The oracles besides "no panic and no abort": after every read the provider holds at most
//! `PROBE_HELD_LIMIT` bytes of its own, which on a client are its own flight; a session never moves
//! back a level; a client completes a handshake only if the first certificate of the Certificate
//! message it read is the leaf it pins, so the client of mode 5 never completes; and in modes 2 to
//! 5 a flight with no byte flipped completes exactly when it carries the pinned leaf.

#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use volto::tls::{
    ClientConfig, ClientSettings, MlDsaAlgorithm, ProbeSession, ServerConfig, probe_client_config,
};

#[path = "tls/common.rs"]
mod common;

use common::{CERT, Checked, ML_DSA_CERT, PARAMS, Servers, chunked, der, mutated, split};

/// A client, the server that answers it, and the DER of the leaf whose fingerprint it pins.
struct Case {
    config: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    pinned: Vec<u8>,
    /// Whether the server sends this client the pinned leaf.
    served_the_pin: bool,
    /// Whether this client profile configures ECH and requires ECH acceptance on completion.
    ech: bool,
}

/// The SHA-256 of `der`, which is what a client pins, from rustls's hash.
fn fingerprint(der: &[u8]) -> [u8; 32] {
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("a TLS 1.3 suite");
    let hash = suite.common.hash_provider.hash(der);
    hash.as_ref().try_into().expect("32 bytes")
}

/// The cases of modes 2 to 5 and 8 to 9. Modes 0 and 6 use the client of mode 2, and mode 1 the
/// client of mode 4.
fn cases() -> &'static [Case; 6] {
    static CASES: OnceLock<[Case; 6]> = OnceLock::new();
    CASES.get_or_init(|| {
        let servers = Servers::new();
        let (leaf, ml_dsa_leaf) = (der(CERT), der(ML_DSA_CERT));
        let case =
            |settings, server: &Arc<ServerConfig>, pinned: &Vec<u8>, served_the_pin, ech| Case {
                config: probe_client_config(settings).expect("a client config"),
                server: server.clone(),
                pinned: pinned.clone(),
                served_the_pin,
                ech,
            };
        let classical = ClientSettings::new(fingerprint(&leaf));
        let cases = [
            case(classical.clone(), &servers.plain, &leaf, true, false),
            case(
                ClientSettings::ml_dsa(fingerprint(&ml_dsa_leaf)),
                &servers.plain,
                &ml_dsa_leaf,
                true,
                false,
            ),
            case(
                classical.clone().with_ech(servers.ech_list.clone()),
                &servers.ech,
                &leaf,
                true,
                true,
            ),
            case(
                ClientSettings::new(fingerprint(&ml_dsa_leaf)),
                &servers.plain,
                &ml_dsa_leaf,
                false,
                false,
            ),
            case(
                ClientSettings::ml_dsa_with(MlDsaAlgorithm::MlDsa44, fingerprint(&ml_dsa_leaf))
                    .with_randomized_hello_padding(),
                &servers.plain,
                &ml_dsa_leaf,
                true,
                false,
            ),
            case(
                classical
                    .with_ech(servers.ech_list.clone())
                    .with_randomized_hello_padding(),
                &servers.ech,
                &leaf,
                true,
                true,
            ),
        ];
        // `handshake` asserts the outcome of a flight with no byte flipped.
        for case in &cases {
            handshake(case, &[]);
        }
        cases
    })
}

/// A fresh client session for `case`, and its ClientHello, taken as quinn takes it right after the
/// session starts.
fn client(case: &Case) -> (Checked, Vec<u8>) {
    let mut session = ProbeSession::client_with_config(case.config.clone(), "localhost", &PARAMS)
        .expect("a client");
    let Ok([(0, hello)]) = <[_; 1]>::try_from(session.write()) else {
        panic!("a client's first flight is one ClientHello at the Initial level");
    };
    assert!(
        !session.panicked(),
        "a TLS callback panicked while writing ClientHello"
    );
    (Checked::new(session), hello)
}

/// What the server of `case` answers `hello` with: the ServerHello at the Initial level, then the
/// rest of its flight at the Handshake level, together with the client's decoded transport
/// parameters.
fn flight(case: &Case, hello: &[u8]) -> ([Vec<u8>; 2], Vec<u8>) {
    let mut server = Checked::server(&case.server);
    let (ok, out) = server.step(hello);
    assert!(ok, "the server reads the client's ClientHello");
    assert!(!server.session.panicked(), "a server TLS callback panicked");
    if case.ech {
        assert!(
            server.session.ech_accepted(),
            "the ECH server must accept ECH on a real ECH ClientHello"
        );
    }
    let peer_params = server
        .session
        .transport_parameters()
        .expect("the server must decode the client's transport parameters");
    let Ok([(0, initial), (2, handshake)]) = <[_; 2]>::try_from(out) else {
        panic!("the server answers at the Initial level and then the Handshake level");
    };
    ([initial, handshake], peer_params)
}

/// Modes 2 to 5 and 8 to 9: the server's real flight for a fresh client of `case`, with the flips
/// in `rest`, level by level into the client.
fn handshake(case: &Case, rest: &[u8]) {
    let (mut client, hello) = client(case);
    let ([initial, handshake], server_peer_params) = flight(case, &hello);
    let real = [initial.as_slice(), &handshake].concat();
    let read = mutated(&real, rest);
    let (initial, handshake) = read.split_at(initial.len());
    if client.step(initial).0 {
        client.step(handshake);
    }
    assert!(!client.session.panicked(), "a client TLS callback panicked");
    check_pin(case, &client, &read);
    if !client.session.is_handshaking() {
        if case.ech {
            assert!(
                client.session.ech_accepted(),
                "an ECH client must only complete when ECH was accepted"
            );
        }
        assert_eq!(
            client.session.transport_parameters().as_deref(),
            Some(server_peer_params.as_slice()),
            "peer transport parameters must round-trip identically"
        );
    }
    if read == real {
        assert_eq!(
            !client.session.is_handshaking(),
            case.served_the_pin,
            "a real flight completes exactly when it carries the pinned leaf"
        );
    }
}

/// Mode 6: the real ServerHello for a fresh client of `case`, then `rest` in chunks at the
/// Handshake level.
fn after_server_hello(case: &Case, rest: &[u8]) {
    let (mut client, hello) = client(case);
    let ([server_hello, _], _) = flight(case, &hello);
    assert!(
        client.step(&server_hello).0 && client.session.level() == 2,
        "a real ServerHello moves the client to Handshake"
    );
    let (sizes, payload) = split(rest);
    chunked(&mut client, sizes, payload);
    check_pin(case, &client, &[server_hello.as_slice(), payload].concat());
}

/// Mode 7: a completed handshake with the server, then `rest` in chunks at the 1-RTT level.
fn after_handshake(case: &Case, rest: &[u8]) {
    let (mut client, hello) = client(case);
    let ([initial, handshake], server_peer_params) = flight(case, &hello);
    assert!(
        client.step(&initial).0 && client.session.level() == 2,
        "a real ServerHello moves the client to Handshake"
    );
    assert!(
        client.step(&handshake).0
            && !client.session.is_handshaking()
            && client.session.level() == 3,
        "a real server flight completes the handshake at 1-RTT"
    );
    assert_eq!(
        client.session.transport_parameters().as_deref(),
        Some(server_peer_params.as_slice()),
        "peer transport parameters must round-trip identically"
    );
    let (sizes, payload) = split(rest);
    chunked(&mut client, sizes, payload);
}

/// The pin oracle: a client that completed its handshake read the leaf it pins. `read` is every
/// handshake byte the client was given, in order.
fn check_pin(case: &Case, client: &Checked, read: &[u8]) {
    if !client.session.is_handshaking() {
        assert!(
            first_leaf(read) == Some(case.pinned.as_slice()),
            "the client completed a handshake on a certificate that is not the pinned one"
        );
    }
}

/// The first certificate of the first Certificate message in `messages`.
///
/// A handshake message is a type byte, a three-byte length and that many bytes of body. The body
/// of a Certificate is a one-byte context length and the context, a three-byte list length and the
/// list, whose first entry begins with the certificate after its own three-byte length.
fn first_leaf(mut messages: &[u8]) -> Option<&[u8]> {
    const CERTIFICATE: u8 = 11;
    loop {
        let (&kind, rest) = messages.split_first()?;
        let (body, rest) = u24_prefixed(rest)?;
        if kind == CERTIFICATE {
            let (&context, body) = body.split_first()?;
            let (list, _) = u24_prefixed(body.get(usize::from(context)..)?)?;
            return u24_prefixed(list).map(|(leaf, _)| leaf);
        }
        messages = rest;
    }
}

/// The bytes after a three-byte length, cut at that length, and what follows them.
fn u24_prefixed(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&[a, b, c], rest) = bytes.split_first_chunk::<3>()?;
    let len = usize::try_from(u32::from_be_bytes([0, a, b, c])).ok()?;
    (len <= rest.len()).then(|| rest.split_at(len))
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let cases = cases();
    match mode % 10 {
        mode @ (0 | 1) => {
            let case = &cases[if mode == 0 { 0 } else { 2 }];
            let (mut client, _) = client(case);
            let (sizes, payload) = split(rest);
            chunked(&mut client, sizes, payload);
            check_pin(case, &client, payload);
        }
        6 => after_server_hello(&cases[0], rest),
        7 => after_handshake(&cases[0], rest),
        8 => handshake(&cases[4], rest),
        9 => handshake(&cases[5], rest),
        mode => handshake(&cases[usize::from(mode - 2)], rest),
    }
});
