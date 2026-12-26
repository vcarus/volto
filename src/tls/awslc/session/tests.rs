use std::collections::{HashSet, VecDeque};

use super::super::ProbeSession;
use super::super::server::{Builder, Chain};
use super::*;
use crate::quicapi::crypto::Session as _;
use crate::tls::Pair;

const PARAMS: [u8; 3] = [0x01, 0x01, 0x00];

fn test_server_config() -> Arc<ServerConfig> {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate a self-signed cert");
    let cert = issued.cert.der().to_vec();
    let key = issued.signing_key.serialize_der();
    Arc::new(
        Builder::new(vec![Chain::from_der(Pair::Classical, &[&cert], &key)], None)
            .build()
            .expect("build server config"),
    )
}

fn minimal_client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let list_len = u16::try_from(1 + 2 + name.len()).expect("short");
    let ext_len = list_len + 2;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let exts_len = 4 + ext_len;
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&list_len.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&u16::try_from(name.len()).expect("short").to_be_bytes());
    body.extend_from_slice(name);

    let [_, b1, b2, b3] = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut msg = vec![hello::CLIENT_HELLO, b1, b2, b3];
    msg.extend_from_slice(&body);
    msg
}

/// A complete single-packet ClientHello is parsed directly from `buf` without allocating or
/// copying into the scratch buffer, while a fragmented ClientHello still falls back to buffering
/// until complete.
#[test]
fn note_outer_hello_parses_single_packet_in_place_and_falls_back_on_fragments() {
    let config = test_server_config();
    let msg = minimal_client_hello("example.com");

    // Single-packet path: transitions straight to `Recorded` with zero buffered bytes.
    let mut single = Session::new(Arc::clone(&config), Version::V1, &PARAMS).expect("session");
    single.outer = OuterCapture::Collecting(Vec::new());
    single.note_outer_hello(&msg);
    assert_eq!(single.outer.held_bytes(), 0);
    match &single.outer {
        OuterCapture::Recorded(outer) => {
            assert_eq!(outer.server_name.as_deref(), Some("example.com"));
            assert!(outer.ech.is_none());
        }
        _ => panic!("single-packet ClientHello must transition directly to Recorded"),
    }

    // Fragmented path: buffers the first half and drops the scratch buffer on the second half.
    let mut frag = Session::new(config, Version::V1, &PARAMS).expect("session");
    frag.outer = OuterCapture::Collecting(Vec::new());
    let (head, tail) = msg.split_at(msg.len() / 2);
    frag.note_outer_hello(head);
    assert!(matches!(frag.outer, OuterCapture::Collecting(_)));
    assert_eq!(frag.outer.held_bytes(), head.len());

    frag.note_outer_hello(tail);
    assert_eq!(frag.outer.held_bytes(), 0);
    match &frag.outer {
        OuterCapture::Recorded(outer) => {
            assert_eq!(outer.server_name.as_deref(), Some("example.com"));
        }
        _ => panic!("completed fragmented ClientHello must transition to Recorded"),
    }
}

/// Under DEBUG logging, `read_handshake` logs the captured outer ClientHello at completion and
/// immediately resets `self.outer` to `OuterCapture::Off` so completed connections pin zero
/// outer-capture state.
#[test]
fn handshake_completion_releases_outer_capture_under_debug_logging() {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::quic::KeyChange;
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAny;
    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("no TLS 1.2".into()))
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &provider::default_provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            provider::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let server_cfg = test_server_config();
    let client_provider = Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..provider::default_provider()
    });
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(client_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let buffer = crate::logfmt::CaptureBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(buffer.clone())
        .finish();

    crate::logfmt::with_subscriber(subscriber, || {
        let mut server =
            ProbeSession(Session::new(server_cfg, Version::V1, &PARAMS).expect("server session"));
        assert!(
            matches!(server.0.outer, OuterCapture::Collecting(_)),
            "DEBUG server session must start in Collecting"
        );
        let mut client = rustls::quic::ClientConnection::new(
            Arc::new(client_cfg),
            rustls::quic::Version::V1,
            ServerName::try_from("localhost").expect("SNI"),
            PARAMS.to_vec(),
        )
        .expect("client session");
        let mut client_space = rustls::quic::Space::Initial;
        let mut to_server = VecDeque::new();
        let mut to_client = VecDeque::new();

        let drain_client = |client: &mut rustls::quic::ClientConnection,
                            space: &mut rustls::quic::Space,
                            queue: &mut VecDeque<Vec<u8>>| {
            loop {
                let mut buf = Vec::new();
                let change = client.write_hs(&mut buf);
                let empty = buf.is_empty();
                if !empty {
                    queue.push_back(buf);
                }
                match change {
                    Some(KeyChange::Handshake { .. }) => *space = rustls::quic::Space::Handshake,
                    Some(KeyChange::OneRtt { .. }) => {
                        *space = rustls::quic::Space::ApplicationData;
                    }
                    None if empty => break,
                    None => {}
                }
            }
        };

        drain_client(&mut client, &mut client_space, &mut to_server);
        for _ in 0..32 {
            if let Some(buf) = to_server.pop_front() {
                server.0.read_handshake(&buf).expect("server reads");
                for (level, out) in server.write() {
                    to_client.push_back((level, out));
                }
            } else if let Some((level, buf)) = to_client.pop_front() {
                let space = match level {
                    0 => rustls::quic::Space::Initial,
                    2 => rustls::quic::Space::Handshake,
                    _ => rustls::quic::Space::ApplicationData,
                };
                client.read_hs_in_space(&buf, space).expect("client reads");
                drain_client(&mut client, &mut client_space, &mut to_server);
            } else {
                break;
            }
        }

        assert!(!server.0.is_handshaking(), "handshake must complete");
        assert!(
            matches!(server.0.outer, OuterCapture::Off),
            "outer capture must reset to Off immediately after log_handshake"
        );
        assert_eq!(server.0.outer.held_bytes(), 0);
    });

    let logs = buffer.contents();
    assert!(
        logs.contains("TLS handshake complete") && logs.contains("outer_sni=localhost"),
        "debug line must log captured outer_sni before releasing it: {logs}"
    );
}

/// Exhaustive BFS over `OuterCapture` (`Off`, `Collecting`, `Recorded`) from both DEBUG-off
/// (`Off`) and DEBUG-on (`Collecting(Vec::new())`) initialization across single-packet,
/// fragmented, non-ClientHello, oversize, post-Initial, and completion-reset transitions (D169).
#[test]
fn model_check_outer_capture_single_and_fragmented_lifecycle() {
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    enum CaptureState {
        Off,
        Collecting(Vec<u8>),
        Recorded(Option<String>, Option<u8>),
    }

    impl CaptureState {
        fn to_capture(&self) -> OuterCapture {
            match self {
                Self::Off => OuterCapture::Off,
                Self::Collecting(buf) => OuterCapture::Collecting(buf.clone()),
                Self::Recorded(sni, _) => OuterCapture::Recorded(OuterHello {
                    server_name: sni.clone(),
                    ech: None,
                }),
            }
        }

        fn from_capture(capture: &OuterCapture) -> Self {
            match capture {
                OuterCapture::Off => Self::Off,
                OuterCapture::Collecting(buf) => Self::Collecting(buf.clone()),
                OuterCapture::Recorded(outer) => Self::Recorded(
                    outer.server_name.clone(),
                    outer.ech.as_ref().map(|e| e.config_id),
                ),
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Action {
        EmptyChunk,
        FirstHalfClientHello,
        SecondHalfClientHello,
        CompleteSinglePacketClientHello,
        NonClientHelloByte,
        OversizeChunkPastMaxInitialFlight,
        PostInitialLevelChunk,
        HandshakeCompleteReset,
    }

    const ACTIONS: [Action; 8] = [
        Action::EmptyChunk,
        Action::FirstHalfClientHello,
        Action::SecondHalfClientHello,
        Action::CompleteSinglePacketClientHello,
        Action::NonClientHelloByte,
        Action::OversizeChunkPastMaxInitialFlight,
        Action::PostInitialLevelChunk,
        Action::HandshakeCompleteReset,
    ];
    const MAX_DEPTH: usize = 4;

    let msg = minimal_client_hello("example.com");
    let (head, tail) = msg.split_at(msg.len() / 2);
    let oversize = vec![0x02u8; hello::MAX_INITIAL_FLIGHT + 1];

    let starts = [CaptureState::Off, CaptureState::Collecting(Vec::new())];
    let mut visited: HashSet<CaptureState> = starts.iter().cloned().collect();
    let mut queue: VecDeque<(CaptureState, usize)> =
        starts.into_iter().map(|s| (s, 0usize)).collect();

    let mut saw_single_packet = false;
    let mut saw_fragmented_head = false;
    let mut saw_fragmented_complete = false;
    let mut saw_oversize_cutoff = false;
    let mut saw_recorded_immutable = false;
    let mut saw_reset_from_recorded = false;

    while let Some((state, depth)) = queue.pop_front() {
        let baseline = state.to_capture();
        assert!(baseline.held_bytes() <= hello::MAX_INITIAL_FLIGHT);

        for action in ACTIONS {
            let mut next = state.to_capture();
            match action {
                Action::EmptyChunk => next.note(Level::Initial, &[]),
                Action::FirstHalfClientHello => next.note(Level::Initial, head),
                Action::SecondHalfClientHello => next.note(Level::Initial, tail),
                Action::CompleteSinglePacketClientHello => next.note(Level::Initial, &msg),
                Action::NonClientHelloByte => next.note(Level::Initial, &[0x02]),
                Action::OversizeChunkPastMaxInitialFlight => next.note(Level::Initial, &oversize),
                Action::PostInitialLevelChunk => next.note(Level::Handshake, &msg),
                Action::HandshakeCompleteReset => next = OuterCapture::Off,
            }

            // (d) Scratch retention never exceeds `MAX_INITIAL_FLIGHT`.
            assert!(next.held_bytes() <= hello::MAX_INITIAL_FLIGHT);
            let next_state = CaptureState::from_capture(&next);

            match (&state, action) {
                // (a) `Off` ignores every chunk with zero held bytes.
                (CaptureState::Off, _) => {
                    assert_eq!(next_state, CaptureState::Off);
                    assert_eq!(next.held_bytes(), 0);
                }
                // (b) Complete single-packet ClientHello transitions `Collecting(empty)` straight
                // to `Recorded` with zero scratch retention.
                (CaptureState::Collecting(buf), Action::CompleteSinglePacketClientHello)
                    if buf.is_empty() =>
                {
                    assert_eq!(
                        next_state,
                        CaptureState::Recorded(Some("example.com".to_owned()), None)
                    );
                    assert_eq!(next.held_bytes(), 0);
                    saw_single_packet = true;
                }
                // (c) Fragmented two-part ClientHello buffers the first half and drops scratch on
                // the second half.
                (CaptureState::Collecting(buf), Action::FirstHalfClientHello) if buf.is_empty() => {
                    assert_eq!(next_state, CaptureState::Collecting(head.to_vec()));
                    assert_eq!(next.held_bytes(), head.len());
                    saw_fragmented_head = true;
                }
                (CaptureState::Collecting(buf), Action::SecondHalfClientHello)
                    if buf.as_slice() == head =>
                {
                    assert_eq!(
                        next_state,
                        CaptureState::Recorded(Some("example.com".to_owned()), None)
                    );
                    assert_eq!(next.held_bytes(), 0);
                    saw_fragmented_complete = true;
                }
                // Oversize chunk past `MAX_INITIAL_FLIGHT` transitions to empty `Recorded` with
                // zero scratch retention.
                (CaptureState::Collecting(_), Action::OversizeChunkPastMaxInitialFlight) => {
                    assert_eq!(next_state, CaptureState::Recorded(None, None));
                    assert_eq!(next.held_bytes(), 0);
                    saw_oversize_cutoff = true;
                }
                // (e) `Recorded` is immutable under trailing Initial or post-Initial bytes until
                // `HandshakeCompleteReset` resets `outer` to `Off` with zero held bytes.
                (CaptureState::Recorded(_, _), Action::HandshakeCompleteReset) => {
                    assert_eq!(next_state, CaptureState::Off);
                    assert_eq!(next.held_bytes(), 0);
                    saw_reset_from_recorded = true;
                }
                (CaptureState::Recorded(_, _), _) => {
                    assert_eq!(next_state, state);
                    assert_eq!(next.held_bytes(), 0);
                    saw_recorded_immutable = true;
                }
                (_, Action::HandshakeCompleteReset) => {
                    assert_eq!(next_state, CaptureState::Off);
                    assert_eq!(next.held_bytes(), 0);
                }
                (_, Action::PostInitialLevelChunk) => {
                    assert_eq!(next_state, state);
                }
                _ => {}
            }

            if depth < MAX_DEPTH && visited.insert(next_state.clone()) {
                queue.push_back((next_state, depth + 1));
            }
        }
    }

    assert!(saw_single_packet);
    assert!(saw_fragmented_head);
    assert!(saw_fragmented_complete);
    assert!(saw_oversize_cutoff);
    assert!(saw_recorded_immutable);
    assert!(saw_reset_from_recorded);
}
