//! What one accept costs the server with each key type in use, and what a flood of accepts does to
//! an established tunnel. Lab measurement for item 3 of the inventory of computed claims: the accept
//! runs the server's TLS flight under quinn's endpoint lock, which every datagram of every
//! established connection also takes.
//!
//! # Where the TLS flight is produced (quinn 0.11.12, quinn-proto 0.11.19)
//!
//! `Incoming::accept_with` calls `EndpointInner::accept`, which takes the endpoint's mutex and calls
//! `proto::Endpoint::accept`. That decrypts the first packet, builds the connection, and calls
//! `Connection::handle_first_packet`. Then it hands the connection every datagram quinn buffered for
//! the same connection ID while the `Incoming` waited (`incoming_buffer.datagrams`, through
//! `Connection::handle_event`). Each packet's CRYPTO frames reach `read_crypto`, which calls the
//! provider's `read_handshake`, which calls `SSL_do_handshake`. When the ClientHello is complete,
//! that call writes ServerHello, EncryptedExtensions, Certificate, CertificateVerify and Finished:
//! the key encapsulation and the signature run there. Then `EndpointInner::accept` inserts the
//! connection and spawns its driver, still under the mutex. So the TLS flight is inside the span
//! when the whole ClientHello arrived before the accept, and outside it, in the connection's own
//! driver, when only part of it had.

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use volto::quicapi;
use volto::tls::{ClientSettings, ProbeSession, probe_server_config};

use crate::common::{self, H3Client, TempDir, auth_section, open_tcp_tunnel_as, read_at_least};
use crate::measure::{load_average, max_rss_bytes, proxy_cpu_total, start_proxy};
use crate::{SOURCE_SIGNAL, begin, env_u64};

// ---------------------------------------------------------------------------
// Identities and first flights
// ---------------------------------------------------------------------------

/// The server identities measured.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyType {
    /// An ECDSA P-256 leaf, the key D115's 293 µs was measured with.
    P256,
    /// An ECDSA P-384 leaf, the key production certificates have.
    P384,
    /// A P-384 leaf beside an ML-DSA-87 leaf, with a client that offers ML-DSA alone, as a `bauta`
    /// with `ml_dsa_certificate_sha256` does (D146).
    MlDsa87,
}

impl KeyType {
    const ALL: [Self; 3] = [Self::P256, Self::P384, Self::MlDsa87];

    fn name(self) -> &'static str {
        match self {
            Self::P256 => "ECDSA P-256",
            Self::P384 => "ECDSA P-384",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }
}

/// A self-signed certificate for `localhost` on `algorithm`, and its key.
fn self_signed(
    algorithm: &'static rcgen::SignatureAlgorithm,
) -> (rcgen::Certificate, rcgen::KeyPair) {
    let key = rcgen::KeyPair::generate_for(algorithm).expect("a key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("certificate parameters")
        .self_signed(&key)
        .expect("a self-signed certificate");
    (cert, key)
}

/// The SHA-256 of `der`, which is what a `bauta` pins.
fn fingerprint(der: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der)
        .as_ref()
        .try_into()
        .expect("a SHA-256 is 32 bytes")
}

/// A server configuration of `kind` and the settings of a `bauta` that pins its leaf.
fn subject(kind: KeyType) -> (Arc<volto::tls::ServerConfig>, ClientSettings) {
    match kind {
        KeyType::P256 | KeyType::P384 => {
            let algorithm = if kind == KeyType::P256 {
                &rcgen::PKCS_ECDSA_P256_SHA256
            } else {
                &rcgen::PKCS_ECDSA_P384_SHA384
            };
            let (cert, key) = self_signed(algorithm);
            let server = probe_server_config(cert.der(), &key.serialize_der(), None, None)
                .expect("a server configuration");
            (server, ClientSettings::new(fingerprint(cert.der())))
        }
        KeyType::MlDsa87 => {
            let (cert, key) = self_signed(&rcgen::PKCS_ECDSA_P384_SHA384);
            let (ml_cert, ml_key) = self_signed(&rcgen::PKCS_ML_DSA_87);
            let ml_key = ml_key.serialize_der();
            let server = probe_server_config(
                cert.der(),
                &key.serialize_der(),
                Some((ml_cert.der(), &ml_key)),
                None,
            )
            .expect("a server configuration");
            (server, ClientSettings::ml_dsa(fingerprint(ml_cert.der())))
        }
    }
}

/// Client transport parameters with `initial_source_connection_id` = `scid` (RFC 9000 §18.2,
/// identifier 0x0f) and nothing else. quinn refuses a client whose parameter differs from the
/// Source Connection ID of its first Initial, after it has read the ClientHello.
fn client_parameters(scid: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x0f,
        u8::try_from(scid.len()).expect("a short connection ID"),
    ];
    out.extend_from_slice(scid);
    out
}

/// The ClientHello a `bauta` with `settings` sends, with `parameters` as its transport parameters.
/// With an ML-DSA pin it is padded to four datagrams (D146).
fn client_hello(settings: &ClientSettings, parameters: &[u8]) -> Vec<u8> {
    let mut session =
        ProbeSession::client(settings.clone(), "localhost", parameters).expect("a client session");
    let Ok([(0, hello)]) = <[_; 1]>::try_from(session.write()) else {
        panic!("a client's first flight is one ClientHello at the Initial level");
    };
    hello
}

/// The datagram size of every client Initial here, as a quinn client and Surge send them.
const INITIAL_DATAGRAM: usize = 1200;

/// The AEAD tag of the Initial keys (AES-128-GCM).
const TAG: usize = 16;

/// The most bytes a CRYPTO frame header takes here: the type, a two-byte offset and a two-byte
/// length.
const CRYPTO_HEADER: usize = 5;

/// The client Initial keys of `dcid`, from the server's own key code. The server's view holds the
/// client's keys as `remote`.
fn initial_keys(keys_of: &dyn quicapi::crypto::ServerConfig, dcid: &[u8]) -> quicapi::crypto::Keys {
    keys_of
        .initial_keys(1, &quicapi::ConnectionId::new(dcid))
        .expect("QUIC v1")
}

/// The length of `value` in the variable-length encoding.
fn varint_len(value: usize) -> usize {
    match value {
        0..=63 => 1,
        64..=16383 => 2,
        _ => 4,
    }
}

/// One client Initial packet alone in a datagram of at least [`INITIAL_DATAGRAM`] bytes: QUIC v1,
/// `dcid`, `scid`, `token`, the one-byte packet number `number`, then `frames` and PADDING, sealed
/// with the client keys in `keys`.
fn sealed(
    keys: &quicapi::crypto::Keys,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    number: u8,
    frames: &[u8],
) -> Vec<u8> {
    let mut packet = BytesMut::with_capacity(INITIAL_DATAGRAM + 64);
    packet.put_u8(0xc0); // long header, fixed bit, Initial, one-byte packet number
    packet.put_u32(1);
    packet.put_u8(u8::try_from(dcid.len()).expect("a short connection ID"));
    packet.put_slice(dcid);
    packet.put_u8(u8::try_from(scid.len()).expect("a short connection ID"));
    packet.put_slice(scid);
    volto::varint::put_varint(&mut packet, token.len() as u64);
    packet.put_slice(token);
    let number_at = packet.len() + 2;
    let payload = frames
        .len()
        .max(INITIAL_DATAGRAM.saturating_sub(number_at + 1 + TAG));
    let length = u16::try_from(1 + payload + TAG).expect("under 16384 bytes");
    assert!(length < 0x4000, "the Length field has two bytes");
    packet.put_u16(0x4000 | length);
    packet.put_u8(number);
    packet.put_slice(frames);
    packet.resize(number_at + 1 + payload + TAG, 0);
    keys.packet
        .remote
        .encrypt(u64::from(number), &mut packet, number_at + 1);
    keys.header.remote.encrypt(number_at, &mut packet);
    packet.to_vec()
}

/// `hello` as a client's first flight: CRYPTO frames in Initial packets of one datagram each,
/// numbered from 0, each datagram [`INITIAL_DATAGRAM`] bytes.
fn first_flight(
    keys: &quicapi::crypto::Keys,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    hello: &[u8],
) -> Vec<Vec<u8>> {
    let header = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + varint_len(token.len()) + token.len();
    let room = INITIAL_DATAGRAM - header - 2 - 1 - TAG - CRYPTO_HEADER;
    hello
        .chunks(room)
        .enumerate()
        .map(|(index, piece)| {
            let mut frame = BytesMut::with_capacity(piece.len() + CRYPTO_HEADER);
            frame.put_u8(0x06);
            volto::varint::put_varint(&mut frame, (index * room) as u64);
            volto::varint::put_varint(&mut frame, piece.len() as u64);
            frame.put_slice(piece);
            sealed(
                keys,
                dcid,
                scid,
                token,
                u8::try_from(index).expect("a few packets"),
                &frame,
            )
        })
        .collect()
}

/// Eight random bytes.
fn random_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    volto::tls::random_bytes(&mut id).expect("random bytes");
    id
}

/// The calling thread's CPU time, user plus system.
fn thread_cpu() -> Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `clock_gettime` writes one `timespec` into the pointer it is handed, which is valid
    // and aligned, and returns 0 when it did.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now) };
    assert_eq!(rc, 0, "clock_gettime failed");
    Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

/// The value at fraction `at` of `sorted`, which is in ascending order.
fn percentile(sorted: &[f64], at: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let index = ((sorted.len() - 1) as f64 * at).round() as usize;
    sorted[index]
}

/// `values` sorted in ascending order.
fn sorted(mut values: Vec<f64>) -> Vec<f64> {
    values.sort_by(f64::total_cmp);
    values
}

/// The load average as it is printed beside every figure.
fn load_text() -> String {
    let [a, b, c] = load_average();
    format!("load {a:.2} {b:.2} {c:.2}")
}

// ---------------------------------------------------------------------------
// The cost of one accept
// ---------------------------------------------------------------------------

/// What arrived before the accept.
#[derive(Clone, Copy)]
enum Arrived {
    /// Every datagram of the first flight: the ClientHello is complete when the accept runs.
    Whole,
    /// The first datagram alone: the ClientHello is not complete, so no TLS flight is written
    /// inside the accept.
    FirstDatagram,
}

/// The wall time and the thread CPU of `Incoming::accept_with`, one thread, uncontended.
///
/// The span is the call alone: from `accept_with` being called to its return. It covers taking the
/// endpoint's mutex, `proto::Endpoint::accept` (the first packet's decryption, the connection's
/// construction, every packet that arrived before the accept, and with [`Arrived::Whole`] the TLS
/// flight with its key encapsulation and signature), and the connection's insertion and driver
/// spawn. It leaves out the gate, quinn's routing of the datagrams into the `Incoming`, the
/// `Server::admit` decision and the sending of the flight, which the connection's driver does
/// after the call. The endpoint is quinn's with the default transport configuration and the
/// server's own TLS provider; the server's transport configuration (its congestion controller and
/// windows) is not reachable from a test, and building it is a small part of the call.
async fn accept_spans(kind: KeyType, arrived: Arrived, count: u64) -> (Vec<f64>, Vec<f64>, usize) {
    let (server, settings) = subject(kind);
    let quic = Arc::new(quicapi::ServerConfig::with_crypto(server.clone()));
    let endpoint =
        quicapi::Endpoint::server((*quic).clone(), "127.0.0.1:0".parse().expect("an address"))
            .expect("a server endpoint");
    let to = endpoint.local_addr().expect("the endpoint's address");
    let client = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    client
        .set_nonblocking(true)
        .expect("a nonblocking client socket");
    let mut answers = vec![0u8; 65536];

    let mut walls = Vec::with_capacity(count as usize);
    let mut cpus = Vec::with_capacity(count as usize);
    let mut datagrams = 0;
    let warm = count / 10;
    for round in 0..warm + count {
        let (dcid, scid) = (random_id(), random_id());
        let hello = client_hello(&settings, &client_parameters(&scid));
        let keys = initial_keys(server.as_ref(), &dcid);
        let flight = first_flight(&keys, &dcid, &scid, &[], &hello);
        datagrams = flight.len();
        let sent = match arrived {
            Arrived::Whole => flight.len(),
            Arrived::FirstDatagram => 1,
        };
        for datagram in &flight[..sent] {
            client.send_to(datagram, to).expect("send a datagram");
        }
        // One thread: the endpoint's driver reads every datagram that is queued on its socket in
        // the poll that yields the `Incoming`, before this task runs again, and buffers those after
        // the first in the `Incoming`.
        let incoming = endpoint.accept().await.expect("an incoming connection");

        let cpu = thread_cpu();
        let started = Instant::now();
        let accepted = incoming.accept_with(quic.clone());
        let wall = started.elapsed();
        let cpu = thread_cpu().saturating_sub(cpu);

        let connecting = accepted.expect("the accept succeeds");
        if round >= warm {
            walls.push(wall.as_secs_f64() * 1e6);
            cpus.push(cpu.as_secs_f64() * 1e6);
        }
        // The connection is closed by the drop and lingers in quinn's draining state.
        drop(connecting);
        tokio::task::yield_now().await;
        while client.recv(&mut answers).is_ok() {}
    }
    endpoint.close(quicapi::VarInt::from_u32(0), b"done");
    (walls, cpus, datagrams)
}

/// The server half of one whole TLS handshake, the D115 method: `tls::ProbeSession` driven by
/// hand against a `bauta` client session, no QUIC packet protection and none of quinn's own work.
///
/// Returns the time of the server's first read and write (the ClientHello in, the whole first
/// flight out), the time of every server call of the handshake together, and the size of the
/// server's first flight in TLS bytes.
fn server_halves(kind: KeyType, count: u64) -> (Vec<f64>, Vec<f64>, usize) {
    const PARAMS: [u8; 3] = [0x01, 0x01, 0x00];
    let (server, settings) = subject(kind);
    let mut firsts = Vec::with_capacity(count as usize);
    let mut wholes = Vec::with_capacity(count as usize);
    let mut flight_bytes = 0;
    let warm = count / 10;
    for round in 0..warm + count {
        let mut client =
            ProbeSession::client(settings.clone(), "localhost", &PARAMS).expect("a client");
        let mut to_server: Vec<Vec<u8>> = client.write().into_iter().map(|(_, b)| b).collect();
        let started = Instant::now();
        let mut session = ProbeSession::new(server.clone(), &PARAMS).expect("a server session");
        let mut whole = started.elapsed();
        let mut first = None;
        for _ in 0..8 {
            if to_server.is_empty() {
                break;
            }
            let mut to_client = Vec::new();
            for bytes in to_server.drain(..) {
                let started = Instant::now();
                assert!(session.read(&bytes), "the server reads the client");
                let out = session.write();
                let spent = started.elapsed();
                whole += spent;
                if first.is_none() {
                    first = Some(spent);
                    flight_bytes = out.iter().map(|(_, b)| b.len()).sum();
                }
                to_client.extend(out.into_iter().map(|(_, b)| b));
            }
            for bytes in to_client {
                assert!(client.read(&bytes), "the client reads the server");
                to_server.extend(client.write().into_iter().map(|(_, b)| b));
            }
        }
        assert!(!session.is_handshaking(), "the server completed");
        assert!(!client.is_handshaking(), "the client completed");
        if round >= warm {
            firsts.push(first.expect("a first read").as_secs_f64() * 1e6);
            wholes.push(whole.as_secs_f64() * 1e6);
        }
    }
    (firsts, wholes, flight_bytes)
}

/// The cost of one accept with each key type, one thread, release build.
///
/// Two spans per key type ([`accept_spans`]): the ClientHello complete before the accept, which
/// puts the TLS flight and its signature inside the call, and the first datagram alone, which
/// leaves them out. Then the D115 method for the whole server side of the handshake
/// ([`server_halves`]).
#[tokio::test]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_accept_cost() {
    let _bench = begin("accept_cost");
    let count = env_u64("VOLTO_BENCH_ACCEPTS", 2_000).max(1);

    for kind in KeyType::ALL {
        for (arrived, what) in [
            (
                Arrived::Whole,
                "whole ClientHello before the accept (TLS flight inside)",
            ),
            (
                Arrived::FirstDatagram,
                "first datagram only (TLS flight outside)",
            ),
        ] {
            let (walls, cpus, datagrams) = accept_spans(kind, arrived, count).await;
            let total_cpu: f64 = cpus.iter().sum();
            let walls = sorted(walls);
            println!(
                "bench accept_cost {}, {what}, {datagrams} client datagrams: accept_with median \
                 {:.1} us, p95 {:.1} us, mean {:.1} us, thread cpu mean {:.1} us, over {count} \
                 accepts; {}",
                kind.name(),
                percentile(&walls, 0.5),
                percentile(&walls, 0.95),
                walls.iter().sum::<f64>() / walls.len() as f64,
                total_cpu / count as f64,
                load_text(),
            );
        }
        let (firsts, wholes, flight_bytes) = server_halves(kind, count);
        let (firsts, wholes) = (sorted(firsts), sorted(wholes));
        println!(
            "bench accept_cost {}, server TLS alone (D115 method, X25519MLKEM768): first read \
             and write median {:.1} us, p95 {:.1} us; whole server half median {:.1} us, p95 \
             {:.1} us; first flight {flight_bytes} TLS bytes, over {count} handshakes; {}",
            kind.name(),
            percentile(&firsts, 0.5),
            percentile(&firsts, 0.95),
            percentile(&wholes, 0.5),
            percentile(&wholes, 0.95),
            load_text(),
        );
    }
}

// ---------------------------------------------------------------------------
// A flood of accepts against an established tunnel
// ---------------------------------------------------------------------------

/// The credentials of the one tunnel. The flooders never send a request.
const USER: &str = "bench";
const PASSWORD: &str = "bench-password";

/// `max_connections` for the regime below the cap: no flood here reaches it in its length.
const NO_CAP_REACHED: u32 = 10_000_000;

/// `max_connections` for the regime at the cap: the default, which production runs with.
const AT_CAP: u32 = 256;

/// How old a Retry token may get before a flooder asks for a new one. quinn-proto 0.11.19 accepts a
/// Retry token for 15 s (`retry_token_lifetime`), and answers an expired one with a
/// CONNECTION_CLOSE, not a Retry.
const TOKEN_REFRESH: Duration = Duration::from_secs(5);

/// How long a flooder waits for an answer to a full window before it counts the window lost.
const WINDOW_PATIENCE: Duration = Duration::from_millis(500);

/// The ClientHellos one flooder cycles through.
const HELLOS_PER_FLOODER: usize = 16;

/// What the flooders have done so far, shared with the sampler.
#[derive(Default)]
struct FloodCounts {
    /// Connection attempts sent: one first flight each.
    attempts: AtomicU64,
    /// Datagrams sent.
    datagrams: AtomicU64,
    /// Bytes sent.
    bytes: AtomicU64,
    /// Server connections that answered, told apart by the server's Source Connection ID on their
    /// Initial and Handshake packets. Each is an accept the server performed.
    accepted: AtomicU64,
    /// Retry packets received.
    retries: AtomicU64,
    /// Attempts sent with a Retry token.
    validated: AtomicU64,
    /// Times a flooder found its window full.
    window_full: AtomicU64,
}

/// One flooder's own cost, read on its thread.
struct FlooderEnd {
    cpu: Duration,
    wall: Duration,
}

/// What a flooder reads from the first packet of a server's long-header datagram.
struct ServerPacket<'a> {
    /// The long-header packet type: 0 Initial, 2 Handshake, 3 Retry.
    kind: u8,
    /// The server's Source Connection ID, which is one per server connection.
    scid: [u8; 8],
    /// The token of a Retry.
    retry_token: Option<&'a [u8]>,
}

/// The first packet of a server's long-header datagram, or `None` for anything else.
fn server_packet(datagram: &[u8]) -> Option<ServerPacket<'_>> {
    let first = *datagram.first()?;
    if first & 0x80 == 0 || datagram.get(1..5)? != [0, 0, 0, 1] {
        return None;
    }
    let kind = (first >> 4) & 0x03;
    let dcid_len = usize::from(*datagram.get(5)?);
    let at = 6 + dcid_len;
    let scid_len = usize::from(*datagram.get(at)?);
    let scid: [u8; 8] = datagram.get(at + 1..at + 1 + scid_len)?.try_into().ok()?;
    let token = if kind == 3 {
        Some(datagram.get(at + 1 + scid_len..datagram.len().checked_sub(TAG)?)?)
    } else {
        None
    };
    Some(ServerPacket {
        kind,
        scid,
        retry_token: token,
    })
}

/// One flooder: sends connection attempts to `server` from one socket as fast as the server
/// answers them, until `stop`.
///
/// Each attempt is a first flight with a new Destination Connection ID, so each lands on the
/// accept path as a new `Incoming`. The flooder keeps at most `window` attempts unanswered, so the
/// server's queue of waiting `Incoming` stays small and what is measured is the accept, not quinn's
/// refusal of a full queue. An attempt is answered by a Retry or by the first packet of a new
/// server connection. A Retry's token is used for every later attempt until it is
/// [`TOKEN_REFRESH`] old: quinn binds a Retry token to the client's address and port and not to the
/// Destination Connection ID (`IncomingToken::from_header`), so one token validates any number of
/// attempts. Below the cap the server sends no Retry and every attempt is accepted without a token.
fn flooder(
    server: SocketAddr,
    hellos: Vec<Vec<u8>>,
    scid: [u8; 8],
    window: u64,
    keys_of: Arc<dyn quicapi::crypto::ServerConfig>,
    counts: Arc<FloodCounts>,
    stop: Arc<AtomicBool>,
) -> FlooderEnd {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a flooder socket");
    // As large as the system allows, up to 4 MiB: the server's flights to this socket are what
    // tells an answered attempt, and a datagram the socket drops is an answer missed.
    let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(4 << 20);
    socket.set_nonblocking(true).expect("a nonblocking socket");
    let base = u64::from_be_bytes(random_id());
    let mut buf = vec![0u8; 65536];
    let mut seen: HashSet<[u8; 8]> = HashSet::new();
    let mut token: Option<(Vec<u8>, Instant)> = None;
    let mut sent = 0u64;
    let mut answered = 0u64;
    let mut forgiven = 0u64;
    let mut full_since: Option<Instant> = None;

    let cpu = thread_cpu();
    let started = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        while let Ok(read) = socket.recv(&mut buf) {
            let Some(packet) = server_packet(&buf[..read]) else {
                continue;
            };
            if let Some(retry_token) = packet.retry_token {
                counts.retries.fetch_add(1, Ordering::Relaxed);
                token = Some((retry_token.to_vec(), Instant::now()));
                answered += 1;
            } else if (packet.kind == 0 || packet.kind == 2) && seen.insert(packet.scid) {
                counts.accepted.fetch_add(1, Ordering::Relaxed);
                answered += 1;
            }
        }
        if sent.saturating_sub(answered + forgiven) >= window {
            let since = *full_since.get_or_insert_with(|| {
                counts.window_full.fetch_add(1, Ordering::Relaxed);
                Instant::now()
            });
            if since.elapsed() < WINDOW_PATIENCE {
                std::thread::sleep(Duration::from_micros(100));
                continue;
            }
            forgiven = sent.saturating_sub(answered);
        }
        full_since = None;

        if token
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() >= TOKEN_REFRESH)
        {
            token = None;
        }
        let dcid = base.wrapping_add(sent).to_be_bytes();
        let keys = initial_keys(keys_of.as_ref(), &dcid);
        let hello = &hellos[(sent % hellos.len() as u64) as usize];
        let carried = token.as_ref().map_or(&[][..], |(t, _)| t.as_slice());
        for datagram in first_flight(&keys, &dcid, &scid, carried, hello) {
            // A full send buffer drops the datagram, as a real path would.
            if socket.send_to(&datagram, server).is_ok() {
                counts.datagrams.fetch_add(1, Ordering::Relaxed);
                counts
                    .bytes
                    .fetch_add(datagram.len() as u64, Ordering::Relaxed);
            }
        }
        if token.is_some() {
            counts.validated.fetch_add(1, Ordering::Relaxed);
        }
        counts.attempts.fetch_add(1, Ordering::Relaxed);
        sent += 1;
    }
    FlooderEnd {
        cpu: thread_cpu().saturating_sub(cpu),
        wall: started.elapsed(),
    }
}

/// A TCP target that writes [`SOURCE_SIGNAL`], waits for the client's, and then writes without end
/// at `bits_per_second`, or as fast as the socket takes bytes when it is 0.
///
/// Paced in 10 ms quanta, and a quantum the socket did not take in its turn is skipped rather than
/// sent later, so a stall shows in the client's samples instead of being made up afterwards.
async fn spawn_endless_source(bits_per_second: u64) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind source");
    let addr = listener.local_addr().expect("source address");
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut signal = [0u8; 1];
        if socket.write_all(&SOURCE_SIGNAL).await.is_err()
            || socket.read_exact(&mut signal).await.is_err()
        {
            return;
        }
        if bits_per_second == 0 {
            let chunk = vec![0x5au8; 64 * 1024];
            while socket.write_all(&chunk).await.is_ok() {}
            return;
        }
        let quantum = vec![0x5au8; (bits_per_second / 8 / 100).max(1) as usize];
        let mut ticks = tokio::time::interval(Duration::from_millis(10));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if socket.write_all(&quantum).await.is_err() {
                return;
            }
        }
    });
    addr
}

/// One sample of the run, taken every 100 ms.
#[derive(Clone, Copy)]
struct Sample {
    at: Duration,
    tunnel_bytes: u64,
    open_connections: usize,
    proxy_cpu: Option<Duration>,
    attempts: u64,
    accepted: u64,
    retries: u64,
}

/// What one phase of a run shows, from its samples.
struct Phase {
    name: &'static str,
    samples: Vec<Sample>,
}

impl Phase {
    /// The phase's line: the tunnel's throughput (mean over the phase, and the minimum, 5th
    /// percentile and median of the 100 ms samples), the server's CPU in cores, the accepts the
    /// flooders saw per second, and the server's open connections at its end.
    fn line(&self, run: &str) -> String {
        let (Some(first), Some(last)) = (self.samples.first(), self.samples.last()) else {
            return format!("bench accept_flood {run}, {}: no samples", self.name);
        };
        let seconds = (last.at - first.at).as_secs_f64();
        let mbit = |bytes: u64, over: f64| bytes as f64 * 8.0 / over / 1e6;
        let rates = sorted(
            self.samples
                .windows(2)
                .map(|w| {
                    mbit(
                        w[1].tunnel_bytes - w[0].tunnel_bytes,
                        (w[1].at - w[0].at).as_secs_f64(),
                    )
                })
                .collect(),
        );
        let stalls = rates.iter().filter(|rate| **rate == 0.0).count();
        let cores = match (first.proxy_cpu, last.proxy_cpu) {
            (Some(a), Some(b)) => format!("{:.2}", (b - a).as_secs_f64() / seconds),
            _ => "unread".to_owned(),
        };
        format!(
            "bench accept_flood {run}, {}: {seconds:.1} s; tunnel mean {:.1} Mbit/s, 100 ms \
             samples min {:.1} p5 {:.1} median {:.1}, {stalls} of {} samples with no byte; \
             server cpu {cores} cores; accepts {:.0}/s, retries {:.0}/s, attempts {:.0}/s; \
             open connections {} at the end",
            self.name,
            mbit(last.tunnel_bytes - first.tunnel_bytes, seconds),
            percentile(&rates, 0.0),
            percentile(&rates, 0.05),
            percentile(&rates, 0.5),
            rates.len(),
            (last.accepted - first.accepted) as f64 / seconds,
            (last.retries - first.retries) as f64 / seconds,
            (last.attempts - first.attempts) as f64 / seconds,
            last.open_connections,
        )
    }
}

/// The ML-DSA-87 certificate and key files of a server, and the `[server]` lines naming them.
fn ml_dsa_files(dir: &TempDir) -> (String, [u8; 32]) {
    let (cert, key) = self_signed(&rcgen::PKCS_ML_DSA_87);
    let (cert_path, key_path) = (
        dir.path().join("ml-dsa.pem"),
        dir.path().join("ml-dsa-key.pem"),
    );
    std::fs::write(&cert_path, cert.pem()).expect("write the certificate");
    std::fs::write(&key_path, key.serialize_pem()).expect("write the key");
    (
        format!(
            "ml_dsa_cert = \"{}\"\nml_dsa_key = \"{}\"\n",
            cert_path.display(),
            key_path.display()
        ),
        fingerprint(cert.der()),
    )
}

/// One run: a server with `max_connections`, one authenticated tunnel carrying a download, then
/// flooders for the flood's length, then the same time again with no flood.
async fn flood_run(kind: KeyType, regime: &str, max_connections: u32) {
    let flooders = env_u64("VOLTO_BENCH_FLOODERS", 2).max(1);
    let flood = Duration::from_secs(env_u64("VOLTO_BENCH_FLOOD_SECONDS", 20).max(1));
    let before = Duration::from_secs(5);
    let after = Duration::from_secs(10);
    let window = env_u64("VOLTO_BENCH_FLOOD_WINDOW", 64).max(1);
    let rate = env_u64("VOLTO_BENCH_TUNNEL_MBIT", 200) * 1_000_000;
    let run = format!("{}, {regime}", kind.name());

    let dir = TempDir::new("accept-flood");
    let (ml_dsa_lines, ml_dsa_pin) = match kind {
        KeyType::MlDsa87 => {
            let (lines, pin) = ml_dsa_files(&dir);
            (lines, Some(pin))
        }
        _ => (String::new(), None),
    };
    let server = start_proxy(&format!(
        "{ml_dsa_lines}[security]\nallow_private_networks = true\n[limits]\nmax_connections = \
         {max_connections}\n{}",
        auth_section(&[(USER, PASSWORD)])
    ));
    // `TestServer`'s certificate: rcgen's default key, ECDSA P-384 since rcgen 0.14.11.
    let settings = match ml_dsa_pin {
        Some(pin) => ClientSettings::ml_dsa(pin),
        None => ClientSettings::new(fingerprint(server.ca.as_ref())),
    };

    let target = spawn_endless_source(rate).await;
    let mut client = H3Client::connect(&server).await;
    let mut stream = open_tcp_tunnel_as(&mut client, &target.to_string(), USER, PASSWORD).await;
    let signal = read_at_least(&mut stream, SOURCE_SIGNAL.len()).await;
    assert_eq!(signal[..], SOURCE_SIGNAL, "the target is connected");
    stream
        .send_data(Bytes::from_static(&SOURCE_SIGNAL))
        .await
        .expect("start the download");
    let tunnel_bytes = Arc::new(AtomicU64::new(0));
    let reader = tokio::spawn({
        let tunnel_bytes = tunnel_bytes.clone();
        async move {
            while let Ok(Some(chunk)) = stream.recv_data().await {
                tunnel_bytes.fetch_add(chunk.remaining() as u64, Ordering::Relaxed);
            }
        }
    });

    // The flooders' material, made before the clock starts: each flooder's Source Connection ID,
    // and ClientHellos that carry it as their transport parameter.
    let keys_of = common::nameless_crypto();
    let material: Vec<([u8; 8], Vec<Vec<u8>>)> = (0..flooders)
        .map(|_| {
            let scid = random_id();
            let params = client_parameters(&scid);
            let hellos = (0..HELLOS_PER_FLOODER)
                .map(|_| client_hello(&settings, &params))
                .collect();
            (scid, hellos)
        })
        .collect();
    let per_attempt_datagrams = {
        let (scid, hellos) = &material[0];
        first_flight(
            &initial_keys(keys_of.as_ref(), &[0; 8]),
            &[0; 8],
            scid,
            &[],
            &hellos[0],
        )
        .len()
    };

    let counts = Arc::new(FloodCounts::default());
    let stop = Arc::new(AtomicBool::new(false));
    let rss_before = max_rss_bytes();
    let load_start = load_text();
    println!(
        "bench accept_flood {run}: max_connections {max_connections}, {flooders} flooders, \
         window {window}, tunnel paced at {} Mbit/s, ClientHello {} bytes in {} datagrams of \
         {INITIAL_DATAGRAM} bytes without a token; {load_start}",
        rate / 1_000_000,
        material[0].1[0].len(),
        per_attempt_datagrams,
    );

    let start = Instant::now();
    let mut samples = Vec::new();
    let mut ticks = tokio::time::interval(Duration::from_millis(100));
    let mut handles = Vec::new();
    let mut material = Some(material);
    let mut flood_ended_at = None;
    loop {
        ticks.tick().await;
        let at = start.elapsed();
        samples.push(Sample {
            at,
            tunnel_bytes: tunnel_bytes.load(Ordering::Relaxed),
            open_connections: server.open_connections(),
            proxy_cpu: proxy_cpu_total(),
            attempts: counts.attempts.load(Ordering::Relaxed),
            accepted: counts.accepted.load(Ordering::Relaxed),
            retries: counts.retries.load(Ordering::Relaxed),
        });
        if at >= before
            && let Some(material) = material.take()
        {
            for (scid, hellos) in material {
                let (counts, stop, keys_of) = (counts.clone(), stop.clone(), keys_of.clone());
                let to = server.addr;
                handles.push(std::thread::spawn(move || {
                    flooder(to, hellos, scid, window, keys_of, counts, stop)
                }));
            }
        }
        if at >= before + flood && flood_ended_at.is_none() {
            stop.store(true, Ordering::Relaxed);
            flood_ended_at = Some(at);
        }
        if at >= before + flood + after {
            break;
        }
    }
    let ends: Vec<FlooderEnd> = handles
        .into_iter()
        .map(|handle| handle.join().expect("a flooder"))
        .collect();
    let load_end = load_text();
    let rss_growth = max_rss_bytes().saturating_sub(rss_before);

    let split = |from: Duration, to: Duration| -> Vec<Sample> {
        samples
            .iter()
            .copied()
            .filter(|s| s.at >= from && s.at <= to)
            .collect()
    };
    let flood_end = flood_ended_at.expect("the flood ended");
    let phases = [
        Phase {
            name: "before",
            samples: split(Duration::ZERO, before),
        },
        Phase {
            name: "during",
            samples: split(before + Duration::from_millis(100), flood_end),
        },
        Phase {
            name: "after",
            samples: split(flood_end, before + flood + after),
        },
    ];
    for phase in &phases {
        println!("{}; {load_end}", phase.line(&run));
    }

    let flooder_cpu: f64 = ends.iter().map(|end| end.cpu.as_secs_f64()).sum();
    let flooder_wall: f64 =
        ends.iter().map(|end| end.wall.as_secs_f64()).sum::<f64>() / ends.len() as f64;
    let attempts = counts.attempts.load(Ordering::Relaxed);
    let accepted = counts.accepted.load(Ordering::Relaxed);
    let bytes = counts.bytes.load(Ordering::Relaxed);
    let during = &phases[1].samples;
    let (Some(first), Some(last)) = (during.first(), during.last()) else {
        panic!("no samples during the flood");
    };
    let accept_rate = (last.accepted - first.accepted) as f64 / (last.at - first.at).as_secs_f64();
    let bytes_per_attempt = bytes as f64 / attempts.max(1) as f64;
    println!(
        "bench accept_flood {run}, flooders: {attempts} attempts ({} with a Retry token), \
         {accepted} accepts seen, {} Retry packets, window full {} times; flooder cpu {:.2} s \
         over {:.1} s each, {:.0} accepts per flooder cpu-second; {:.0} bytes per attempt on \
         the wire, so the accept rate during the flood ({accept_rate:.0}/s) needs {:.1} Mbit/s of \
         client Initials (UDP payload); peak resident set grew by {} MiB; {load_end}",
        counts.validated.load(Ordering::Relaxed),
        counts.retries.load(Ordering::Relaxed),
        counts.window_full.load(Ordering::Relaxed),
        flooder_cpu,
        flooder_wall,
        accepted as f64 / flooder_cpu.max(1e-9),
        bytes_per_attempt,
        accept_rate * bytes_per_attempt * 8.0 / 1e6,
        rss_growth >> 20,
    );

    // One line per second, for reading the run's shape.
    let mut timeline = String::new();
    for pair in samples.chunks(10).collect::<Vec<_>>().windows(2) {
        let (a, b) = (pair[0][0], pair[1][0]);
        let seconds = (b.at - a.at).as_secs_f64();
        let cores = match (a.proxy_cpu, b.proxy_cpu) {
            (Some(x), Some(y)) => format!("{:.2}", (y - x).as_secs_f64() / seconds),
            _ => "-".to_owned(),
        };
        timeline.push_str(&format!(
            "\nbench accept_flood {run}, t={:>4.1}s: tunnel {:>7.1} Mbit/s, accepts {:>6.0}/s, \
             open {:>6}, server cpu {cores} cores",
            a.at.as_secs_f64(),
            (b.tunnel_bytes - a.tunnel_bytes) as f64 * 8.0 / seconds / 1e6,
            (b.accepted - a.accepted) as f64 / seconds,
            b.open_connections,
        ));
    }
    println!("{}", timeline.trim_start());

    reader.abort();
    drop(client);
    drop(server);
    // The server's half-open connections end with their handshake deadline or the abort of its
    // accept loop, on the shared proxy runtime; this gives the next run a quieter start.
    tokio::time::sleep(Duration::from_secs(5)).await;
}

/// A flood of connection attempts that complete address validation, against one established and
/// authenticated tunnel carrying a download, in two regimes: below `max_connections`, where each
/// attempt is accepted and then idles, and at the cap, where each validated attempt evicts the
/// oldest connection that has not authenticated (D80) and is accepted.
///
/// One server on loopback with real sockets, on its own runtime; the tunnel's client and target on
/// the test's runtime; each flooder on a thread of its own. Run with the P-384 certificate, and
/// with an ML-DSA-87 chain and a ClientHello that asks for it unless `VOLTO_BENCH_FLOOD_ML_DSA=0`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_accept_flood() {
    let _bench = begin("accept_flood");
    let ml_dsa = env_u64("VOLTO_BENCH_FLOOD_ML_DSA", 1) != 0;
    let regimes: [(&str, u32); 2] = [("below the cap", NO_CAP_REACHED), ("at the cap", AT_CAP)];
    for (regime, max_connections) in regimes {
        flood_run(KeyType::P384, regime, max_connections).await;
        if ml_dsa {
            flood_run(KeyType::MlDsa87, regime, max_connections).await;
        }
    }
}
