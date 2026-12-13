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
use crate::confine::{Place, server_cpu_sets};
use crate::measure::{load_average, max_rss_bytes};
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

/// How far a paced flooder may fall behind its schedule before it gives up the attempts it missed.
const PACE_SLACK: Duration = Duration::from_millis(50);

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
///
/// With `rate`, attempts leave at that many a second, evenly spaced, and the window still applies.
/// A flooder that falls more than [`PACE_SLACK`] behind its schedule drops the attempts it missed
/// rather than sending them in a burst.
#[allow(clippy::too_many_arguments)]
fn flooder(
    server: SocketAddr,
    hellos: Vec<Vec<u8>>,
    scid: [u8; 8],
    window: u64,
    rate: Option<f64>,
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

    let spacing = rate.map(|rate| Duration::from_secs_f64(1.0 / rate.max(1e-3)));
    let mut due = Instant::now();

    let cpu = thread_cpu();
    let started = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if let Some(spacing) = spacing {
            let now = Instant::now();
            if now < due {
                // The wait is at most one spacing, so `stop` is read again soon.
                std::thread::sleep((due - now).min(Duration::from_millis(20)));
                continue;
            }
            due = if now - due > PACE_SLACK { now } else { due } + spacing;
        }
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
    server_cpu: Option<Duration>,
    attempts: u64,
    accepted: u64,
    retries: u64,
}

/// What the samples of one phase show.
struct Stats {
    seconds: f64,
    /// The tunnel's mean over the phase, Mbit/s.
    mean: f64,
    /// The tunnel's rate in each 100 ms sample, Mbit/s, ascending.
    rates: Vec<f64>,
    /// The server's CPU, in cores, if its threads could be read.
    cores: Option<f64>,
    accepts: f64,
    retries: f64,
    attempts: f64,
    open_at_end: usize,
}

impl Stats {
    fn of(samples: &[Sample]) -> Option<Self> {
        let (first, last) = (samples.first()?, samples.last()?);
        let seconds = (last.at - first.at).as_secs_f64();
        if seconds <= 0.0 {
            return None;
        }
        let mbit = |bytes: u64, over: f64| bytes as f64 * 8.0 / over / 1e6;
        let rates = sorted(
            samples
                .windows(2)
                .map(|w| {
                    mbit(
                        w[1].tunnel_bytes - w[0].tunnel_bytes,
                        (w[1].at - w[0].at).as_secs_f64(),
                    )
                })
                .collect(),
        );
        let cores = match (first.server_cpu, last.server_cpu) {
            (Some(a), Some(b)) => Some(b.saturating_sub(a).as_secs_f64() / seconds),
            _ => None,
        };
        Some(Self {
            seconds,
            mean: mbit(last.tunnel_bytes - first.tunnel_bytes, seconds),
            rates,
            cores,
            accepts: (last.accepted - first.accepted) as f64 / seconds,
            retries: (last.retries - first.retries) as f64 / seconds,
            attempts: (last.attempts - first.attempts) as f64 / seconds,
            open_at_end: last.open_connections,
        })
    }

    fn cores_text(&self) -> String {
        self.cores
            .map_or_else(|| "unread".to_owned(), |cores| format!("{cores:.2}"))
    }

    /// The 100 ms samples under `limit` Mbit/s.
    fn under(&self, limit: f64) -> usize {
        self.rates.iter().filter(|rate| **rate < limit).count()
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

/// What one run is asked to do.
struct Run {
    kind: KeyType,
    max_connections: u32,
    before: Duration,
    flood: Duration,
    after: Duration,
    flooders: u64,
    window: u64,
    /// The tunnel's download rate in bits a second, 0 for as fast as it goes.
    tunnel_bits: u64,
    /// The flooders' attempts a second together, `None` for as fast as the server answers.
    flood_rate: Option<u64>,
    /// Whether the run takes the echo and newcomer probes.
    probes: bool,
}

/// What one run measured.
struct Outcome {
    samples: Vec<Sample>,
    flood_end: Duration,
    ends: Vec<FlooderEnd>,
    counts: Arc<FloodCounts>,
    /// One echo through the tunnel's connection every 200 ms: when it was sent and its round trip,
    /// or `None` when no answer came within [`ECHO_PATIENCE`].
    echoes: Vec<(Duration, Option<Duration>)>,
    /// One new client a second during the flood: when it started and how long it took to a 200
    /// for an authenticated CONNECT, or why it got none.
    newcomers: Vec<(Duration, Result<Duration, String>)>,
    hello_len: usize,
    datagrams_per_attempt: usize,
    rss_growth: u64,
    affinity: String,
}

impl Outcome {
    /// The samples from `from` to `to`.
    fn between(&self, from: Duration, to: Duration) -> Vec<Sample> {
        self.samples
            .iter()
            .copied()
            .filter(|s| s.at >= from && s.at <= to)
            .collect()
    }

    /// The samples of the three phases.
    fn phases(&self, run: &Run) -> [Vec<Sample>; 3] {
        [
            self.between(Duration::ZERO, run.before),
            self.between(run.before + Duration::from_millis(100), self.flood_end),
            self.between(self.flood_end, run.before + run.flood + run.after),
        ]
    }

    /// The echo round trips sent from `from` to `to`, in ms ascending, and how many got no answer.
    fn echoes_between(&self, from: Duration, to: Duration) -> (Vec<f64>, usize) {
        let inside = self.echoes.iter().filter(|(at, _)| *at >= from && *at < to);
        let lost = inside.clone().filter(|(_, rtt)| rtt.is_none()).count();
        let times = inside
            .filter_map(|(_, rtt)| rtt.map(|rtt| rtt.as_secs_f64() * 1e3))
            .collect();
        (sorted(times), lost)
    }
}

/// How long an echo waits for its answer before it counts as lost.
const ECHO_PATIENCE: Duration = Duration::from_secs(2);

/// How long a newcomer has for its handshake, and again for its CONNECT's answer.
const NEWCOMER_PATIENCE: Duration = Duration::from_secs(3);

/// The bytes of one echo.
const ECHO_LEN: usize = 32;

/// One honest new client: a fresh endpoint with no token, its QUIC and HTTP/3 handshakes, then a
/// CONNECT with the credentials to `target`, answered 200.
async fn newcomer(server: &common::TestServer, target: SocketAddr) -> Result<(), String> {
    let mut client = H3Client::try_connect_within(server, NEWCOMER_PATIENCE)
        .await
        .map_err(|error| format!("handshake: {error}"))?;
    // A request that fails on a closed connection is told by the close: its code and reason.
    let closed = |client: &H3Client, step: &str, error: String| match client.quic.close_reason() {
        Some(quicapi::ConnectionError::ApplicationClosed(close)) => format!(
            "{step}: application close {} {:?}",
            close.error_code,
            String::from_utf8_lossy(&close.reason)
        ),
        Some(quicapi::ConnectionError::ConnectionClosed(close)) => format!(
            "{step}: transport close {} {:?}",
            close.error_code,
            String::from_utf8_lossy(&close.reason)
        ),
        Some(other) => format!("{step}: {other}"),
        None => format!("{step}: {error}"),
    };
    let request = common::authorized_connect(&target.to_string(), USER, PASSWORD);
    let mut stream =
        match tokio::time::timeout(NEWCOMER_PATIENCE, client.send.send_request(request)).await {
            Err(_) => return Err("request: not sent in time".to_owned()),
            Ok(Err(error)) => return Err(closed(&client, "request", format!("{error:?}"))),
            Ok(Ok(stream)) => stream,
        };
    let response = match tokio::time::timeout(NEWCOMER_PATIENCE, stream.recv_response()).await {
        Err(_) => return Err("answer: none in time".to_owned()),
        Ok(Err(error)) => return Err(closed(&client, "answer", format!("{error:?}"))),
        Ok(Ok(response)) => response,
    };
    if response.status == volto::h3api::Status::OK {
        Ok(())
    } else {
        Err(format!("answer: {:?}", response.status))
    }
}

/// One run on `place`: a server with `max_connections`, one authenticated tunnel carrying a
/// download, then flooders for the flood's length, then the after phase with no flood.
///
/// With probes, the tunnel's connection also carries a second CONNECT to an echo target, written
/// and read back every 200 ms, and during the flood a new client connects and authenticates once a
/// second.
async fn run_flood(place: &Place, run: &Run) -> Outcome {
    let dir = TempDir::new("accept-flood");
    let (ml_dsa_lines, ml_dsa_pin) = match run.kind {
        KeyType::MlDsa87 => {
            let (lines, pin) = ml_dsa_files(&dir);
            (lines, Some(pin))
        }
        _ => (String::new(), None),
    };
    let server = Arc::new(place.start(&format!(
        "{ml_dsa_lines}[security]\nallow_private_networks = true\n[limits]\nmax_connections = \
         {}\n{}",
        run.max_connections,
        auth_section(&[(USER, PASSWORD)])
    )));
    // `TestServer`'s certificate: rcgen's default key, ECDSA P-384 since rcgen 0.14.11.
    let settings = match ml_dsa_pin {
        Some(pin) => ClientSettings::ml_dsa(pin),
        None => ClientSettings::new(fingerprint(server.ca.as_ref())),
    };

    let target = spawn_endless_source(run.tunnel_bits).await;
    let echo_target = common::spawn_echo_target().await;
    let mut client = H3Client::connect(&server).await;
    let mut stream = open_tcp_tunnel_as(&mut client, &target.to_string(), USER, PASSWORD).await;
    let signal = read_at_least(&mut stream, SOURCE_SIGNAL.len()).await;
    assert_eq!(signal[..], SOURCE_SIGNAL, "the target is connected");
    let echo_stream = if run.probes {
        Some(open_tcp_tunnel_as(&mut client, &echo_target.to_string(), USER, PASSWORD).await)
    } else {
        None
    };

    let start = Instant::now();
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
    let echoes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let echoer = echo_stream.map(|mut echo| {
        let echoes = echoes.clone();
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(Duration::from_millis(200));
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                let at = start.elapsed();
                let sent = Instant::now();
                if echo
                    .send_data(Bytes::from_static(&[0x45; ECHO_LEN]))
                    .await
                    .is_err()
                {
                    return;
                }
                let answered = tokio::time::timeout(ECHO_PATIENCE, async {
                    let mut read = 0;
                    while read < ECHO_LEN {
                        match echo.recv_data().await {
                            Ok(Some(chunk)) => read += chunk.remaining(),
                            _ => return false,
                        }
                    }
                    true
                })
                .await;
                let rtt = matches!(answered, Ok(true)).then(|| sent.elapsed());
                echoes.lock().expect("the echoes").push((at, rtt));
                if !matches!(answered, Ok(true)) {
                    // The stream may hold a late answer, which would be read as the next one's.
                    return;
                }
            }
        })
    });

    // The flooders' material, made before the flood starts: each flooder's Source Connection ID,
    // and ClientHellos that carry it as their transport parameter.
    let keys_of = common::nameless_crypto();
    let material: Vec<([u8; 8], Vec<Vec<u8>>)> = (0..run.flooders)
        .map(|_| {
            let scid = random_id();
            let params = client_parameters(&scid);
            let hellos = (0..HELLOS_PER_FLOODER)
                .map(|_| client_hello(&settings, &params))
                .collect();
            (scid, hellos)
        })
        .collect();
    let hello_len = material[0].1[0].len();
    let datagrams_per_attempt = {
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
    let mut affinity = None;

    let counts = Arc::new(FloodCounts::default());
    let stop = Arc::new(AtomicBool::new(false));
    let rss_before = max_rss_bytes();
    let per_flooder = run.flood_rate.map(|rate| rate as f64 / run.flooders as f64);
    let mut samples = Vec::new();
    let mut ticks = tokio::time::interval(Duration::from_millis(100));
    let mut handles = Vec::new();
    let mut probes = Vec::new();
    let mut next_probe = run.before;
    let mut material = Some(material);
    let mut flood_end = None;
    loop {
        ticks.tick().await;
        let at = start.elapsed();
        samples.push(Sample {
            at,
            tunnel_bytes: tunnel_bytes.load(Ordering::Relaxed),
            open_connections: server.open_connections(),
            server_cpu: place.cpu(),
            attempts: counts.attempts.load(Ordering::Relaxed),
            accepted: counts.accepted.load(Ordering::Relaxed),
            retries: counts.retries.load(Ordering::Relaxed),
        });
        if at >= run.before
            && let Some(material) = material.take()
        {
            for (scid, hellos) in material {
                let (counts, stop, keys_of) = (counts.clone(), stop.clone(), keys_of.clone());
                let (to, window) = (server.addr, run.window);
                handles.push(
                    std::thread::Builder::new()
                        .name("flooder".to_owned())
                        .spawn(move || {
                            flooder(to, hellos, scid, window, per_flooder, keys_of, counts, stop)
                        })
                        .expect("start a flooder"),
                );
            }
            // Read once the flooders run, so that their threads are in it.
            affinity = Some(place.affinity());
        }
        if run.probes && flood_end.is_none() && at >= next_probe {
            next_probe = at + Duration::from_secs(1);
            let server = server.clone();
            probes.push(tokio::spawn(async move {
                let started = Instant::now();
                let result = newcomer(&server, echo_target).await;
                (at, result.map(|()| started.elapsed()))
            }));
        }
        if at >= run.before + run.flood && flood_end.is_none() {
            stop.store(true, Ordering::Relaxed);
            flood_end = Some(at);
        }
        if at >= run.before + run.flood + run.after {
            break;
        }
    }
    let ends: Vec<FlooderEnd> = handles
        .into_iter()
        .map(|handle| handle.join().expect("a flooder"))
        .collect();
    let mut newcomers = Vec::new();
    for probe in probes {
        newcomers.push(
            probe.await.unwrap_or_else(|error| {
                (Duration::ZERO, Err(format!("the probe failed: {error}")))
            }),
        );
    }
    let rss_growth = max_rss_bytes().saturating_sub(rss_before);

    reader.abort();
    if let Some(echoer) = echoer {
        echoer.abort();
    }
    drop(client);
    drop(server);
    let echoes = std::mem::take(&mut *echoes.lock().expect("the echoes"));
    Outcome {
        samples,
        flood_end: flood_end.expect("the flood ended"),
        ends,
        counts,
        echoes,
        newcomers,
        hello_len,
        datagrams_per_attempt,
        rss_growth,
        affinity: affinity.unwrap_or_else(|| "affinity: not read".to_owned()),
    }
}

/// The place `bench_accept_flood` runs its server on: confined to the first CPU list of
/// `VOLTO_BENCH_SERVER_CPUS` when it is set, the shared proxy runtime otherwise.
fn flood_place() -> Place {
    match server_cpu_sets().and_then(|sets| sets.into_iter().next()) {
        Some(cpus) => Place::confined(&cpus),
        None => Place::shared(),
    }
}

/// One run of `bench_accept_flood`, with its lines: the three phases, the flooders, and a
/// timeline of one line a second.
async fn flood_run(kind: KeyType, regime: &str, max_connections: u32) {
    let run = Run {
        kind,
        max_connections,
        before: Duration::from_secs(5),
        flood: Duration::from_secs(env_u64("VOLTO_BENCH_FLOOD_SECONDS", 20).max(1)),
        after: Duration::from_secs(10),
        flooders: env_u64("VOLTO_BENCH_FLOODERS", 2).max(1),
        window: env_u64("VOLTO_BENCH_FLOOD_WINDOW", 64).max(1),
        tunnel_bits: env_u64("VOLTO_BENCH_TUNNEL_MBIT", 200) * 1_000_000,
        flood_rate: flood_rate(),
        probes: false,
    };
    let name = format!("{}, {regime}", kind.name());
    let place = flood_place();
    println!(
        "bench accept_flood {name}: max_connections {max_connections}, {} flooders, window {}, \
         flood rate {}, tunnel paced at {} Mbit/s, {}; {}",
        run.flooders,
        run.window,
        rate_text(run.flood_rate),
        run.tunnel_bits / 1_000_000,
        place.label(),
        load_text(),
    );
    let outcome = run_flood(&place, &run).await;
    println!("bench accept_flood {name}: {}", outcome.affinity);
    println!(
        "bench accept_flood {name}: ClientHello {} bytes in {} datagrams of {INITIAL_DATAGRAM} \
         bytes without a token",
        outcome.hello_len, outcome.datagrams_per_attempt
    );
    let load_end = load_text();
    for (phase, samples) in ["before", "during", "after"]
        .into_iter()
        .zip(outcome.phases(&run))
    {
        let Some(stats) = Stats::of(&samples) else {
            println!("bench accept_flood {name}, {phase}: no samples");
            continue;
        };
        println!(
            "bench accept_flood {name}, {phase}: {:.1} s; tunnel mean {:.1} Mbit/s, 100 ms \
             samples min {:.1} p5 {:.1} median {:.1}, {} of {} samples with no byte; server cpu \
             {} cores; accepts {:.0}/s, retries {:.0}/s, attempts {:.0}/s; open connections {} \
             at the end; {load_end}",
            stats.seconds,
            stats.mean,
            percentile(&stats.rates, 0.0),
            percentile(&stats.rates, 0.05),
            percentile(&stats.rates, 0.5),
            stats.rates.iter().filter(|rate| **rate == 0.0).count(),
            stats.rates.len(),
            stats.cores_text(),
            stats.accepts,
            stats.retries,
            stats.attempts,
            stats.open_at_end,
        );
    }

    let counts = &outcome.counts;
    let flooder_cpu: f64 = outcome.ends.iter().map(|end| end.cpu.as_secs_f64()).sum();
    let flooder_wall: f64 = outcome
        .ends
        .iter()
        .map(|end| end.wall.as_secs_f64())
        .sum::<f64>()
        / outcome.ends.len() as f64;
    let attempts = counts.attempts.load(Ordering::Relaxed);
    let accepted = counts.accepted.load(Ordering::Relaxed);
    let bytes = counts.bytes.load(Ordering::Relaxed);
    let accept_rate = Stats::of(&outcome.phases(&run)[1]).map_or(0.0, |stats| stats.accepts);
    let bytes_per_attempt = bytes as f64 / attempts.max(1) as f64;
    println!(
        "bench accept_flood {name}, flooders: {attempts} attempts ({} with a Retry token), \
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
        outcome.rss_growth >> 20,
    );

    // One line per second, for reading the run's shape.
    let mut timeline = String::new();
    for pair in outcome.samples.chunks(10).collect::<Vec<_>>().windows(2) {
        let (a, b) = (pair[0][0], pair[1][0]);
        let seconds = (b.at - a.at).as_secs_f64();
        let cores = match (a.server_cpu, b.server_cpu) {
            (Some(x), Some(y)) => format!("{:.2}", y.saturating_sub(x).as_secs_f64() / seconds),
            _ => "-".to_owned(),
        };
        timeline.push_str(&format!(
            "\nbench accept_flood {name}, t={:>4.1}s: tunnel {:>7.1} Mbit/s, accepts {:>6.0}/s, \
             open {:>6}, server cpu {cores} cores",
            a.at.as_secs_f64(),
            (b.tunnel_bytes - a.tunnel_bytes) as f64 * 8.0 / seconds / 1e6,
            (b.accepted - a.accepted) as f64 / seconds,
            b.open_connections,
        ));
    }
    println!("{}", timeline.trim_start());

    place.end();
    // The server's half-open connections end with their handshake deadline or the abort of its
    // accept loop; this gives the next run a quieter start.
    tokio::time::sleep(Duration::from_secs(5)).await;
}

/// `VOLTO_BENCH_FLOOD_RATE`: the flooders' attempts a second together, `None` when unset or 0.
fn flood_rate() -> Option<u64> {
    match env_u64("VOLTO_BENCH_FLOOD_RATE", 0) {
        0 => None,
        rate => Some(rate),
    }
}

/// An attempt rate as the lines write it.
fn rate_text(rate: Option<u64>) -> String {
    rate.map_or_else(|| "unpaced".to_owned(), |rate| format!("{rate}/s"))
}

/// A flood of connection attempts that complete address validation, against one established and
/// authenticated tunnel carrying a download, in two regimes: below `max_connections`, where each
/// attempt is accepted and then idles, and at the cap, where each validated attempt evicts the
/// oldest connection that has not authenticated (D80) and is accepted.
///
/// One server on loopback with real sockets, on its own runtime; the tunnel's client and target on
/// the test's runtime; each flooder on a thread of its own. Run with the P-384 certificate, and
/// with an ML-DSA-87 chain and a ClientHello that asks for it unless `VOLTO_BENCH_FLOOD_ML_DSA=0`.
/// `VOLTO_BENCH_SERVER_CPUS` confines the server ([`Place::confined`]), and
/// `VOLTO_BENCH_FLOOD_RATE` paces the flooders.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_accept_flood() {
    let _bench = begin("accept_flood");
    ignored_here_line("accept_flood");
    let ml_dsa = env_u64("VOLTO_BENCH_FLOOD_ML_DSA", 1) != 0;
    let regimes: [(&str, u32); 2] = [("below the cap", NO_CAP_REACHED), ("at the cap", AT_CAP)];
    for (regime, max_connections) in regimes {
        flood_run(KeyType::P384, regime, max_connections).await;
        if ml_dsa {
            flood_run(KeyType::MlDsa87, regime, max_connections).await;
        }
    }
}

/// Prints that `VOLTO_BENCH_SERVER_CPUS` pins nothing outside Linux, when it is set there.
fn ignored_here_line(bench: &str) {
    if !cfg!(target_os = "linux") && std::env::var_os("VOLTO_BENCH_SERVER_CPUS").is_some() {
        println!(
            "bench {bench}: VOLTO_BENCH_SERVER_CPUS pins nothing on {}: the server gets a runtime \
             with that many worker threads, not pinned",
            std::env::consts::OS
        );
    }
}

/// A list of whole numbers from the variable `name`, separated by commas, or `default`.
fn env_list(name: &str, default: &str) -> Vec<u64> {
    let text = std::env::var(name).unwrap_or_else(|_| default.to_owned());
    text.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            part.parse()
                .unwrap_or_else(|_| panic!("{name}={text:?} is not a list of whole numbers"))
        })
        .collect()
}

/// The tunnel's throughput against the flooders' attempt rate, at the cap of 256, with the server
/// given one CPU and then two.
///
/// One cell per tunnel rate, CPU set, key and attempt rate, each on a new server: the before phase,
/// the flood, the after phase. Each cell's line gives, for the flood phase: the tunnel's mean and
/// the 5th percentile and minimum of its 100 ms samples, how many samples were under half the paced
/// rate, the accepts and Retries a second, the server's CPU in cores, the echo round trip through
/// the tunnel's own connection (median, maximum, lost), and how many of the once-a-second new
/// clients got a 200 for an authenticated CONNECT, with their times (median, maximum).
///
/// Knobs: `VOLTO_BENCH_SERVER_CPUS` (CPU lists separated by `;`, default `0;0-1`; pinned on Linux
/// only), `VOLTO_BENCH_SWEEP_RATES` (attempts a second, 0 for unpaced, default
/// `50,100,200,400,800,1600,0`), `VOLTO_BENCH_SWEEP_TUNNEL_MBIT` (default `200,20`),
/// `VOLTO_BENCH_SWEEP_SECONDS` (before, flood and after, default `3,10,3`),
/// `VOLTO_BENCH_FLOOD_ML_DSA`, `VOLTO_BENCH_FLOODERS` and `VOLTO_BENCH_FLOOD_WINDOW`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_accept_sweep() {
    let _bench = begin("accept_sweep");
    ignored_here_line("accept_sweep");
    let sets = server_cpu_sets().unwrap_or_else(|| vec![vec![0], vec![0, 1]]);
    let rates = env_list("VOLTO_BENCH_SWEEP_RATES", "50,100,200,400,800,1600,0");
    let tunnels = env_list("VOLTO_BENCH_SWEEP_TUNNEL_MBIT", "200,20");
    let seconds = env_list("VOLTO_BENCH_SWEEP_SECONDS", "3,10,3");
    let [before, flood, after] = <[u64; 3]>::try_from(seconds)
        .expect("VOLTO_BENCH_SWEEP_SECONDS is three numbers: before, flood, after")
        .map(Duration::from_secs);
    let mut kinds = vec![KeyType::P384];
    if env_u64("VOLTO_BENCH_FLOOD_ML_DSA", 1) != 0 {
        kinds.push(KeyType::MlDsa87);
    }
    println!(
        "bench accept_sweep: max_connections {AT_CAP}, server CPU sets {sets:?}, keys {}, \
         attempt rates {rates:?} (0 is unpaced), tunnel {tunnels:?} Mbit/s, phases {before:?} \
         {flood:?} {after:?}; the figures are of the flood phase unless named before or after",
        kinds
            .iter()
            .map(|kind| kind.name())
            .collect::<Vec<_>>()
            .join(", "),
    );

    for &tunnel in &tunnels {
        for cpus in &sets {
            for &kind in &kinds {
                for &rate in &rates {
                    let run = Run {
                        kind,
                        max_connections: AT_CAP,
                        before,
                        flood,
                        after,
                        flooders: env_u64("VOLTO_BENCH_FLOODERS", 2).max(1),
                        window: env_u64("VOLTO_BENCH_FLOOD_WINDOW", 64).max(1),
                        tunnel_bits: tunnel * 1_000_000,
                        flood_rate: (rate > 0).then_some(rate),
                        probes: true,
                    };
                    sweep_cell(cpus, &run).await;
                }
            }
        }
    }
}

/// One cell of the sweep and its two lines: the affinity read back, and the figures.
async fn sweep_cell(cpus: &[usize], run: &Run) {
    let place = Place::confined(cpus);
    let cell = format!(
        "cpus {} {}, tunnel {} Mbit/s, rate {}",
        cpus.iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(","),
        run.kind.name(),
        run.tunnel_bits / 1_000_000,
        rate_text(run.flood_rate),
    );
    let outcome = run_flood(&place, run).await;
    place.end();
    println!("bench accept_sweep {cell}: {}", outcome.affinity);

    let [before, during, after] = outcome.phases(run).map(|samples| Stats::of(&samples));
    let Some(during) = during else {
        println!("bench accept_sweep {cell}: no samples during the flood");
        return;
    };
    let mean = |stats: &Option<Stats>| stats.as_ref().map_or(f64::NAN, |stats| stats.mean);
    let half = run.tunnel_bits as f64 / 2e6;
    let under = if run.tunnel_bits == 0 {
        "unpaced".to_owned()
    } else {
        format!(
            "{} of {} under {half:.0}",
            during.under(half),
            during.rates.len()
        )
    };
    let flood_from = run.before + Duration::from_millis(100);
    let (echo, lost) = outcome.echoes_between(flood_from, outcome.flood_end);
    let (echo_before, _) = outcome.echoes_between(Duration::ZERO, run.before);
    let succeeded = sorted(
        outcome
            .newcomers
            .iter()
            .filter_map(|(_, result)| result.as_ref().ok())
            .map(|time| time.as_secs_f64() * 1e3)
            .collect(),
    );
    // Each distinct reason once, cut short: the lines are read side by side.
    let mut failures: Vec<String> = outcome
        .newcomers
        .iter()
        .filter_map(|(_, result)| result.as_ref().err())
        .map(|why| why.chars().take(120).collect())
        .collect();
    failures.sort_unstable();
    failures.dedup();
    let before_cores = before
        .as_ref()
        .map_or_else(|| "unread".to_owned(), Stats::cores_text);
    println!(
        "bench accept_sweep {cell}: tunnel mean {:.1} Mbit/s (before {:.1}, after {:.1}), 100 ms \
         samples p5 {:.1} min {:.1}, {under}; accepts {:.0}/s, retries {:.0}/s, attempts {:.0}/s; \
         server cpu {} cores (before {before_cores}); echo rtt median {:.2} ms max {:.2} ms, {lost} \
         of {} lost (before: median {:.2} ms); newcomers {} of {} authenticated, median {:.0} ms \
         max {:.0} ms{}; {}",
        during.mean,
        mean(&before),
        mean(&after),
        percentile(&during.rates, 0.05),
        percentile(&during.rates, 0.0),
        during.accepts,
        during.retries,
        during.attempts,
        during.cores_text(),
        percentile(&echo, 0.5),
        percentile(&echo, 1.0),
        echo.len() + lost,
        percentile(&echo_before, 0.5),
        succeeded.len(),
        outcome.newcomers.len(),
        percentile(&succeeded, 0.5),
        percentile(&succeeded, 1.0),
        if failures.is_empty() {
            String::new()
        } else {
            format!(", failures: {}", failures.join(", "))
        },
        load_text(),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
}
