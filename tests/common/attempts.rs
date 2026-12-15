//! Connection attempts written by hand: a client's first flight of Initial packets, and a
//! CONNECTION_CLOSE in an Initial packet after it.
//!
//! For the tests that need a server to hold many attempts that their peer ended before it
//! acknowledged anything. Such an attempt leaves the server with no RTT sample, so quinn keeps it
//! for about three probe timeouts at the initial RTT, about 3 s, where a client that completed its
//! handshake on the loopback is kept for a few tens of milliseconds.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{BufMut, BytesMut};
use rustls::pki_types::CertificateDer;
use volto::quicapi;
use volto::tls::{ClientSettings, ProbeSession, probe_server_config};

/// The datagram size of every Initial here, the least a client's Initial datagram may be (RFC 9000
/// §14.1).
const INITIAL_DATAGRAM: usize = 1200;

/// The AEAD tag of the Initial keys (AES-128-GCM).
const TAG: usize = 16;

/// The most bytes a CRYPTO frame header takes here: the type, a two-byte offset and a two-byte
/// length.
const CRYPTO_HEADER: usize = 5;

/// Writes attempts on one server whose leaf certificate is `ca`, from one Source Connection ID.
pub struct Attempts {
    /// A server configuration of the same provider, for the Initial keys, which depend on the
    /// Destination Connection ID alone (RFC 9001 §5.2).
    keys_of: Arc<volto::tls::ServerConfig>,
    scid: [u8; 8],
    /// A `bauta`'s ClientHello with transport parameters that name `scid`, which quinn checks
    /// against the Source Connection ID of the Initial.
    hello: Vec<u8>,
}

impl Attempts {
    /// Attempts on a server whose leaf certificate is `ca`.
    pub fn new(ca: &CertificateDer<'static>) -> Self {
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("a certificate for the keys");
        let keys_of = probe_server_config(
            issued.cert.der(),
            &issued.signing_key.serialize_der(),
            None,
            None,
        )
        .expect("a server configuration");
        let fingerprint: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, ca)
            .as_ref()
            .try_into()
            .expect("a SHA-256 is 32 bytes");
        let scid = random_id();
        // RFC 9000 §18.2, initial_source_connection_id (0x0f), and nothing else.
        let mut parameters = vec![0x0f, 8];
        parameters.extend_from_slice(&scid);
        let mut session =
            ProbeSession::client(ClientSettings::new(fingerprint), "localhost", &parameters)
                .expect("a client session");
        let Ok([(0, hello)]) = <[_; 1]>::try_from(session.write()) else {
            panic!("a client's first flight is one ClientHello at the Initial level");
        };
        Self {
            keys_of,
            scid,
            hello,
        }
    }

    /// One attempt under a fresh Destination Connection ID: the datagrams of its first flight,
    /// then a datagram whose Initial packet carries a CONNECTION_CLOSE with NO_ERROR.
    ///
    /// quinn routes the close by the original Destination Connection ID, which it keeps for the
    /// connection (RFC 9000 §7.2), so the close needs nothing the server sent.
    pub fn ended(&self) -> (Vec<Vec<u8>>, Vec<u8>) {
        let dcid = random_id();
        let keys = quicapi::crypto::ServerConfig::initial_keys(
            self.keys_of.as_ref(),
            1,
            &quicapi::ConnectionId::new(&dcid),
        )
        .expect("QUIC version 1");
        let header = 1 + 4 + 1 + dcid.len() + 1 + self.scid.len() + 1;
        let room = INITIAL_DATAGRAM - header - 2 - 1 - TAG - CRYPTO_HEADER;
        let flight: Vec<Vec<u8>> = self
            .hello
            .chunks(room)
            .enumerate()
            .map(|(index, piece)| {
                let mut frame = BytesMut::with_capacity(piece.len() + CRYPTO_HEADER);
                frame.put_u8(0x06);
                volto::varint::put_varint(&mut frame, (index * room) as u64);
                volto::varint::put_varint(&mut frame, piece.len() as u64);
                frame.put_slice(piece);
                self.sealed(&keys, &dcid, index as u8, &frame)
            })
            .collect();
        // CONNECTION_CLOSE (0x1c): NO_ERROR, frame type 0, no reason phrase.
        let close = self.sealed(&keys, &dcid, flight.len() as u8, &[0x1c, 0, 0, 0]);
        (flight, close)
    }

    /// One client Initial packet alone in a datagram of [`INITIAL_DATAGRAM`] bytes: `dcid`, this
    /// writer's Source Connection ID, no token, the one-byte packet number `number`, then `frames`
    /// and PADDING, sealed with the client's Initial keys in `keys`.
    fn sealed(
        &self,
        keys: &quicapi::crypto::Keys,
        dcid: &[u8],
        number: u8,
        frames: &[u8],
    ) -> Vec<u8> {
        let mut packet = BytesMut::with_capacity(INITIAL_DATAGRAM);
        packet.put_u8(0xc0); // long header, fixed bit, Initial, one-byte packet number
        packet.put_u32(1);
        packet.put_u8(dcid.len() as u8);
        packet.put_slice(dcid);
        packet.put_u8(self.scid.len() as u8);
        packet.put_slice(&self.scid);
        packet.put_u8(0); // no token
        let number_at = packet.len() + 2;
        let payload = frames.len().max(INITIAL_DATAGRAM - (number_at + 1 + TAG));
        packet.put_u16(0x4000 | (1 + payload + TAG) as u16);
        packet.put_u8(number);
        packet.put_slice(frames);
        packet.resize(number_at + 1 + payload + TAG, 0);
        // The server's view holds the client's keys as `remote`.
        keys.packet
            .remote
            .encrypt(u64::from(number), &mut packet, number_at + 1);
        keys.header.remote.encrypt(number_at, &mut packet);
        packet.to_vec()
    }

    /// Sends `count` ended attempts to `server` from `socket`, each close right behind its flight.
    pub async fn send_ended(
        &self,
        socket: &tokio::net::UdpSocket,
        server: SocketAddr,
        count: usize,
    ) {
        for _ in 0..count {
            let (flight, close) = self.ended();
            for datagram in flight.iter().chain(std::iter::once(&close)) {
                socket
                    .send_to(datagram, server)
                    .await
                    .expect("send an Initial");
            }
        }
    }
}

/// Eight random bytes.
fn random_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    volto::tls::random_bytes(&mut id).expect("random bytes");
    id
}
