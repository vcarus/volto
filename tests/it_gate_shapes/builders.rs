//! The packets, flights, keys and policies the tests of this binary build,
//! shared by more than one of its modules.

use super::*;

// ---------------------------------------------------------------------------
// Building an Initial packet by hand
// ---------------------------------------------------------------------------

/// A QUIC variable-length integer, in the shortest encoding that holds it.
pub(crate) fn varint(value: usize) -> Vec<u8> {
    let mut bytes = BytesMut::new();
    put_varint(
        &mut bytes,
        u64::try_from(value).expect("a length that fits a varint"),
    );
    bytes.to_vec()
}

/// A CRYPTO frame carrying `data` at `offset` in the handshake stream.
pub(crate) fn crypto_frame_at(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x06];
    frame.extend_from_slice(&varint(offset));
    frame.extend_from_slice(&varint(data.len()));
    frame.extend_from_slice(data);
    frame
}

/// A TLS extension of `kind` carrying `body`.
pub(crate) fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = kind.to_be_bytes().to_vec();
    bytes.extend_from_slice(
        &u16::try_from(body.len())
            .expect("a short extension")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(body);
    bytes
}

/// A `server_name` extension naming `host`.
pub(crate) fn sni_extension(host: &str) -> Vec<u8> {
    let host = host.as_bytes();
    let mut entry = vec![HOST_NAME];
    entry.extend_from_slice(
        &u16::try_from(host.len())
            .expect("a short name")
            .to_be_bytes(),
    );
    entry.extend_from_slice(host);

    let mut list = u16::try_from(entry.len())
        .expect("a short list")
        .to_be_bytes()
        .to_vec();
    list.extend_from_slice(&entry);
    extension(SERVER_NAME_EXTENSION, &list)
}

/// A ClientHello message with the fields a real client varies ahead of its
/// extensions: the middlebox-compatibility `legacy_session_id` Chrome sends 32
/// bytes of (RFC 8446 §4.1.2), and the cipher suites it offers.
pub(crate) fn client_hello_with(session_id: usize, ciphers: &[u16], extensions: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x00; 32]); // random
    body.push(u8::try_from(session_id).expect("a session id of at most 255 bytes"));
    body.extend_from_slice(&vec![0x5a; session_id]);
    let suites: Vec<u8> = ciphers.iter().flat_map(|c| c.to_be_bytes()).collect();
    body.extend_from_slice(
        &u16::try_from(suites.len())
            .expect("a short suite list")
            .to_be_bytes(),
    );
    body.extend_from_slice(&suites);
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .expect("short extensions")
            .to_be_bytes(),
    );
    body.extend_from_slice(extensions);

    let mut message = vec![CLIENT_HELLO];
    let length = body.len();
    message.extend_from_slice(&[
        u8::try_from(length >> 16).expect("a short message"),
        u8::try_from((length >> 8) & 0xff).expect("a byte"),
        u8::try_from(length & 0xff).expect("a byte"),
    ]);
    message.extend_from_slice(&body);
    message
}

/// The plainest ClientHello: no session id, one cipher suite, `extensions`.
pub(crate) fn client_hello(extensions: &[u8]) -> Vec<u8> {
    client_hello_with(0, &[0x1301], extensions)
}

/// The plainest ClientHello naming `host`.
pub(crate) fn named_hello(host: &str) -> Vec<u8> {
    client_hello(&sni_extension(host))
}

/// The parts of an Initial header a legitimate client chooses for itself.
#[derive(Clone)]
pub(crate) struct Shape {
    /// The Destination Connection ID.
    pub(crate) dcid: Vec<u8>,
    /// What keys the packet, if not `dcid`.
    ///
    /// `None` is a client's first packet, keyed by its own Destination
    /// Connection ID (RFC 9001 §5.2) — and still so after a Retry, since the
    /// keys are recomputed from the connection ID the Retry supplied. `Some` is
    /// the shape of every client Initial after the server has answered: the
    /// Destination Connection ID is now the server's, while the keys stay
    /// those of the first packet (RFC 9000 §7.2).
    pub(crate) keyed_by: Option<Vec<u8>>,
    /// The Source Connection ID, which may be empty.
    pub(crate) scid: Vec<u8>,
    /// A `NEW_TOKEN` or Retry token, or nothing.
    pub(crate) token: Vec<u8>,
    /// How many bytes the Packet Number field takes, one to four.
    pub(crate) number_length: usize,
    /// How long the Initial packet itself is, before anything coalesced.
    pub(crate) packet_length: usize,
    /// The packet number, below 256 so that it fits the last byte of the field.
    pub(crate) number: u8,
    /// The packet number the payload is sealed under, when it is not
    /// `number`: one a receiver can only reach by expanding `number` from the
    /// numbers of the packets before it.
    pub(crate) sealed_as: Option<u64>,
    /// The two Reserved Bits of the first byte (`0x0c`), which a sender sets
    /// to 0 (RFC 9000 §17.2) and header protection hides.
    pub(crate) reserved: u8,
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            dcid: CLIENT_CID.to_vec(),
            keyed_by: None,
            scid: vec![0xcc; 8],
            token: Vec::new(),
            number_length: 1,
            packet_length: MIN_INITIAL_DATAGRAM,
            number: 0,
            sealed_as: None,
            reserved: 0,
        }
    }
}

/// A QUIC v1 Initial of `shape`, carrying `frames` and PADDING to its length.
pub(crate) fn shaped_initial(
    crypto: &dyn quicapi::crypto::ServerConfig,
    shape: &Shape,
    frames: &[u8],
) -> Vec<u8> {
    let keyed_by = shape.keyed_by.as_deref().unwrap_or(&shape.dcid);
    let keys = crypto
        .initial_keys(QUIC_V1, &ConnectionId::new(keyed_by))
        .expect("Initial keys for QUIC v1");
    let tag_len = keys.packet.remote.tag_len();
    assert!(
        (1..=4).contains(&shape.number_length),
        "a packet number is one to four bytes"
    );

    let mut packet = vec![
        0xc0 | (shape.reserved & 0x0c)
            | u8::try_from(shape.number_length - 1).expect("two bits of length"),
    ];
    packet.extend_from_slice(&QUIC_V1.to_be_bytes());
    packet.push(u8::try_from(shape.dcid.len()).expect("a legal connection id"));
    packet.extend_from_slice(&shape.dcid);
    packet.push(u8::try_from(shape.scid.len()).expect("a legal connection id"));
    packet.extend_from_slice(&shape.scid);
    packet.extend_from_slice(&varint(shape.token.len()));
    packet.extend_from_slice(&shape.token);

    // A two-byte Length field, which is what every real Initial uses.
    let number_offset = packet.len() + 2;
    let payload_len = shape
        .packet_length
        .checked_sub(number_offset + shape.number_length + tag_len)
        .expect("a packet long enough to hold its own header");
    assert!(frames.len() <= payload_len, "frames do not fit one Initial");
    let length = u16::try_from(shape.number_length + payload_len + tag_len)
        .expect("a length that fits two bytes");
    packet.extend_from_slice(&(0x4000 | length).to_be_bytes());

    packet.resize(number_offset + shape.number_length, 0);
    *packet.last_mut().expect("a packet number field") = shape.number;
    packet.extend_from_slice(frames);
    packet.resize(number_offset + shape.number_length + payload_len, 0); // PADDING
    packet.resize(shape.packet_length, 0); // room for the tag

    keys.packet.remote.encrypt(
        shape.sealed_as.unwrap_or(u64::from(shape.number)),
        &mut packet,
        number_offset + shape.number_length,
    );
    keys.header.remote.encrypt(number_offset, &mut packet);
    packet
}

/// A 1200-byte first Initial addressed to, and keyed by, `dcid`.
pub(crate) fn initial(
    crypto: &dyn quicapi::crypto::ServerConfig,
    dcid: &[u8],
    frames: &[u8],
) -> Vec<u8> {
    let shape = Shape {
        dcid: dcid.to_vec(),
        ..Shape::default()
    };
    shaped_initial(crypto, &shape, frames)
}

/// A 1200-byte version-1 Initial addressed to `dcid` whose payload was never
/// sealed.
///
/// Every other builder here encrypts what it makes, so this is the one shape
/// that reaches the gate without authenticating under any key. The layout is a
/// long header with the Initial type, an empty Source Connection ID, an empty
/// token, a two-byte Length field, and filler to 1200 bytes.
pub(crate) fn unsealed_initial(dcid: &[u8]) -> Vec<u8> {
    let mut datagram = vec![0xc0];
    datagram.extend_from_slice(&QUIC_V1.to_be_bytes());
    datagram.push(u8::try_from(dcid.len()).expect("a legal connection id"));
    datagram.extend_from_slice(dcid);
    datagram.push(0); // no Source Connection ID
    datagram.extend_from_slice(&varint(0)); // no token
    let length = MIN_INITIAL_DATAGRAM - datagram.len() - 2;
    let encoded = varint(length);
    assert_eq!(
        encoded.len(),
        2,
        "a two-byte Length field, as an Initial uses"
    );
    datagram.extend_from_slice(&encoded);
    datagram.resize(MIN_INITIAL_DATAGRAM, 0x5a); // the payload, sealed by nobody
    datagram
}

/// The filter of the one log subscriber this binary installs. The first
/// caller of [`SharedBuffer::shared`] sets it, so every caller passes this.
pub(crate) const LOG_FILTER: &str = "volto::tls=debug,volto::gate=debug";

/// The length of the ClientHello a Surge beta sent on 2026-11-13, once it
/// offered an ML-KEM key share (D101 addendum of that day).
pub(crate) const LARGE_HELLO: usize = 1468;

/// The length of each Initial packet that client sent.
pub(crate) const LARGE_FLIGHT_PACKET: usize = 1350;

/// Where the CRYPTO stream of a large first flight is cut.
///
/// Modelled on that capture and not copied from it: small pieces across the
/// start of the message, a few large ones, and small ones again near the end,
/// about thirty in all.
pub(crate) const LARGE_FLIGHT_CUTS: [usize; 31] = [
    16, 32, 48, 56, 60, 64, 65, 67, 71, 78, 81, 82, 83, 84, 85, 92, 236, 381, 671, 961, 1251, 1278,
    1306, 1333, 1361, 1388, 1395, 1402, 1416, 1430, 1444,
];

/// The stream offset at which the second packet of a large first flight begins.
pub(crate) const SECOND_PACKET_FROM: usize = 961;

/// A ClientHello naming `host`, `length` bytes long.
///
/// The length is made up by a `key_share` extension (51) of filler behind the
/// `server_name`, which is where the size of a real one comes from.
pub(crate) fn hello_of_length(host: &str, length: usize) -> Vec<u8> {
    let with_share = |share: usize| {
        let mut extensions = sni_extension(host);
        extensions.extend_from_slice(&extension(51, &vec![0x5a; share]));
        client_hello(&extensions)
    };
    let share = length
        .checked_sub(with_share(0).len())
        .expect("a length that holds the name");
    let hello = with_share(share);
    assert_eq!(hello.len(), length);
    hello
}

/// The pieces of `hello` between consecutive `cuts`, as (offset, bytes).
pub(crate) fn fragments<'a>(hello: &'a [u8], cuts: &[usize]) -> Vec<(usize, &'a [u8])> {
    let mut bounds = vec![0];
    bounds.extend(cuts.iter().copied().filter(|cut| *cut < hello.len()));
    bounds.push(hello.len());
    bounds
        .windows(2)
        .map(|pair| (pair[0], &hello[pair[0]..pair[1]]))
        .collect()
}

/// CRYPTO frames for `pieces` in a fixed order that is not offset order, with
/// a PING after every third and PADDING after every fifth.
pub(crate) fn shuffled_frames(pieces: &[(usize, &[u8])]) -> Vec<u8> {
    let mut order: Vec<usize> = (0..pieces.len()).collect();
    order.sort_by_key(|index| (index * 11 + 5) % pieces.len().max(1));

    let mut frames = Vec::new();
    for (written, index) in order.into_iter().enumerate() {
        let (offset, bytes) = pieces[index];
        frames.extend_from_slice(&crypto_frame_at(offset, bytes));
        if written % 3 == 2 {
            frames.push(0x01);
        }
        if written % 5 == 4 {
            frames.extend_from_slice(&[0x00; 2]);
        }
    }
    frames
}

/// The two Initial packets of a first flight too large for one, naming `host`.
///
/// `held_back` is a range of stream offsets whose pieces travel in the second
/// packet although they belong before [`SECOND_PACKET_FROM`]. An empty range
/// leaves the first packet with one contiguous run from offset 0.
pub(crate) fn large_first_flight(
    crypto: &dyn quicapi::crypto::ServerConfig,
    host: &str,
    held_back: std::ops::Range<usize>,
) -> (Vec<u8>, Vec<u8>) {
    let hello = hello_of_length(host, LARGE_HELLO);
    let (first, second): (Vec<_>, Vec<_>) = fragments(&hello, &LARGE_FLIGHT_CUTS)
        .into_iter()
        .partition(|(offset, _)| *offset < SECOND_PACKET_FROM && !held_back.contains(offset));

    let packet = |number: u8, pieces: &[(usize, &[u8])]| {
        let shape = Shape {
            packet_length: LARGE_FLIGHT_PACKET,
            number,
            ..Shape::default()
        };
        shaped_initial(crypto, &shape, &shuffled_frames(pieces))
    };
    (packet(0, &first), packet(1, &second))
}

// ---------------------------------------------------------------------------
// (e) The hold, with an ECH key (D115, batch 2)
// ---------------------------------------------------------------------------
//
// With an ECH key configured the gate holds the first packets of a new
// handshake until its ClientHello is whole, then releases every one of them
// to quinn or drops them all. The seam tests below drive `Screening`, which
// runs the receive path's own classification and hold under a clock the test
// moves; the on-wire tests send the same flights at a real server and assert
// that a dropped one draws nothing at all. The ClientHellos are written by
// rustls, an independent TLS implementation with client-side ECH, so what is
// judged is a real ClientHello and not one this binary spelled to agree with
// the parser.

/// The public name every test ECH key carries.
pub(crate) const PUBLIC_NAME: &str = "public.example";

/// A new ECH key under `config_id`.
pub(crate) fn ech_key(config_id: u8) -> Arc<EchKey> {
    Arc::new(EchKey::generate(PUBLIC_NAME, config_id, 0).expect("generate an ECH key"))
}

/// X25519MLKEM768 first, as Surge orders its groups. An ECH ClientHello with
/// this share does not fit one Initial packet.
pub(crate) fn surge_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ]
}

/// X25519 alone, for a ClientHello that fits one Initial packet. The server
/// accepts no such client (D137), so this is for what the gate reads and not
/// for a handshake.
pub(crate) fn small_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::X25519]
}

/// The client's QUIC transport parameters: `initial_source_connection_id`
/// (RFC 9000 §18.2, id 0x0f) and nothing else. quinn checks it against the
/// Source Connection ID of the Initial header, so with it the server goes on
/// with the handshake and answers.
pub(crate) fn client_parameters(scid: &[u8]) -> Vec<u8> {
    let mut parameters = vec![0x0f, u8::try_from(scid.len()).expect("a short id")];
    parameters.extend_from_slice(scid);
    parameters
}

/// The first CRYPTO bytes a rustls QUIC client writes, which is its
/// ClientHello, asking for `name`.
pub(crate) fn rustls_hello(
    offer: &Offer,
    groups: &[&'static dyn SupportedKxGroup],
    name: &str,
) -> Vec<u8> {
    let config = rustls_client(offer, Some(groups), rustls::RootCertStore::empty(), &["h3"]);
    let mut client = rustls::quic::ClientConnection::new(
        Arc::new(config),
        rustls::quic::Version::V1,
        rustls::pki_types::ServerName::try_from(name.to_owned()).expect("a name"),
        client_parameters(&Shape::default().scid),
    )
    .expect("start a rustls client");
    let mut hello = Vec::new();
    client.write_hs(&mut hello);
    assert_eq!(
        hello.first(),
        Some(&CLIENT_HELLO),
        "rustls wrote a ClientHello"
    );
    hello
}

/// The Initial packets of a first flight carrying `hello` as `pieces`
/// consecutive runs, one run to a packet, packet numbers from 0, addressed to
/// and keyed by `dcid`, carrying `token`.
pub(crate) fn hold_flight(
    crypto: &dyn quicapi::crypto::ServerConfig,
    dcid: &[u8],
    token: &[u8],
    hello: &[u8],
    pieces: usize,
) -> Vec<Vec<u8>> {
    let run = hello.len().div_ceil(pieces);
    hello
        .chunks(run)
        .enumerate()
        .map(|(index, part)| {
            let shape = Shape {
                dcid: dcid.to_vec(),
                token: token.to_vec(),
                number: u8::try_from(index).expect("a few packets"),
                packet_length: MIN_INITIAL_DATAGRAM.max(part.len() + token.len() + 64),
                ..Shape::default()
            };
            shaped_initial(crypto, &shape, &crypto_frame_at(index * run, part))
        })
        .collect()
}

/// An address on loopback, told apart by its port.
pub(crate) fn from(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

// The other half of the comparison: every Initial packet the hold reads in a
// held flight is one quinn-proto 0.11.19 reads into the same connection. Where
// quinn would skip a packet the hold read, or close the connection over it,
// the hold drops the flight. Otherwise the ClientHello the hold judged is not
// the one libssl is handed: quinn's CRYPTO stream would have a gap where that
// packet's bytes were, and the next packet to fill it would be one nobody
// judged.

/// A first flight's ClientHello in three pieces, one packet each, numbered 0,
/// 1 and 2, before an [`Unlike`] changes one of them.
pub(crate) fn three_shapes() -> [Shape; 3] {
    [0, 1, 2].map(|number| Shape {
        number,
        ..Shape::default()
    })
}

/// The ways the three pieces may be put into datagrams: each alone, the first
/// two together, the last two together, and all three in one.
pub(crate) const LAYOUTS: [&[&[usize]]; 4] = [
    &[&[0], &[1], &[2]],
    &[&[0, 1], &[2]],
    &[&[0], &[1, 2]],
    &[&[0, 1, 2]],
];

/// The datagrams of a first flight carrying `hello` as three consecutive runs,
/// one to a packet of `shapes`, grouped into datagrams as `layout` says. A
/// datagram of one packet is padded to 1200 bytes, and a datagram of several
/// is at least 1200 bytes in all.
pub(crate) fn three_piece_flight(
    crypto: &dyn quicapi::crypto::ServerConfig,
    hello: &[u8],
    shapes: &[Shape; 3],
    layout: &[&[usize]],
) -> Vec<Vec<u8>> {
    let run = hello.len().div_ceil(3);
    let parts: Vec<&[u8]> = hello.chunks(run).collect();
    assert_eq!(parts.len(), 3, "three pieces");
    layout
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|&piece| {
                    let shape = Shape {
                        packet_length: (parts[piece].len() + 100)
                            .max(MIN_INITIAL_DATAGRAM.div_ceil(group.len())),
                        ..shapes[piece].clone()
                    };
                    shaped_initial(crypto, &shape, &crypto_frame_at(piece * run, parts[piece]))
                })
                .collect::<Vec<_>>()
                .concat()
        })
        .collect()
}

/// The ClientHello `hello` with its ECH payload's last byte changed, which is
/// inside the AEAD tag.
pub(crate) fn damaged_ech(hello: &[u8]) -> Vec<u8> {
    let mut hello = hello.to_vec();
    let body = volto::hello::client_hello_body(&hello).expect("a whole ClientHello");
    let ech = volto::hello::ech_outer(body).expect("an ECH extension");
    hello[4 + ech.payload.end - 1] ^= 0x01;
    hello
}

// On the wire: a real server with an ECH key, a raw UDP socket, and the whole
// of `PATIENCE` to prove that a dropped flight draws nothing. Every silence is
// paired with an answer from the same server to a flight it admits, which is
// what says the flights are well formed enough to be answered at all.

/// A server with an ECH key, `require_ech` and the name list `names`, and the
/// directory holding its key file, which has to outlive it.
pub(crate) async fn ech_server(
    key: &EchKey,
    require_ech: bool,
    names: &[&str],
) -> (TestServer, TempDir) {
    let keys = TempDir::new("ech-gate");
    let path = keys.path().join("ech.pem");
    volto::tls::write_new_key_file(&path, key).expect("write the key file");
    let names: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
    let server = TestServer::start_with(&format!(
        "ech_key = \"{}\"\n[security]\nallow_private_networks = true\n\
         require_ech = {require_ech}\nexpected_sni = [{}]\n",
        path.display(),
        names.join(", ")
    ))
    .await;
    (server, keys)
}
