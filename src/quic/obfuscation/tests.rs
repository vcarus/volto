use std::net::{IpAddr, Ipv4Addr};

use proptest::prelude::*;
use serde::Deserialize as _;

use super::*;

/// The key every test masks under: the bytes 0 to 31.
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);

fn keys() -> Arc<Keys> {
    let deserializer = serde::de::value::BorrowedStrDeserializer::<serde::de::value::Error>::new;
    let key = ObfuscationKey::deserialize(deserializer(KEY)).expect("a key");
    Arc::new(Keys::new(&key))
}

/// The generator of the server's own connection IDs in these tests.
fn own() -> HashedConnectionIdGenerator {
    HashedConnectionIdGenerator::from_key(0x5eed)
}

fn server() -> Layer {
    Layer {
        keys: keys(),
        side: Side::Server(own()),
    }
}

/// `datagram` masked, which for more than 16 bytes is not `datagram`.
fn masked(datagram: &[u8]) -> Vec<u8> {
    let mut masked = datagram.to_vec();
    keys().mask(&mut masked);
    assert!(datagram.len() <= IV_LEN || masked != datagram, "masked");
    masked
}

/// `length` bytes that are no QUIC header: the first byte has the long
/// header bit and the version is 0xff.
fn noise(length: usize, seed: u8) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..length)
        .map(|index| seed ^ u8::try_from(index % 251).expect("below 251"))
        .collect();
    bytes[..5].copy_from_slice(&[0xc3, 0xff, 0xff, 0xff, 0xff]);
    bytes
}

/// A version 1 Initial of `length` bytes addressed to `dcid`.
fn initial(dcid: &[u8], length: usize) -> Vec<u8> {
    let mut bytes = vec![
        0xc0,
        0,
        0,
        0,
        1,
        u8::try_from(dcid.len()).expect("a short ID"),
    ];
    bytes.extend_from_slice(dcid);
    bytes.resize(length, 0x5a);
    bytes
}

/// A short header of `length` bytes addressed to `dcid`.
fn short(dcid: &ConnectionId, length: usize) -> Vec<u8> {
    let mut bytes = vec![0x41];
    bytes.extend_from_slice(dcid);
    bytes.resize(length, 0xa5);
    bytes
}

fn server_cid() -> ConnectionId {
    own().generate_cid()
}

fn client_cid() -> ConnectionId {
    keys().clients().generate_cid()
}

fn meta(len: usize, stride: usize) -> RecvMeta {
    RecvMeta {
        addr: PEER,
        len,
        stride,
        ..RecvMeta::default()
    }
}

/// What the server's layer hands quinn for one datagram.
fn received(layer: &Layer, datagram: &[u8]) -> Vec<u8> {
    let mut buf = datagram.to_vec();
    layer.receive(&meta(buf.len(), buf.len()), &mut buf);
    buf
}

// ---------------------------------------------------------------------------
// The mask
// ---------------------------------------------------------------------------

#[test]
fn the_mask_is_its_own_inverse_and_keeps_the_tail() {
    let datagram = noise(1200, 7);
    let once = masked(&datagram);
    assert_ne!(once[..1184], datagram[..1184], "the body is masked");
    assert_eq!(once[1184..], datagram[1184..], "the last 16 bytes stay");
    assert_eq!(masked(&once), datagram, "twice is the input");
}

#[test]
fn sixteen_bytes_or_fewer_are_not_masked() {
    for length in 0..=16 {
        let datagram = noise(length.max(5), 3)[..length].to_vec();
        assert_eq!(masked(&datagram), datagram, "{length}");
    }
    assert_ne!(masked(&noise(17, 3)), noise(17, 3), "17 bytes are");
}

#[test]
fn two_datagrams_that_differ_in_the_tail_get_different_masks() {
    let first = noise(100, 1);
    let mut second = first.clone();
    second[99] ^= 1;
    let (first, second) = (masked(&first), masked(&second));
    assert_ne!(first[..84], second[..84]);
}

// ---------------------------------------------------------------------------
// The server's receive rule
// ---------------------------------------------------------------------------

#[test]
fn the_server_passes_plain_quic_untouched() {
    let layer = server();
    let plain_initial = initial(&[9; 8], 1200);
    assert_eq!(received(&layer, &plain_initial), plain_initial);
    let plain_short = short(&server_cid(), 60);
    assert_eq!(received(&layer, &plain_short), plain_short);
}

#[test]
fn the_server_unmasks_what_it_identifies() {
    let layer = server();
    let plain_initial = initial(&[9; 8], 1200);
    assert_eq!(received(&layer, &masked(&plain_initial)), plain_initial);
    let plain_short = short(&server_cid(), 60);
    assert_eq!(received(&layer, &masked(&plain_short)), plain_short);
    // The shortest short header the copy can judge: one byte of body past
    // the ID.
    let shortest = short(&server_cid(), 26);
    assert_eq!(received(&layer, &masked(&shortest)), shortest);
}

#[test]
fn the_server_passes_what_it_cannot_identify_byte_for_byte() {
    let layer = server();
    for datagram in [
        noise(1200, 11),
        noise(40, 12),
        noise(5, 13),
        Vec::new(),
        // A short header for a connection ID the server did not make, plain
        // and masked.
        short(&client_cid(), 60),
        masked(&short(&client_cid(), 60)),
        // Masked under another key.
        initial(&[9; 8], 1200)
            .iter()
            .map(|byte| byte ^ 0x33)
            .collect(),
    ] {
        assert_eq!(received(&layer, &datagram), datagram);
    }
}

#[test]
fn each_datagram_of_a_gro_buffer_is_judged_on_its_own() {
    let stride = 120;
    let plain = [
        short(&server_cid(), stride),
        short(&server_cid(), stride),
        initial(&[4; 8], stride),
        noise(stride, 21),
        short(&server_cid(), 70),
    ];
    let arriving = [
        plain[0].clone(),
        masked(&plain[1]),
        masked(&plain[2]),
        plain[3].clone(),
        masked(&plain[4]),
    ];
    let mut buf = arriving.concat();
    server().receive(&meta(buf.len(), stride), &mut buf);
    assert_eq!(buf, plain.concat());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// The receive rule never panics, and a datagram it changes is one whose
    /// unmasked form the server reads as plain QUIC, which it was not before.
    #[test]
    fn the_server_changes_only_what_it_identifies(
        bytes in proptest::collection::vec(any::<u8>(), 0..1500),
        stride in 0usize..1600,
        len in 0usize..1600,
    ) {
        let layer = server();
        let own = own();
        let mut buf = bytes.clone();
        layer.receive(&meta(len, stride), &mut buf);
        let walked = len.min(bytes.len());
        prop_assert_eq!(&buf[walked..], &bytes[walked..]);
        for (after, before) in buf[..walked]
            .chunks(stride.max(1))
            .zip(bytes[..walked].chunks(stride.max(1)))
        {
            if after != before {
                prop_assert!(!plain(&own, before));
                prop_assert!(plain(&own, after));
                prop_assert_eq!(after, &masked(before)[..]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The send rule
// ---------------------------------------------------------------------------

/// What a [`Capture`] was last asked to send.
#[derive(Debug)]
struct Sent {
    contents: Vec<u8>,
    segment_size: Option<usize>,
    destination: SocketAddr,
    src_ip: Option<IpAddr>,
}

/// A socket that records what it is asked to send.
#[derive(Debug, Default)]
struct Capture(Mutex<Option<Sent>>);

impl AsyncUdpSocket for Capture {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unimplemented!("the tests send only")
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        assert!(transmit.ecn.is_none());
        *self.0.lock().expect("the record") = Some(Sent {
            contents: transmit.contents.to_vec(),
            segment_size: transmit.segment_size,
            destination: transmit.destination,
            src_ip: transmit.src_ip,
        });
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context,
        _: &mut [IoSliceMut<'_>],
        _: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(PEER)
    }
}

/// What a socket under `side` sends for `contents` in `segment_size`s.
fn sent(side: Side, contents: &[u8], segment_size: Option<usize>) -> Vec<u8> {
    let capture = Arc::new(Capture::default());
    let socket = Obfuscated::new(capture.clone(), keys(), side);
    let source = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    socket
        .try_send(&Transmit {
            destination: PEER,
            ecn: None,
            contents,
            segment_size,
            src_ip: Some(source),
        })
        .expect("the send");
    let sent = capture
        .0
        .lock()
        .expect("the record")
        .take()
        .expect("a transmit");
    assert_eq!(
        (sent.segment_size, sent.destination, sent.src_ip),
        (segment_size, PEER, Some(source))
    );
    sent.contents
}

fn server_sends(contents: &[u8]) -> Vec<u8> {
    sent(Side::Server(own()), contents, None)
}

#[test]
fn the_server_masks_what_is_addressed_to_bauta() {
    let long = initial(&client_cid(), 1200);
    assert_eq!(server_sends(&long), masked(&long));
    let short = short(&client_cid(), 60);
    assert_eq!(server_sends(&short), masked(&short));
}

#[test]
fn the_server_masks_nothing_else() {
    let mut other = HashedConnectionIdGenerator::from_key(0xbad);
    let mut sixteen = client_cid().to_vec();
    sixteen.extend_from_slice(&[0; 8]);
    let mut version_negotiation = initial(&client_cid(), 60);
    version_negotiation[1..5].copy_from_slice(&[0; 4]);
    for datagram in [
        initial(&other.generate_cid(), 1200),
        short(&other.generate_cid(), 60),
        short(&server_cid(), 60),
        initial(&[], 1200),
        initial(&sixteen, 1200),
        version_negotiation,
        noise(60, 5),
        Vec::new(),
    ] {
        assert_eq!(server_sends(&datagram), datagram);
    }
}

#[test]
fn a_gso_transmit_keeps_its_segment_size_and_each_segment_its_own_tail() {
    let (stride, last) = (120, 70);
    let segments = [
        short(&client_cid(), stride),
        short(&client_cid(), stride),
        short(&client_cid(), last),
    ];
    let contents = segments.concat();
    let sent = sent(Side::Server(own()), &contents, Some(stride));
    let want: Vec<u8> = segments
        .iter()
        .flat_map(|segment| masked(segment))
        .collect();
    assert_eq!(sent, want);
}

#[test]
fn the_client_masks_and_unmasks_everything() {
    let datagram = noise(300, 9);
    assert_eq!(sent(Side::Client, &datagram, None), masked(&datagram));
    let client = Layer {
        keys: keys(),
        side: Side::Client,
    };
    assert_eq!(received(&client, &masked(&datagram)), datagram);
    assert_eq!(received(&client, &noise(16, 2)), noise(16, 2));
}

// ---------------------------------------------------------------------------
// The client's endpoint
// ---------------------------------------------------------------------------

/// A stream open on a masked connection carries bytes both ways after the
/// client's endpoint moves to a new socket, as a retarget moves it, and the
/// server sees the new port. A new socket that went under the endpoint
/// without the mask could not read the server's masked replies.
#[tokio::test]
async fn a_masked_connection_survives_a_move_to_a_new_socket() {
    use crate::quic::{Binding, Datapath, client_endpoint, rebind_socket};

    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(crate::quicapi::TransportConfig::default());
    let runtime = crate::quicapi::default_runtime().expect("a runtime");
    let socket = runtime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").expect("bind"))
        .expect("wrap");
    let deserializer = serde::de::value::BorrowedStrDeserializer::<serde::de::value::Error>::new;
    let key = ObfuscationKey::deserialize(deserializer(KEY)).expect("a key");
    let (masked, own) = Obfuscated::server(socket, &key).expect("the layer");
    let server = crate::quicapi::Endpoint::new_with_abstract_socket(
        crate::quic::cid::endpoint_config(Some(own)),
        Some(server_config),
        Arc::new(masked),
        runtime,
    )
    .expect("a server");
    let address = server.local_addr().expect("an address");
    let client = client_endpoint(Some(address), client_config, Datapath::Socket, Some(&key))
        .expect("a client");

    let (connection, accepted) = tokio::join!(
        async { client.connect(address, "localhost").unwrap().await.unwrap() },
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let echo = tokio::spawn(async move {
        let (mut send, mut recv) = accepted.accept_bi().await.unwrap();
        let mut buf = vec![0; 4096];
        while let Some(read) = recv.read(&mut buf).await.unwrap() {
            send.write_all(&buf[..read]).await.unwrap();
        }
        accepted
    });
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let mut round = async |payload: &[u8]| {
        send.write_all(payload).await.unwrap();
        let mut back = vec![0; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut back))
            .await
            .expect("the echo arrives")
            .unwrap();
        assert_eq!(back, payload);
    };
    round(&[1; 50_000]).await;
    let before = client.local_addr().unwrap();

    // Any binding that differs from the wanted one makes a new socket.
    let mut bound = Binding {
        ipv6: false,
        interface: std::num::NonZeroU32::new(1),
    };
    let wanted = Binding {
        ipv6: false,
        interface: None,
    };
    rebind_socket(&client.endpoint, &client.carriage, &mut bound, wanted).expect("the move");
    let after = client.local_addr().unwrap();
    assert_ne!(after.port(), before.port());

    round(&[2; 50_000]).await;
    round(&[3; 50_000]).await;
    send.finish().unwrap();
    let accepted = echo.await.unwrap();
    assert_eq!(
        accepted.remote_address().port(),
        after.port(),
        "the server saw the move"
    );
    assert!(connection.close_reason().is_none(), "the same connection");
}

/// `bauta`'s endpoint sends one Stateless Reset in its life: the first stray
/// packet for one of its connection IDs draws one, and a later one draws
/// none, past quinn's default interval of 20 ms.
#[tokio::test]
async fn the_client_endpoint_sends_one_stateless_reset() {
    let keys = keys();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let runtime = crate::quicapi::default_runtime().expect("a runtime");
    let endpoint =
        crate::quicapi::Endpoint::new(keys.client_endpoint_config(), None, socket, runtime)
            .expect("an endpoint");
    let address = endpoint.local_addr().expect("an address");
    let stray = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let mut reply = [0; 1500];
    let mut answers = Vec::new();
    for _ in 0..2 {
        stray
            .send_to(&short(&client_cid(), 100), address)
            .await
            .expect("send");
        let answer =
            tokio::time::timeout(Duration::from_millis(500), stray.recv_from(&mut reply)).await;
        answers.push(answer.is_ok());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(answers, [true, false], "one reset, then silence");
}
