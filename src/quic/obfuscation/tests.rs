use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use proptest::prelude::*;
use serde::Deserialize as _;

use super::first::*;
use super::*;
// The key every test masks under: the bytes 0 to 31.
use crate::config::tests::OBFUSCATION_KEY as KEY;
use crate::quicapi::ConnectionId;

const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);

/// [`KEY`], as the configuration holds it.
fn configured_key() -> ObfuscationKey {
    let deserializer = serde::de::value::BorrowedStrDeserializer::<serde::de::value::Error>::new;
    ObfuscationKey::deserialize(deserializer(KEY)).expect("a key")
}

fn keys() -> Arc<Keys> {
    Arc::new(Keys::new(&configured_key()))
}

/// The generator of the server's own connection IDs in these tests.
fn own() -> HashedConnectionIdGenerator {
    HashedConnectionIdGenerator::from_key(0x5eed)
}

fn server_side() -> Side {
    Side::Server {
        own: own(),
        tails: Mutex::default(),
    }
}

fn server() -> Layer {
    Layer {
        keys: keys(),
        side: server_side(),
    }
}

/// The server's clock in these tests, in Unix seconds.
const NOW: u32 = 1_800_000_000;

/// A first connection ID of `bauta` at `time`.
fn first_id(time: u32, nonce: u8) -> [u8; FIRST_ID_LEN] {
    keys().first_id(time, [nonce; NONCE_LEN])
}

/// A version 1 Initial addressed to `dcid` whose last byte is `last`, so that two of them differ in
/// their tails.
fn initial_ending(dcid: &[u8], last: u8) -> Vec<u8> {
    let mut bytes = initial(dcid, 1200);
    bytes[1199] = last;
    bytes
}

/// `datagram` masked by its sender.
///
/// The result can equal `datagram` when the keystream bytes it is XORed with are zero. For a body
/// of `n` bytes that happens once in 2^(8n). A test that needs a change asserts it itself: on a
/// fixed input, whose keystream under [`KEY`] is fixed, or on a drawn body of 16 bytes or more,
/// where the chance is 2^-128 or less.
fn masked(datagram: &[u8]) -> Vec<u8> {
    let mut masked = datagram.to_vec();
    keys().mask(&mut masked);
    masked
}

/// `datagram` unmasked by its receiver.
fn unmasked(datagram: &[u8]) -> Vec<u8> {
    let mut unmasked = datagram.to_vec();
    keys().unmask(&mut unmasked);
    unmasked
}

/// `length` bytes that are no QUIC header: the first byte has the long header bit and the version
/// is 0xff.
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
    HashedConnectionIdGenerator::from_key(keys().client_ids).generate_cid()
}

fn meta(len: usize, stride: usize) -> RecvMeta {
    RecvMeta {
        addr: PEER,
        len,
        stride,
        ..RecvMeta::default()
    }
}

/// What the server's layer hands quinn for one datagram, at [`NOW`].
fn received(layer: &Layer, datagram: &[u8]) -> Vec<u8> {
    received_at(layer, datagram, NOW)
}

/// What the server's layer hands quinn for one datagram when its clock reads `now`.
fn received_at(layer: &Layer, datagram: &[u8], now: u32) -> Vec<u8> {
    let mut buf = datagram.to_vec();
    layer.receive(&meta(buf.len(), buf.len()), &mut buf, &mut Some(now));
    buf
}

// ---------------------------------------------------------------------------
// The mask
// ---------------------------------------------------------------------------

/// The receiver undoes what the sender did, for a long and a short header, and the sender undoes
/// what the receiver did, for any bytes.
#[test]
fn unmasking_a_masked_datagram_gives_it_back_and_keeps_the_tail() {
    for datagram in [noise(1200, 7), short(&client_cid(), 1200)] {
        let once = masked(&datagram);
        assert_ne!(once[..32], datagram[..32], "the head is masked");
        assert_eq!(once[1184..], datagram[1184..], "the last 16 bytes stay");
        assert!(unmasked(&once) == datagram, "unmasked is the input");
    }
    for seed in 0..=255 {
        let mut bytes = noise(300, seed);
        bytes[0] = seed;
        assert!(masked(&unmasked(&bytes)) == bytes, "{seed}");
    }
}

/// The receiver unmasks the head and the rest of a long-header datagram in two calls, the rest
/// under the counter [`past_head`] gives. That equals the one call over the whole body that the
/// sender makes, for any IV, including those whose counter carries out of its low 32 bits and out
/// of all 128.
#[test]
fn the_head_and_the_rest_in_two_calls_equal_the_body_in_one() {
    let keys = keys();
    let low_word_full = {
        let mut iv = [7; IV_LEN];
        iv[12..].fill(0xff);
        iv
    };
    for iv in [[0; IV_LEN], [0xff; IV_LEN], low_word_full, [0x5a; IV_LEN]] {
        let mut whole = noise(1184, 4);
        let mut split = whole.clone();
        keys.xor(&mut whole, iv);
        let (head, rest) = split.split_at_mut(HEAD_LEN);
        keys.xor(head, iv);
        keys.xor(rest, past_head(iv));
        assert!(whole == split, "{iv:?}");
    }
    assert_eq!(past_head([0xff; IV_LEN]), {
        let mut iv = [0; IV_LEN];
        iv[15] = 1;
        iv
    });
}

#[test]
fn sixteen_bytes_or_fewer_are_not_masked() {
    for length in 0..=16 {
        let datagram = noise(length.max(5), 3)[..length].to_vec();
        assert_eq!(masked(&datagram), datagram, "{length}");
    }
    assert_ne!(masked(&noise(17, 3)), noise(17, 3), "17 bytes are");
}

/// After a short header comes only the output of header protection and of the AEAD, so the mask
/// covers the first 32 bytes of the datagram and no more. A body shorter than that is masked whole.
#[test]
fn a_short_header_is_masked_in_its_first_32_bytes_only() {
    let datagram = short(&client_cid(), 1200);
    let once = masked(&datagram);
    assert_ne!(once[..32], datagram[..32], "the head is masked");
    assert!(once[32..] == datagram[32..], "the rest is as quinn sent it");
    let brief = short(&client_cid(), 40);
    let once = masked(&brief);
    assert_ne!(once[..24], brief[..24], "a short body is masked whole");
    assert_eq!(once[24..], brief[24..], "the tail stays");
}

/// A long header can be followed by further packets with headers of their own, so the whole body of
/// its datagram is masked.
#[test]
fn a_long_header_is_masked_whole() {
    let datagram = initial(&first_id(NOW, 9), 1200);
    let once = masked(&datagram);
    for (index, block) in once[..1184].chunks(16).enumerate() {
        assert_ne!(block, &datagram[index * 16..][..block.len()], "{index}");
    }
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
    let first = initial(&first_id(NOW, 1), 1200);
    assert_eq!(received(&layer, &masked(&first)), first);
    let later = initial(&server_cid(), 1200);
    assert_eq!(received(&layer, &masked(&later)), later);
    let plain_short = short(&server_cid(), 60);
    assert_eq!(received(&layer, &masked(&plain_short)), plain_short);
    // The shortest short header the copy can judge: one byte of body past the ID.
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
        // A short header for a connection ID the server did not make, plain and masked.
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

/// A datagram of 17 bytes has one byte of body, and the mask XORs it with one byte of keystream.
/// That byte is zero for one IV in 256, and this datagram's IV is one of them under [`KEY`]. The
/// datagram then arrives as it was sent, as plain QUIC, and the server passes it up untouched.
#[test]
fn a_datagram_the_mask_leaves_unchanged_goes_up_as_plain_quic() {
    let mut datagram = initial(&[1, 205, 164, 250], 10);
    datagram.extend_from_slice(&[147, 223, 10, 132, 116, 41, 255]);
    assert_eq!(datagram.len(), IV_LEN + 1);
    let arriving = masked(&datagram);
    assert_eq!(arriving, datagram, "the keystream byte is zero");
    assert_eq!(received(&server(), &arriving), datagram);
}

#[test]
fn each_datagram_of_a_gro_buffer_is_judged_on_its_own() {
    let stride = 120;
    let plain = [
        short(&server_cid(), stride),
        short(&server_cid(), stride),
        initial(&server_cid(), stride),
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
    server().receive(&meta(buf.len(), stride), &mut buf, &mut Some(NOW));
    assert_eq!(buf, plain.concat());
}

/// Checks what the server's layer did to one datagram, `before` as it arrived and `after` as quinn
/// gets it: nothing, or the datagram unmasked into plain QUIC.
fn changed_only_what_it_identifies(before: &[u8], after: &[u8]) -> Result<(), TestCaseError> {
    if after != before {
        let own = own();
        prop_assert!(!plain(&own, before));
        prop_assert_eq!(after, &unmasked(before)[..]);
        prop_assert!(plain(&own, after));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// The receive rule never panics, and a datagram it changes is one whose unmasked form the
    /// server reads as plain QUIC, which it was not before.
    #[test]
    fn the_server_changes_only_what_it_identifies(
        bytes in proptest::collection::vec(any::<u8>(), 0..1500),
        stride in 0usize..1600,
        len in 0usize..1600,
    ) {
        let layer = server();
        let mut buf = bytes.clone();
        layer.receive(&meta(len, stride), &mut buf, &mut Some(NOW));
        let walked = len.min(bytes.len());
        prop_assert_eq!(&buf[walked..], &bytes[walked..]);
        for (after, before) in buf[..walked]
            .chunks(stride.max(1))
            .zip(bytes[..walked].chunks(stride.max(1)))
        {
            changed_only_what_it_identifies(before, after)?;
        }
    }

    /// The same, for masked Initials with any connection ID up to 20 bytes, a first connection ID
    /// of any time, and any body: the path of the first Initial is in it. A first Initial reaches
    /// quinn unmasked only when its ID is a first ID whose time is in the window, and only once.
    #[test]
    fn the_server_admits_only_a_good_first_initial_once(
        id in proptest::collection::vec(any::<u8>(), 0..=20),
        time in any::<u32>(),
        first in any::<bool>(),
        body in proptest::collection::vec(any::<u8>(), 0..1300),
    ) {
        let id = if first { first_id(time, 7).to_vec() } else { id };
        let mut datagram = initial(&id, 6 + id.len());
        datagram.extend_from_slice(&body);
        let layer = server();
        let arriving = masked(&datagram);
        let once = received(&layer, &arriving);
        changed_only_what_it_identifies(&arriving, &once)?;
        let twice = received(&layer, &arriving);
        changed_only_what_it_identifies(&arriving, &twice)?;
        // The mask leaves a body of 16 bytes or more unchanged with a chance of 2^-128 or less.
        prop_assert!(datagram.len() < 2 * IV_LEN || arriving != datagram, "masked");
        // 16 bytes or fewer are not masked, and a short body can meet keystream bytes that are all
        // zero. Either datagram arrives as plain QUIC and goes up untouched.
        let unmasked = arriving == datagram;
        let good = first && ahead(NOW, time).unsigned_abs() <= WINDOW;
        prop_assert_eq!(once == datagram, unmasked || good);
        prop_assert!(once == datagram || once == arriving, "refused as it arrived");
        prop_assert_eq!(twice, arriving, "a second copy is refused as it arrived");
    }
}

// ---------------------------------------------------------------------------
// A replayed first packet
// ---------------------------------------------------------------------------

#[test]
fn a_first_id_carries_its_time_under_a_tag() {
    let keys = keys();
    let id = keys.first_id(NOW, [1, 2, 3, 4]);
    assert_eq!(id[..8], [0x6b, 0x49, 0xd2, 0x00, 1, 2, 3, 4]);
    assert_eq!(keys.time_of(&id), Some(NOW));
    assert!(keys.is_first_id(&id));
    assert!(!keys.is_first_id(&id[..15]), "another length");
    assert_ne!(id, keys.first_id(NOW, [1, 2, 3, 5]), "the nonce is signed");
    for byte in 0..FIRST_ID_LEN {
        let mut changed = id;
        changed[byte] ^= 1;
        assert_eq!(keys.time_of(&changed), None, "byte {byte}");
        assert!(!keys.is_first_id(&changed), "byte {byte}");
    }
}

/// A refused first datagram goes up byte for byte as it arrived, like any datagram the layer cannot
/// identify.
#[test]
fn a_masked_first_initial_is_admitted_once() {
    let layer = server();
    let first = initial(&first_id(NOW, 1), 1200);
    let arriving = masked(&first);
    assert_eq!(received(&layer, &arriving), first);
    assert!(received(&layer, &arriving) == arriving, "a replay");
    assert!(
        received_at(&layer, &arriving, NOW + 100) == arriving,
        "the same datagram later in the window"
    );
}

#[test]
fn a_first_initial_outside_the_window_is_refused() {
    for (time, admitted) in [
        (NOW - WINDOW - 1, false),
        (NOW + WINDOW + 1, false),
        (NOW - WINDOW, true),
        (NOW + WINDOW, true),
        (0, false),
    ] {
        let first = initial(&first_id(time, 2), 1200);
        let arriving = masked(&first);
        let want = if admitted { first } else { arriving.clone() };
        assert!(received(&server(), &arriving) == want, "{time}");
    }
}

/// While the set of tails is full, a good first datagram is refused, and goes up as it arrived.
#[test]
fn a_first_initial_at_a_full_set_is_refused_as_it_arrived() {
    let layer = server();
    let Side::Server { tails, .. } = &layer.side else {
        unreachable!("a server")
    };
    {
        let mut tails = tails.lock().expect("the set");
        for index in 0..MAX_TAILS {
            let mut tail = [0; IV_LEN];
            tail[..8].copy_from_slice(&index.to_le_bytes());
            tails.admit(NOW, tail, NOW).expect("room");
        }
    }
    let arriving = masked(&initial(&first_id(NOW, 8), 1200));
    assert!(received(&layer, &arriving) == arriving);
}

#[test]
fn a_wrong_tag_and_an_id_of_another_length_are_refused() {
    let mut wrong = first_id(NOW, 3);
    wrong[FIRST_ID_LEN - 1] ^= 0x80;
    let under_another_key = {
        let mut id = first_id(NOW, 3);
        id[TIME_LEN + NONCE_LEN..].copy_from_slice(&[0x5a; TAG_LEN]);
        id
    };
    for id in [
        &wrong[..],
        &under_another_key[..],
        &[7; 8][..],
        &client_cid()[..],
        &[][..],
        &first_id(NOW, 3)[..15],
        &[first_id(NOW, 3), [0; 16]].concat()[..20],
    ] {
        let arriving = masked(&initial(id, 1200));
        assert!(received(&server(), &arriving) == arriving, "{id:?}");
    }
}

/// A first Initial sent again carries a new packet number, and a ClientHello that spans two
/// datagrams carries one connection ID in both. Each ends in its own tail, so each is admitted.
#[test]
fn datagrams_under_one_first_id_with_other_tails_are_admitted() {
    let layer = server();
    let id = first_id(NOW, 4);
    for last in 0..4 {
        let first = initial_ending(&id, last);
        assert_eq!(received(&layer, &masked(&first)), first, "{last}");
    }
}

/// An Initial addressed to one of the server's own connection IDs belongs to a handshake already
/// admitted, and a plain one to a client without the key: neither is judged, however often it
/// comes.
#[test]
fn later_and_plain_initials_are_not_judged() {
    let layer = server();
    let later = initial(&server_cid(), 1200);
    let plain = initial(&[9; 8], 1200);
    for _ in 0..3 {
        assert_eq!(received(&layer, &masked(&later)), later);
        assert_eq!(received(&layer, &plain), plain);
    }
}

#[test]
fn a_tail_is_held_until_its_time_leaves_the_window() {
    let mut tails = Tails::default();
    let tail = [1; IV_LEN];
    assert_eq!(tails.admit(NOW, tail, NOW), Ok(()));
    assert_eq!(tails.admit(NOW, tail, NOW + WINDOW), Err(Refused::Replay));
    assert!(tails.held.contains(&tail), "held while acceptable");
    // Another admission lets go of what may leave.
    assert_eq!(tails.admit(NOW, [2; IV_LEN], NOW + WINDOW + 1), Ok(()));
    assert!(!tails.held.contains(&tail), "gone once not acceptable");
    assert_eq!(tails.order.len(), 1);
    assert_eq!(tails.held.len(), 1);
}

/// Tails leave in the order they came, so one whose time is older than an earlier one's is held
/// until that one leaves.
#[test]
fn a_tail_never_leaves_before_its_time_does() {
    let mut tails = Tails::default();
    assert_eq!(tails.admit(NOW + 60, [1; IV_LEN], NOW), Ok(()));
    assert_eq!(tails.admit(NOW - 60, [2; IV_LEN], NOW), Ok(()));
    // The second's time has left the window, the first's has not.
    assert_eq!(
        tails.admit(NOW - 60, [2; IV_LEN], NOW + WINDOW),
        Err(Refused::Replay)
    );
    assert_eq!(tails.admit(NOW, [3; IV_LEN], NOW + WINDOW + 61), Ok(()));
    assert_eq!(tails.held, HashSet::from([[3; IV_LEN]]));
}

/// A full set refuses a new first datagram until a tail leaves, and lets no held tail go early.
#[test]
fn a_full_set_refuses_until_a_tail_leaves() {
    let mut tails = Tails::default();
    let tail = |index: usize| {
        let mut tail = [0; IV_LEN];
        tail[..8].copy_from_slice(&index.to_le_bytes());
        tail
    };
    for index in 0..MAX_TAILS {
        assert_eq!(tails.admit(NOW, tail(index), NOW), Ok(()));
    }
    let next = tail(MAX_TAILS);
    assert_eq!(tails.admit(NOW, next, NOW), Err(Refused::Full));
    assert_eq!(tails.admit(NOW, next, NOW + WINDOW), Err(Refused::Full));
    assert_eq!(
        tails.admit(NOW, tail(0), NOW + WINDOW),
        Err(Refused::Replay)
    );
    assert_eq!(tails.order.len(), MAX_TAILS);
    assert_eq!(tails.admit(NOW + WINDOW, next, NOW + WINDOW + 1), Ok(()));
    assert_eq!(tails.order.len(), 1);
}

/// A set held at [`MAX_TAILS`] while tails leave and come, one for one, grows its table once, to
/// 16,384 buckets, and no further: the size [`MAX_TAILS`] states.
///
/// A tail that leaves can leave a removed mark in the table, which takes room until the table is
/// rebuilt. With 4096 tails in 8192 buckets the table holds more than half of what it can, so the
/// rebuild doubles it; in 16,384 buckets it holds less than half, so later rebuilds keep the size.
/// `capacity` reads the tails plus the room left before the next rebuild, so it is at most 7/8 of
/// the buckets.
#[test]
fn churn_leaves_the_tail_set_at_a_bounded_size() {
    const MOST_BUCKETS: usize = 16_384;
    let mut tails = Tails::default();
    let tail = |index: u32| {
        let mut tail = [0; IV_LEN];
        tail[..4].copy_from_slice(&index.to_le_bytes());
        tail
    };
    // Tail `i` carries the time `i + MAX_TAILS - WINDOW - 1` and is admitted at the clock `i`, so
    // each admission past the first `MAX_TAILS` lets exactly the oldest tail go.
    let full = u32::try_from(MAX_TAILS).expect("4096");
    let admit = |tails: &mut Tails, i: u32| {
        assert_eq!(tails.admit(i + full - WINDOW - 1, tail(i), i), Ok(()));
    };
    for i in 0..full {
        admit(&mut tails, i);
    }
    for round in 1..=100 {
        for i in round * full..(round + 1) * full {
            admit(&mut tails, i);
        }
        assert_eq!(tails.held.len(), MAX_TAILS);
        assert!(
            tails.held.capacity() <= MOST_BUCKETS / 8 * 7,
            "round {round}: {}",
            tails.held.capacity()
        );
        assert_eq!(tails.order.capacity(), MAX_TAILS, "round {round}");
    }
}

#[test]
fn the_clock_reads_the_unix_time() {
    // 2026-11-18 and 2100-01-01, in Unix seconds.
    assert!((1_795_000_000..4_102_444_800).contains(&unix_seconds()));
}

/// The datagrams a client endpoint whose first connection IDs come from `first` sends towards a
/// server that never answers, masked: its first flight and what it sends again within a quarter
/// second.
async fn first_flight(first: Arc<dyn Fn() -> ConnectionId + Send + Sync>) -> Vec<Vec<u8>> {
    let (_, mut client_config) =
        crate::quic::tests::loopback_configs(crate::quicapi::TransportConfig::default());
    client_config.initial_dst_cid_provider(first);
    let runtime = crate::quicapi::default_runtime().expect("a runtime");
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let client = crate::quicapi::Endpoint::new(EndpointConfig::default(), None, socket, runtime)
        .expect("a client");
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    silent
        .connect(client.local_addr().expect("client addr"))
        .await
        .expect("connect silent to client");
    let _connecting = client
        .connect_with(client_config, silent.local_addr().unwrap(), "localhost")
        .expect("a connection attempt");
    let mut flight = Vec::new();
    let mut buf = [0; 2048];
    while let Ok(received) =
        tokio::time::timeout(Duration::from_millis(250), silent.recv(&mut buf)).await
    {
        flight.push(masked(&buf[..received.expect("receive")]));
    }
    flight
}

/// How long a test waits for an answer that must not come. A masked server on loopback answers a
/// first flight it admits within a few milliseconds, since quinn sends its first flight as soon as
/// it reads the ClientHello; `a_good_first_flight_is_answered_at_once` holds it under half of this.
const SILENCE: Duration = Duration::from_secs(1);

/// No answer, as [`handshake_answers`] counts them.
const NONE: [Duration; 0] = [];

/// When each answer in `answers` that is not a Version Negotiation packet arrived.
///
/// These servers have no SNI gate, so quinn answers a long header of an unknown version in a
/// datagram of 1200 bytes or more with a Version Negotiation packet. A refused first datagram goes
/// up as it arrived, as bytes the server cannot identify, and its masked first byte has the long
/// header bit about half the time. Such an answer is what noise draws, and is no handshake.
fn handshake_answers(answers: &[(Duration, Vec<u8>)]) -> Vec<Duration> {
    answers
        .iter()
        .filter(|(_, datagram)| !(is_long(datagram) && datagram.get(1..5) == Some(&[0; 4][..])))
        .map(|(at, _)| *at)
        .collect()
}

/// A server endpoint on loopback with the layer under [`KEY`], as `Server::bind` builds one, and
/// its client configuration.
fn masked_server() -> (crate::quicapi::Endpoint, crate::quicapi::ClientConfig) {
    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(crate::quicapi::TransportConfig::default());
    let runtime = crate::quicapi::default_runtime().expect("a runtime");
    let socket = runtime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").expect("bind"))
        .expect("wrap");
    let (masked, own) = Obfuscated::server(socket, keys(), None).expect("the layer");
    let server = crate::quicapi::Endpoint::new_with_abstract_socket(
        crate::quic::cid::endpoint_config(Some(own)),
        Some(server_config),
        Arc::new(masked),
        runtime,
    )
    .expect("a server");
    (server, client_config)
}

/// Each datagram a masked server sends back to a fresh socket that sends it `flight`, with when it
/// arrived, counted from the send, until none arrives for [`SILENCE`].
async fn answers_to(flight: &[Vec<u8>]) -> Vec<(Duration, Vec<u8>)> {
    let (server, _) = masked_server();
    let address = server.local_addr().expect("an address");
    let accepting = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = incoming.await;
        }
    });
    let prober = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    // Connect `prober` to `address` so stray loopback datagrams from concurrent tests whose
    // ephemeral port was just reused are discarded by the kernel rather than read as answers.
    prober.connect(address).await.expect("connect");
    let sent = tokio::time::Instant::now();
    for datagram in flight {
        prober.send(datagram).await.expect("send");
    }
    let mut answers = Vec::new();
    let mut buf = [0; 2048];
    while let Ok(received) = tokio::time::timeout(SILENCE, prober.recv(&mut buf)).await {
        let length = received.expect("receive");
        answers.push((sent.elapsed(), buf[..length].to_vec()));
    }
    accepting.abort();
    answers
}

/// The control of the two tests after it, which differ from it in the first connection ID alone: a
/// first flight `bauta`'s provider makes now is answered, within half of [`SILENCE`]. The
/// ClientHello of the loopback configuration has a post-quantum key share, so the flight starts
/// with two datagrams under one 16-byte connection ID.
#[tokio::test]
async fn a_good_first_flight_is_answered_at_once() {
    let flight = first_flight(keys().first_ids()).await;
    assert!(flight.len() >= 2, "{}", flight.len());
    let first = [unmasked(&flight[0]), unmasked(&flight[1])];
    assert_eq!(first[0][5], 16);
    assert_eq!(first[0][6..22], first[1][6..22], "one connection ID");
    let answers = handshake_answers(&answers_to(&flight[..2]).await);
    assert!(!answers.is_empty());
    // The other tests read silence after waiting [`SILENCE`]. That reading holds while an answer
    // comes in half that time, which a loaded runner in a debug build meets with room to spare.
    assert!(answers[0] < SILENCE / 2, "{answers:?}");
}

#[tokio::test]
async fn a_first_flight_outside_the_window_draws_no_handshake() {
    for skew in [-i64::from(WINDOW) - 60, i64::from(WINDOW) + 60] {
        let keys = keys();
        let time = u32::try_from(i64::from(unix_seconds()) + skew).expect("a time");
        let flight = first_flight(Arc::new(move || {
            ConnectionId::new(&keys.first_id(time, [5; NONCE_LEN]))
        }))
        .await;
        let answers = handshake_answers(&answers_to(&flight[..2]).await);
        assert_eq!(answers, NONE, "{skew}");
    }
}

#[tokio::test]
async fn a_first_flight_with_a_wrong_tag_or_an_eight_byte_id_draws_no_handshake() {
    let keys = keys();
    let wrong = Arc::new(move || {
        let mut id = keys.first_id(unix_seconds(), [6; NONCE_LEN]);
        id[FIRST_ID_LEN - 1] ^= 1;
        ConnectionId::new(&id)
    });
    let flight = first_flight(wrong).await;
    let answers = handshake_answers(&answers_to(&flight[..2]).await);
    assert_eq!(answers, NONE, "a wrong tag");
    let flight = first_flight(Arc::new(|| ConnectionId::new(&[8; 8]))).await;
    let answers = handshake_answers(&answers_to(&flight[..2]).await);
    assert_eq!(answers, NONE, "eight bytes");
}

/// Unsupported-version 1200-byte long-header datagrams sent to a masked server (as refused masked
/// first Initials look to quinn when their first byte has the long-header bit set) draw only
/// unmasked Version Negotiation packets (`is_long` with version `0x00000000`) and never a
/// handshake or masked reply.
#[tokio::test]
async fn unsupported_version_datagrams_draw_only_unmasked_version_negotiation() {
    let (server, _) = masked_server();
    let address = server.local_addr().expect("an address");
    let accepting = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = incoming.await;
        }
    });
    let prober = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    prober.connect(address).await.expect("connect");
    let mut buf = [0u8; 2048];
    let mut vn_seen = 0usize;
    for dcid_len in [0u8, 8, 16, 20] {
        for scid_len in [0u8, 8, 16, 20] {
            let mut pkt = vec![0xab; 1200];
            pkt[0] = 0xc0;
            pkt[1..5].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
            pkt[5] = dcid_len;
            pkt[6 + usize::from(dcid_len)] = scid_len;
            prober.send(&pkt).await.expect("send");
            let len = tokio::time::timeout(Duration::from_secs(2), prober.recv(&mut buf))
                .await
                .expect("VN reply in time")
                .expect("recv");
            let reply = &buf[..len];
            assert!(
                is_long(reply) && reply.get(1..5) == Some(&[0; 4][..]),
                "unexpected non-VN reply for dcid={dcid_len} scid={scid_len}: {:02x?}",
                &reply[..len.min(32)]
            );
            vn_seen += 1;
        }
    }
    assert_eq!(vn_seen, 16);
    accepting.abort();
}

/// A masked client's handshake completes when its ClientHello spans two datagrams under one first
/// connection ID, as it does with the post-quantum key share of the loopback configuration.
#[tokio::test]
async fn a_handshake_with_its_client_hello_in_two_datagrams_completes() {
    use crate::quic::{Datapath, client_endpoint};

    let (server, client_config) = masked_server();
    let address = server.local_addr().expect("an address");
    let client = client_endpoint(
        Some(address),
        client_config,
        Datapath::Socket,
        Some(&configured_key()),
        false,
        crate::config::Limits::default().initial_rtt(),
        0,
    )
    .expect("a client");
    let handshake = async {
        tokio::join!(
            async { client.connect(address, "localhost").unwrap().await },
            async { server.accept().await.unwrap().await },
        )
    };
    let (connected, accepted) = tokio::time::timeout(Duration::from_secs(5), handshake)
        .await
        .expect("the handshake ends in time");
    connected.expect("the client connects");
    accepted.expect("the server accepts");
}

/// Wire-level verification of masked `ClientEndpoint::connect` handshake randomization:
/// 1. Classical masked handshakes vary Initial UDP datagram wire sizes across `[1200, 1360]` and
///    leave 1-RTT data packets unpadded.
/// 2. ML-DSA-44 masked handshakes emit `>= 3` client Initial datagrams of varying sizes in
///    `[1200, 1360]` and complete in 1 RTT (even when the relay drops all non-Initial client
///    packets so server anti-amplification stays capped at 3x the client's Initials).
#[tokio::test]
async fn masked_client_randomizes_initial_datagrams_and_keeps_ml_dsa_44_one_rtt() {
    use crate::quic::transport::MAX_RANDOMIZED_INITIAL_MTU;
    use crate::quic::{Datapath, client_endpoint};
    use crate::quicapi;
    use crate::tls::{ClientSettings, MlDsaAlgorithm, client_config, probe_server_config};

    fn masked_endpoint(server_cfg: quicapi::ServerConfig) -> quicapi::Endpoint {
        let runtime = quicapi::default_runtime().expect("runtime");
        let sock = runtime
            .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").expect("bind"))
            .expect("wrap");
        let (masked, own) = Obfuscated::server(sock, keys(), None).expect("obfuscation layer");
        quicapi::Endpoint::new_with_abstract_socket(
            crate::quic::cid::endpoint_config(Some(own)),
            Some(server_cfg),
            Arc::new(masked),
            runtime,
        )
        .expect("server ep")
    }

    fn is_only_initial(keys: &Keys, wire: &[u8]) -> bool {
        let mut plain = wire.to_vec();
        keys.unmask(&mut plain);
        let mut at = 0;
        while at < plain.len() {
            let Some(&first) = plain.get(at) else {
                return false;
            };
            if first & 0x80 == 0 || first & 0x30 != 0 {
                return false;
            }
            at += 5;
            for _ in 0..2 {
                let Some(&len) = plain.get(at) else {
                    return false;
                };
                at += 1 + usize::from(len);
            }
            let Some((token, n)) = crate::varint::peek_varint(plain.get(at..).unwrap_or(&[]))
            else {
                return false;
            };
            at += n + usize::try_from(token).unwrap_or(usize::MAX);
            let Some((length, n)) = crate::varint::peek_varint(plain.get(at..).unwrap_or(&[]))
            else {
                return false;
            };
            at += n + usize::try_from(length).unwrap_or(usize::MAX);
            if at > plain.len() {
                return false;
            }
        }
        true
    }

    async fn spawn_relay(
        server: SocketAddr,
        keys: Arc<Keys>,
        drop_non_initial_client: bool,
    ) -> (
        SocketAddr,
        Arc<Mutex<Vec<(bool, usize)>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("relay socket");
        let addr = sock.local_addr().expect("relay addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = seen.clone();
        let task = tokio::spawn(async move {
            let mut client = None;
            let mut buf = vec![0u8; 65536];
            while let Ok((len, from)) = sock.recv_from(&mut buf).await {
                let wire = &buf[..len];
                if from == server {
                    if let Some(c) = client {
                        let _ = sock.send_to(wire, c).await;
                    }
                } else {
                    client = Some(from);
                    let only_init = is_only_initial(&keys, wire);
                    seen_bg.lock().unwrap().push((only_init, len));
                    if drop_non_initial_client && !only_init {
                        continue;
                    }
                    let _ = sock.send_to(wire, server).await;
                }
            }
        });
        (addr, seen, task)
    }

    // 1. Classical masked handshakes: varying Initial wire sizes in [1200, 1360] + unpadded 1-RTT.
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
    let cert_der = issued.cert.der().to_vec();
    let key_der = issued.signing_key.serialize_der();
    let fp: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cert_der)
        .as_ref()
        .try_into()
        .expect("32 bytes");
    let crypto = probe_server_config(&cert_der, &key_der, None, None).expect("server tls");
    let server = masked_endpoint(quicapi::ServerConfig::with_crypto(crypto));
    let server_addr = server.local_addr().expect("server addr");

    let tls =
        client_config(ClientSettings::new(fp).with_randomized_hello_padding()).expect("client tls");
    let client = client_endpoint(
        Some(server_addr),
        tls,
        Datapath::Socket,
        Some(&configured_key()),
        false,
        crate::config::Limits::default().initial_rtt(),
        0,
    )
    .expect("client ep");

    let mut classical_init_sizes = HashSet::new();
    let mut small_1rtt_seen = false;
    for attempt in 0..8 {
        let (relay_addr, seen, relay_task) = spawn_relay(server_addr, keys(), false).await;
        let (c_res, s_res) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async { client.connect(relay_addr, "localhost").unwrap().await },
                async { server.accept().await.unwrap().await },
            )
        })
        .await
        .expect("classical handshake in time");
        let conn = c_res.expect("client connects");
        let _srv = s_res.expect("server accepts");

        if attempt == 0 {
            let before = seen.lock().unwrap().len();
            conn.send_datagram(bytes::Bytes::from_static(b"hi"))
                .expect("send 1-RTT datagram");
            small_1rtt_seen = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if seen.lock().unwrap()[before..]
                        .iter()
                        .any(|&(only_init, len)| !only_init && len < 200)
                    {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or(false);
        }
        for &(only_init, len) in seen.lock().unwrap().iter() {
            if only_init {
                assert!(
                    (usize::from(crate::config::MIN_INITIAL_MTU)
                        ..=usize::from(MAX_RANDOMIZED_INITIAL_MTU))
                        .contains(&len),
                    "Initial wire length {len} outside 1200..={MAX_RANDOMIZED_INITIAL_MTU}"
                );
                classical_init_sizes.insert(len);
            }
        }
        conn.close(0u32.into(), b"done");
        relay_task.abort();
    }
    assert!(
        classical_init_sizes.len() > 1,
        "expected varying masked Initial sizes, got {classical_init_sizes:?}"
    );
    assert!(
        small_1rtt_seen,
        "expected unpadded small 1-RTT datagram (< 200 bytes)"
    );

    // 2. ML-DSA-44 masked handshakes: >= 3 Initials, varying sizes in [1200, 1360], 1-RTT complete.
    let ml_key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_44).expect("ml-dsa-44 key");
    let ml_cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("params")
        .self_signed(&ml_key_pair)
        .expect("ml-dsa-44 cert");
    let ml_cert_der = ml_cert.der().to_vec();
    let ml_key_der = ml_key_pair.serialize_der();
    let ml_fp: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &ml_cert_der)
        .as_ref()
        .try_into()
        .expect("32 bytes");
    let ml_crypto =
        probe_server_config(&cert_der, &key_der, Some((&ml_cert_der, &ml_key_der)), None)
            .expect("ml-dsa server tls");
    let ml_server = masked_endpoint(quicapi::ServerConfig::with_crypto(ml_crypto));
    let ml_server_addr = ml_server.local_addr().expect("ml server addr");

    let ml_tls = client_config(
        ClientSettings::ml_dsa_with(MlDsaAlgorithm::MlDsa44, ml_fp).with_randomized_hello_padding(),
    )
    .expect("ml client tls");
    let ml_client = client_endpoint(
        Some(ml_server_addr),
        ml_tls,
        Datapath::Socket,
        Some(&configured_key()),
        false,
        crate::config::Limits::default().initial_rtt(),
        0,
    )
    .expect("ml client ep");

    let mut ml_init_sizes = HashSet::new();
    for _ in 0..4 {
        let (relay_addr, seen, relay_task) = spawn_relay(ml_server_addr, keys(), true).await;
        let accept_task = tokio::spawn({
            let ml_server = ml_server.clone();
            async move {
                if let Some(inc) = ml_server.accept().await {
                    let _ = inc.await;
                }
            }
        });
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            ml_client.connect(relay_addr, "localhost").unwrap(),
        )
        .await
        .expect("ML-DSA-44 1-RTT handshake in time")
        .expect("ML-DSA-44 client completes before address validation");
        let init_lens: Vec<usize> = seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|&(only_init, len)| only_init.then_some(len))
            .collect();
        assert!(
            init_lens.len() >= 3,
            "expected >= 3 Initial datagrams for ML-DSA-44, got {}",
            init_lens.len()
        );
        for len in init_lens {
            assert!(
                (usize::from(crate::config::MIN_INITIAL_MTU)
                    ..=usize::from(MAX_RANDOMIZED_INITIAL_MTU))
                    .contains(&len),
                "ML-DSA-44 Initial wire length {len} outside 1200..={MAX_RANDOMIZED_INITIAL_MTU}"
            );
            ml_init_sizes.insert(len);
        }
        conn.close(0u32.into(), b"done");
        accept_task.abort();
        relay_task.abort();
    }
    assert!(
        ml_init_sizes.len() > 1,
        "expected varying ML-DSA-44 Initial sizes, got {ml_init_sizes:?}"
    );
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
    let socket = Obfuscated::new(capture.clone(), keys(), side, None);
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
    sent(server_side(), contents, None)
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
    let sent = sent(server_side(), &contents, Some(stride));
    let want: Vec<u8> = segments
        .iter()
        .flat_map(|segment| masked(segment))
        .collect();
    assert_eq!(sent, want);
}

/// With a flow of forward error correction registered for [`PEER`], the server frames a transmit
/// to that address only when it masked it. A short header for a connection ID that is not
/// `bauta`'s goes out byte for byte as it came, and takes no sequence number: a client that reuses
/// the address of a `bauta` whose connection died is served as if no flow existed. A short header
/// for one of `bauta`'s goes out masked and framed.
#[tokio::test]
async fn the_server_frames_only_what_it_masked() {
    use crate::quic::fec::{TRAILER_LEN, flow_of};

    let flows = Flows::new(keys(), 1500);
    let flow = flows.assign().expect("a free number");
    flow.set_peer(PEER);
    let capture = Arc::new(Capture::default());
    let socket = Obfuscated::new(capture.clone(), keys(), server_side(), Some(flows));
    let send = |contents: &[u8]| {
        let transmit = Transmit {
            destination: PEER,
            ecn: None,
            contents,
            segment_size: None,
            src_ip: None,
        };
        socket.try_send(&transmit).expect("the send");
        let sent = capture.0.lock().expect("the record").take();
        sent.expect("a transmit").contents
    };
    let mut other = HashedConnectionIdGenerator::from_key(0xbad);
    let plain = short(&other.generate_cid(), 60);
    assert_eq!(send(&plain), plain);
    assert_eq!(flow.tally().counts().sources_sent, 0, "no sequence number");
    let ours = short(&client_cid(), 60);
    let sent = send(&ours);
    assert_eq!(sent.len(), ours.len() + TRAILER_LEN);
    assert_eq!(sent[..ours.len()], masked(&ours));
    assert_eq!(flow_of(&keys(), &sent), Some(flow.number()));
    assert_eq!(flow.tally().counts().sources_sent, 1);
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

/// A stream open on a masked connection carries bytes both ways after the client's endpoint moves
/// to a new socket, as a retarget moves it, and the server sees the new port. A new socket that
/// went under the endpoint without the mask could not read the server's masked replies.
#[tokio::test]
async fn a_masked_connection_survives_a_move_to_a_new_socket() {
    use crate::quic::{Binding, Datapath, client_endpoint};

    let (server, client_config) = masked_server();
    let address = server.local_addr().expect("an address");
    let client = client_endpoint(
        Some(address),
        client_config,
        Datapath::Socket,
        Some(&configured_key()),
        false,
        crate::config::Limits::default().initial_rtt(),
        0,
    )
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

    let binding = Binding {
        ipv6: false,
        interface: None,
    };
    client.under.socket(binding).expect("the move");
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

/// `bauta`'s endpoint sends one Stateless Reset in its life: the first stray packet for one of its
/// connection IDs draws one, and a later one draws none, past quinn's default interval of 20 ms.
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

/// `Layer::receive` returns `true` only on `Side::Server` for a non-empty buffer in which every
/// datagram was masked on the wire, unmasked to a version 1 first Initial, and admitted by
/// `Tails::admit`.
#[test]
fn receive_returns_true_only_for_fresh_admitted_masked_first_initials() {
    let layer = server();
    let client_layer = Layer {
        keys: keys(),
        side: Side::Client,
    };

    // Empty buffer: false.
    let mut empty = Vec::new();
    assert!(!layer.receive(&meta(0, 0), &mut empty, &mut Some(NOW)));

    // Fresh masked first Initial: true on first delivery, false on replay.
    let first = masked(&initial_ending(&first_id(NOW, 1), 0x11));
    let mut buf = first.clone();
    assert!(layer.receive(&meta(buf.len(), buf.len()), &mut buf, &mut Some(NOW)));
    let mut replay = first.clone();
    assert!(!layer.receive(
        &meta(replay.len(), replay.len()),
        &mut replay,
        &mut Some(NOW)
    ));

    // Plain (unmasked) Initial carrying a valid 16-byte `first_id`: false.
    let mut plain_first = initial_ending(&first_id(NOW, 2), 0x22);
    assert!(!layer.receive(
        &meta(plain_first.len(), plain_first.len()),
        &mut plain_first,
        &mut Some(NOW)
    ));

    // Too short (< 17 bytes): false.
    let mut tiny = vec![0xaa; 16];
    assert!(!layer.receive(&meta(tiny.len(), tiny.len()), &mut tiny, &mut Some(NOW)));

    // Unidentified noise: false.
    let mut garbage = noise(1200, 9);
    assert!(!layer.receive(
        &meta(garbage.len(), garbage.len()),
        &mut garbage,
        &mut Some(NOW)
    ));

    // Masked Initial addressed to server's own CID (not a first Initial): unmasked, false.
    let mut later = masked(&initial(server_cid().as_ref(), 1200));
    assert!(!layer.receive(&meta(later.len(), later.len()), &mut later, &mut Some(NOW)));

    // Masked short header addressed to server's own CID: unmasked, false.
    let mut short_pkt = masked(&short(&server_cid(), 100));
    assert!(!layer.receive(
        &meta(short_pkt.len(), short_pkt.len()),
        &mut short_pkt,
        &mut Some(NOW)
    ));

    // Client side always returns false, even on a valid masked first Initial.
    let mut on_client = masked(&initial_ending(&first_id(NOW, 3), 0x33));
    assert!(!client_layer.receive(
        &meta(on_client.len(), on_client.len()),
        &mut on_client,
        &mut Some(NOW)
    ));

    // Multi-datagram buffer: true only when every datagram is admitted; if one is not, the whole
    // buffer returns false while still unmasking the remaining datagrams.
    let a = masked(&initial_ending(&first_id(NOW, 4), 0x44));
    let b = masked(&initial_ending(&first_id(NOW, 5), 0x55));
    let mut both = [a.as_slice(), b.as_slice()].concat();
    assert!(layer.receive(&meta(both.len(), a.len()), &mut both, &mut Some(NOW)));

    let c = masked(&initial_ending(&first_id(NOW, 6), 0x66));
    let d_plain = initial(server_cid().as_ref(), 1200);
    let d_masked = masked(&d_plain);
    let mut mixed = [c.as_slice(), d_masked.as_slice()].concat();
    assert!(!layer.receive(&meta(mixed.len(), c.len()), &mut mixed, &mut Some(NOW)));
    assert_eq!(
        &mixed[c.len()..],
        d_plain.as_slice(),
        "the non-first-initial datagram in a mixed buffer must still be unmasked"
    );
}

#[test]
fn thread_local_send_buf_reuses_without_leakage_and_handles_reentrancy() {
    // Sequential sends of shrinking size reuse the retained thread-local buffer without leaking
    // trailing bytes from the larger prior datagram.
    let capture = Arc::new(Capture::default());
    let socket = Obfuscated::new(capture.clone(), keys(), Side::Client, None);
    let large = noise(1200, 0x11);
    let small = noise(48, 0x22);
    for payload in [&large, &small, &large] {
        socket
            .try_send(&Transmit {
                destination: PEER,
                ecn: None,
                contents: payload,
                segment_size: None,
                src_ip: None,
            })
            .expect("send");
        let sent = capture.0.lock().unwrap().take().expect("captured");
        assert_eq!(sent.contents.len(), payload.len());
        assert_eq!(sent.contents, masked(payload));
    }

    // Oversized capacity above MAX_RETAINED_SEND_BUF is dropped after the call.
    {
        let mut buf = SendBufGuard::take();
        buf.0.resize(MAX_RETAINED_SEND_BUF + 1, 0xaa);
    }
    {
        let mut outer = SendBufGuard::take();
        assert_eq!(outer.0.capacity(), 0);
        // Re-entrant take_send_buf while the outer buffer is checked out succeeds without panic.
        outer.0.extend_from_slice(b"outer");
        let mut inner = take_send_buf();
        assert!(inner.is_empty());
        inner.extend_from_slice(b"inner");
        assert_eq!(inner.len(), 5);
        put_send_buf(inner);
        assert_eq!(outer.0.as_slice(), b"outer");
    }

    // Multi-threaded sends on a shared Obfuscated socket isolate per-thread scratch buffers.
    let shared_socket = Arc::new(Obfuscated::new(
        Arc::new(Capture::default()),
        keys(),
        server_side(),
        None,
    ));
    let handles: Vec<_> = (0..4u8)
        .map(|worker| {
            let shared_socket = shared_socket.clone();
            std::thread::spawn(move || {
                let capture = Arc::new(Capture::default());
                let local_socket = Obfuscated::new(capture.clone(), keys(), server_side(), None);
                for round in 0..16u8 {
                    let datagram = short(&client_cid(), 60 + usize::from(round) * 17);
                    let transmit = Transmit {
                        destination: PEER,
                        ecn: None,
                        contents: &datagram,
                        segment_size: None,
                        src_ip: None,
                    };
                    shared_socket.try_send(&transmit).expect("shared send");
                    local_socket.try_send(&transmit).expect("local send");
                    let got = capture.0.lock().unwrap().take().expect("captured");
                    assert_eq!(
                        got.contents,
                        masked(&datagram),
                        "worker {worker} round {round}"
                    );
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("worker finished");
    }
}

/// An unwinding panic during a masked send (such as one caught by `Gate::try_send`) still runs
/// `SendBufGuard::drop`, dropping oversized buffers above `MAX_RETAINED_SEND_BUF` and returning
/// normal buffers cleared.
#[test]
fn send_buf_guard_drops_oversized_and_clears_normal_buffers_on_unwind() {
    #[derive(Debug)]
    struct PanickingSend;

    impl AsyncUdpSocket for PanickingSend {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!("the test calls try_send directly")
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            panic!("simulated inner send panic");
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(PEER)
        }
    }

    // Drain any retained buffer on this thread first.
    drop(take_send_buf());

    let socket = Obfuscated::new(Arc::new(PanickingSend), keys(), Side::Client, None);

    // Oversized transmit that panics in inner.try_send must not remain pinned in TLS.
    let oversized = vec![0x55u8; MAX_RETAINED_SEND_BUF + 64];
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = socket.try_send(&Transmit {
            destination: PEER,
            ecn: None,
            contents: &oversized,
            segment_size: None,
            src_ip: None,
        });
    }));
    assert!(panicked.is_err());
    let after_oversized = take_send_buf();
    assert_eq!(
        after_oversized.capacity(),
        0,
        "oversized buffer must be dropped even when try_send unwinds"
    );

    // Normal-sized transmit that panics in inner.try_send must be cleared and returned to TLS.
    let normal = noise(1200, 0x33);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = socket.try_send(&Transmit {
            destination: PEER,
            ecn: None,
            contents: &normal,
            segment_size: None,
            src_ip: None,
        });
    }));
    assert!(panicked.is_err());
    let after_normal = take_send_buf();
    assert!(after_normal.is_empty());
    assert!(
        after_normal.capacity() >= normal.len() && after_normal.capacity() <= MAX_RETAINED_SEND_BUF
    );
    put_send_buf(after_normal);
}
