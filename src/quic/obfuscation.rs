//! The mask on the datagrams between `bauta` and the server (D142).
//!
//! With `[server] obfuscation_key` set on both ends, every UDP datagram between
//! them is masked so that a pattern matcher on the path cannot recognise it as
//! QUIC: no version, packet type or connection ID stays readable. The same
//! port keeps serving every other client, and their datagrams pass this layer
//! unchanged. Without the key the layer is not built, on either end.
//!
//! # The mask
//!
//! The last 16 bytes of a datagram are the IV, and the bytes before them, the
//! body, are XORed with an AES-256-CTR keystream under that IV. When the
//! datagram's first packet has a long header, the whole body is masked, since
//! packets coalesced behind it carry headers of their own. When it has a short
//! header, only the first [`HEAD_LEN`] bytes of the body are masked: they hold
//! the whole header, and every byte after it is the output of header
//! protection and of the AEAD (RFC 9001 section 5.4.1: "Header protection is
//! applied after packet protection is applied"). A short-header packet is the
//! last of its datagram, so nothing follows it. No QUIC version, packet type or
//! connection ID stays readable, and every byte on the wire is either masked
//! or already ciphertext.
//!
//! The sender reads the form bit of the first byte before it masks. The
//! receiver unmasks the first [`HEAD_LEN`] bytes, reads the form bit there,
//! and unmasks the rest only for a long header, with the keystream continued
//! where the head ended ([`past_head`]). The last 16 bytes do not change, so
//! the receiver finds the same IV. Nothing is added or removed: a masked
//! datagram has the length quinn gave it, so MTU, GSO and GRO work as without
//! the mask. A datagram of 16 bytes or fewer is not changed.
//!
//! An IV must not repeat under one key. Every datagram quinn sends towards a
//! masked peer ends in the AEAD tag of its last packet, because quinn pads a
//! datagram inside its last packet before it seals it (quinn-proto 0.11.19,
//! `PacketBuilder::pad_to` and `PacketBuilder::finish`). The one exception is
//! a Stateless Reset, which ends in a token fixed per connection ID. The
//! server never sends one (`super::cid`), and [`Keys::client_endpoint_config`]
//! says how `bauta` sends at most one. A Stateless Reset starts as a short
//! header does, and is masked as one.
//!
//! The mask is not a security layer. Confidentiality and integrity stay
//! QUIC's, and a holder of the key learns only that the datagrams are QUIC.
//!
//! # The server
//!
//! [`Obfuscated::server`] sits between the runtime's socket and the SNI gate,
//! so the gate and quinn see unmasked datagrams. It judges each datagram by
//! its first packet alone. Its one state is the set of first datagrams it
//! admitted, which the next section describes. A received datagram is
//! plain when its first packet is a version 1 long header, or a short header
//! addressed to a connection ID the server's own generator made. Otherwise its
//! first [`HEAD_LEN`] bytes are unmasked into a copy, and the same two tests
//! are applied to the copy; if one passes, the datagram is unmasked in place,
//! with no byte passed through AES twice. Anything else goes up exactly as it
//! arrived, so the gate and quinn treat it as they did without the key.
//!
//! A datagram is masked on its way out when its first packet is a version 1
//! long header or a short header addressed to a connection ID `bauta`'s
//! generator made. `bauta` keys that generator with a value derived from the
//! shared key, so the server tells its connection IDs from another client's
//! without a table. A long header of another version, which is what a Version
//! Negotiation packet is, is never masked.
//!
//! Both tests rest on the 40-bit signature of quinn's
//! `HashedConnectionIdGenerator`. A plain client's 8-byte connection ID
//! passes the test for `bauta`'s by chance once in 2^40. The send rule
//! matches per connection ID, so the server then masks every packet it sends
//! to that ID, the client cannot read them, and that connection fails. The
//! client's next connection draws other IDs.
//!
//! # A replayed first packet
//!
//! A masked datagram recorded on the path and sent again from any address
//! would draw the server's handshake flight, which is an answer to a prober.
//! The connection ID of a client's first Initial is the client's own choice,
//! so `bauta` writes into it the time and a tag only the key's holders can
//! make ([`Keys::first_ids`]). The server admits a masked datagram that
//! unmasks to a version 1 Initial addressed to a connection ID the server did
//! not make only if that ID is [`FIRST_ID_LEN`] bytes long, its tag verifies,
//! its time is within [`WINDOW`] of the server's clock, and the datagram's
//! last 16 bytes are not among the [`Tails`] it admitted and still holds.
//! Anything else goes up as it arrived, masked, like any datagram the layer
//! cannot identify, so it never draws the handshake. Its fate is that of
//! noise: a server without the SNI gate answers a long header of an unknown
//! version with a Version Negotiation packet, whether or not the key is set,
//! and the gate refuses it. Blinding it instead would make its silence differ
//! from the answer noise draws, which would tell a prober that the server
//! recognised those bytes. A refusal writes one line at DEBUG, which a sender
//! repeats at will (D97), with the reason, so that a wrong clock can be told
//! from a wrong key.
//!
//! The tail and not the connection ID tells a replay. A client sends its
//! first Initial again under the same connection ID with a new packet number,
//! and a ClientHello with a post-quantum key share spans two datagrams under
//! one connection ID. Both end in other tails. A replay ends in the same one.
//! An Initial addressed to one of the server's own connection IDs belongs to
//! a handshake the server already admitted, and is not judged again.
//!
//! The time is the wall clock, the one reading of it in this crate:
//! [`unix_seconds`] says why.
//!
//! # The client
//!
//! [`Obfuscated::client`] masks every datagram it sends and unmasks every
//! datagram it receives.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::{constant_time, hkdf, hmac};
use tracing::debug;
use zeroize::Zeroizing;

use crate::config::{OBFUSCATION_KEY_LEN, ObfuscationKey};
use crate::gate::{
    DCID_LENGTH_OFFSET, LONG_HEADER_FORM, QUIC_V1, each_datagram, starts_with_an_initial,
};
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{
    AsyncUdpSocket, ConnectionId, ConnectionIdGenerator, EndpointConfig,
    HashedConnectionIdGenerator, UdpPoller,
};

/// The bytes at the end of a datagram that are the IV of its mask.
const IV_LEN: usize = 16;

/// The bytes at the start of a datagram's body that the mask always covers,
/// and all it covers after a short header: two AES blocks.
///
/// A short header is at most 25 bytes. RFC 9000 section 17.3.1 draws it as
/// "Header Form (1) = 0" and five more bits of the first byte, then
/// "Destination Connection ID (0..160)" and "Packet Number (8..32)", in bits,
/// and says "The Packet Number field is 1 to 4 bytes long." That is one byte,
/// at most 20 and at most 4. RFC 9000 section 12.2: "A packet with a short
/// header does not include a length, so it can only be the last packet
/// included in a UDP datagram." The head also holds every byte [`header`]
/// reads and every byte of a first Initial the server judges
/// ([`Layer::admit`]).
const HEAD_LEN: usize = 32;

/// [`HEAD_LEN`] in AES blocks, which is how far the counter has moved when
/// the head is masked.
const HEAD_BLOCKS: u128 = 2;

/// The length of every connection ID either end's generator makes.
const CID_LEN: usize = 8;

/// The HKDF label of the mask's AES-256 key.
const MASK_LABEL: &[u8] = b"volto obfuscation mask";

/// The HKDF label of the key of `bauta`'s connection ID generator.
const CLIENT_IDS_LABEL: &[u8] = b"volto obfuscation client connection ids";

/// The HKDF label of the HMAC key of `bauta`'s first connection IDs.
const FIRST_IDS_LABEL: &[u8] = b"volto obfuscation first connection ids";

/// The bytes of a first connection ID that hold the Unix time in seconds,
/// big-endian, modulo 2^32.
const TIME_LEN: usize = 4;

/// The random bytes of a first connection ID, after the time.
const NONCE_LEN: usize = 4;

/// The bytes of HMAC-SHA256 over the time and the random bytes that end a
/// first connection ID.
const TAG_LEN: usize = 8;

/// The length of the connection ID `bauta` writes into its first Initial.
const FIRST_ID_LEN: usize = TIME_LEN + NONCE_LEN + TAG_LEN;

/// How far, in seconds and either way, the time in a first connection ID may
/// be from the server's clock.
///
/// It is wide enough for two clocks that NTP keeps, and for every first
/// Initial quinn sends again during one attempt, which carries the time of the
/// attempt's start and ends at the client's idle timeout of 30 seconds
/// (`transport::CLIENT_IDLE_TIMEOUT`). It is narrow enough that a recorded
/// first datagram is of no use to a prober two minutes later.
const WINDOW: u32 = 120;

/// The most tails [`Tails`] holds.
///
/// With a steady clock a tail leaves within `2 * WINDOW` seconds of its
/// arrival. Its time is at most [`WINDOW`] ahead of the clock when it is
/// admitted, and it leaves once the clock is [`WINDOW`] past its time and past
/// the time of every tail before it, each of which was admitted no later. 4096
/// tails in 240 seconds are 17 admitted first datagrams per second. The
/// `bauta`s of one key send one or two per connection attempt, and as many
/// again each time quinn sends its first flight again: a ClientHello in two
/// datagrams is two more tails. That is far fewer. The set takes about 220 KiB
/// at most: a `VecDeque` of 4096 entries of 20 bytes, about 80 KiB, and a
/// `HashSet` of 8192 buckets of 17 bytes, about 136 KiB.
const MAX_TAILS: usize = 4096;

/// Longer than any endpoint lives, and short enough that quinn's
/// `last + min_reset_interval` cannot overflow. std's `Instant` on macOS and
/// on Linux holds the seconds since boot in an `i64` (`CLOCK_UPTIME_RAW` and
/// `CLOCK_MONOTONIC`), and this adds 2^32 seconds, about 136 years, to it.
///
/// The cost: after its one reset, `bauta` resets no connection of the server
/// that it has dropped without a close. The server then holds each such
/// connection until its idle timeout.
const ONE_RESET: Duration = Duration::from_secs(1 << 32);

/// What `[server] obfuscation_key` expands into, once per process.
pub(crate) struct Keys {
    /// The mask's AES-256 key, expanded once. aws-lc-rs clears it on drop.
    mask: EncryptingKey,
    /// The key of the generator of `bauta`'s connection IDs.
    client_ids: u64,
    /// The HMAC-SHA256 key of `bauta`'s first connection IDs.
    first_ids: hmac::Key,
}

impl Keys {
    /// The keys derived from `key` by HKDF-SHA256, one per label.
    pub(crate) fn new(key: &ObfuscationKey) -> Self {
        // No salt: the configured key is uniformly random already, so the
        // extraction has nothing to even out.
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(key.bytes());
        let mut mask = Zeroizing::new([0; OBFUSCATION_KEY_LEN]);
        expand(&prk, MASK_LABEL, &mut *mask);
        let mut clients = Zeroizing::new([0; 8]);
        expand(&prk, CLIENT_IDS_LABEL, &mut *clients);
        let mut first = Zeroizing::new([0; OBFUSCATION_KEY_LEN]);
        expand(&prk, FIRST_IDS_LABEL, &mut *first);
        let mask = UnboundCipherKey::new(&AES_256, &*mask)
            .and_then(EncryptingKey::ctr)
            .expect("32 bytes are an AES-256 key");
        Self {
            mask,
            client_ids: u64::from_le_bytes(*clients),
            first_ids: hmac::Key::new(hmac::HMAC_SHA256, &*first),
        }
    }

    /// quinn's provider of the Destination Connection ID of `bauta`'s first
    /// Initial: [`Keys::first_id`] at the time [`unix_seconds`] reads, with
    /// random bytes from the system.
    ///
    /// RFC 9000 section 7.2: "When an Initial packet is sent by a client that
    /// has not previously received an Initial or Retry packet from the server,
    /// the client populates the Destination Connection ID field with an
    /// unpredictable value. This Destination Connection ID MUST be at least 8
    /// bytes in length." The ID is 16 bytes. Its 4 bytes of time are
    /// predictable. Its other 12 bytes, 4 random and 8 of a tag over them under
    /// a key, are not predictable to anyone without the key.
    pub(crate) fn first_ids(self: &Arc<Self>) -> Arc<dyn Fn() -> ConnectionId + Send + Sync> {
        let keys = self.clone();
        Arc::new(move || {
            let mut nonce = [0; NONCE_LEN];
            // aws-lc-rs reads the system's generator, which does not fail
            // once the process runs, and quinn's provider cannot return an
            // error.
            crate::tls::random_bytes(&mut nonce).expect("the system's random number generator");
            ConnectionId::new(&keys.first_id(unix_seconds(), nonce))
        })
    }

    /// The first connection ID of `bauta` at Unix time `now` with the random
    /// bytes `nonce`: the time, the nonce, and the first [`TAG_LEN`] bytes of
    /// their HMAC.
    fn first_id(&self, now: u32, nonce: [u8; NONCE_LEN]) -> [u8; FIRST_ID_LEN] {
        let mut id = [0; FIRST_ID_LEN];
        let (signed, tag) = id.split_at_mut(TIME_LEN + NONCE_LEN);
        signed[..TIME_LEN].copy_from_slice(&now.to_be_bytes());
        signed[TIME_LEN..].copy_from_slice(&nonce);
        tag.copy_from_slice(&hmac::sign(&self.first_ids, signed).as_ref()[..TAG_LEN]);
        id
    }

    /// Whether `id` is a first connection ID of `bauta`: [`FIRST_ID_LEN`]
    /// bytes whose tag verifies. Only a holder of the key can write one.
    pub(crate) fn is_first_id(&self, id: &[u8]) -> bool {
        <&[u8; FIRST_ID_LEN]>::try_from(id).is_ok_and(|id| self.time_of(id).is_some())
    }

    /// The time in `id`, a first connection ID, when its tag verifies.
    fn time_of(&self, id: &[u8; FIRST_ID_LEN]) -> Option<u32> {
        let (signed, tag) = id.split_at(TIME_LEN + NONCE_LEN);
        let want = hmac::sign(&self.first_ids, signed);
        constant_time::verify_slices_are_equal(&want.as_ref()[..TAG_LEN], tag).ok()?;
        let (time, _) = signed.split_first_chunk::<TIME_LEN>()?;
        Some(u32::from_be_bytes(*time))
    }

    /// The generator of `bauta`'s connection IDs. It is a key and a lifetime,
    /// so making one costs nothing.
    fn clients(&self) -> HashedConnectionIdGenerator {
        HashedConnectionIdGenerator::from_key(self.client_ids)
    }

    /// `bauta`'s endpoint configuration: quinn's default, with the generator
    /// the server tells `bauta`'s connection IDs by, and at most one Stateless
    /// Reset in the endpoint's life.
    ///
    /// The reset is our rule. Two resets for one connection ID end in the same
    /// token, so masked they would share an IV and keystream, and two
    /// datagrams with the same last 16 bytes are readable on the wire. In
    /// quinn-proto 0.11.19 two paths of `Endpoint::handle` reach
    /// `Endpoint::stateless_reset`: a short-header packet that reaches no
    /// connection and whose connection ID passes the generator's `validate`,
    /// and an Initial that reaches no connection at an endpoint without a
    /// server configuration, which a client endpoint always is. Both are held
    /// by `stateless_reset`'s one check, which sends nothing while `last +
    /// min_reset_interval > now`. With [`ONE_RESET`] as the interval the
    /// endpoint sends one reset, whose tail occurs once, as a tag does. After
    /// it, a connection of the server that `bauta` dropped without a close is
    /// not reset, and lives on the server until the server's idle timeout.
    pub(crate) fn client_endpoint_config(&self) -> EndpointConfig {
        let mut config = EndpointConfig::default();
        let key = self.client_ids;
        config
            .cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(key)))
            .min_reset_interval(ONE_RESET);
        config
    }

    /// Masks `datagram` in place, as its sender: the whole body after a long
    /// header, the head of the body after a short one.
    fn mask(&self, datagram: &mut [u8]) {
        let long = is_long(datagram);
        if let Some((body, iv)) = split(datagram) {
            let end = if long {
                body.len()
            } else {
                body.len().min(HEAD_LEN)
            };
            self.xor(&mut body[..end], iv);
        }
    }

    /// Unmasks `datagram` in place, as its receiver: the head of the body,
    /// then the rest when the head shows a long header.
    pub(super) fn unmask(&self, datagram: &mut [u8]) {
        if let Some((body, iv)) = split(datagram) {
            let (head, rest) = body.split_at_mut(body.len().min(HEAD_LEN));
            self.xor(head, iv);
            if is_long(head) {
                self.xor(rest, past_head(iv));
            }
        }
    }

    /// XORs `bytes` with the keystream of `iv` from its start.
    fn xor(&self, bytes: &mut [u8], iv: [u8; IV_LEN]) {
        // Counter mode takes input of any length, and fails only on a
        // context of another kind, which `Iv128` is not.
        self.mask
            .less_safe_encrypt(bytes, EncryptionContext::Iv128(iv.into()))
            .expect("AES-CTR takes a 128-bit IV and any length");
    }

    /// Whether the first packet of `datagram`, as it is sent, is addressed to
    /// one of `bauta`'s connection IDs.
    fn for_a_client(&self, datagram: &[u8]) -> bool {
        matches!(header(datagram), Some((_, Some(id))) if self.clients().validate(&id).is_ok())
    }
}

/// Never shows a key.
impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys(<redacted>)")
    }
}

/// HKDF-Expand of `prk` under `label` into `out`.
fn expand(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) {
    /// The output length, as aws-lc-rs takes it.
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    prk.expand(&[label], Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF-SHA256 expands to 32 bytes and fewer");
}

/// The bytes the mask changes and the IV they are masked under, or `None`
/// for a datagram of [`IV_LEN`] bytes or fewer.
fn split(datagram: &mut [u8]) -> Option<(&mut [u8], [u8; IV_LEN])> {
    let body = datagram
        .len()
        .checked_sub(IV_LEN)
        .filter(|&body| body > 0)?;
    let (body, iv) = datagram.split_at_mut(body);
    Some((body, (&*iv).try_into().ok()?))
}

/// Whether `datagram` starts with a long header.
fn is_long(datagram: &[u8]) -> bool {
    datagram
        .first()
        .is_some_and(|first| first & LONG_HEADER_FORM != 0)
}

/// The counter block at which the keystream of `iv` continues after
/// [`HEAD_LEN`] bytes.
///
/// aws-lc's `AES_ctr128_encrypt`, under aws-lc-rs's counter mode, adds one to
/// the whole 16-byte counter block per block of keystream, read as a
/// big-endian number and carried across all 16 bytes (`ctr128_inc`, and
/// `CRYPTO_ctr128_encrypt_ctr32` with `ctr96_inc` for the carry out of the
/// low 32 bits, in `crypto/fipsmodule/modes/ctr.c`). The keystream after the
/// head is therefore the keystream of the IV plus [`HEAD_BLOCKS`], modulo
/// 2^128.
fn past_head(iv: [u8; IV_LEN]) -> [u8; IV_LEN] {
    u128::from_be_bytes(iv)
        .wrapping_add(HEAD_BLOCKS)
        .to_be_bytes()
}

/// The kind of a datagram's first packet that the layer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    /// A long header of QUIC version 1.
    LongV1,
    /// A short header.
    Short,
}

/// The kind of `datagram`'s first packet, with its Destination Connection ID
/// when that is [`CID_LEN`] bytes long. `None` for an empty datagram and for a
/// long header of any version but 1.
///
/// A short header does not say how long its connection ID is, so the ID is
/// read as the length both ends' generators use.
fn header(datagram: &[u8]) -> Option<(Header, Option<ConnectionId>)> {
    let first = *datagram.first()?;
    let (header, id) = if first & LONG_HEADER_FORM == 0 {
        (Header::Short, datagram.get(1..1 + CID_LEN))
    } else if datagram.get(1..DCID_LENGTH_OFFSET) == Some(&QUIC_V1.to_be_bytes()[..]) {
        let start = DCID_LENGTH_OFFSET + 1;
        let fits = datagram
            .get(DCID_LENGTH_OFFSET)
            .is_some_and(|&len| usize::from(len) == CID_LEN);
        (
            Header::LongV1,
            datagram.get(start..start + CID_LEN).filter(|_| fits),
        )
    } else {
        return None;
    };
    Some((header, id.map(ConnectionId::new)))
}

/// The Unix time in seconds, modulo 2^32, from the wall clock.
///
/// This is the one reading of the wall clock in this crate, and
/// `tests/it_clock.rs` allows it and no other. The refusal of a replayed
/// first packet compares a time written by `bauta` with the clock of the
/// server, and two hosts share no clock but the wall clock. The reading feeds
/// no timer and no deadline, only the comparison against [`WINDOW`]. A clock
/// that is wrong by more than the window makes the server silent to new
/// connections of a `bauta` with the key until the clocks agree, and changes
/// nothing else. A clock before 1970 reads as 0.
fn unix_seconds() -> u32 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let [.., a, b, c, d] = since.map_or(0, |since| since.as_secs()).to_be_bytes();
    u32::from_be_bytes([a, b, c, d])
}

/// How far the server's clock `now` is ahead of `time`, in seconds, read
/// modulo 2^32 so that the count wraps in 2106 without a jump.
fn ahead(now: u32, time: u32) -> i32 {
    now.wrapping_sub(time).cast_signed()
}

/// Why the server refuses a masked first Initial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// Its connection ID has this length, not [`FIRST_ID_LEN`].
    Length(u8),
    /// The tag in its connection ID does not verify.
    Hmac,
    /// Its time is outside [`WINDOW`]: the server's clock is this many
    /// seconds ahead of it, or behind it when negative.
    Time(i32),
    /// Its tail is one the server admitted and still holds.
    Replay,
    /// [`Tails`] holds [`MAX_TAILS`] tails.
    Full,
}

/// Logs one refused masked first Initial.
///
/// DEBUG: a sender repeats it at will (D97). The fields are the remote
/// address, which any sender can choose, a reason, and one number: the
/// length of the connection ID or the seconds between the two clocks. The
/// length is a byte of the unmasked datagram, and the seconds come from a time
/// under a tag that verified, so only a holder of the key can choose either.
/// No field carries a byte of the key.
fn log_refused(remote: SocketAddr, refused: Refused) {
    match refused {
        Refused::Length(length) => debug!(
            %remote,
            reason = "length",
            connection_id_length = length,
            "dropping a masked first Initial: its connection ID is not the length bauta writes"
        ),
        Refused::Hmac => debug!(
            %remote,
            reason = "hmac",
            "dropping a masked first Initial: the tag in its connection ID does not verify"
        ),
        Refused::Time(seconds) => debug!(
            %remote,
            reason = "time",
            server_ahead_seconds = seconds,
            "dropping a masked first Initial: its time is more than two minutes from the \
             server's clock"
        ),
        Refused::Replay => debug!(
            %remote,
            reason = "replay",
            "dropping a masked first Initial: the server admitted the same datagram before"
        ),
        Refused::Full => debug!(
            %remote,
            reason = "full",
            "dropping a masked first Initial: the server holds as many admitted first \
             datagrams as it may"
        ),
    }
}

/// The tails of the masked first datagrams the server admitted, each with
/// the time in its connection ID, held so that the same datagram is not
/// admitted twice.
///
/// A tail leaves only once the time in its datagram is no longer acceptable:
/// the server's clock is more than [`WINDOW`] ahead of it. Tails leave in the
/// order they came, so one whose time is older than an earlier one's waits
/// for that one to leave. With a steady clock a tail is therefore never
/// forgotten while its datagram could be admitted again.
///
/// A clock stepped forward by more than [`WINDOW`] lets every tail go at the
/// next admission, as a restart empties the set. After the clock is stepped
/// back, a datagram recorded in the two minutes before the step can be
/// admitted once. Remembering the highest clock seen would close that, and
/// would let one transient forward error of the clock refuse every `bauta`
/// for as long as the error was large, with nothing to show why.
///
/// When [`MAX_TAILS`] are held, a new first datagram is refused until a tail
/// leaves. Letting the oldest tail go instead would make its datagram
/// admissible again while its time is still acceptable, which is the replay
/// this set exists to refuse. Only a sender with the key fills the set, since
/// a tail enters only after its tag and time pass, and no `bauta` of one key
/// comes near the bound. A sender that holds the key and fills it delays new
/// connections of `bauta` and nothing else.
#[derive(Debug, Default)]
struct Tails {
    /// Each held tail with its time, in the order they were admitted.
    order: VecDeque<(u32, [u8; IV_LEN])>,
    /// The same tails, to look one up.
    held: HashSet<[u8; IV_LEN]>,
}

impl Tails {
    /// Admits `tail`, of a datagram whose time is `time`, at the server's
    /// clock `now`, after letting go of every tail that may leave.
    fn admit(&mut self, time: u32, tail: [u8; IV_LEN], now: u32) -> Result<(), Refused> {
        while let Some(&(oldest, gone)) = self.order.front()
            && ahead(now, oldest) > WINDOW.cast_signed()
        {
            self.order.pop_front();
            self.held.remove(&gone);
        }
        if self.held.contains(&tail) {
            return Err(Refused::Replay);
        }
        if self.order.len() >= MAX_TAILS {
            return Err(Refused::Full);
        }
        self.order.push_back((time, tail));
        self.held.insert(tail);
        Ok(())
    }
}

/// Which end a layer is on.
enum Side {
    /// `bauta`, which masks and unmasks every datagram.
    Client,
    /// The server.
    Server {
        /// The generator of the server's own connection IDs.
        own: HashedConnectionIdGenerator,
        /// The tails of the first datagrams it admitted. The lock is taken
        /// only for a masked first Initial whose tag and time pass, never for
        /// a packet of an open connection.
        tails: Mutex<Tails>,
    },
}

/// What one layer does to the datagrams that pass it, apart from the socket.
struct Layer {
    keys: Arc<Keys>,
    side: Side,
}

impl Layer {
    /// Unmasks every datagram of one received buffer that the layer
    /// identifies as masked, in place. `now` is the server's clock in Unix
    /// seconds, read from [`unix_seconds`] the first time a masked first
    /// Initial needs it when it is `None`.
    fn receive(&self, meta: &RecvMeta, buf: &mut [u8], now: &mut Option<u32>) {
        each_datagram(meta, buf, |datagram| match &self.side {
            Side::Client => self.keys.unmask(datagram),
            Side::Server { own, tails } => {
                self.unmask_if_identified(own, tails, meta, datagram, now)
            }
        });
    }

    /// The server's receive rule for one datagram; the module documentation
    /// gives it. The datagram is judged on an unmasked copy of its first
    /// [`HEAD_LEN`] bytes, and changed only if it is identified.
    ///
    /// A first Initial the server refuses goes up as it arrived, like any
    /// bytes the layer cannot identify. Its fate is then that of noise: the
    /// gate and quinn treat it as they treat any datagram that is not QUIC of
    /// this server, and it never draws the handshake.
    fn unmask_if_identified(
        &self,
        own: &HashedConnectionIdGenerator,
        tails: &Mutex<Tails>,
        meta: &RecvMeta,
        datagram: &mut [u8],
        now: &mut Option<u32>,
    ) {
        if plain(own, datagram) {
            return;
        }
        let Some((body, iv)) = split(datagram) else {
            return;
        };
        let (head, rest) = body.split_at_mut(body.len().min(HEAD_LEN));
        // The copy holds the datagram's first bytes as the sender wrote them:
        // the head of the body unmasked, then the start of the tail when the
        // body is shorter than the copy.
        let mut copy = [0; HEAD_LEN];
        let copy = &mut copy[..(head.len() + IV_LEN).min(HEAD_LEN)];
        let (opened, tail) = copy.split_at_mut(head.len());
        opened.copy_from_slice(head);
        tail.copy_from_slice(&iv[..tail.len()]);
        self.keys.xor(opened, iv);
        if !plain(own, copy) {
            return;
        }
        if first_initial(own, copy)
            && let Err(refused) = self.admit(tails, copy, iv, now)
        {
            log_refused(meta.addr, refused);
            return;
        }
        head.copy_from_slice(&copy[..head.len()]);
        if is_long(head) {
            self.keys.xor(rest, past_head(iv));
        }
    }

    /// Whether the server admits the datagram that ends in `tail` and starts
    /// with `head`, the unmasked first bytes of a first Initial of a masked
    /// client; the module documentation gives the rule. The connection ID it
    /// reads ends within the first 26 bytes.
    fn admit(
        &self,
        tails: &Mutex<Tails>,
        head: &[u8],
        tail: [u8; IV_LEN],
        now: &mut Option<u32>,
    ) -> Result<(), Refused> {
        let length = head.get(DCID_LENGTH_OFFSET).copied().unwrap_or(0);
        let start = DCID_LENGTH_OFFSET + 1;
        let id = head
            .get(start..start + usize::from(length))
            .and_then(|id| <&[u8; FIRST_ID_LEN]>::try_from(id).ok())
            .ok_or(Refused::Length(length))?;
        let time = self.keys.time_of(id).ok_or(Refused::Hmac)?;
        let now = *now.get_or_insert_with(unix_seconds);
        let ahead = ahead(now, time);
        if ahead.unsigned_abs() > WINDOW {
            return Err(Refused::Time(ahead));
        }
        tails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(time, tail, now)
    }

    /// Whether a transmit whose contents begin with `first` is masked: on the
    /// client always, on the server when its first packet is for `bauta`.
    /// Every segment of one transmit is for one connection, so the first
    /// decides for all.
    fn masks(&self, first: &[u8]) -> bool {
        match self.side {
            Side::Client => true,
            Side::Server { .. } => self.keys.for_a_client(first),
        }
    }

    /// Copies `transmit`'s contents into `scratch` and masks each segment on
    /// its own tail.
    fn mask_into(&self, transmit: &Transmit<'_>, scratch: &mut Vec<u8>) {
        scratch.clear();
        scratch.extend_from_slice(transmit.contents);
        let segment = transmit.segment_size.unwrap_or(scratch.len()).max(1);
        scratch
            .chunks_mut(segment)
            .for_each(|datagram| self.keys.mask(datagram));
    }
}

/// Whether the server reads `datagram` as it is: a version 1 long header, or
/// a short header addressed to one of the server's own connection IDs.
fn plain(own: &HashedConnectionIdGenerator, datagram: &[u8]) -> bool {
    match header(datagram) {
        Some((Header::LongV1, _)) => true,
        Some((Header::Short, Some(id))) => own.validate(&id).is_ok(),
        _ => false,
    }
}

/// Whether `datagram` starts with a version 1 Initial addressed to a
/// connection ID the server did not make: the first Initial of a client.
fn first_initial(own: &HashedConnectionIdGenerator, datagram: &[u8]) -> bool {
    match header(datagram) {
        Some((Header::LongV1, id)) => {
            starts_with_an_initial(datagram) && !id.is_some_and(|id| own.validate(&id).is_ok())
        }
        _ => false,
    }
}

/// A UDP socket with the mask between it and quinn; the module documentation
/// says what each end does.
///
/// Everything but sending and receiving is passed to the inner socket,
/// including the capability answers, for the reason `crate::gate::Gate` gives.
pub(crate) struct Obfuscated {
    inner: Arc<dyn AsyncUdpSocket>,
    layer: Layer,
    /// The masked copy of a transmit, kept so that a send allocates nothing
    /// once it has grown to the largest transmit.
    scratch: Mutex<Vec<u8>>,
}

impl Obfuscated {
    fn new(inner: Arc<dyn AsyncUdpSocket>, keys: Arc<Keys>, side: Side) -> Self {
        Self {
            inner,
            layer: Layer { keys, side },
            scratch: Mutex::default(),
        }
    }

    /// `bauta`'s socket `inner` under the mask of `keys`.
    pub(crate) fn client(inner: Arc<dyn AsyncUdpSocket>, keys: Arc<Keys>) -> Self {
        Self::new(inner, keys, Side::Client)
    }

    /// The server's socket `inner` under the mask of `keys`, and the key the
    /// endpoint's connection ID generator has to be built with, which the
    /// layer tells the server's own connection IDs by. The key is drawn at
    /// random, as quinn draws its default generator's.
    pub(crate) fn server(inner: Arc<dyn AsyncUdpSocket>, keys: Arc<Keys>) -> Result<(Self, u64)> {
        let mut own = [0; 8];
        crate::tls::random_bytes(&mut own)?;
        let own = u64::from_le_bytes(own);
        let side = Side::Server {
            own: HashedConnectionIdGenerator::from_key(own),
            tails: Mutex::default(),
        };
        Ok((Self::new(inner, keys, side), own))
    }
}

/// Names the side and the inner socket, and no key.
impl fmt::Debug for Obfuscated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side = match self.layer.side {
            Side::Client => "client",
            Side::Server { .. } => "server",
        };
        f.debug_struct("Obfuscated")
            .field("inner", &self.inner)
            .field("side", &side)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Obfuscated {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if !self.layer.masks(transmit.contents) {
            return self.inner.try_send(transmit);
        }
        let mut scratch = self.scratch.lock().unwrap_or_else(PoisonError::into_inner);
        self.layer.mask_into(transmit, &mut scratch);
        self.inner.try_send(&Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &scratch,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = match self.inner.poll_recv(cx, bufs, metas) {
            Poll::Ready(Ok(count)) => count,
            other => return other,
        };
        let mut now = None;
        for (meta, buf) in metas.iter().zip(bufs.iter_mut()).take(count) {
            self.layer.receive(meta, buf, &mut now);
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests;
