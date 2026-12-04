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
//! The last 16 bytes of a datagram are the IV, and every byte before them is
//! XORed with an AES-256-CTR keystream under that IV. The last 16 bytes do not
//! change, so the receiver finds the same IV, and masking a masked datagram
//! gives the datagram back. Nothing is added or removed: a masked datagram has
//! the length quinn gave it, so MTU, GSO and GRO work as without the mask. A
//! datagram of 16 bytes or fewer is not changed.
//!
//! An IV must not repeat under one key. Every datagram quinn sends towards a
//! masked peer ends in the AEAD tag of its last packet, because quinn pads a
//! datagram inside its last packet before it seals it (quinn-proto 0.11.19,
//! `PacketBuilder::pad_to` and `PacketBuilder::finish`). The one exception is
//! a Stateless Reset, which ends in a token fixed per connection ID. The
//! server never sends one (`super::cid`), and [`Keys::client_endpoint_config`]
//! says how `bauta` sends at most one.
//!
//! The mask is not a security layer. Confidentiality and integrity stay
//! QUIC's, and a holder of the key learns only that the datagrams are QUIC.
//!
//! # The server
//!
//! [`Obfuscated::server`] sits between the runtime's socket and the SNI gate,
//! so the gate and quinn see unmasked datagrams. It keeps no state, and it
//! judges each datagram by its first packet alone. A received datagram is
//! plain when its first packet is a version 1 long header, or a short header
//! addressed to a connection ID the server's own generator made. Otherwise its
//! first block is unmasked into a copy, and the same two tests are applied to
//! the copy; if one passes, the datagram is unmasked in place. Anything else
//! goes up exactly as it arrived, so the gate and quinn treat it as they did
//! without the key.
//!
//! A datagram is masked on its way out when its first packet is a version 1
//! long header or a short header addressed to a connection ID `bauta`'s
//! generator made. `bauta` keys that generator with a value derived from the
//! shared key, so the server tells its connection IDs from another client's
//! without a table. A long header of another version, which is what a Version
//! Negotiation packet is, is never masked.
//!
//! Both tests rest on the 40-bit signature of quinn's
//! `HashedConnectionIdGenerator`. A plain client's connection ID passes the
//! test for `bauta`'s by chance once in 2^40, and the cost is one packet that
//! client cannot read, which QUIC sends again.
//!
//! # The client
//!
//! [`Obfuscated::client`] masks every datagram it sends and unmasks every
//! datagram it receives.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::hkdf;
use zeroize::Zeroizing;

use crate::config::{OBFUSCATION_KEY_LEN, ObfuscationKey};
use crate::gate::{DCID_LENGTH_OFFSET, LONG_HEADER_FORM, QUIC_V1, each_datagram};
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{
    AsyncUdpSocket, ConnectionId, ConnectionIdGenerator, EndpointConfig,
    HashedConnectionIdGenerator, UdpPoller,
};

/// The bytes at the end of a datagram that are the IV of its mask.
const IV_LEN: usize = 16;

/// The bytes of a masked datagram the server unmasks into a copy to judge it:
/// one AES block, which holds every byte [`header`] reads.
const HEAD_LEN: usize = 16;

/// The length of every connection ID either end's generator makes.
const CID_LEN: usize = 8;

/// The HKDF label of the mask's AES-256 key.
const MASK_LABEL: &[u8] = b"volto obfuscation mask";

/// The HKDF label of the key of `bauta`'s connection ID generator.
const CLIENT_IDS_LABEL: &[u8] = b"volto obfuscation client connection ids";

/// Longer than any endpoint lives, and short enough that quinn's
/// `last + min_reset_interval` cannot overflow. std's `Instant` on macOS and
/// on Linux holds the seconds since boot in an `i64` (`CLOCK_UPTIME_RAW` and
/// `CLOCK_MONOTONIC`), and this adds 2^32 seconds, about 136 years, to it.
const ONE_RESET: Duration = Duration::from_secs(1 << 32);

/// What `[server] obfuscation_key` expands into, once per process.
pub(crate) struct Keys {
    /// The mask's AES-256 key, expanded once. aws-lc-rs clears it on drop.
    mask: EncryptingKey,
    /// The key of the generator of `bauta`'s connection IDs.
    client_ids: u64,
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
        let mask = UnboundCipherKey::new(&AES_256, &*mask)
            .and_then(EncryptingKey::ctr)
            .expect("32 bytes are an AES-256 key");
        Self {
            mask,
            client_ids: u64::from_le_bytes(*clients),
        }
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
    /// endpoint sends one reset, whose tail occurs once, as a tag does.
    pub(crate) fn client_endpoint_config(&self) -> EndpointConfig {
        let mut config = EndpointConfig::default();
        let key = self.client_ids;
        config
            .cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(key)))
            .min_reset_interval(ONE_RESET);
        config
    }

    /// Masks `datagram` in place, or unmasks it: the operation is its own
    /// inverse.
    fn mask(&self, datagram: &mut [u8]) {
        if let Some((body, iv)) = split(datagram) {
            self.xor(body, iv);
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

/// Which end a layer is on.
enum Side {
    /// `bauta`, which masks and unmasks every datagram.
    Client,
    /// The server, with the generator of its own connection IDs.
    Server(HashedConnectionIdGenerator),
}

/// What one layer does to the datagrams that pass it, apart from the socket.
struct Layer {
    keys: Arc<Keys>,
    side: Side,
}

impl Layer {
    /// Unmasks every datagram of one received buffer that the layer
    /// identifies as masked, in place.
    fn receive(&self, meta: &RecvMeta, buf: &mut [u8]) {
        each_datagram(meta, buf, |datagram| match &self.side {
            Side::Client => self.keys.mask(datagram),
            Side::Server(own) => self.unmask_if_masked(own, datagram),
        });
    }

    /// The server's receive rule for one datagram; the module documentation
    /// gives it.
    fn unmask_if_masked(&self, own: &HashedConnectionIdGenerator, datagram: &mut [u8]) {
        if plain(own, datagram) {
            return;
        }
        let Some((body, iv)) = split(datagram) else {
            return;
        };
        let mut head = [0; HEAD_LEN];
        let head = &mut head[..body.len().min(HEAD_LEN)];
        head.copy_from_slice(&body[..head.len()]);
        self.keys.xor(head, iv);
        if plain(own, head) {
            self.keys.xor(body, iv);
        }
    }

    /// Whether a transmit whose contents begin with `first` is masked: on the
    /// client always, on the server when its first packet is for `bauta`.
    /// Every segment of one transmit is for one connection, so the first
    /// decides for all.
    fn masks(&self, first: &[u8]) -> bool {
        match self.side {
            Side::Client => true,
            Side::Server(_) => self.keys.for_a_client(first),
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

    /// The server's socket `inner` under the mask of `key`, and the key the
    /// endpoint's connection ID generator has to be built with, which the
    /// layer tells the server's own connection IDs by. The key is drawn at
    /// random, as quinn draws its default generator's.
    pub(crate) fn server(
        inner: Arc<dyn AsyncUdpSocket>,
        key: &ObfuscationKey,
    ) -> Result<(Self, u64)> {
        let mut own = [0; 8];
        crate::tls::random_bytes(&mut own)?;
        let own = u64::from_le_bytes(own);
        let side = Side::Server(HashedConnectionIdGenerator::from_key(own));
        Ok((Self::new(inner, Arc::new(Keys::new(key)), side), own))
    }
}

/// Names the side and the inner socket, and no key.
impl fmt::Debug for Obfuscated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side = match self.layer.side {
            Side::Client => "client",
            Side::Server(_) => "server",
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
        for (meta, buf) in metas.iter().zip(bufs.iter_mut()).take(count) {
            self.layer.receive(meta, buf);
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
