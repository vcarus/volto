//! The mask on the datagrams between `bauta` and the server (D142).
//!
//! With `[server] obfuscation_key` set on both ends, every UDP datagram between them is masked so
//! that a pattern matcher on the path cannot recognise it as QUIC: no version, packet type or
//! connection ID stays readable. The same port keeps serving every other client, and their
//! datagrams pass this layer unchanged. Without the key the layer is not built, on either end.
//!
//! # The mask
//!
//! The last 16 bytes of a datagram are the IV, and the bytes before them, the body, are XORed with
//! an AES-256-CTR keystream under that IV. When the datagram's first packet has a long header, the
//! whole body is masked, since packets coalesced behind it carry headers of their own. When it has
//! a short header, only the first [`HEAD_LEN`] bytes of the body are masked: they hold the whole
//! header, and every byte after it is the output of header protection and of the AEAD (RFC 9001
//! section 5.4.1: "Header protection is applied after packet protection is applied"). A
//! short-header packet is the last of its datagram, so nothing follows it. No QUIC version, packet
//! type or connection ID stays readable, and every byte on the wire is either masked or already
//! ciphertext.
//!
//! The sender reads the form bit of the first byte before it masks. The receiver unmasks the first
//! [`HEAD_LEN`] bytes, reads the form bit there, and unmasks the rest only for a long header, with
//! the keystream continued where the head ended ([`past_head`]). The last 16 bytes do not change,
//! so the receiver finds the same IV. Nothing is added or removed: a masked datagram has the length
//! quinn gave it, so MTU, GSO and GRO work as without the mask. A datagram of 16 bytes or fewer is
//! not changed.
//!
//! An IV must not repeat under one key. Every datagram quinn sends towards a masked peer ends in
//! the AEAD tag of its last packet, because quinn pads a datagram inside its last packet before it
//! seals it (quinn-proto 0.11.19, `PacketBuilder::pad_to` and `PacketBuilder::finish`). The one
//! exception is a Stateless Reset, which ends in a token fixed per connection ID. The server never
//! sends one (`super::cid`), and [`Keys::client_endpoint_config`] says how `bauta` sends at most
//! one. A Stateless Reset starts as a short header does, and is masked as one.
//!
//! The mask is not a security layer. Confidentiality and integrity stay QUIC's, and a holder of the
//! key learns only that the datagrams are QUIC.
//!
//! # The server
//!
//! [`Obfuscated::server`] sits under the SNI gate and over the layer of `super::unbatch` on a
//! socket that joins datagrams (Linux with GRO), or over the runtime's socket itself where it joins
//! none (macOS), so it receives one datagram per buffer, and the gate and quinn see unmasked
//! datagrams. It judges each datagram by its first packet alone. Its one state is the set of first
//! datagrams it admitted, which the next section describes. A received datagram is plain when its
//! first packet is a version 1 long header, or a short header addressed to a connection ID the
//! server's own generator made. Otherwise its first [`HEAD_LEN`] bytes are unmasked into a copy,
//! and the same two tests are applied to the copy; if one passes, the datagram is unmasked in
//! place, with no byte passed through AES twice. Anything else goes up exactly as it arrived, so
//! the gate and quinn treat it as they did without the key.
//!
//! A datagram is masked on its way out when its first packet is a version 1 long header or a short
//! header addressed to a connection ID `bauta`'s generator made. `bauta` keys that generator with a
//! value derived from the shared key, so the server tells its connection IDs from another client's
//! without a table. A long header of another version, which is what a Version Negotiation packet
//! is, is never masked.
//!
//! Both tests rest on the 40-bit signature of quinn's `HashedConnectionIdGenerator`. A plain
//! client's 8-byte connection ID passes the test for `bauta`'s by chance once in 2^40. The send
//! rule matches per connection ID, so the server then masks every packet it sends to that ID, the
//! client cannot read them, and that connection fails. The client's next connection draws other
//! IDs.
//!
//! # A replayed first packet
//!
//! A masked datagram recorded on the path and sent again from any address would draw the server's
//! handshake flight, which is an answer to a prober. The connection ID of a client's first Initial
//! is the client's own choice, so `bauta` writes into it the time and a tag only the key's holders
//! can make ([`Keys::first_ids`]). The server admits a masked datagram that unmasks to a version 1
//! Initial addressed to a connection ID the server did not make only if that ID is [`FIRST_ID_LEN`]
//! bytes long, its tag verifies, its time is within [`WINDOW`] of the server's clock, and the
//! datagram's last 16 bytes are not among the [`Tails`] it admitted and still holds. Anything else
//! goes up as it arrived, masked, like any datagram the layer cannot identify, so it never draws
//! the handshake. Its fate is that of noise: a server without the SNI gate answers a long header of
//! an unknown version with a Version Negotiation packet, whether or not the key is set, and the
//! gate refuses it. Blinding it instead would make its silence differ from the answer noise draws,
//! which would tell a prober that the server recognised those bytes. A refusal writes one line at
//! DEBUG, which a sender repeats at will (D97), with the reason, so that a wrong clock can be told
//! from a wrong key.
//!
//! The tail and not the connection ID tells a replay. A client sends its first Initial again under
//! the same connection ID with a new packet number, and a ClientHello with a post-quantum key share
//! spans two datagrams under one connection ID, four with an ML-DSA pin. Each ends in another tail.
//! A replay ends in the same one. An Initial addressed to one of the server's own connection IDs
//! belongs to a handshake the server already admitted, and is not judged again.
//!
//! The time is the wall clock, the one reading of it in this crate: [`unix_seconds`] says why.
//!
//! # The client
//!
//! [`Obfuscated::client`] masks every datagram it sends and unmasks every datagram it receives.
//!
//! # Forward error correction
//!
//! With `[server] fec`, the layer holds the socket layer of `super::fec` over its inner socket. It
//! hands that layer every transmit it masked, after masking, and no other, so on the server the
//! send rule above decides by connection ID which datagrams may carry a trailer; the FEC layer then
//! frames those whose destination is a registered flow's peer. Every received datagram passes
//! through the FEC layer before it is unmasked.

mod first;
#[cfg(kani)]
pub(crate) mod mask;
#[cfg(not(kani))]
mod mask;
mod seam;

use std::cell::RefCell;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use aws_lc_rs::cipher::{AES_256, EncryptingKey, UnboundCipherKey};
use aws_lc_rs::{hkdf, hmac};
use zeroize::Zeroizing;

use super::fec::{Flows, Protected};
use super::status::Refusals;
use crate::config::{OBFUSCATION_KEY_LEN, ObfuscationKey};
use crate::gate::{DCID_LENGTH_OFFSET, ServerSocket, each_datagram, starts_with_an_initial};
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{
    AsyncUdpSocket, ConnectionIdGenerator, EndpointConfig, HashedConnectionIdGenerator, UdpPoller,
};
use first::{FIRST_ID_LEN, Refused, Tails, WINDOW, ahead, log_refused};
use mask::{HEAD_LEN, Header, IV_LEN, header, is_long, past_head, split};
#[doc(hidden)]
pub use seam::Unmasking;

/// The HKDF label of the mask's AES-256 key.
const MASK_LABEL: &[u8] = b"volto obfuscation mask";

/// The HKDF label of the key of `bauta`'s connection ID generator.
const CLIENT_IDS_LABEL: &[u8] = b"volto obfuscation client connection ids";

/// The HKDF label of the HMAC key of `bauta`'s first connection IDs.
const FIRST_IDS_LABEL: &[u8] = b"volto obfuscation first connection ids";

/// The HKDF label of the AES-256 key that masks the fields of an FEC trailer (`super::fec`).
const FEC_FIELDS_LABEL: &[u8] = b"volto fec trailer fields";

/// Longer than any endpoint lives, and short enough that quinn's `last + min_reset_interval` cannot
/// overflow. std's `Instant` on macOS and on Linux holds the seconds since boot in an `i64`
/// (`CLOCK_UPTIME_RAW` and `CLOCK_MONOTONIC`), and this adds 2^32 seconds, about 136 years, to it.
///
/// The cost: after its one reset, `bauta` resets no connection of the server that it has dropped
/// without a close. The server then holds each such connection until its idle timeout.
const ONE_RESET: Duration = Duration::from_secs(1 << 32);

/// Maximum scratch buffer capacity retained per thread after a masked `try_send`. Larger buffers
/// (e.g. from unusually large GSO batches) are dropped after the call so idle worker threads do not
/// pin unbounded memory.
const MAX_RETAINED_SEND_BUF: usize = 256 * 1024;

thread_local! {
    /// Per-thread scratch buffer reused across masked [`Obfuscated::try_send`] calls so concurrent
    /// worker threads do not contend on a shared mutex.
    static SEND_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Takes this thread's reusable masked-send buffer out of [`SEND_BUF`], leaving an empty `Vec` in
/// place so re-entrant sends never conflict on an open `RefCell` borrow.
fn take_send_buf() -> Vec<u8> {
    SEND_BUF
        .try_with(|cell| {
            cell.try_borrow_mut()
                .map(|mut slot| std::mem::take(&mut *slot))
                .unwrap_or_default()
        })
        .unwrap_or_default()
}

/// Clears and returns `buf` to [`SEND_BUF`], dropping buffers whose capacity exceeds
/// [`MAX_RETAINED_SEND_BUF`] so idle worker threads never retain oversized GSO allocations.
fn put_send_buf(mut buf: Vec<u8>) {
    if buf.capacity() > MAX_RETAINED_SEND_BUF {
        return;
    }
    buf.clear();
    let _ = SEND_BUF.try_with(|cell| {
        let replaced = cell.try_borrow_mut().ok().and_then(|mut slot| {
            (buf.capacity() > slot.capacity()).then(|| std::mem::replace(&mut *slot, buf))
        });
        drop(replaced);
    });
}

/// RAII guard that checks out [`SEND_BUF`] via [`take_send_buf`] and restores or drops it via
/// [`put_send_buf`] on normal return or unwind.
struct SendBufGuard(Vec<u8>);

impl SendBufGuard {
    fn take() -> Self {
        Self(take_send_buf())
    }
}

impl Drop for SendBufGuard {
    fn drop(&mut self) {
        put_send_buf(std::mem::take(&mut self.0));
    }
}

/// What `[server] obfuscation_key` expands into, once per process.
pub(crate) struct Keys {
    /// The mask's AES-256 key, expanded once. aws-lc-rs clears it on drop.
    mask: EncryptingKey,
    /// The key of the generator of `bauta`'s connection IDs.
    client_ids: u64,
    /// Cached generator for `client_ids` so server sends validate client CIDs without rebuilding
    /// it.
    clients: HashedConnectionIdGenerator,
    /// The HMAC-SHA256 key of `bauta`'s first connection IDs.
    first_ids: hmac::Key,
    /// The AES-256 key that masks the fields of an FEC trailer, the one FEC key of every flow.
    pub(super) fec_fields: EncryptingKey,
    /// What the keys of each FEC flow are expanded from ([`Keys::fec_flow_key`]). aws-lc-rs clears
    /// it on drop.
    prk: hkdf::Prk,
}

impl Keys {
    /// The keys derived from `key` by HKDF-SHA256, one per label.
    pub(crate) fn new(key: &ObfuscationKey) -> Self {
        Self::derive(key.bytes())
    }

    /// The keys derived from the bytes of a configured key, as [`Keys::new`] derives them.
    pub(super) fn derive(key: &[u8; OBFUSCATION_KEY_LEN]) -> Self {
        // No salt: the configured key is uniformly random already, so the extraction has nothing to
        // even out.
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(key);
        let mut clients = Zeroizing::new([0; 8]);
        expand(&prk, &[CLIENT_IDS_LABEL], &mut *clients);
        let client_ids = u64::from_le_bytes(*clients);
        let mut first = Zeroizing::new([0; OBFUSCATION_KEY_LEN]);
        expand(&prk, &[FIRST_IDS_LABEL], &mut *first);
        Self {
            mask: aes_256_ctr(&prk, &[MASK_LABEL]),
            client_ids,
            clients: HashedConnectionIdGenerator::from_key(client_ids),
            first_ids: hmac::Key::new(hmac::HMAC_SHA256, &*first),
            fec_fields: aes_256_ctr(&prk, &[FEC_FIELDS_LABEL]),
            prk,
        }
    }

    /// The AES-256 counter-mode key of `label` for the FEC flow of `salt`: HKDF-Expand with the
    /// salt's eight bytes and then the label as the info. The salt comes first, at a fixed length,
    /// so no flow's info is that of another flow, another label or a key of the mask.
    pub(super) fn fec_flow_key(&self, salt: u64, label: &[u8]) -> EncryptingKey {
        aes_256_ctr(&self.prk, &[&salt.to_be_bytes(), label])
    }

    /// `bauta`'s endpoint configuration: quinn's default, with the generator the server tells
    /// `bauta`'s connection IDs by, and at most one Stateless Reset in the endpoint's life.
    ///
    /// The reset is our rule. Two resets for one connection ID end in the same token, so masked
    /// they would share an IV and keystream, and two datagrams with the same last 16 bytes are
    /// readable on the wire. In quinn-proto 0.11.19 two paths of `Endpoint::handle` reach
    /// `Endpoint::stateless_reset`: a short-header packet that reaches no connection and whose
    /// connection ID passes the generator's `validate`, and an Initial that reaches no connection
    /// at an endpoint without a server configuration, which a client endpoint always is. Both are
    /// held by `stateless_reset`'s one check, which sends nothing while
    /// `last + min_reset_interval > now`. With [`ONE_RESET`] as the interval the endpoint sends one
    /// reset, whose tail occurs once, as a tag does. After it, a connection of the server that
    /// `bauta` dropped without a close is not reset, and lives on the server until the server's
    /// idle timeout.
    pub(crate) fn client_endpoint_config(&self) -> EndpointConfig {
        let mut config = EndpointConfig::default();
        let key = self.client_ids;
        config
            .cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(key)))
            .min_reset_interval(ONE_RESET);
        config
    }

    /// Whether the first packet of `datagram`, as it is sent, is addressed to one of `bauta`'s
    /// connection IDs.
    fn for_a_client(&self, datagram: &[u8]) -> bool {
        matches!(header(datagram), Some((_, Some(id))) if self.clients.validate(&id).is_ok())
    }
}

/// Never shows a key.
impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys(<redacted>)")
    }
}

/// The AES-256 counter-mode key HKDF-Expand of `prk` under `info` gives.
fn aes_256_ctr(prk: &hkdf::Prk, info: &[&[u8]]) -> EncryptingKey {
    let mut key = Zeroizing::new([0; OBFUSCATION_KEY_LEN]);
    expand(prk, info, &mut *key);
    UnboundCipherKey::new(&AES_256, &*key)
        .and_then(EncryptingKey::ctr)
        .expect("32 bytes are an AES-256 key")
}

/// HKDF-Expand of `prk` under `info`, its pieces joined, into `out`.
fn expand(prk: &hkdf::Prk, info: &[&[u8]], out: &mut [u8]) {
    /// The output length, as aws-lc-rs takes it.
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    prk.expand(info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF-SHA256 expands to 32 bytes and fewer");
}

/// The Unix time in seconds, modulo 2^32, from the wall clock.
///
/// This is the one reading of the wall clock in this crate, and `tests/it_clock.rs` allows it and
/// no other. The refusal of a replayed first packet compares a time written by `bauta` with the
/// clock of the server, and two hosts share no clock but the wall clock. The reading feeds no timer
/// and no deadline, only the comparison against [`WINDOW`]. A clock that is wrong by more than the
/// window makes the server silent to new connections of a `bauta` with the key until the clocks
/// agree, and changes nothing else. A clock before 1970 reads as 0.
fn unix_seconds() -> u32 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let [.., a, b, c, d] = since.map_or(0, |since| since.as_secs()).to_be_bytes();
    u32::from_be_bytes([a, b, c, d])
}

/// Which end a layer is on.
enum Side {
    /// `bauta`, which masks and unmasks every datagram.
    Client,
    /// The server.
    Server {
        /// The generator of the server's own connection IDs.
        own: HashedConnectionIdGenerator,
        /// The tails of the first datagrams it admitted. The lock is taken only for a masked first
        /// Initial whose tag and time pass, never for a packet of an open connection.
        tails: Mutex<Tails>,
    },
}

/// What one layer does to the datagrams that pass it, apart from the socket.
struct Layer {
    keys: Arc<Keys>,
    side: Side,
}

impl Layer {
    /// Unmasks every datagram of one received buffer that the layer identifies as masked, in place.
    /// `now` is the server's clock in Unix seconds, read from [`unix_seconds`] the first time a
    /// masked first Initial needs it when it is `None`.
    ///
    /// Returns `true` on [`Side::Server`] when the buffer contained at least one non-empty datagram
    /// and every datagram in the buffer was unmasked and admitted as a fresh `bauta` first Initial.
    fn receive(&self, meta: &RecvMeta, buf: &mut [u8], now: &mut Option<u32>) -> bool {
        self.receive_with_refusals(meta, buf, now, None)
    }

    /// As [`Self::receive`], recording masked first-Initial refusals into `refusals` when provided.
    fn receive_with_refusals(
        &self,
        meta: &RecvMeta,
        buf: &mut [u8],
        now: &mut Option<u32>,
        refusals: Option<&Refusals>,
    ) -> bool {
        let mut any = false;
        let mut all_admitted = true;
        each_datagram(meta, buf, |datagram| match &self.side {
            Side::Client => {
                self.keys.unmask(datagram);
                all_admitted = false;
            }
            Side::Server { own, tails } => {
                any = true;
                if !self.unmask_if_identified(own, tails, refusals, meta, datagram, now) {
                    all_admitted = false;
                }
            }
        });
        any && all_admitted
    }

    /// The server's receive rule for one datagram; the module documentation gives it. The datagram
    /// is judged on an unmasked copy of its first [`HEAD_LEN`] bytes, and changed only if it is
    /// identified.
    ///
    /// A first Initial the server refuses goes up as it arrived, like any bytes the layer cannot
    /// identify. Its fate is then that of noise: the gate and quinn treat it as they treat any
    /// datagram that is not QUIC of this server, and it never draws the handshake.
    ///
    /// Returns `true` only when the datagram was masked on the wire, unmasked to a version 1 first
    /// Initial, and passed [`Self::admit`].
    fn unmask_if_identified(
        &self,
        own: &HashedConnectionIdGenerator,
        tails: &Mutex<Tails>,
        refusals: Option<&Refusals>,
        meta: &RecvMeta,
        datagram: &mut [u8],
        now: &mut Option<u32>,
    ) -> bool {
        if plain(own, datagram) {
            return false;
        }
        let Some((body, iv)) = split(datagram) else {
            return false;
        };
        let (head, rest) = body.split_at_mut(body.len().min(HEAD_LEN));
        // The copy holds the datagram's first bytes as the sender wrote them: the head of the body
        // unmasked, then the start of the tail when the body is shorter than the copy.
        let mut copy = [0; HEAD_LEN];
        let copy = &mut copy[..(head.len() + IV_LEN).min(HEAD_LEN)];
        let (opened, tail) = copy.split_at_mut(head.len());
        opened.copy_from_slice(head);
        tail.copy_from_slice(&iv[..tail.len()]);
        self.keys.xor(opened, iv);
        if !plain(own, copy) {
            return false;
        }
        let admitted = first_initial(own, copy);
        if admitted && let Err(refused) = self.admit(tails, copy, iv, now) {
            if let Some(refusals) = refusals {
                match refused {
                    Refused::Time(_) => refusals.record_mask_time(),
                    Refused::Length(_) | Refused::Hmac | Refused::Replay | Refused::Full => {
                        refusals.record_mask_other();
                    }
                }
            }
            log_refused(meta.addr, refused);
            return false;
        }
        head.copy_from_slice(&copy[..head.len()]);
        if is_long(head) {
            self.keys.xor(rest, past_head(iv));
        }
        admitted
    }

    /// Whether the server admits the datagram that ends in `tail` and starts with `head`, the
    /// unmasked first bytes of a first Initial of a masked client; the module documentation gives
    /// the rule. The connection ID it reads ends within the first 26 bytes.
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

    /// Whether a transmit whose contents begin with `first` is masked: on the client always, on the
    /// server when its first packet is for `bauta`. Every segment of one transmit is for one
    /// connection, so the first decides for all.
    fn masks(&self, first: &[u8]) -> bool {
        match self.side {
            Side::Client => true,
            Side::Server { .. } => self.keys.for_a_client(first),
        }
    }

    /// Copies `transmit`'s contents into `buf` and masks each segment on its own tail.
    fn mask_into(&self, transmit: &Transmit<'_>, buf: &mut Vec<u8>) {
        buf.clear();
        buf.extend_from_slice(transmit.contents);
        let segment = transmit.segment_size.unwrap_or(buf.len()).max(1);
        buf.chunks_mut(segment)
            .for_each(|datagram| self.keys.mask(datagram));
    }
}

/// Whether the server reads `datagram` as it is: a version 1 long header, or a short header
/// addressed to one of the server's own connection IDs.
fn plain(own: &HashedConnectionIdGenerator, datagram: &[u8]) -> bool {
    match header(datagram) {
        Some((Header::LongV1, _)) => true,
        Some((Header::Short, Some(id))) => own.validate(&id).is_ok(),
        _ => false,
    }
}

/// Whether `datagram` starts with a version 1 Initial addressed to a connection ID the server did
/// not make: the first Initial of a client.
fn first_initial(own: &HashedConnectionIdGenerator, datagram: &[u8]) -> bool {
    match header(datagram) {
        Some((Header::LongV1, id)) => {
            starts_with_an_initial(datagram) && !id.is_some_and(|id| own.validate(&id).is_ok())
        }
        _ => false,
    }
}

/// A UDP socket with the mask between it and quinn; the module documentation says what each end
/// does.
///
/// Everything but sending and receiving is passed to the inner socket, including the capability
/// answers, for the reason `crate::gate::Gate` gives.
///
/// A transmit the mask leaves plain takes no lock. A masked one borrows a thread-local scratch
/// buffer ([`SEND_BUF`]), masks into it, frames there too when it is for a flow of `fec`, and
/// sends without contending across worker threads. The only lock a masked send takes is the sender
/// lock of the flow it frames for, which a close of that flow's burst holds while it computes and
/// sends its repairs ([`Protected::try_send`]).
pub(crate) struct Obfuscated {
    inner: Arc<dyn AsyncUdpSocket>,
    layer: Layer,
    /// The layer of forward error correction over `inner`, with `[server] fec`. Only a transmit
    /// this layer masks reaches it, so it frames nothing for a peer that is not `bauta`.
    fec: Option<Protected>,
    /// Per-endpoint refusal counters when built by [`super::Server::bind`].
    refusals: Option<Arc<Refusals>>,
}

impl Obfuscated {
    fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        keys: Arc<Keys>,
        side: Side,
        fec: Option<Flows>,
    ) -> Self {
        Self {
            fec: fec.map(|flows| Protected::new(inner.clone(), flows)),
            inner,
            layer: Layer { keys, side },
            refusals: None,
        }
    }

    /// `bauta`'s socket `inner` under the mask of `keys`, protecting the flows of `fec` under the
    /// mask if there are any.
    pub(crate) fn client(
        inner: Arc<dyn AsyncUdpSocket>,
        keys: Arc<Keys>,
        fec: Option<Flows>,
    ) -> Self {
        Self::new(inner, keys, Side::Client, fec)
    }

    /// The server's socket `inner` under the mask of `keys`, protecting the flows of `fec` under
    /// the mask if there are any, and the key the endpoint's connection ID generator has to be
    /// built with, which the layer tells the server's own connection IDs by. The key is drawn at
    /// random, as quinn draws its default generator's.
    pub(crate) fn server(
        inner: Arc<dyn AsyncUdpSocket>,
        keys: Arc<Keys>,
        fec: Option<Flows>,
    ) -> Result<(Self, u64)> {
        let mut own = [0; 8];
        crate::tls::random_bytes(&mut own)?;
        let own = u64::from_le_bytes(own);
        let side = Side::Server {
            own: HashedConnectionIdGenerator::from_key(own),
            tails: Mutex::default(),
        };
        Ok((Self::new(inner, keys, side, fec), own))
    }

    /// Attaches per-endpoint refusal counters so masked first-Initial refusals are summarised.
    pub(crate) fn with_refusals(mut self, refusals: Arc<Refusals>) -> Self {
        self.refusals = Some(refusals);
        self
    }
}

/// Names the side, the inner socket and whether it protects, and no key.
impl fmt::Debug for Obfuscated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side = match self.layer.side {
            Side::Client => "client",
            Side::Server { .. } => "server",
        };
        f.debug_struct("Obfuscated")
            .field("inner", &self.inner)
            .field("side", &side)
            .field("fec", &self.fec.is_some())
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
        let mut buf = SendBufGuard::take();
        let framed = self.fec.as_ref().and_then(|fec| {
            fec.try_send(
                transmit,
                |datagram| self.layer.keys.mask(datagram),
                &mut buf.0,
            )
        });
        framed.unwrap_or_else(|| {
            self.layer.mask_into(transmit, &mut buf.0);
            self.inner.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &buf.0,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            })
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut ignored = 0;
        self.poll_recv_admitted(cx, bufs, metas, &mut ignored)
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

impl ServerSocket for Obfuscated {
    fn poll_recv_admitted(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
        admitted: &mut u64,
    ) -> Poll<io::Result<usize>> {
        *admitted = 0;
        let received = match &self.fec {
            Some(fec) => fec.poll_recv(cx, bufs, metas),
            None => self.inner.poll_recv(cx, bufs, metas),
        };
        let count = std::task::ready!(received)?;
        let mut now = None;
        for (idx, (meta, buf)) in metas.iter().zip(bufs.iter_mut()).take(count).enumerate() {
            if self
                .layer
                .receive_with_refusals(meta, buf, &mut now, self.refusals.as_deref())
                && let Some(mask) = u32::try_from(idx)
                    .ok()
                    .and_then(|bit| 1_u64.checked_shl(bit))
            {
                *admitted |= mask;
            }
        }
        Poll::Ready(Ok(count))
    }
}

#[cfg(test)]
mod tests;
