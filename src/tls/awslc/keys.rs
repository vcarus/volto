//! QUIC packet protection from TLS traffic secrets (RFC 9001 §5).
//!
//! AWS-LC's QUIC interface hands over traffic secrets and the negotiated cipher, and leaves the
//! packet protection to the caller. This module turns a secret into the four things quinn asks for:
//! a packet key, a header protection key, the Initial keys of a connection ID, and the key update
//! secret. It is safe code over aws-lc-rs, which is linked from the same AWS-LC build as libssl,
//! and it uses the same AEAD and header protection primitives rustls's QUIC keys use.
//!
//! rustls cannot build a packet key from a secret it did not derive (`KeyBuilder`, `Secrets::new`
//! and `AeadKey::with_length` are `pub(crate)`), and neither quinn nor rustls exports the Retry
//! key, so every level's keys are made here, the Initial and Retry keys included. The unit tests
//! below check every value against RFC 9001 Appendix A.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf;
use bytes::BytesMut;
use zeroize::Zeroizing;

use crate::quicapi::crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey, Side};

/// The three TLS 1.3 cipher suites QUIC can run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Suite {
    /// TLS_AES_128_GCM_SHA256 (0x1301).
    Aes128GcmSha256,
    /// TLS_AES_256_GCM_SHA384 (0x1302).
    Aes256GcmSha384,
    /// TLS_CHACHA20_POLY1305_SHA256 (0x1303).
    Chacha20Poly1305Sha256,
}

impl Suite {
    /// The suite for an IANA cipher suite number, if QUIC can use it.
    pub(super) fn from_protocol_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::Chacha20Poly1305Sha256),
            _ => None,
        }
    }

    fn hkdf(self) -> hkdf::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::Chacha20Poly1305Sha256 => hkdf::HKDF_SHA256,
            Self::Aes256GcmSha384 => hkdf::HKDF_SHA384,
        }
    }

    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::Chacha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    fn header(self) -> &'static aead::quic::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::quic::AES_128,
            Self::Aes256GcmSha384 => &aead::quic::AES_256,
            Self::Chacha20Poly1305Sha256 => &aead::quic::CHACHA20,
        }
    }

    /// The AEAD and header protection key length, at most [`MAX_KEY_LEN`].
    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::Chacha20Poly1305Sha256 => 32,
        }
    }

    /// RFC 9001 §6.6, "For AEAD_AES_128_GCM and AEAD_AES_256_GCM, the confidentiality limit is 2^23
    /// encrypted packets", and "For AEAD_CHACHA20_POLY1305, the confidentiality limit is greater
    /// than the number of possible packets (2^62) and so can be disregarded."
    fn confidentiality_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 23,
            Self::Chacha20Poly1305Sha256 => u64::MAX,
        }
    }

    /// RFC 9001 §6.6, "For AEAD_AES_128_GCM and AEAD_AES_256_GCM, the integrity limit is 2^52
    /// invalid packets" and "For AEAD_CHACHA20_POLY1305, the integrity limit is 2^36 invalid
    /// packets".
    fn integrity_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 52,
            Self::Chacha20Poly1305Sha256 => 1 << 36,
        }
    }
}

/// The longest key [`Suite::key_len`] gives, so a key is derived into a buffer on the stack.
const MAX_KEY_LEN: usize = 32;

/// QUIC versions this provider derives keys for, which are the ones quinn's own rustls provider
/// accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Version {
    /// QUIC version 1 (RFC 9000).
    V1,
    /// Drafts 29 to 32, which share one salt and one Retry key.
    Draft,
}

impl Version {
    /// The same mapping as quinn-proto's `interpret_version` (`src/crypto/rustls.rs`), so this
    /// provider accepts exactly the versions the rustls provider it replaces accepted.
    pub(super) fn from_wire(version: u32) -> Option<Self> {
        match version {
            0xff00_001d..=0xff00_0020 => Some(Self::Draft),
            0x0000_0001 | 0xff00_0021..=0xff00_0022 => Some(Self::V1),
            _ => None,
        }
    }

    fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            // RFC 9001 §5.2: "initial_salt = 0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a".
            Self::V1 => &[
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            // Drafts 29 to 32 of the QUIC TLS document: the value of rustls's
            // `quic::Version::V1Draft` `initial_salt`. Not an RFC, so not quoted.
            Self::Draft => &[
                0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
                0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
            ],
        }
    }

    fn retry_key_and_nonce(self) -> (&'static [u8; 16], &'static [u8; 12]) {
        match self {
            // RFC 9001 §5.8: "The secret key, K, is 128 bits equal to
            // 0xbe0c690b9f66575a1d766b54e368c84e." and "The nonce, N, is 96 bits equal to
            // 0x461599d35d632bf2239825bb."
            Self::V1 => (
                &[
                    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3,
                    0x68, 0xc8, 0x4e,
                ],
                &[
                    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
                ],
            ),
            // quinn-proto's `RETRY_INTEGRITY_KEY_DRAFT` and `RETRY_INTEGRITY_NONCE_DRAFT`
            // (`src/crypto/rustls.rs`).
            Self::Draft => (
                &[
                    0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a, 0x6c,
                    0xb9, 0x6b, 0xe1,
                ],
                &[
                    0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
                ],
            ),
        }
    }
}

/// An output length for aws-lc-rs's HKDF, which takes it as a type.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label from RFC 8446 §7.1 with an empty context, which is the only form RFC 9001
/// uses.
#[cfg(test)]
fn expand_label(alg: hkdf::Algorithm, secret: &[u8], label: &[u8], out: &mut [u8]) {
    let prk = hkdf::Prk::new_less_safe(alg, secret);
    expand_label_prk(&prk, label, out);
}

fn expand_label_prk(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) {
    const PREFIX: &[u8] = b"tls13 ";
    // Every caller in this module passes a fixed label and a length of at most 48 bytes, so both
    // narrowings hold; a failure is a programming error.
    let length = u16::try_from(out.len()).expect("HKDF output length fits a u16");
    let label_len = u8::try_from(PREFIX.len() + label.len()).expect("label fits a u8");
    let length = length.to_be_bytes();
    let info: [&[u8]; 5] = [&length, &[label_len], PREFIX, label, &[0]];
    prk.expand(&info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF-Expand-Label with a fixed label and a short output");
}

/// The longest traffic secret any supported TLS 1.3 cipher suite produces (SHA-384 is 48 bytes).
const MAX_SECRET_LEN: usize = 48;

/// One direction's traffic secret, with the suite that derived it.
///
/// Stored inline on the stack in a fixed 48-byte zeroizing buffer so `store_secret` and key
/// updates never allocate on the heap. It is not `Clone`, so a secret is not copied by accident.
pub(super) struct Secret {
    suite: Suite,
    bytes: Zeroizing<[u8; MAX_SECRET_LEN]>,
    len: u8,
}

impl Secret {
    /// Copies `raw` into a fixed-size zeroizing buffer, or returns `None` if `raw` exceeds
    /// [`MAX_SECRET_LEN`] (avoiding any panic inside an AWS-LC FFI callback).
    pub(super) fn new(suite: Suite, raw: &[u8]) -> Option<Self> {
        if raw.len() > MAX_SECRET_LEN {
            return None;
        }
        let len = u8::try_from(raw.len()).ok()?;
        let mut bytes = Zeroizing::new([0u8; MAX_SECRET_LEN]);
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self { suite, bytes, len })
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Builds the HKDF PRK for this secret once so callers deriving multiple labels reuse it.
    fn prk(&self) -> hkdf::Prk {
        hkdf::Prk::new_less_safe(self.suite.hkdf(), self.as_bytes())
    }

    fn packet_key(&self) -> AeadPacketKey {
        self.packet_key_from_prk(&self.prk())
    }

    fn packet_key_from_prk(&self, prk: &hkdf::Prk) -> AeadPacketKey {
        let mut buf = Zeroizing::new([0u8; MAX_KEY_LEN]);
        let key = &mut buf[..self.suite.key_len()];
        expand_label_prk(prk, b"quic key", key);
        let mut iv = [0u8; 12];
        expand_label_prk(prk, b"quic iv", &mut iv);
        AeadPacketKey {
            key: LessSafeKey::new(
                UnboundKey::new(self.suite.aead(), key).expect("key length matches the suite"),
            ),
            iv,
            suite: self.suite,
        }
    }

    #[cfg(test)]
    fn header_key(&self) -> AeadHeaderKey {
        self.header_key_from_prk(&self.prk())
    }

    fn header_key_from_prk(&self, prk: &hkdf::Prk) -> AeadHeaderKey {
        let mut buf = Zeroizing::new([0u8; MAX_KEY_LEN]);
        let hp = &mut buf[..self.suite.key_len()];
        expand_label_prk(prk, b"quic hp", hp);
        AeadHeaderKey(
            aead::quic::HeaderProtectionKey::new(self.suite.header(), hp)
                .expect("key length matches the suite"),
        )
    }

    /// RFC 9001 §6.1: the next generation's secret, "quic ku".
    pub(super) fn updated(&self) -> Self {
        let mut bytes = Zeroizing::new([0u8; MAX_SECRET_LEN]);
        let len = usize::from(self.len);
        expand_label_prk(&self.prk(), b"quic ku", &mut bytes[..len]);
        Self {
            suite: self.suite,
            bytes,
            len: self.len,
        }
    }
}

/// quinn's `Keys` for one packet number space, from the local (write) and the remote (read) secret
/// of that space.
pub(super) fn keys(local: &Secret, remote: &Secret) -> Keys {
    let local_prk = local.prk();
    let remote_prk = remote.prk();
    Keys {
        header: KeyPair {
            local: Box::new(local.header_key_from_prk(&local_prk)),
            remote: Box::new(remote.header_key_from_prk(&remote_prk)),
        },
        packet: KeyPair {
            local: Box::new(local.packet_key_from_prk(&local_prk)),
            remote: Box::new(remote.packet_key_from_prk(&remote_prk)),
        },
    }
}

/// quinn's packet key pair for one 1-RTT generation.
pub(super) fn packet_keys(local: &Secret, remote: &Secret) -> KeyPair<Box<dyn PacketKey>> {
    KeyPair {
        local: Box::new(local.packet_key()),
        remote: Box::new(remote.packet_key()),
    }
}

/// The client and server Initial secrets of a connection ID (RFC 9001 §5.2).
pub(super) fn initial_secrets(version: Version, dst_cid: &[u8]) -> (Secret, Secret) {
    let prk = initial_prk(version, dst_cid);
    (
        initial_secret(&prk, b"client in"),
        initial_secret(&prk, b"server in"),
    )
}

/// The `initial_secret` of RFC 9001 §5.2, which both Initial secrets expand.
fn initial_prk(version: Version, dst_cid: &[u8]) -> hkdf::Prk {
    hkdf::Salt::new(hkdf::HKDF_SHA256, version.initial_salt()).extract(dst_cid)
}

/// One side's Initial secret, `label` being "client in" or "server in".
fn initial_secret(prk: &hkdf::Prk, label: &[u8]) -> Secret {
    let mut bytes = Zeroizing::new([0u8; MAX_SECRET_LEN]);
    expand_label_prk(prk, label, &mut bytes[..32]);
    Secret {
        suite: Suite::Aes128GcmSha256,
        bytes,
        len: 32,
    }
}

/// The keys a client protects its Initial packets with: the half of the Initial keys a server reads
/// with.
pub(crate) struct ClientInitialKeys {
    pub(crate) header: AeadHeaderKey,
    pub(crate) packet: AeadPacketKey,
}

/// The client's Initial keys of `dst_cid`, without the server's.
///
/// For the socket gate, which opens a client's Initial and sends nothing. The server's secret and
/// its three keys are four of the nine HKDF operations [`initial_keys`] runs, and the gate pays for
/// a derivation on every first packet, before any peer is known.
pub(crate) fn client_initial_keys(version: Version, dst_cid: &[u8]) -> ClientInitialKeys {
    let client = initial_secret(&initial_prk(version, dst_cid), b"client in");
    let prk = client.prk();
    ClientInitialKeys {
        header: client.header_key_from_prk(&prk),
        packet: client.packet_key_from_prk(&prk),
    }
}

/// The Initial keys of `dst_cid` for `side`.
pub(super) fn initial_keys(version: Version, dst_cid: &[u8], side: Side) -> Keys {
    let (client, server) = initial_secrets(version, dst_cid);
    match side {
        Side::Server => keys(&server, &client),
        Side::Client => keys(&client, &server),
    }
}

/// Maximum Retry pseudo-packet size assembled on the stack before falling back to a heap `Vec`.
const RETRY_STACK_BUF: usize = 256;

/// Returns the cached static AES-128-GCM Retry integrity key for `version`.
fn retry_key(version: Version) -> &'static LessSafeKey {
    static V1: OnceLock<LessSafeKey> = OnceLock::new();
    static DRAFT: OnceLock<LessSafeKey> = OnceLock::new();
    let slot = match version {
        Version::V1 => &V1,
        Version::Draft => &DRAFT,
    };
    slot.get_or_init(|| {
        let (key, _) = version.retry_key_and_nonce();
        LessSafeKey::new(
            UnboundKey::new(&aead::AES_128_GCM, key).expect("a 16-byte AES-128-GCM key"),
        )
    })
}

/// The Retry Integrity Tag over a Retry pseudo-packet (RFC 9001 §5.8).
pub(super) fn retry_tag(version: Version, orig_dst_cid: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let (_, nonce) = version.retry_key_and_nonce();
    let payload_len: usize = parts.iter().map(|part| part.len()).sum();
    let total_len = 1 + orig_dst_cid.len() + payload_len;
    // A connection ID is at most 20 bytes (RFC 9000 §17.2), which quinn's `ConnectionId` enforces,
    // so its length fits a byte.
    let cid_len = u8::try_from(orig_dst_cid.len()).expect("a connection ID is at most 20 bytes");
    let seal = |aad: &[u8]| {
        let tag = retry_key(version)
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut [],
            )
            .expect("sealing an empty plaintext cannot fail");
        let mut out = [0u8; 16];
        out.copy_from_slice(tag.as_ref());
        out
    };
    if total_len <= RETRY_STACK_BUF {
        let mut stack = [0u8; RETRY_STACK_BUF];
        stack[0] = cid_len;
        let mut pos = 1;
        stack[pos..pos + orig_dst_cid.len()].copy_from_slice(orig_dst_cid);
        pos += orig_dst_cid.len();
        for part in parts {
            stack[pos..pos + part.len()].copy_from_slice(part);
            pos += part.len();
        }
        seal(&stack[..pos])
    } else {
        let mut pseudo = Vec::with_capacity(total_len);
        pseudo.push(cid_len);
        pseudo.extend_from_slice(orig_dst_cid);
        for part in parts {
            pseudo.extend_from_slice(part);
        }
        seal(&pseudo)
    }
}

/// A packet protection key: an AEAD key and the IV it is nonced from.
pub(crate) struct AeadPacketKey {
    key: LessSafeKey,
    /// A plain array rather than `Zeroizing`, unlike the key and the secrets. RFC 9001 §5.3 uses
    /// the IV only to form each packet's nonce: "The exclusive OR of the padded packet number and
    /// the IV forms the AEAD nonce." The protection rests on the key; a nonce has to be unique, not
    /// secret, so the IV is not key material. Our own reading.
    iv: [u8; 12],
    suite: Suite,
}

impl AeadPacketKey {
    /// RFC 9001 §5.3: "The 62 bits of the reconstructed QUIC packet number in network byte order
    /// are left-padded with zeros to the size of the IV. The exclusive OR of the padded packet
    /// number and the IV forms the AEAD nonce."
    fn nonce(&self, packet: u64) -> Nonce {
        let mut nonce = self.iv;
        for (byte, pn) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *byte ^= pn;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    /// Decrypts `payload` in place (ciphertext plus trailing AEAD tag) using `header` as
    /// associated data and returns the plaintext length, avoiding a `BytesMut` allocation.
    pub(crate) fn decrypt_in_place(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.key
            .open_in_place(self.nonce(packet), Aad::from(header), payload)
            .map_err(|_| CryptoError)
            .map(|plain| plain.len())
    }
}

impl PacketKey for AeadPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let tag_at = rest.len() - self.tag_len();
        let (payload, tag_storage) = rest.split_at_mut(tag_at);
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet), Aad::from(&*header), payload)
            .expect("a QUIC packet is far below the AEAD's size limit");
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain_len = self.decrypt_in_place(packet, header, payload.as_mut())?;
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.key.algorithm().tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.suite.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.suite.integrity_limit()
    }
}

/// A header protection key (RFC 9001 §5.4).
pub(crate) struct AeadHeaderKey(aead::quic::HeaderProtectionKey);

impl AeadHeaderKey {
    /// Applies or removes the mask; the two differ only in when the packet number length is read
    /// from the first byte.
    ///
    /// Indexes `packet` up to `pn_offset + 4 + sample_size()` without a check. Both callers make
    /// that length certain first: quinn-proto refuses a shorter packet before it removes header
    /// protection (`decrypt_header`), and the socket gate's `open_with` hands over a copy of
    /// exactly that length.
    fn xor_in_place(&self, pn_offset: usize, packet: &mut [u8], encrypting: bool) {
        let sample_at = pn_offset + 4;
        let sample_len = self.sample_size();
        let mask = self
            .0
            .new_mask(&packet[sample_at..sample_at + sample_len])
            .expect("the sample is the length the algorithm takes");
        // The long-header bit is never masked, so it reads the same either way.
        let bits = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        if !encrypting {
            packet[0] ^= mask[0] & bits;
        }
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        if encrypting {
            packet[0] ^= mask[0] & bits;
        }
        for (byte, m) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= m;
        }
    }
}

impl HeaderKey for AeadHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor_in_place(pn_offset, packet, false);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor_in_place(pn_offset, packet, true);
    }

    fn sample_size(&self) -> usize {
        self.0.algorithm().sample_len()
    }
}

#[cfg(test)]
mod tests;
