//! The layer's entry points for the fuzz target `obfuscation` and its tests.
//!
//! Every item here exists for `fuzz/` and `tests/`. It is public and hidden,
//! and `crate::quic` re-exports it, so its path is `volto::quic::Unmasking`.
//! [`Unmasking`] runs `Layer::receive`, the function `poll_recv` calls for
//! every buffer the socket fills, on the server's layer and on the client's.
//! The socket and the wall clock are what is left out: the caller gives the
//! server's clock, as the layer's own tests do.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use super::first::{FIRST_ID_LEN, MAX_TAILS, NONCE_LEN, Tails, WINDOW};
use super::mask::{HEAD_LEN, IV_LEN};
use super::{Keys, Layer, Side};
use crate::config::OBFUSCATION_KEY_LEN;
use crate::quicapi::udp::RecvMeta;
use crate::quicapi::{ConnectionId, ConnectionIdGenerator, HashedConnectionIdGenerator};

/// The obfuscation key of the fuzz target: the bytes 0 to 31, the key the
/// layer's unit tests mask under.
const INPUT_KEY: [u8; OBFUSCATION_KEY_LEN] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];

/// The key of the generator of the server's own connection IDs, the one the
/// layer's unit tests use.
const INPUT_OWN_KEY: u64 = 0x5eed;

/// Four connection IDs the server's generator under [`INPUT_OWN_KEY`] made.
///
/// They are written out because quinn's generator draws the 3 bytes in front
/// of its signature at random, and an input has to name the same ID in every
/// run. A test below holds each one valid under the generator.
const INPUT_SERVER_IDS: [[u8; 8]; 4] = [
    [0xbb, 0x17, 0xb4, 0x3f, 0x62, 0xec, 0x41, 0xfe],
    [0xa4, 0x01, 0xaf, 0x8a, 0x37, 0x53, 0xd8, 0x54],
    [0x39, 0x94, 0xaa, 0x32, 0x95, 0xef, 0x01, 0x29],
    [0x5a, 0xa3, 0xbb, 0x43, 0x1e, 0x3c, 0x85, 0xdf],
];

/// The address every datagram comes from. The layer writes it into a DEBUG
/// line and reads it nowhere else.
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);

/// The server's layer and `bauta`'s under one fixed key, driven one received
/// buffer at a time, for the fuzz target and its tests.
///
/// The server's layer keeps the set of admitted tails from one buffer to the
/// next, as on the socket. Its own connection IDs are those of a generator
/// with a fixed key, [`Unmasking::SERVER_IDS`] among them.
#[doc(hidden)]
pub struct Unmasking {
    server: Layer,
    client: Layer,
}

impl Unmasking {
    /// The most tails the server holds.
    pub const MAX_TAILS: usize = MAX_TAILS;
    /// How far, in seconds and either way, the time in a first connection ID
    /// may be from the server's clock.
    pub const WINDOW: u32 = WINDOW;
    /// The length of `bauta`'s first connection ID.
    pub const FIRST_ID_LEN: usize = FIRST_ID_LEN;
    /// The random bytes of a first connection ID.
    pub const NONCE_LEN: usize = NONCE_LEN;
    /// The bytes at the start of a datagram's body that the mask always
    /// covers.
    pub const HEAD_LEN: usize = HEAD_LEN;
    /// The bytes at the end of a datagram that are the IV of its mask.
    pub const IV_LEN: usize = IV_LEN;
    /// Connection IDs the server made.
    pub const SERVER_IDS: [[u8; 8]; 4] = INPUT_SERVER_IDS;

    /// Both layers, with no tail held.
    pub fn new() -> Self {
        let keys = Arc::new(Keys::derive(&INPUT_KEY));
        Self {
            server: Layer {
                keys: keys.clone(),
                side: Side::Server {
                    own: HashedConnectionIdGenerator::from_key(INPUT_OWN_KEY),
                    tails: Mutex::default(),
                },
            },
            client: Layer {
                keys,
                side: Side::Client,
            },
        }
    }

    /// The server's layer receives `buf`, the datagrams of one receive call
    /// `stride` bytes apart, while its clock reads `now` in Unix seconds.
    pub fn server_receives(&self, buf: &mut [u8], stride: usize, now: u32) {
        self.server
            .receive(&meta(buf.len(), stride), buf, &mut Some(now));
    }

    /// `bauta`'s layer receives `buf`, the datagrams of one receive call
    /// `stride` bytes apart.
    pub fn client_receives(&self, buf: &mut [u8], stride: usize) {
        self.client
            .receive(&meta(buf.len(), stride), buf, &mut None);
    }

    /// Masks `datagram` in place as its sender does, `bauta` or the server.
    pub fn mask(&self, datagram: &mut [u8]) {
        self.client.keys.mask(datagram);
    }

    /// `bauta`'s first connection ID at Unix time `time` with the random
    /// bytes `nonce`.
    pub fn first_id(&self, time: u32, nonce: [u8; NONCE_LEN]) -> [u8; FIRST_ID_LEN] {
        self.client.keys.first_id(time, nonce)
    }

    /// Whether the server's generator made `id`.
    pub fn is_server_id(&self, id: &[u8; 8]) -> bool {
        let Side::Server { own, .. } = &self.server.side else {
            unreachable!("the server's layer is on the server's side")
        };
        own.validate(&ConnectionId::new(id)).is_ok()
    }

    /// How many tails the server holds.
    pub fn held_tails(&self) -> usize {
        self.tails(|tails| tails.order.len())
    }

    /// Whether the server's two records of its tails hold the same tails,
    /// each once.
    pub fn tails_agree(&self) -> bool {
        self.tails(|tails| {
            let ordered: HashSet<[u8; IV_LEN]> =
                tails.order.iter().map(|(_, tail)| *tail).collect();
            ordered.len() == tails.order.len() && ordered == tails.held
        })
    }

    fn tails<T>(&self, read: impl FnOnce(&Tails) -> T) -> T {
        let Side::Server { tails, .. } = &self.server.side else {
            unreachable!("the server's layer is on the server's side")
        };
        read(&tails.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Default for Unmasking {
    fn default() -> Self {
        Self::new()
    }
}

/// The receive metadata of a buffer of `len` bytes from [`PEER`].
fn meta(len: usize, stride: usize) -> RecvMeta {
    RecvMeta {
        addr: PEER,
        len,
        stride,
        ..RecvMeta::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The IDs an input names are the server's own, so a datagram addressed
    /// to one reaches the paths of the server's own connections.
    #[test]
    fn the_server_ids_of_the_input_are_the_servers_own() {
        let unmasking = Unmasking::new();
        for id in Unmasking::SERVER_IDS {
            assert!(unmasking.is_server_id(&id), "{id:02x?}");
        }
        assert!(!unmasking.is_server_id(&[0; 8]));
        let mut other = Unmasking::SERVER_IDS[0];
        other[7] ^= 1;
        assert!(!unmasking.is_server_id(&other), "the signature is read");
    }
}
