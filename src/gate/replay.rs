//! The record of every ECH flight a key opened, which tells a client's own
//! retransmission from a copy sent from another address.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::SocketAddr;

/// How many admitted ECH flights the replay record remembers.
///
/// The record does not expire by time, because an entry that expired would let
/// a copy of that flight, sent from another address, draw a ServerHello. It is
/// bounded by count instead, at 2^20 entries. At the limit the oldest entry
/// goes, so a copy of a flight older than the last 2^20 admitted ones is no
/// longer recognised. One record serves the current and the previous key
/// together, so this bound is the whole record's with one key or two. Our own
/// value.
///
/// An entry is two 64-bit tags in the map and one in the order queue. A full
/// record is a map of 2^21 buckets of 17 bytes (the two tags and a control
/// byte) and a queue of 2^20 tags of 8 bytes, 42 MiB, and evicting the oldest
/// entry for each new one keeps the map at that size. While the map grows past
/// 917,504 entries, its old table of 2^20 buckets is held as well, 59 MiB for
/// that moment.
pub const REPLAY_ENTRIES: usize = 1 << 20;

/// The record of every ECH flight a key opened: its HPKE `enc` and the
/// address it came from, both as keyed 64-bit tags.
///
/// Tags rather than the values: an X25519 `enc` is 32 bytes and an address up
/// to 28, and [`REPLAY_ENTRIES`] of them would be several times the memory.
/// The tags are SipHash under a key drawn when the record is made, so a peer
/// cannot aim two values at one tag. Two of this server's own flights colliding
/// on a tag, which is what a tag costs, is a chance of about one in 2^24 over a
/// full record, and costs that client one retry.
pub(super) struct Replay {
    keys: RandomState,
    /// `enc` tag to address tag.
    seen: HashMap<u64, u64>,
    /// `enc` tags, oldest first, for the eviction at [`REPLAY_ENTRIES`].
    order: VecDeque<u64>,
}

impl Replay {
    pub(super) fn new() -> Self {
        Self {
            keys: RandomState::new(),
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Whether a flight whose ECH opened with `enc`, from `from`, is admitted,
    /// recording it if it is new.
    ///
    /// The same `enc` from the same address is admitted: that is a client
    /// sending its first flight again, after a loss or after a Retry, which
    /// keeps the ClientHello and so its `enc`. The same `enc` from another
    /// address is a copy of somebody else's flight. Our own rule.
    ///
    /// It protects against a copy that arrives after the original, not one
    /// that overtakes it; the gate's module documentation says so under
    /// *Limits*.
    pub(super) fn admit(&mut self, enc: &[u8], from: SocketAddr) -> bool {
        let tag = self.keys.hash_one(enc);
        let place = self.keys.hash_one(from);
        if let Some(seen) = self.seen.get(&tag) {
            return *seen == place;
        }
        if self.order.len() >= REPLAY_ENTRIES
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(tag, place);
        self.order.push_back(tag);
        true
    }

    pub(super) fn len(&self) -> usize {
        self.order.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    /// The same `enc` is admitted again from its own address and refused from
    /// any other.
    #[test]
    fn a_replay_is_an_enc_seen_from_another_address() {
        let mut replay = Replay::new();
        assert!(replay.admit(b"enc-one", addr(1)));
        assert!(replay.admit(b"enc-one", addr(1)));
        assert!(!replay.admit(b"enc-one", addr(2)));
        assert!(replay.admit(b"enc-two", addr(2)));
        assert_eq!(replay.len(), 2);
    }

    /// At the limit the oldest entry goes and the newest stays.
    #[test]
    fn a_full_replay_record_forgets_its_oldest_entry() {
        let mut replay = Replay::new();
        for i in 0..REPLAY_ENTRIES {
            assert!(replay.admit(&i.to_be_bytes(), addr(1)));
        }
        assert_eq!(replay.len(), REPLAY_ENTRIES);
        assert!(replay.admit(b"one more", addr(1)));
        assert_eq!(replay.len(), REPLAY_ENTRIES);
        // The first entry is gone, so its copy from elsewhere is not caught;
        // the second is still there.
        assert!(replay.admit(&0usize.to_be_bytes(), addr(2)));
        assert!(!replay.admit(&2usize.to_be_bytes(), addr(2)));
    }
}
