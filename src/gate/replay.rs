//! The record of every ECH flight a key opened, which tells a client's own retransmission from a
//! copy sent from another address.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::net::SocketAddr;

/// Pass-through `u64` hasher for [`Replay`]'s tables.
///
/// Keys inserted into `current` and `previous` are already 64-bit SipHash-1-3 tags computed under
/// [`Replay::keys`] (a per-instance 128-bit random secret), which are uniform across both
/// SwissTable's low `h1` bucket bits and top-7 `h2` control bits. Skipping a second SipHash pass
/// avoids hashing the tag two or three extra times per ECH handshake.
#[derive(Default)]
struct TagHasher(u64);

impl Hasher for TagHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(byte);
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }
}

type TagMap = HashMap<u64, u64, BuildHasherDefault<TagHasher>>;

/// How many admitted ECH flights the replay record holds at most.
///
/// The record does not expire by time, because an entry that expired would let a copy of that
/// flight, sent from another address, draw a ServerHello. It is bounded by count instead: two maps
/// of at most 2^19 entries each, 2^20 in all. A new entry goes into the current map. When that
/// holds 2^19 entries, the previous map is emptied and the two change places. So the record
/// recognises a copy of each of the last 2^19 flights it recorded, and of none older than the last
/// 2^20. One record serves the current and the previous key together, so this bound is the whole
/// record's with one key or two. Our own value.
///
/// An entry is two 64-bit tags. A map of 2^19 entries is a table of 2^20 buckets of 17 bytes (the
/// two tags and a control byte), 17 MiB, so a full record is 34 MiB. A map is emptied whole and
/// keeps its table, and no entry is ever removed alone, so the tables stay at that size however
/// many flights pass: `replay::tests::churn_leaves_both_tables_at_their_size` asserts it after 10 ×
/// 2^20 flights past the bound. The maps grow as entries arrive, so a server that admits no ECH
/// flight holds neither. While a map grows past 458,752 entries, its old table of 2^19 buckets is
/// held beside the new one. That happens twice, once for each map, and the second time the other
/// map is full: 42.5 MiB for that moment, after which the record allocates nothing.
pub const REPLAY_ENTRIES: usize = 1 << 20;

/// The most entries one map of the record holds: half of [`REPLAY_ENTRIES`].
const GENERATION: usize = REPLAY_ENTRIES / 2;

/// Result of probing [`Replay`] for an `(enc, from)` pair without mutating either generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReplayProbe {
    /// `enc` was already recorded from another address; reject the flight.
    Replayed,
    /// `enc` was already recorded from `from`; admit without mutating either generation.
    Retransmit,
    /// `enc` is absent from both generations; caller may record `(tag, place)` via
    /// [`Replay::insert_new`] once buffer room is secured.
    New { tag: u64, place: u64 },
}

/// The record of every ECH flight a key opened: its HPKE `enc` and the address it came from, both
/// as keyed 64-bit tags, in two maps that [`REPLAY_ENTRIES`] describes.
///
/// Tags rather than the values: an X25519 `enc` is 32 bytes and an address up to 28, and
/// [`REPLAY_ENTRIES`] of them would be several times the memory. The tags are SipHash under a key
/// drawn when the record is made, so a peer cannot aim two values at one tag. Two of this server's
/// own flights colliding on a tag, which is what a tag costs, is a chance of about one in 2^24 over
/// a full record, and costs that client one retry.
///
/// An entry found in the previous map stays there and is not copied into the current one. A flight
/// seen again from its own address is a retransmission, which comes within seconds of the
/// original, while an entry leaves the previous map only after at least 2^19 new flights. Copying
/// forward would let a peer keep its entries for as long as it sends them again.
pub(crate) struct Replay {
    keys: RandomState,
    /// `enc` tag to address tag, for the entries recorded since the last change of places.
    current: TagMap,
    /// The same, for the [`GENERATION`] entries recorded before that.
    previous: TagMap,
    /// Optional generation size override for finite-state model checking; compiled out in non-test
    /// builds so production uses [`GENERATION`] directly.
    #[cfg(test)]
    generation: Option<usize>,
}

impl Replay {
    pub(super) fn new() -> Self {
        Self {
            keys: RandomState::new(),
            current: TagMap::default(),
            previous: TagMap::default(),
            #[cfg(test)]
            generation: None,
        }
    }

    /// A replay table with a smaller generation size for exhaustive model checking (D169).
    #[cfg(test)]
    pub(crate) fn with_generation_for_tests(generation: usize) -> Self {
        assert!(
            generation >= 1,
            "a replay generation holds at least one entry"
        );
        Self {
            keys: RandomState::new(),
            current: TagMap::default(),
            previous: TagMap::default(),
            generation: Some(generation),
        }
    }

    /// The effective per-generation capacity for this table.
    fn generation(&self) -> usize {
        #[cfg(test)]
        if let Some(generation) = self.generation {
            return generation;
        }
        GENERATION
    }

    /// Entry counts in `(current, previous)` generations, for model checking.
    #[cfg(test)]
    pub(crate) fn generation_lens_for_tests(&self) -> (usize, usize) {
        (self.current.len(), self.previous.len())
    }

    /// Probes both generations for `(enc, from)` without mutating either map, returning the
    /// precomputed SipHash tags when the entry is new so the caller can insert without rehashing.
    pub(super) fn probe(&self, enc: &[u8], from: SocketAddr) -> ReplayProbe {
        let tag = self.keys.hash_one(enc);
        let place = self.keys.hash_one(from);
        match self.current.get(&tag).or_else(|| self.previous.get(&tag)) {
            Some(&seen) if seen == place => ReplayProbe::Retransmit,
            Some(_) => ReplayProbe::Replayed,
            None => ReplayProbe::New { tag, place },
        }
    }

    /// Inserts a fresh `(tag, place)` pair returned by [`Self::probe`], rotating generations when
    /// `current` reaches its bound.
    pub(super) fn insert_new(&mut self, tag: u64, place: u64) {
        if self.current.len() >= self.generation() {
            self.previous.clear();
            std::mem::swap(&mut self.current, &mut self.previous);
        }
        self.current.insert(tag, place);
    }

    /// Whether `enc` was already admitted from a different address than `from`, without mutating
    /// either generation.
    #[cfg(test)]
    pub(super) fn is_replayed(&self, enc: &[u8], from: SocketAddr) -> bool {
        self.probe(enc, from) == ReplayProbe::Replayed
    }

    /// Whether a flight whose ECH opened with `enc`, from `from`, is admitted, recording it if it
    /// is new.
    ///
    /// The same `enc` from the same address is admitted: that is a client sending its first flight
    /// again, after a loss or after a Retry, which keeps the ClientHello and so its `enc`. The same
    /// `enc` from another address is a copy of somebody else's flight. Our own rule. Either map
    /// holds an entry for this rule alike.
    ///
    /// It protects against a copy that arrives after the original, not one that overtakes it; the
    /// gate's module documentation says so under *Limits*.
    pub(crate) fn admit(&mut self, enc: &[u8], from: SocketAddr) -> bool {
        match self.probe(enc, from) {
            ReplayProbe::Replayed => false,
            ReplayProbe::Retransmit => true,
            ReplayProbe::New { tag, place } => {
                self.insert_new(tag, place);
                true
            }
        }
    }

    /// How many entries the record holds, in both maps. A tag is in one map at most, so this is
    /// the number of flights it recognises: at most [`REPLAY_ENTRIES`], and [`GENERATION`] and one
    /// after each change of places.
    pub(crate) fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    /// What one map holds without a resize: a table of 2^20 buckets takes 7/8 of them. `capacity`
    /// reads the entries plus the room left before the next resize, so this reading says the table
    /// has 2^20 buckets and no mark of a removed entry uses its room.
    const TABLE_CAPACITY: usize = (1 << 20) / 8 * 7;

    /// Admits `count` new `enc` values from `from`, numbered from `*next` on, each a new entry.
    fn fill(replay: &mut Replay, next: &mut u64, count: usize, from: SocketAddr) {
        for _ in 0..count {
            assert!(replay.admit(&next.to_be_bytes(), from));
            *next += 1;
        }
    }

    /// The same `enc` is admitted again from its own address and refused from any other.
    #[test]
    fn a_replay_is_an_enc_seen_from_another_address() {
        let mut replay = Replay::new();
        assert!(replay.admit(b"enc-one", addr(1)));
        assert!(replay.admit(b"enc-one", addr(1)));
        assert!(!replay.admit(b"enc-one", addr(2)));
        assert!(replay.admit(b"enc-two", addr(2)));
        assert_eq!(replay.len(), 2);
    }

    /// An entry is recognised while it is in the current map and after one change of places, when
    /// it is in the previous map; it is gone after the second. In both maps a copy from another
    /// address is refused and the flight from its own address is admitted, and neither adds an
    /// entry or copies one forward.
    #[test]
    fn an_entry_lives_through_one_change_of_places_and_not_two() {
        let mut replay = Replay::new();
        let mut next = 0;
        assert!(replay.admit(b"first", addr(1)));
        fill(&mut replay, &mut next, GENERATION - 1, addr(3));
        assert_eq!(replay.len(), GENERATION);

        // In the current map.
        assert!(!replay.admit(b"first", addr(2)), "a copy, current map");
        assert!(
            replay.admit(b"first", addr(1)),
            "its own address, current map"
        );
        assert_eq!(replay.len(), GENERATION);

        // The next new entry changes places: `first` is in the previous map.
        fill(&mut replay, &mut next, 1, addr(3));
        assert_eq!(replay.len(), GENERATION + 1);
        assert!(!replay.admit(b"first", addr(2)), "a copy, previous map");
        assert!(
            replay.admit(b"first", addr(1)),
            "its own address, previous map"
        );
        assert_eq!(replay.len(), GENERATION + 1, "nothing copied forward");

        // Up to the bound, then the second change of places.
        fill(&mut replay, &mut next, GENERATION - 1, addr(3));
        assert_eq!(replay.len(), REPLAY_ENTRIES);
        assert!(!replay.admit(b"first", addr(2)), "a copy at the bound");
        fill(&mut replay, &mut next, 1, addr(3));
        assert_eq!(replay.len(), GENERATION + 1);
        assert!(
            replay.admit(b"first", addr(2)),
            "forgotten after two changes, though admitted again from its own address"
        );
    }

    /// The record recognises every one of the last [`GENERATION`] entries wherever the seam falls:
    /// just before a change of places, when they fill the current map, and just after it, when they
    /// fill the previous one.
    #[test]
    fn the_last_generation_is_recognised_on_either_side_of_the_seam() {
        let mut replay = Replay::new();
        let mut next = 0;
        fill(&mut replay, &mut next, REPLAY_ENTRIES + GENERATION, addr(1));
        let newest = next - 1;
        let oldest_kept = next - u64::try_from(GENERATION).expect("2^19");
        for seq in [oldest_kept, newest] {
            assert!(!replay.admit(&seq.to_be_bytes(), addr(2)), "{seq} before");
        }
        fill(&mut replay, &mut next, 1, addr(1));
        for seq in [oldest_kept, newest] {
            assert!(!replay.admit(&seq.to_be_bytes(), addr(2)), "{seq} after");
        }
        assert!(
            replay.admit(&(oldest_kept - 1).to_be_bytes(), addr(2)),
            "the entry before them left with the previous map"
        );
    }

    /// Both maps keep the table of 2^20 buckets they grew to, however many flights pass, and from
    /// the second change of places on, the map that becomes current is emptied with its table
    /// kept, not made anew, so the record allocates nothing more.
    ///
    /// What the readings show is the size of each table at every change of places and at the bound.
    /// They do not show that no entry is ever removed alone: hashbrown marks a removed entry, which
    /// lowers `capacity`, only inside a run of 16 full buckets, and otherwise gives the room back.
    /// The record this replaced removed its oldest entry for each new one, and the same churn left
    /// its one map at 2^22 buckets.
    #[test]
    fn churn_leaves_both_tables_at_their_size() {
        let mut replay = Replay::new();
        let mut next = 0;
        fill(&mut replay, &mut next, REPLAY_ENTRIES, addr(1));
        assert_eq!(replay.current.capacity(), TABLE_CAPACITY);
        assert_eq!(replay.previous.capacity(), TABLE_CAPACITY);
        for generation in 0..20 {
            // The flight that changes places: the map it goes into is the one emptied.
            fill(&mut replay, &mut next, 1, addr(1));
            assert_eq!(replay.current.len(), 1);
            assert_eq!(
                replay.current.capacity(),
                TABLE_CAPACITY,
                "generation {generation}: emptied with its table kept"
            );
            fill(&mut replay, &mut next, GENERATION - 1, addr(1));
            assert_eq!(replay.len(), REPLAY_ENTRIES);
            assert_eq!(replay.current.capacity(), TABLE_CAPACITY);
            assert_eq!(replay.previous.capacity(), TABLE_CAPACITY);
        }
    }

    /// Single-pass `probe` + `insert_new` matches `admit` across both generations, keeps
    /// same-address retransmits idempotent, and leaves both maps untouched on cross-address
    /// replays.
    #[test]
    fn probe_and_insert_new_match_admit_and_retransmit_is_idempotent() {
        let mut replay = Replay::with_generation_for_tests(2);

        let ReplayProbe::New { tag, place } = replay.probe(b"enc-a", addr(1)) else {
            panic!("fresh enc must probe as New");
        };
        assert!(!replay.is_replayed(b"enc-a", addr(1)));
        assert_eq!(replay.len(), 0, "probe alone must not mutate");

        replay.insert_new(tag, place);
        assert_eq!(replay.generation_lens_for_tests(), (1, 0));
        assert_eq!(replay.probe(b"enc-a", addr(1)), ReplayProbe::Retransmit);
        assert_eq!(replay.probe(b"enc-a", addr(2)), ReplayProbe::Replayed);
        assert!(replay.is_replayed(b"enc-a", addr(2)));
        assert_eq!(replay.generation_lens_for_tests(), (1, 0));

        // Rotate `enc-a` into `previous`.
        assert!(replay.admit(b"enc-b", addr(1)));
        assert!(replay.admit(b"enc-c", addr(1)));
        assert_eq!(replay.generation_lens_for_tests(), (1, 2));

        assert_eq!(replay.probe(b"enc-a", addr(1)), ReplayProbe::Retransmit);
        assert_eq!(replay.probe(b"enc-a", addr(2)), ReplayProbe::Replayed);
        assert_eq!(
            replay.generation_lens_for_tests(),
            (1, 2),
            "probing previous generation must not copy forward or mutate"
        );
    }
}
