//! The state the gate keeps while an ECH key is configured: first flights held until their
//! ClientHello is whole. The record of every ECH flight a key opened is in `replay`, and the rule
//! table a whole flight is judged by in `judge`.
//!
//! Everything here is fed by datagrams nobody has authenticated, so every part of it is bounded by
//! a constant below, and each constant says why it has the value it has. The parent module's
//! documentation says what the hold is for and how a held datagram reaches quinn; this module is
//! the bookkeeping.

pub(crate) mod alike;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::hello;
use crate::quicapi::ConnectionId;
use crate::quicapi::udp::RecvMeta;

use super::initial::{Opened, Packet, Refused, Stream, fragment_range};
use super::judge::{FlightOutcome, judge_flight, judge_flight_without_replay};
use super::replay::{Replay, ReplayProbe};
use super::{Policy, Screened};
use alike::{Numbers, read_alike};

/// How long a first flight is held for its ClientHello to complete.
///
/// The packets of one first flight leave the client in one burst, so on any path they arrive within
/// milliseconds of each other. The rest of the window is for loss. The hold sends nothing back, so
/// a client learns of no loss and sends at most two datagrams at each probe timeout, filled from
/// its oldest packets that still carry data (RFC 9002 §6.2.4: "An endpoint MAY send up to two
/// full-sized datagrams containing ack-eliciting packets to avoid an expensive consecutive PTO
/// expiration due to a single lost datagram or to transmit data from multiple packet number
/// spaces."). From the 333 ms initial RTT quinn and this server default to, the probe timeouts fall
/// at about 1 s, 3 s and 7 s. A flight of three datagrams that loses its third gets the lost bytes
/// back only at the second of them, 3 s after it began, and a flight of five or six, or a flight
/// whose retransmission is lost once more, only at the third, 7 s after it began. So the window
/// ends after the third probe timeout. `it_gate_shapes` drives the three-datagram case with a quinn
/// client. A flight that is still incomplete after this is dropped without a reply. Our own value.
///
/// The lifetime is not a bound on what a flood can hold: [`HOLD_FLIGHTS`] and [`HOLD_TOTAL_BYTES`]
/// are, and a new flight evicts the oldest whatever its age.
pub const HOLD_LIFETIME: Duration = Duration::from_secs(8);

/// How many first flights may be held at once.
///
/// One flight per handshake in progress, and a handshake is in this table only for the milliseconds
/// between its first and last Initial packet, so even a burst of reconnects after a network change
/// holds a handful. When the table is full, a new flight evicts the oldest one, which is dropped
/// without a reply. Evicting the oldest rather than refusing the newest is what keeps a flood of
/// incomplete flights from shutting out a client: to push a client's flight out between its first
/// and its last packet, a flood has to start this many new flights inside that gap, where refusing
/// the newest would let it hold the table with this many packets every [`HOLD_LIFETIME`]. Our own
/// value.
pub const HOLD_FLIGHTS: usize = 64;

/// The most CRYPTO stream bytes the hold reassembles for one flight: libssl's limit for the Initial
/// level, `hello::MAX_INITIAL_FLIGHT`, since no ClientHello libssl reads is longer. A flight whose
/// CRYPTO bytes reach past it, or whose ClientHello says it is longer, is dropped.
pub const HOLD_HELLO_BYTES: usize = hello::MAX_INITIAL_FLIGHT;

/// The most bytes one held flight may count: its datagrams as received, plus the buffer its CRYPTO
/// stream is reassembled in and that buffer's bitmap, each by its length.
///
/// The largest ClientHello the hold reassembles ([`HOLD_HELLO_BYTES`]) takes about fifteen Initial
/// packets of 1200 bytes, which with its reassembly buffer is about 40 KiB; this leaves room above
/// that for duplicates. A ClientHello of a client this server serves is under 2 KiB in two packets,
/// or under 4 KiB in four from `bauta` with an ML-DSA pin. A flight that would grow past it is
/// dropped. Our own value. The heap behind a flight is more than its count; [`HOLD_TOTAL_BYTES`]
/// says how much more.
pub const HOLD_FLIGHT_BYTES: usize = 64 * 1024;

/// The most bytes the hold counts in all: every held flight as [`HOLD_FLIGHT_BYTES`] counts it, and
/// the released datagrams waiting for the next receive call.
///
/// [`HOLD_FLIGHTS`] flights at [`HOLD_FLIGHT_BYTES`] each, 4 MiB. A datagram that would push the
/// count past it evicts the oldest flights first, as a full table does.
///
/// The count is of lengths, so the heap the hold takes at worst is larger: about 6 MiB, before the
/// allocator's own rounding. std's vector grows by doubling, so a stream buffer's capacity is under
/// twice its length, which is under 16 KiB more per flight for the bytes and 2 KiB for the bitmap.
/// Each held datagram has a record of 96 bytes beside its bytes (its receive metadata and its
/// vector), and a flight's list of records has room for at most 64, because a held datagram is at
/// least 1200 bytes and a flight counts at most 64 KiB: 6 KiB. That is about 24 KiB per flight with
/// the flight's own record, 1.5 MiB for [`HOLD_FLIGHTS`] flights. The released queue holds at most
/// 3495 datagrams of 1200 bytes inside the 4 MiB, and its records take at most 4096 times 96 bytes,
/// 384 KiB, which the queue keeps once it has grown. `tests/it_weights.rs` weighs the hold with all
/// of these at their worst at once, the queue grown and every flight full, at a peak of 6,148,629
/// bytes. That figure is requested bytes, from one run on macOS with the system allocator; the test
/// asserts the 6 MiB stated here.
pub const HOLD_TOTAL_BYTES: usize = HOLD_FLIGHTS * HOLD_FLIGHT_BYTES;

/// One received datagram the hold keeps, as quinn would have received it.
pub(crate) struct HeldDatagram {
    /// The receive metadata of the batch entry it came in: the source address, the ECN bits and the
    /// local address. Its `len` and `stride` are set to this one datagram when it is handed over.
    pub(super) meta: RecvMeta,
    /// The datagram's bytes, as they arrived.
    pub(crate) bytes: Vec<u8>,
}

/// Why a held first flight was dropped.
///
/// Hidden and public for the same reason the gate's `Refusal` is: the fuzz target and the tests
/// behind `Screening` say which drop they expected.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    /// The first handshake message is not a ClientHello.
    NotClientHello,
    /// A whole ClientHello with no extension block, or one whose block libssl would refuse: it does
    /// not end where the ClientHello ends, or an extension in it does not fit. Only the framing is
    /// checked; the other things libssl refuses in a ClientHello are left to libssl.
    UnreadableExtensions,
    /// CRYPTO bytes, or a ClientHello length, past [`HOLD_HELLO_BYTES`].
    TooLong,
    /// Two packets of the flight carried different bytes at one offset.
    Conflict,
    /// A packet of the flight carried frames that do not parse, or a frame no Initial packet may
    /// carry.
    Frames,
    /// A packet of the flight that quinn would not read as the hold reads it: behind a datagram's
    /// first packet, an Initial with another Destination Connection ID, which quinn reads under the
    /// flight's keys, or one with the same connection ID that does not open here, which quinn may
    /// open; in any packet, Reserved Bits set, a Source Connection ID or a token other than the
    /// flight's first packet's, or a packet number quinn would not accept after the ones before it
    /// (`hold::read_alike`).
    Unmatched,
    /// An ECH extension that names neither key's config_id, that the key it names does not open, or
    /// that is not a well-formed outer extension.
    EchNotOpened,
    /// An ECH extension a key opened, already admitted from another address.
    Replayed,
    /// No ECH extension, with `security.require_ech` on.
    EchRequired,
    /// No ECH extension and no `server_name`, with the name list on.
    Anonymous,
    /// No ECH extension and a name off the list, carried as it arrived.
    OtherName(Vec<u8>),
    /// The ClientHello did not complete within [`HOLD_LIFETIME`].
    Expired,
    /// The table was full, or the hold out of bytes, and this was the oldest flight.
    Evicted,
    /// The flight would have grown past [`HOLD_FLIGHT_BYTES`].
    TooBig,
}

/// A first flight being held.
struct Flight {
    dcid: ConnectionId,
    from: SocketAddr,
    started: Instant,
    datagrams: Vec<HeldDatagram>,
    /// The sum of the datagrams' lengths.
    datagram_bytes: usize,
    stream: Stream,
    /// The Source Connection ID and the token of the flight's first packet, as ranges into its
    /// first datagram. Every later packet has to repeat both ([`read_alike`]).
    scid: Range<usize>,
    token: Range<usize>,
    /// The packet numbers read so far, as quinn would hold them.
    numbers: Numbers,
}

impl Flight {
    /// Every byte this flight holds, as [`HOLD_FLIGHT_BYTES`] counts it.
    fn bytes(&self) -> usize {
        self.datagram_bytes.saturating_add(self.stream.footprint())
    }

    /// The Source Connection ID and the token of the flight's first packet.
    fn first_packet(&self) -> (&[u8], &[u8]) {
        let first = self
            .datagrams
            .first()
            .map_or(&[][..], |held| &held.bytes[..]);
        (
            first.get(self.scid.clone()).unwrap_or_default(),
            first.get(self.token.clone()).unwrap_or_default(),
        )
    }
}

/// Compact hold limits for finite-state model checking (D169); compiled out in non-test builds so
/// production uses the compile-time constants directly.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct HoldLimits {
    pub(crate) max_flights: usize,
    pub(crate) max_flight_bytes: usize,
    pub(crate) max_total_bytes: usize,
}

/// Every flight held, and the datagrams of the flights already released.
pub(crate) struct Hold {
    /// Oldest first, which is the order both expiry and eviction take them in.
    flights: VecDeque<Flight>,
    /// Datagrams of admitted flights, in arrival order, for the next receive call to hand quinn.
    pub(super) released: VecDeque<HeldDatagram>,
    /// Every byte in `flights` and `released`, as [`HOLD_TOTAL_BYTES`] counts.
    bytes: usize,
    #[cfg(test)]
    limits: Option<HoldLimits>,
}

/// One opened first Initial, as the gate hands it to the hold.
pub(crate) struct Arrival<'a> {
    /// When the receive call that read it began.
    pub(crate) now: Instant,
    /// The receive metadata it came with.
    pub(crate) meta: RecvMeta,
    /// The whole datagram, as received.
    pub(crate) datagram: &'a [u8],
    /// The Destination Connection ID of its first packet, which with the source address keys its
    /// flight.
    pub(crate) dcid: ConnectionId,
    /// The first Initial packet of the datagram.
    pub(crate) first: &'a Packet,
    /// Any additional Initial packets coalesced behind `first`.
    pub(crate) more: &'a [Opened],
}

impl<'a> Arrival<'a> {
    /// Every Initial packet the hold reads in this datagram, its first packet first.
    pub(super) fn packets(&self) -> impl Iterator<Item = &'a Packet> {
        std::iter::once(self.first).chain(self.more.iter().map(|opened| &opened.packet))
    }
}

impl Hold {
    fn new() -> Self {
        Self {
            flights: VecDeque::new(),
            released: VecDeque::new(),
            bytes: 0,
            #[cfg(test)]
            limits: None,
        }
    }

    #[cfg(test)]
    fn with_limits(limits: HoldLimits) -> Self {
        Self {
            flights: VecDeque::new(),
            released: VecDeque::new(),
            bytes: 0,
            limits: Some(limits),
        }
    }

    fn max_flights(&self) -> usize {
        #[cfg(test)]
        if let Some(limits) = self.limits {
            return limits.max_flights;
        }
        HOLD_FLIGHTS
    }

    fn max_flight_bytes(&self) -> usize {
        #[cfg(test)]
        if let Some(limits) = self.limits {
            return limits.max_flight_bytes;
        }
        HOLD_FLIGHT_BYTES
    }

    fn max_total_bytes(&self) -> usize {
        #[cfg(test)]
        if let Some(limits) = self.limits {
            return limits.max_total_bytes;
        }
        HOLD_TOTAL_BYTES
    }

    pub(crate) fn flights(&self) -> usize {
        self.flights.len()
    }

    #[cfg(test)]
    pub(crate) fn released_len(&self) -> usize {
        self.released.len()
    }

    /// The room the hold's vectors have grown to, for the test that weighs it: the bytes of every
    /// held flight's stream buffer and bitmap, the entries of every held flight's list of records,
    /// and the entries of the released queue.
    pub(super) fn room(&self) -> (usize, usize, usize) {
        let streams = self.flights.iter().map(|f| f.stream.room()).sum();
        let records = self.flights.iter().map(|f| f.datagrams.capacity()).sum();
        (streams, records, self.released.capacity())
    }

    /// Every byte the hold counts against [`HOLD_TOTAL_BYTES`].
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Every byte the hold counts, summed from what it holds rather than read from the running
    /// count: each flight's datagrams and its stream's buffer and bitmap, and every released
    /// datagram.
    ///
    /// The fuzz target and the tests compare it with [`Hold::bytes`] after every datagram, because
    /// a bound checked against the count alone cannot see a count that has drifted below what is
    /// held.
    pub(crate) fn recount(&self) -> usize {
        let flights: usize = self.flights.iter().fold(0usize, |acc, flight| {
            let datagrams: usize = flight
                .datagrams
                .iter()
                .fold(0usize, |sum, d| sum.saturating_add(d.bytes.len()));
            acc.saturating_add(datagrams.saturating_add(flight.stream.footprint()))
        });
        let released: usize = self
            .released
            .iter()
            .fold(0usize, |sum, d| sum.saturating_add(d.bytes.len()));
        flights.saturating_add(released)
    }

    /// Drops every held flight, reporting none: for a reload that removed the key, after which
    /// nothing would ever judge them.
    pub(crate) fn clear(&mut self) {
        let released: usize = self
            .released
            .iter()
            .fold(0usize, |sum, d| sum.saturating_add(d.bytes.len()));
        self.flights.clear();
        self.bytes = released;
    }

    /// Takes the next released datagram, keeping the byte count.
    pub(crate) fn pop_released(&mut self) -> Option<HeldDatagram> {
        let datagram = self.released.pop_front()?;
        self.bytes = self.bytes.saturating_sub(datagram.bytes.len());
        Some(datagram)
    }

    /// Removes the flight at `index`, releasing its accounting.
    fn remove(&mut self, index: usize) -> Option<Flight> {
        let flight = self.flights.remove(index)?;
        self.bytes = self.bytes.saturating_sub(flight.bytes());
        Some(flight)
    }

    /// Drops every flight that has outlived [`HOLD_LIFETIME`] at `now`.
    fn expire(&mut self, now: Instant, report: &mut dyn FnMut(SocketAddr, Dropped)) {
        while let Some(front) = self.flights.front() {
            if now.saturating_duration_since(front.started) < HOLD_LIFETIME {
                break;
            }
            if let Some(flight) = self.remove(0) {
                report(flight.from, Dropped::Expired);
            }
        }
    }

    /// Where the flight of `dcid` from `from` is, if it is held.
    fn find(&self, dcid: &ConnectionId, from: SocketAddr) -> Option<usize> {
        self.flights
            .iter()
            .position(|flight| flight.dcid == *dcid && flight.from == from)
    }

    /// What the flight at `found`, or a new one when it is `None`, would count with a datagram of
    /// `datagram` bytes in it and its stream grown to `end`.
    ///
    /// The sum cannot overflow: a held flight counts at most [`HOLD_FLIGHT_BYTES`], a datagram is a
    /// slice and so at most `isize::MAX` bytes, and a stream with its bitmap is at most
    /// [`HOLD_HELLO_BYTES`] and an eighth more.
    fn bytes_after(&self, found: Option<usize>, datagram: usize, end: usize) -> usize {
        match found.and_then(|index| self.flights.get(index)) {
            Some(flight) => flight
                .datagram_bytes
                .saturating_add(datagram)
                .saturating_add(flight.stream.footprint_at(end)),
            None => datagram.saturating_add(Stream::default().footprint_at(end)),
        }
    }

    /// Starts an empty flight for `arrival`, evicting the oldest one when the table is full, and
    /// says where it is: last, since it is the newest.
    fn open(
        &mut self,
        arrival: &Arrival<'_>,
        report: &mut dyn FnMut(SocketAddr, Dropped),
    ) -> usize {
        if self.flights.len() >= self.max_flights()
            && let Some(oldest) = self.remove(0)
        {
            report(oldest.from, Dropped::Evicted);
        }
        let scid = arrival.first.scid.clone();
        let token = arrival.first.token.clone();
        self.flights.push_back(Flight {
            dcid: arrival.dcid,
            from: arrival.meta.addr,
            started: arrival.now,
            datagrams: Vec::new(),
            datagram_bytes: 0,
            stream: Stream::default(),
            scid,
            token,
            numbers: Numbers::default(),
        });
        // Not empty after the push, so the subtraction cannot underflow.
        self.flights.len() - 1
    }

    /// Evicts the oldest flights ahead of the one at `index` until the hold has room for `growth`
    /// more bytes, as a full table does, and says where that flight is now: `Ok` with room, `Err`
    /// when evicting every flight ahead of it still leaves none.
    ///
    /// `index` falls by one for each flight removed ahead of it, and the loop stops at 0, so it
    /// cannot underflow.
    fn make_room(
        &mut self,
        mut index: usize,
        growth: usize,
        report: &mut dyn FnMut(SocketAddr, Dropped),
    ) -> Result<usize, usize> {
        let limit = self.max_total_bytes();
        while self.bytes.saturating_add(growth) > limit && index > 0 {
            if let Some(oldest) = self.remove(0) {
                report(oldest.from, Dropped::Evicted);
            }
            index -= 1;
        }
        if self.bytes.saturating_add(growth) > limit {
            Err(index)
        } else {
            Ok(index)
        }
    }

    /// Evicts the oldest held flights until the hold has room for a directly released datagram of
    /// `datagram_len` bytes, returning `true` when room is secured and `false` when `released`
    /// alone leaves too little room.
    fn make_room_for_release(
        &mut self,
        datagram_len: usize,
        report: &mut dyn FnMut(SocketAddr, Dropped),
    ) -> bool {
        let limit = self.max_total_bytes();
        while self.bytes.saturating_add(datagram_len) > limit {
            let Some(oldest) = self.remove(0) else {
                return false;
            };
            report(oldest.from, Dropped::Evicted);
        }
        true
    }

    /// Writes `fragments` into the stream of the flight at `index` and, if every one joins, keeps
    /// `arrival`'s datagram in it.
    ///
    /// The only place a held flight's contents change. The count is raised by what the flight
    /// counts after the writes less what it counted before them, on the path that keeps the
    /// datagram and on the one that refuses it, so it is always the sum of what is held. A fragment
    /// can be refused after the fragments ahead of it in the same datagram have grown the stream,
    /// and the caller then removes the flight with that growth in it, which [`Hold::remove`] takes
    /// off the count again. The growth [`Hold::make_room`] made room for is the most this can add:
    /// exactly it when every fragment joins, less when one is refused. The subtraction cannot
    /// underflow, because a stream and a flight's datagrams only grow.
    fn write(
        &mut self,
        index: usize,
        arrival: &Arrival<'_>,
        fragments: &[(u64, &[u8])],
    ) -> Result<(), Dropped> {
        let flight = &mut self.flights[index];
        let before = flight.bytes();
        let written = fragments
            .iter()
            .try_for_each(|(offset, bytes)| flight.stream.insert(*offset, bytes));
        if written.is_ok() {
            flight.datagrams.push(HeldDatagram {
                meta: arrival.meta,
                bytes: arrival.datagram.to_vec(),
            });
            flight.datagram_bytes = flight.datagram_bytes.saturating_add(arrival.datagram.len());
        }
        self.bytes = self
            .bytes
            .saturating_add(flight.bytes().saturating_sub(before));
        written.map_err(|refused| match refused {
            Refused::TooLong => Dropped::TooLong,
            Refused::Conflict => Dropped::Conflict,
        })
    }
}

/// Where the CRYPTO stream of a flight ends once `fragments` have joined it, or `None` when one of
/// them reaches past [`HOLD_HELLO_BYTES`].
///
/// The limit test is [`Stream::insert`]'s own, [`fragment_range`], applied to every fragment, so a
/// datagram `insert` would refuse as too long is found here, before the hold makes room for it. An
/// empty fragment does not move the end, because it does not grow the buffer.
fn crypto_end(fragments: &[(u64, &[u8])]) -> Option<usize> {
    let mut end = 0usize;
    for (offset, bytes) in fragments {
        let range = fragment_range(*offset, bytes.len()).ok()?;
        if !range.is_empty() {
            end = end.max(range.end);
        }
    }
    Some(end)
}

/// The policy in force, the hold and the replay record, behind one lock in the gate, so that
/// whatever reads the policy holds the lock that guards the hold.
pub(crate) struct Memory {
    pub(super) policy: Arc<Policy>,
    pub(crate) hold: Hold,
    pub(super) replay: Replay,
}

impl Memory {
    pub(super) fn new(policy: Arc<Policy>) -> Self {
        Self {
            policy,
            hold: Hold::new(),
            replay: Replay::new(),
        }
    }

    /// Builds a [`Memory`] with compact hold limits for exhaustive finite-state model checking
    /// (D169).
    #[cfg(test)]
    pub(crate) fn with_limits_for_tests(policy: Arc<Policy>, limits: HoldLimits) -> Self {
        Self {
            policy,
            hold: Hold::with_limits(limits),
            replay: Replay::new(),
        }
    }

    /// Compact summary of currently held flights `(port, datagram_count)` in queue order, for
    /// finite-state model checking.
    #[cfg(test)]
    pub(crate) fn flight_summary_for_tests(&self) -> Vec<(u16, usize)> {
        self.hold
            .flights
            .iter()
            .map(|flight| (flight.from.port(), flight.datagrams.len()))
            .collect()
    }

    /// Holds one opened first Initial and, if it completes its flight, judges the flight under
    /// [`Memory::policy`].
    ///
    /// `fragments` are the CRYPTO frames of every Initial packet the hold reads in the datagram,
    /// the first one and those coalesced behind it, or the reason to drop the datagram without
    /// reading them: [`Dropped::Frames`] when the frames of one of them do not parse or include a
    /// type no Initial packet may carry, [`Dropped::Unmatched`] for an Initial behind the first
    /// that names another connection ID or does not open. Every flight dropped on the way, this one
    /// or another, is reported once through `report`.
    ///
    /// The phases run in this order: expiry; the checks that need only the datagram and the flight
    /// it joins (`fragments` refused, a packet quinn would not read as the hold does, CRYPTO bytes
    /// past [`HOLD_HELLO_BYTES`], a flight past [`HOLD_FLIGHT_BYTES`]); for a brand-new flight with
    /// a single `(0, bytes)` CRYPTO fragment, immediate judgement before opening a slot so rejected
    /// probes allocate nothing and evict no held flights and admitted single-packet ClientHellos
    /// release directly to `hold.released`; otherwise a new flight, and room in the hold, both of
    /// which may evict the oldest flights; the write; the judgement. So a datagram dropped by one
    /// of those checks or rejected as a complete single-packet flight evicts no other flight.
    pub(crate) fn take(
        &mut self,
        arrival: &Arrival<'_>,
        fragments: Result<&[(u64, &[u8])], Dropped>,
        report: &mut dyn FnMut(SocketAddr, Dropped),
    ) -> Screened {
        let from = arrival.meta.addr;
        self.hold.expire(arrival.now, report);
        let found = self.hold.find(&arrival.dcid, from);

        let fragments = match fragments {
            Ok(fragments) => fragments,
            Err(why) => return self.drop_flight(found, from, why, report),
        };
        let numbers = match read_alike(
            found.and_then(|index| self.hold.flights.get(index)),
            arrival,
        ) {
            Ok(numbers) => numbers,
            Err(why) => return self.drop_flight(found, from, why, report),
        };
        let Some(end) = crypto_end(fragments) else {
            return self.drop_flight(found, from, Dropped::TooLong, report);
        };
        let after = self.hold.bytes_after(found, arrival.datagram.len(), end);
        if after > self.hold.max_flight_bytes() {
            return self.drop_flight(found, from, Dropped::TooBig, report);
        }

        // Single-fragment fast path: judge a brand-new `(0, bytes)` Initial before allocating a
        // `Flight` slot so rejected probes allocate nothing and evict no in-flight multi-packet
        // handshakes, and complete 1-packet ClientHellos bypass the flight table completely.
        if found.is_none()
            && let [(0, bytes)] = fragments
        {
            match judge_flight_without_replay(bytes, &self.policy) {
                FlightOutcome::Incomplete => {}
                FlightOutcome::Drop(why) => return self.drop_flight(None, from, why, report),
                FlightOutcome::AdmitPlain => {
                    return self.release_direct(arrival, None, report);
                }
                FlightOutcome::AdmitEch(enc) => match self.replay.probe(enc, from) {
                    ReplayProbe::Replayed => {
                        return self.drop_flight(None, from, Dropped::Replayed, report);
                    }
                    ReplayProbe::Retransmit => {
                        return self.release_direct(arrival, None, report);
                    }
                    ReplayProbe::New { tag, place } => {
                        return self.release_direct(arrival, Some((tag, place)), report);
                    }
                },
            }
        }

        let index = match found {
            Some(index) => index,
            None => self.hold.open(arrival, report),
        };
        // `bytes_after` is at least what the flight counts now, because `footprint_at` is at least
        // `footprint` and the datagram is added, so the subtraction cannot underflow.
        let growth = after.saturating_sub(self.hold.flights[index].bytes());
        let index = match self.hold.make_room(index, growth, report) {
            Ok(index) => index,
            Err(index) => return self.drop_flight(Some(index), from, Dropped::Evicted, report),
        };
        if let Err(why) = self.hold.write(index, arrival, fragments) {
            return self.drop_flight(Some(index), from, why, report);
        }
        if let Some(numbers) = numbers {
            self.hold.flights[index].numbers = numbers;
        }

        match judge_flight(
            self.hold.flights[index].stream.contiguous(),
            &self.policy,
            from,
            &mut self.replay,
        ) {
            None => Screened::Held,
            Some(Err(why)) => self.drop_flight(Some(index), from, why, report),
            Some(Ok(())) => self.release(index),
        }
    }

    /// Drops the datagram from `from`, and with it the flight at `found` if one is held, and
    /// reports why once, whether or not a flight was held.
    ///
    /// The flight at `found` is the one from `from`, because [`Hold::find`] matches on the address
    /// and [`Hold::open`] stores it.
    fn drop_flight(
        &mut self,
        found: Option<usize>,
        from: SocketAddr,
        why: Dropped,
        report: &mut dyn FnMut(SocketAddr, Dropped),
    ) -> Screened {
        if let Some(index) = found {
            self.hold.remove(index);
        }
        report(from, why);
        Screened::Dropped
    }

    /// Releases an admitted single-packet flight directly to `released` without opening a slot in
    /// `flights`, evicting oldest held flights only if `HOLD_TOTAL_BYTES` requires it.
    ///
    /// For a new ECH flight (`new_replay = Some((tag, place))`), the precomputed replay tag is
    /// recorded only after room is secured so a `Dropped::Evicted` outcome never burns the
    /// client's replay token. Same-address retransmits pass `None` and skip table mutation.
    fn release_direct(
        &mut self,
        arrival: &Arrival<'_>,
        new_replay: Option<(u64, u64)>,
        report: &mut dyn FnMut(SocketAddr, Dropped),
    ) -> Screened {
        let from = arrival.meta.addr;
        if !self
            .hold
            .make_room_for_release(arrival.datagram.len(), report)
        {
            return self.drop_flight(None, from, Dropped::Evicted, report);
        }
        if let Some((tag, place)) = new_replay {
            self.replay.insert_new(tag, place);
        }
        self.hold.bytes = self.hold.bytes.saturating_add(arrival.datagram.len());
        self.hold.released.push_back(HeldDatagram {
            meta: arrival.meta,
            bytes: arrival.datagram.to_vec(),
        });
        Screened::Released
    }

    /// Moves every datagram of the admitted flight at `index` to `released`, in the order they
    /// arrived, keeping the byte count.
    ///
    /// The flight is there: [`Memory::take`] passes the index of the flight it has just written
    /// and judged, and removes no flight in between.
    fn release(&mut self, index: usize) -> Screened {
        if let Some(flight) = self.hold.remove(index) {
            for datagram in flight.datagrams {
                self.hold.bytes = self.hold.bytes.saturating_add(datagram.bytes.len());
                self.hold.released.push_back(datagram);
            }
        }
        Screened::Released
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    /// Hands `memory` one datagram from `from`, addressed to `dcid`, and says whether the hold kept
    /// it and which flights it dropped on the way.
    fn take_one(
        memory: &mut Memory,
        from: SocketAddr,
        dcid: u8,
        datagram: &[u8],
        fragments: Result<&[(u64, &[u8])], Dropped>,
    ) -> (bool, Vec<(SocketAddr, Dropped)>) {
        let mut drops = Vec::new();
        let first = Packet {
            number: 0,
            number_length: 1,
            reserved: 0,
            scid: 0..0,
            token: 0..0,
        };
        let arrival = Arrival {
            now: Instant::now(),
            meta: RecvMeta {
                addr: from,
                ..RecvMeta::default()
            },
            datagram,
            dcid: ConnectionId::new(&[dcid; 8]),
            first: &first,
            more: &[],
        };
        let screened = memory.take(&arrival, fragments, &mut |from, why| {
            drops.push((from, why));
        });
        (screened != Screened::Dropped, drops)
    }

    /// A datagram that starts a new flight and is dropped for what it carries evicts no other
    /// flight, even with the table full: the drop is found before the table makes room.
    #[test]
    fn a_new_flight_the_hold_drops_evicts_nothing() {
        let mut memory = Memory::new(Arc::new(Policy::new(
            super::super::Names::new(&[]),
            None,
            false,
        )));
        let datagram = vec![0u8; 1200];
        // The start of a ClientHello whose declared length has not arrived.
        let start: &[(u64, &[u8])] = &[(0, &[1, 0, 0, 10])];
        for index in 0..HOLD_FLIGHTS {
            let port = u16::try_from(index).expect("small");
            let (kept, drops) = take_one(&mut memory, addr(port), 1, &datagram, Ok(start));
            assert!(kept && drops.is_empty(), "flight {index} is held");
        }
        assert_eq!(memory.hold.flights(), HOLD_FLIGHTS);

        let past: &[(u64, &[u8])] = &[(u64::try_from(HOLD_HELLO_BYTES).expect("small"), b"x")];
        let large = vec![0u8; HOLD_FLIGHT_BYTES + 1];
        for (what, datagram, fragments, why) in [
            (
                "frames that do not parse",
                &datagram,
                Err(Dropped::Frames),
                Dropped::Frames,
            ),
            (
                "an Initial of another connection ID",
                &datagram,
                Err(Dropped::Unmatched),
                Dropped::Unmatched,
            ),
            (
                "CRYPTO past the limit",
                &datagram,
                Ok(past),
                Dropped::TooLong,
            ),
            (
                "a datagram past the flight bound",
                &large,
                Ok(start),
                Dropped::TooBig,
            ),
        ] {
            let (kept, drops) = take_one(&mut memory, addr(9999), 2, datagram, fragments);
            assert!(!kept, "{what}: dropped");
            assert_eq!(
                drops,
                vec![(addr(9999), why)],
                "{what}: only its own flight"
            );
            assert_eq!(
                memory.hold.flights(),
                HOLD_FLIGHTS,
                "{what}: nothing evicted"
            );
            assert_eq!(memory.hold.bytes(), memory.hold.recount(), "{what}");
        }
    }

    /// Builds a minimal well-formed TLS 1.3 ClientHello carrying one `server_name` extension.
    fn client_hello_with_sni(name: &str) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let list_len = u16::try_from(1 + 2 + name_bytes.len()).expect("short");
        let ext_data_len = list_len + 2;

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods
        let exts_len = 4 + ext_data_len;
        body.extend_from_slice(&exts_len.to_be_bytes());
        body.extend_from_slice(&[0x00, 0x00]); // server_name extension type
        body.extend_from_slice(&ext_data_len.to_be_bytes());
        body.extend_from_slice(&list_len.to_be_bytes());
        body.push(0x00); // host_name type
        body.extend_from_slice(
            &u16::try_from(name_bytes.len())
                .expect("short")
                .to_be_bytes(),
        );
        body.extend_from_slice(name_bytes);

        let [_, b1, b2, b3] = u32::try_from(body.len()).expect("short").to_be_bytes();
        let mut msg = vec![hello::CLIENT_HELLO, b1, b2, b3];
        msg.extend_from_slice(&body);
        msg
    }

    /// With 64 multi-packet flights held, single-packet rejected probes (`NotClientHello`,
    /// `OtherName`, `EchRequired`) evict nothing, and a valid single-packet ClientHello releases
    /// directly without evicting any of the 64 held flights.
    #[test]
    fn single_packet_fast_path_evicts_nothing_when_table_is_full() {
        let allowed = client_hello_with_sni("allowed.example");
        let wrong = client_hello_with_sni("other.example");
        let datagram = vec![0u8; 1200];
        let start: &[(u64, &[u8])] = &[(0, &[hello::CLIENT_HELLO, 0, 0, 10])];

        // Part 1: rejected probes under `require_ech = false` and valid 1-packet release.
        let mut memory = Memory::new(Arc::new(Policy::new(
            super::super::Names::new(&["allowed.example".to_owned()]),
            None,
            false,
        )));
        for index in 0..HOLD_FLIGHTS {
            let port = u16::try_from(index).expect("small");
            let (kept, drops) = take_one(&mut memory, addr(port), 1, &datagram, Ok(start));
            assert!(kept && drops.is_empty(), "flight {index} is held");
        }
        assert_eq!(memory.hold.flights(), HOLD_FLIGHTS);

        for (what, crypto, why) in [
            (
                "not a ClientHello",
                &[2u8, 0, 0, 0][..],
                Dropped::NotClientHello,
            ),
            (
                "wrong server_name",
                wrong.as_slice(),
                Dropped::OtherName(b"other.example".to_vec()),
            ),
        ] {
            let frags: &[(u64, &[u8])] = &[(0, crypto)];
            let (kept, drops) = take_one(&mut memory, addr(9000), 2, &datagram, Ok(frags));
            assert!(!kept, "{what}: dropped");
            assert_eq!(drops, vec![(addr(9000), why)], "{what}");
            assert_eq!(memory.hold.flights(), HOLD_FLIGHTS, "{what}: no eviction");
            assert_eq!(memory.hold.bytes(), memory.hold.recount(), "{what}");
        }

        // A valid 1-packet ClientHello releases directly without evicting any held flight.
        let frags: &[(u64, &[u8])] = &[(0, allowed.as_slice())];
        let mut drops = Vec::new();
        let first = Packet {
            number: 0,
            number_length: 1,
            reserved: 0,
            scid: 0..0,
            token: 0..0,
        };
        let arrival = Arrival {
            now: Instant::now(),
            meta: RecvMeta {
                addr: addr(9001),
                ..RecvMeta::default()
            },
            datagram: &datagram,
            dcid: ConnectionId::new(&[3u8; 8]),
            first: &first,
            more: &[],
        };
        let screened = memory.take(&arrival, Ok(frags), &mut |from, why| {
            drops.push((from, why));
        });
        assert_eq!(screened, Screened::Released);
        assert!(drops.is_empty(), "direct release must evict nothing");
        assert_eq!(memory.hold.flights(), HOLD_FLIGHTS);
        assert_eq!(memory.hold.released.len(), 1);
        assert_eq!(memory.hold.bytes(), memory.hold.recount());

        // Part 2: `EchRequired` probe against a full 64-flight table evicts nothing.
        let mut ech_memory = Memory::new(Arc::new(Policy::new(
            super::super::Names::new(&[]),
            None,
            true,
        )));
        for index in 0..HOLD_FLIGHTS {
            let port = u16::try_from(index).expect("small");
            let (kept, drops) = take_one(&mut ech_memory, addr(port), 1, &datagram, Ok(start));
            assert!(kept && drops.is_empty(), "flight {index} is held");
        }
        let frags: &[(u64, &[u8])] = &[(0, allowed.as_slice())];
        let (kept, drops) = take_one(&mut ech_memory, addr(9002), 4, &datagram, Ok(frags));
        assert!(!kept);
        assert_eq!(drops, vec![(addr(9002), Dropped::EchRequired)]);
        assert_eq!(ech_memory.hold.flights(), HOLD_FLIGHTS);
        assert_eq!(ech_memory.hold.bytes(), ech_memory.hold.recount());
    }

    /// Builds a real single-packet ECH ClientHello encrypted to `key`.
    fn ech_client_hello(key: &crate::tls::EchKey) -> Vec<u8> {
        use rustls::client::{EchConfig, EchMode};
        use rustls::crypto::aws_lc_rs::{self as provider, hpke};
        use rustls::pki_types::{EchConfigListBytes, ServerName};

        let mode = EchMode::from(
            EchConfig::new(
                EchConfigListBytes::from(key.config_list()),
                hpke::ALL_SUPPORTED_SUITES,
            )
            .expect("valid ECHConfigList"),
        );
        let config =
            rustls::ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
                .with_ech(mode)
                .expect("ECH with TLS 1.3")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
        let mut client = rustls::quic::ClientConnection::new(
            Arc::new(config),
            rustls::quic::Version::V1,
            ServerName::try_from("localhost").expect("valid SNI"),
            vec![0x01, 0x01, 0x00],
        )
        .expect("start client");
        let mut hello = Vec::new();
        let _ = client.write_hs(&mut hello);
        assert!(
            hello::client_hello_body(&hello).is_some(),
            "client must emit a complete ClientHello"
        );
        hello
    }

    /// Evicting an admitted single-packet ECH flight when `released` leaves no byte room does not
    /// burn its replay token; once room frees up, the original sender admits once, retransmits
    /// idempotently without growing the replay table, and another address is rejected as replayed.
    #[test]
    fn single_packet_ech_eviction_preserves_replay_token_and_retransmit_is_idempotent() {
        let key = Arc::new(crate::tls::EchKey::generate("public.example", 7, 32).expect("ECH key"));
        let ech_hello = ech_client_hello(&key);
        let plain_hello = client_hello_with_sni("allowed.example");
        let policy = Arc::new(Policy::new(
            super::super::Names::new(&["allowed.example".to_owned()]),
            Some(Arc::new(crate::tls::EchKeySet::new(key))),
            false,
        ));
        let datagram = vec![0u8; 1200];
        let mut memory = Memory::with_limits_for_tests(
            policy,
            HoldLimits {
                max_flights: 4,
                max_flight_bytes: 8 * 1024,
                max_total_bytes: datagram.len(),
            },
        );

        // Fill the entire byte budget with one released plaintext datagram so `flights` is empty
        // and the next direct release cannot secure room.
        let plain_frags: &[(u64, &[u8])] = &[(0, plain_hello.as_slice())];
        let (kept, drops) = take_one(&mut memory, addr(100), 1, &datagram, Ok(plain_frags));
        assert!(kept && drops.is_empty());
        assert_eq!(memory.hold.released_len(), 1);
        assert_eq!(memory.replay.len(), 0);

        // Single-packet ECH flight hits `Dropped::Evicted` and must not consume its replay token.
        let ech_frags: &[(u64, &[u8])] = &[(0, ech_hello.as_slice())];
        let (kept, drops) = take_one(&mut memory, addr(200), 2, &datagram, Ok(ech_frags));
        assert!(!kept);
        assert_eq!(drops, vec![(addr(200), Dropped::Evicted)]);
        assert_eq!(
            memory.replay.len(),
            0,
            "Dropped::Evicted must not burn the client's ECH replay token"
        );

        // Free room: the same client now admits on first try, recording one replay entry.
        assert!(memory.hold.pop_released().is_some());
        let (kept, drops) = take_one(&mut memory, addr(200), 2, &datagram, Ok(ech_frags));
        assert!(kept && drops.is_empty());
        assert_eq!(memory.replay.len(), 1);

        // Same-address retransmit admits idempotently without growing the replay table.
        assert!(memory.hold.pop_released().is_some());
        let (kept, drops) = take_one(&mut memory, addr(200), 2, &datagram, Ok(ech_frags));
        assert!(kept && drops.is_empty());
        assert_eq!(memory.replay.len(), 1);

        // Cross-address copy is rejected as `Dropped::Replayed` without mutating the table.
        assert!(memory.hold.pop_released().is_some());
        let (kept, drops) = take_one(&mut memory, addr(201), 3, &datagram, Ok(ech_frags));
        assert!(!kept);
        assert_eq!(drops, vec![(addr(201), Dropped::Replayed)]);
        assert_eq!(memory.replay.len(), 1);
        assert_eq!(memory.hold.bytes(), memory.hold.recount());
    }
}
