//! The state the gate keeps while an ECH key is configured: first flights held until their
//! ClientHello is whole. The record of every ECH flight a key opened is in `replay`, and the rule
//! table a whole flight is judged by in `judge`.
//!
//! Everything here is fed by datagrams nobody has authenticated, so every part of it is bounded by
//! a constant below, and each constant says why it has the value it has. The parent module's
//! documentation says what the hold is for and how a held datagram reaches quinn; this module is
//! the bookkeeping.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::hello;
use crate::quicapi::ConnectionId;
use crate::quicapi::udp::RecvMeta;

use super::initial::{Packet, Refused, Stream, fragment_range};
use super::judge::judge_flight;
use super::replay::Replay;
use super::{Policy, Screened};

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
/// or under 4 KiB in four from `bauta` with an ML-DSA pin.
/// A flight that would grow past it is dropped. Our own value. The heap behind a flight is more
/// than its count; [`HOLD_TOTAL_BYTES`] says how much more.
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
pub(super) struct HeldDatagram {
    /// The receive metadata of the batch entry it came in: the source address, the ECN bits and the
    /// local address. Its `len` and `stride` are set to this one datagram when it is handed over.
    pub(super) meta: RecvMeta,
    /// The datagram's bytes, as they arrived.
    pub(super) bytes: Vec<u8>,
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
        self.datagram_bytes + self.stream.footprint()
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

/// The packet numbers of a held flight, kept as quinn-proto 0.11.19 keeps those of the Initial
/// space of the connection the flight becomes, so that the hold refuses a number quinn would not
/// read.
///
/// quinn opens the flight's first packet under its number expanded from 0, which is the number as
/// it arrived (`Endpoint::accept`, `expand(0)`), and does not record it in the space's duplicate
/// window: `Connection::handle_first_packet` passes it to `process_decrypted_packet` without
/// `handle_packet`. It opens every later packet under the number expanded from one past the largest
/// it has read (`packet_crypto::decrypt_packet_body`, `expand(rx_packet + 1)`), and
/// `Connection::handle_packet` discards one that the window says may be a duplicate
/// (`Dedup::insert`, "discarding possible duplicate packet").
#[derive(Clone, Default)]
struct Numbers {
    /// The first packet's number, once there is one.
    first: Option<u64>,
    /// The largest number read: quinn's `rx_packet`.
    largest: u64,
    /// quinn's `Dedup::next`: one past the largest number recorded.
    next: u64,
    /// quinn's `Dedup::window`: which of the 128 numbers below the largest recorded were recorded.
    window: u128,
}

/// How many numbers quinn-proto's `Dedup` tells apart: the largest recorded and the 128 below it.
/// Anything lower counts as a duplicate.
const DEDUP_WINDOW: u64 = 1 + 128;

impl Numbers {
    /// Whether quinn would read a packet whose Packet Number field holds `truncated` in `length`
    /// bytes after the packets read so far, and records it if so.
    ///
    /// The gate opened the packet under `truncated` as the whole number, so a packet quinn expands
    /// to another number does not open for quinn, and is refused. A repeat of the first packet's
    /// number quinn would read again, because it never recorded that one; the hold refuses it by a
    /// rule of its own. RFC 9000 §12.3: "A QUIC endpoint MUST NOT reuse a packet number within the
    /// same packet number space in one connection."
    fn read(&mut self, truncated: u64, length: usize) -> bool {
        let Some(first) = self.first else {
            self.first = Some(truncated);
            self.largest = truncated;
            return true;
        };
        // A Packet Number field is at most four bytes, so `largest` is below 2^32 and the sum
        // cannot overflow.
        if expand(truncated, length, self.largest + 1) != truncated
            || truncated == first
            || self.duplicate(truncated)
        {
            return false;
        }
        self.largest = self.largest.max(truncated);
        true
    }

    /// quinn-proto's `Dedup::insert` (`connection/spaces.rs`): records `number`, and says whether
    /// it may be a duplicate, which is the largest number recorded, a recorded one below it, or one
    /// below the window.
    fn duplicate(&mut self, number: u64) -> bool {
        if let Some(diff) = number.checked_sub(self.next) {
            let shift = u32::try_from(diff).unwrap_or(u32::MAX);
            self.window = ((self.window << 1) | 1).checked_shl(shift).unwrap_or(0);
            // Below 2^32, so this cannot overflow.
            self.next = number + 1;
            return false;
        }
        // `number` is below `next`, so `next` is at least 1.
        let below = self.next - 1 - number;
        if below >= DEDUP_WINDOW {
            return true;
        }
        let Some(bit) = below.checked_sub(1) else {
            return true;
        };
        let mask = 1u128 << bit;
        let duplicate = self.window & mask != 0;
        self.window |= mask;
        duplicate
    }
}

/// quinn-proto's `PacketNumber::expand` (`packet.rs`): the packet number closest to `expected`
/// whose last `length` bytes are `truncated`.
///
/// `length` is one to four, so the window is at most 2^32 and none of the arithmetic overflows for
/// an `expected` below 2^32 + 1.
fn expand(truncated: u64, length: usize, expected: u64) -> u64 {
    let win = 1u64 << (8 * length);
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if expected
        .checked_sub(hwin)
        .is_some_and(|low| candidate <= low)
    {
        candidate + win
    } else if candidate > expected + hwin && candidate > win {
        candidate - win
    } else {
        candidate
    }
}

/// Whether quinn-proto 0.11.19 would read every Initial packet of `arrival` into the connection
/// `flight` becomes, as the hold reads it, and if so the flight's packet numbers with the
/// datagram's added.
///
/// `Ok(None)` is a datagram `flight` already holds byte for byte, as a network may duplicate one.
/// It is read again with the same result, as any datagram is, and its packet numbers are not
/// counted a second time. quinn discards its packets as duplicates, except a copy of the flight's
/// first packet, whose number it never recorded and which it reads again; either way it reads the
/// bytes it read from the first copy.
///
/// Otherwise every packet, the datagram's first one included, is held to what quinn checks before
/// it reads a packet's frames into the connection, and the first one that fails makes the
/// datagram [`Dropped::Unmatched`]:
///
/// * Reserved Bits set. On the flight's first packet `Endpoint::handle_first_packet` drops the
///   datagram ("dropping connection attempt with invalid reserved bits"), and the next datagram
///   would start the connection instead. On a later one `packet_crypto::decrypt_packet_body`
///   returns a PROTOCOL_VIOLATION and the connection closes. RFC 9000 §17.2: "An endpoint MUST
///   treat receipt of a packet that has a non-zero value for these bits after removing both packet
///   and header protection as a connection error of type PROTOCOL_VIOLATION."
/// * A Source Connection ID other than the first packet's. A server's connection takes the first
///   packet's as `rem_handshake_cid`, and `Connection::process_decrypted_packet` discards an
///   Initial with another ("discarding packet with mismatched remote CID").
/// * A token other than the first packet's. `Connection::handle_first_packet` keeps the first
///   packet's as `expected_token`, and `Connection::handle_packet` discards an Initial with another
///   ("discarding Initial with invalid retry token"). RFC 9000 §8.1.3: "The client MUST include the
///   token in all Initial packets it sends, unless a Retry replaces the token with a newer one."
/// * A packet number [`Numbers::read`] refuses.
///
/// The first packet's own token is not judged. `Endpoint::handle_first_packet` gives it to
/// `IncomingToken::from_header`, which answers a Retry token this server sealed for another
/// address, or one past its lifetime, with a CONNECTION_CLOSE of INVALID_TOKEN and no connection,
/// and goes on as if there were no token for any token it cannot decode. libssl sees the
/// ClientHello in the second case only, and then as the hold read it.
fn read_alike(flight: Option<&Flight>, arrival: &Arrival<'_>) -> Result<Option<Numbers>, Dropped> {
    let datagram = arrival.datagram;
    let (scid, token, mut numbers) = match flight {
        Some(flight) => {
            if flight
                .datagrams
                .iter()
                .any(|held| held.bytes[..] == *datagram)
            {
                return Ok(None);
            }
            let (scid, token) = flight.first_packet();
            (scid, token, flight.numbers.clone())
        }
        None => {
            let Some(first) = arrival.packets.first() else {
                return Ok(Some(Numbers::default()));
            };
            (
                datagram.get(first.scid.clone()).unwrap_or_default(),
                datagram.get(first.token.clone()).unwrap_or_default(),
                Numbers::default(),
            )
        }
    };
    for packet in arrival.packets {
        let alike = packet.reserved == 0
            && datagram.get(packet.scid.clone()) == Some(scid)
            && datagram.get(packet.token.clone()) == Some(token)
            && numbers.read(packet.number, packet.number_length);
        if !alike {
            return Err(Dropped::Unmatched);
        }
    }
    Ok(Some(numbers))
}

/// Every flight held, and the datagrams of the flights already released.
pub(super) struct Hold {
    /// Oldest first, which is the order both expiry and eviction take them in.
    flights: VecDeque<Flight>,
    /// Datagrams of admitted flights, in arrival order, for the next receive call to hand quinn.
    pub(super) released: VecDeque<HeldDatagram>,
    /// Every byte in `flights` and `released`, as [`HOLD_TOTAL_BYTES`] counts.
    bytes: usize,
}

/// One opened first Initial, as the gate hands it to the hold.
pub(super) struct Arrival<'a> {
    /// When the receive call that read it began.
    pub(super) now: Instant,
    /// The receive metadata it came with.
    pub(super) meta: RecvMeta,
    /// The whole datagram, as received.
    pub(super) datagram: &'a [u8],
    /// The Destination Connection ID of its first packet, which with the source address keys its
    /// flight.
    pub(super) dcid: ConnectionId,
    /// Every Initial packet the hold reads in it, its first packet first.
    pub(super) packets: &'a [Packet],
}

impl Hold {
    fn new() -> Self {
        Self {
            flights: VecDeque::new(),
            released: VecDeque::new(),
            bytes: 0,
        }
    }

    pub(super) fn flights(&self) -> usize {
        self.flights.len()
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
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Every byte the hold counts, summed from what it holds rather than read from the running
    /// count: each flight's datagrams and its stream's buffer and bitmap, and every released
    /// datagram.
    ///
    /// The fuzz target and the tests compare it with [`Hold::bytes`] after every datagram, because
    /// a bound checked against the count alone cannot see a count that has drifted below what is
    /// held.
    pub(super) fn recount(&self) -> usize {
        let flights: usize = self
            .flights
            .iter()
            .map(|flight| {
                let datagrams: usize = flight.datagrams.iter().map(|d| d.bytes.len()).sum();
                datagrams + flight.stream.footprint()
            })
            .sum();
        let released: usize = self.released.iter().map(|d| d.bytes.len()).sum();
        flights + released
    }

    /// Drops every held flight, reporting none: for a reload that removed the key, after which
    /// nothing would ever judge them.
    pub(super) fn clear(&mut self) {
        let released: usize = self.released.iter().map(|d| d.bytes.len()).sum();
        self.flights.clear();
        self.bytes = released;
    }

    /// Takes the next released datagram, keeping the byte count.
    pub(super) fn pop_released(&mut self) -> Option<HeldDatagram> {
        let datagram = self.released.pop_front()?;
        self.bytes -= datagram.bytes.len();
        Some(datagram)
    }

    /// Removes the flight at `index`, releasing its accounting.
    fn remove(&mut self, index: usize) -> Option<Flight> {
        let flight = self.flights.remove(index)?;
        self.bytes -= flight.bytes();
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
            Some(flight) => flight.datagram_bytes + datagram + flight.stream.footprint_at(end),
            None => datagram + Stream::default().footprint_at(end),
        }
    }

    /// Starts an empty flight for `arrival`, evicting the oldest one when the table is full, and
    /// says where it is: last, since it is the newest.
    fn open(
        &mut self,
        arrival: &Arrival<'_>,
        report: &mut dyn FnMut(SocketAddr, Dropped),
    ) -> usize {
        if self.flights.len() >= HOLD_FLIGHTS
            && let Some(oldest) = self.remove(0)
        {
            report(oldest.from, Dropped::Evicted);
        }
        let (scid, token) = arrival.packets.first().map_or((0..0, 0..0), |first| {
            (first.scid.clone(), first.token.clone())
        });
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
        while self.bytes + growth > HOLD_TOTAL_BYTES && index > 0 {
            if let Some(oldest) = self.remove(0) {
                report(oldest.from, Dropped::Evicted);
            }
            index -= 1;
        }
        if self.bytes + growth > HOLD_TOTAL_BYTES {
            Err(index)
        } else {
            Ok(index)
        }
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
            flight.datagram_bytes += arrival.datagram.len();
        }
        self.bytes += flight.bytes() - before;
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
pub(super) struct Memory {
    pub(super) policy: Arc<Policy>,
    pub(super) hold: Hold,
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
    /// past [`HOLD_HELLO_BYTES`], a flight past [`HOLD_FLIGHT_BYTES`]); a new flight, and room in
    /// the hold, both of which may evict the oldest flights; the write; the judgement. So a
    /// datagram dropped by one of those checks evicts no other flight.
    pub(super) fn take(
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
        if after > HOLD_FLIGHT_BYTES {
            return self.drop_flight(found, from, Dropped::TooBig, report);
        }

        let index = match found {
            Some(index) => index,
            None => self.hold.open(arrival, report),
        };
        // `bytes_after` is at least what the flight counts now, because `footprint_at` is at least
        // `footprint` and the datagram is added, so the subtraction cannot underflow.
        let growth = after - self.hold.flights[index].bytes();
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

    /// Moves every datagram of the admitted flight at `index` to `released`, in the order they
    /// arrived, keeping the byte count.
    ///
    /// The flight is there: [`Memory::take`] passes the index of the flight it has just written
    /// and judged, and removes no flight in between.
    fn release(&mut self, index: usize) -> Screened {
        if let Some(flight) = self.hold.remove(index) {
            for datagram in flight.datagrams {
                self.hold.bytes += datagram.bytes.len();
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
        let arrival = Arrival {
            now: Instant::now(),
            meta: RecvMeta {
                addr: from,
                ..RecvMeta::default()
            },
            datagram,
            dcid: ConnectionId::new(&[dcid; 8]),
            packets: &[Packet {
                number: 0,
                number_length: 1,
                reserved: 0,
                scid: 0..0,
                token: 0..0,
            }],
        };
        let screened = memory.take(&arrival, fragments, &mut |from, why| {
            drops.push((from, why));
        });
        (screened != Screened::Dropped, drops)
    }

    /// `expand` decodes RFC 9000's own example, and the packet numbers of a flight are refused
    /// where quinn-proto's duplicate window refuses them.
    ///
    /// RFC 9000 Appendix A.3: "For example, if the highest successfully authenticated packet had a
    /// packet number of 0xa82f30ea, then a packet containing a 16-bit value of 0x9b32 will be
    /// decoded as 0xa82f9b32."
    #[test]
    fn packet_numbers_are_read_as_quinn_reads_them() {
        assert_eq!(expand(0x9b32, 2, 0xa82f_30ea + 1), 0xa82f_9b32);
        assert_eq!(expand(5, 1, 201), 261, "one byte after 200");
        assert_eq!(expand(5, 2, 201), 5, "two bytes after 200");

        let mut numbers = Numbers::default();
        assert!(numbers.read(0, 1), "the first packet");
        assert!(!numbers.read(0, 1), "the first packet's number again");
        assert!(numbers.read(2, 1));
        assert!(numbers.read(1, 1), "below the largest, not yet seen");
        assert!(!numbers.read(1, 1), "seen in the window");
        assert!(!numbers.read(2, 1), "the largest seen");
        assert!(numbers.read(3, 1));

        let mut numbers = Numbers::default();
        assert!(numbers.read(0, 2));
        assert!(numbers.read(200, 2));
        assert!(!numbers.read(5, 2), "more than 128 below the largest");
        assert!(numbers.read(100, 2), "within 128 of the largest");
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
}
