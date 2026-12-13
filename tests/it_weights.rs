//! What the gate's hold and one flow of forward error correction hold at their bounds, weighed with
//! a counting allocator rather than computed.
//!
//! The figures asserted here are the ones the code's documentation states: `HOLD_TOTAL_BYTES` in
//! `src/gate/hold.rs` for the hold, and the module documentation of `src/quic/fec.rs` under
//! *Bounds* for a flow, which `docs/configuration.md` repeats. A change to either side has to be
//! carried to the other by hand.
//!
//! The tally counts requested bytes, on the test's own thread alone, so the figures are below what
//! the allocator hands out, by its rounding. A reallocation counts as a new block beside the old
//! one for its moment, since an allocator may move the block: the peak takes the live bytes plus
//! the new size at the call. The exact figures the docs quote come from one run on macOS with the
//! system allocator, and the tests assert the rounded bounds the docs state.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: the tally is
// signed, and the sizes it adds are far below `i64::MAX`.
#![allow(clippy::as_conversions)]

#[path = "common/alloc.rs"]
mod alloc;

use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use volto::gate::{
    HOLD_FLIGHT_BYTES, HOLD_FLIGHTS, HOLD_HELLO_BYTES, HOLD_TOTAL_BYTES, Names, Policy, Screened,
    Screening, hold_input_key, sealed_initial,
};
use volto::quic::FecFlow;
use volto::tls::EchKeySet;

// ---------------------------------------------------------------------------
// The tally
// ---------------------------------------------------------------------------

thread_local! {
    /// Whether this thread's allocations are counted. Constant initialisers and no destructors, so
    /// reading these from inside the allocator allocates nothing and never fails.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    /// Bytes allocated less bytes freed while armed.
    static LIVE: Cell<i64> = const { Cell::new(0) };
    /// The most [`LIVE`] has been since the last [`arm`].
    static PEAK: Cell<i64> = const { Cell::new(0) };
}

/// Records a block of `new` bytes in place of one of `old` bytes, with both live for the moment
/// between: an allocation has `old` 0, a free `new` 0.
fn record(old: usize, new: usize) {
    if ARMED.try_with(Cell::get).unwrap_or(false) {
        let before = LIVE.with(Cell::get);
        PEAK.with(|cell| cell.set(cell.get().max(before + new as i64)));
        LIVE.with(|cell| cell.set(before + new as i64 - old as i64));
    }
}

struct Tallying;

impl alloc::Record for Tallying {
    fn allocated(size: usize) {
        record(0, size);
    }

    fn reallocated(old: usize, new: usize) {
        record(old, new);
    }

    fn freed(size: usize) {
        record(size, 0);
    }
}

#[global_allocator]
static GLOBAL: alloc::PassThrough<Tallying> = alloc::PassThrough::new();

/// Starts counting this thread's allocations from zero.
fn arm() {
    LIVE.with(|cell| cell.set(0));
    PEAK.with(|cell| cell.set(0));
    ARMED.with(|cell| cell.set(true));
}

/// Stops counting, keeping the tally, while the test builds its inputs.
fn pause() {
    ARMED.with(|cell| cell.set(false));
}

fn resume() {
    ARMED.with(|cell| cell.set(true));
}

/// Makes the peak what is live now, so that it reads the most from here on.
fn restart_peak() {
    PEAK.with(|cell| cell.set(live()));
}

fn live() -> i64 {
    LIVE.with(Cell::get)
}

fn peak() -> i64 {
    PEAK.with(Cell::get)
}

const KIB: i64 = 1024;

/// What one flow holds at most, as `src/quic/fec.rs` states it under *Bounds*.
const FLOW_WEIGHT: i64 = 800 * KIB;

// ---------------------------------------------------------------------------
// The hold
// ---------------------------------------------------------------------------

/// The name the hold's policy lists, which a flight without ECH may carry to be admitted.
const LISTED: &str = "listed.example";

/// The smallest datagram the hold keeps: `sealed_initial` pads to it, and the gate passes shorter
/// ones up before the hold.
const DATAGRAM: usize = 1200;

/// A CRYPTO frame of `data` at `offset`, with two-byte varints.
fn crypto(offset: usize, data: &[u8]) -> Vec<u8> {
    let varint = |value: usize| (0x4000 | u16::try_from(value).expect("below 2^14")).to_be_bytes();
    [&[0x06][..], &varint(offset), &varint(data.len()), data].concat()
}

/// A ClientHello with no ECH that names [`LISTED`], which the hold admits whole.
fn listed_hello() -> Vec<u8> {
    let name = LISTED.as_bytes();
    let length = |value: usize| u16::try_from(value).expect("short").to_be_bytes();
    let server_name = [
        &[0x00, 0x00][..],
        &length(name.len() + 5),
        &length(name.len() + 3),
        &[0x00],
        &length(name.len()),
        name,
    ]
    .concat();
    let body = [
        &[0x03, 0x03][..],
        &[0x11; 32],
        &[0x00],
        &[0x00, 0x02, 0x13, 0x01],
        &[0x01, 0x00],
        &length(server_name.len()),
        &server_name,
    ]
    .concat();
    let size = u32::try_from(body.len()).expect("short").to_be_bytes();
    [&[0x01][..], &size[1..], &body].concat()
}

/// The source address and Destination Connection ID of the `n`th flight a test sends: a port and a
/// connection ID of its own, at an address of the documentation range.
fn flight_key(n: usize) -> (SocketAddr, [u8; 8]) {
    let n = u16::try_from(n).expect("few flights");
    let from = SocketAddr::from(([192, 0, 2, 1], 1024 + n));
    let [a, b] = n.to_be_bytes();
    (from, [0xd0, a, b, 0, 0, 0, 0, 1])
}

/// The hold at its worst for the heap: every flight at [`HOLD_FLIGHT_BYTES`] in the shape that
/// leaves the most room in its vectors, after the released queue has grown to the most datagrams
/// [`HOLD_TOTAL_BYTES`] lets it hold.
///
/// A flight's stream buffer is grown first to 16,320 bytes and then to [`HOLD_HELLO_BYTES`], so the
/// doubling leaves its capacity at 32,640, and its bitmap from 255 words to 256, which leaves 510.
/// The rest of its count goes to datagrams of 1200 bytes, one byte of CRYPTO each, as many as fit:
/// 39, whose list of records then has room for 64. No offset 0 arrives, so no flight is judged and
/// none completes. The released queue is filled first with complete flights of one datagram each,
/// then emptied, and keeps the room it grew to.
#[test]
fn the_hold_at_its_bounds_weighs_what_its_documentation_says() {
    let policy = Policy::new(
        Names::new(&[LISTED.to_owned()]),
        Some(Arc::new(EchKeySet::new(Arc::new(hold_input_key())))),
        false,
    );
    let hello = listed_hello();
    let released: Vec<_> = (0..HOLD_TOTAL_BYTES / DATAGRAM)
        .map(|n| {
            let (from, dcid) = flight_key(n);
            (from, sealed_initial(&dcid, 0, &crypto(0, &hello)))
        })
        .collect();
    let stream_bytes = HOLD_HELLO_BYTES + HOLD_HELLO_BYTES / 64 * 8;
    let per_flight = (HOLD_FLIGHT_BYTES - stream_bytes) / DATAGRAM;
    let offsets = [16_319, HOLD_HELLO_BYTES - 1]
        .into_iter()
        .chain((0..per_flight - 2).map(|k| 8_000 + k));
    let offsets: Vec<usize> = offsets.collect();
    let held: Vec<_> = (0..HOLD_FLIGHTS)
        .map(|n| {
            let (from, dcid) = flight_key(released.len() + n);
            let datagrams: Vec<Vec<u8>> = (0u8..)
                .zip(&offsets)
                .map(|(number, &offset)| sealed_initial(&dcid, number, &crypto(offset, &[0x5a])))
                .collect();
            (from, datagrams)
        })
        .collect();

    arm();
    let mut screening = Screening::new(policy);
    for (from, datagram) in &released {
        let (screened, drops) = screening.receive(Duration::ZERO, *from, datagram);
        assert_eq!(screened, Screened::Released, "{drops:?}");
    }
    let released_bytes = screening.held_bytes();
    let released_peak = peak();
    let taken = screening.released();
    assert_eq!(taken.len(), released.len());
    drop(taken);
    restart_peak();
    for (from, datagrams) in &held {
        for datagram in datagrams {
            let (screened, drops) = screening.receive(Duration::ZERO, *from, datagram);
            assert_eq!(screened, Screened::Held, "{drops:?}");
        }
    }
    let counted = screening.held_bytes();
    let weight = live();
    let whole = peak();
    let room = screening.room();
    pause();
    drop(screening);

    eprintln!(
        "hold: released queue {released_bytes} counted bytes, peak {released_peak}; \
         {HOLD_FLIGHTS} flights {counted} counted bytes, live {weight}, peak {whole}"
    );
    assert_eq!(flights_counted(per_flight), counted);
    // The shape, part by part. Every stream buffer was left at twice 16,320 bytes and every bitmap
    // at twice 255 words: fails if the fill grows a stream in one step, or if a stream reserves
    // exactly what it needs.
    assert_eq!(
        room.streams,
        HOLD_FLIGHTS * (2 * 16_320 + 2 * 255 * 8),
        "{room:?}"
    );
    // Every flight's list has room for 64 records: fails if a flight holds 32 datagrams or fewer,
    // or if the list is sized to what it holds.
    assert_eq!(room.records, HOLD_FLIGHTS * 64, "{room:?}");
    // The released queue kept the room for 4096 records it grew to: fails if fewer than 2049
    // datagrams were released at once, or if the queue gives its room back when it is emptied.
    assert_eq!(room.released, 4096, "{room:?}");
    assert!(
        whole <= 6 * 1024 * KIB,
        "the hold took {whole} bytes, past the 6 MiB its documentation states"
    );
}

/// What [`HOLD_FLIGHTS`] flights of `per_flight` datagrams and a whole stream count.
fn flights_counted(per_flight: usize) -> usize {
    HOLD_FLIGHTS * (per_flight * DATAGRAM + HOLD_HELLO_BYTES + HOLD_HELLO_BYTES / 64 * 8)
}

// ---------------------------------------------------------------------------
// A flow of forward error correction
// ---------------------------------------------------------------------------

/// The longest datagram a flow frames.
const LONGEST: usize = 1500;

/// The order a flow is filled in.
#[derive(Clone, Copy, Debug)]
enum Order {
    /// The encoder first, in three full bursts at 32 repairs, then the decoder and the fates.
    SendsFirst,
    /// The decoder and the fates first. Then the encoder's 64 slots, in two full bursts at one
    /// repair each, and a third burst at 32 repairs, whose close grows the buffer it frames its
    /// repairs in from 48,000 to 96,000 bytes while everything else is at its largest.
    DecoderFirst,
}

/// What [`weigh_flow`] read.
struct Weighed {
    /// The bytes live once the flow is full.
    full: i64,
    /// The most bytes live at any moment.
    peak: i64,
}

/// Fills one flow in `order` to its worst for the heap, checks that every part reached it, and
/// returns what it weighed.
///
/// The parts: a decoder whose ring and equations have all held symbols of the largest size, an
/// encoder whose history and repairs have, fates whose two queues grew past their bound, and the
/// buffer a close frames its repairs in at its largest.
///
/// The decoder's 128 equation buffers are reached only by holding 127 equations at once, which
/// takes repairs over 128 sources that never arrived: four windows of 64 between them, 32 repairs
/// each, after the sources have moved the ring past the ones that did. The repairs are garbage, and
/// an equation of garbage that comes to name one source alone empties the system. Which equation
/// does depends only on the sequence numbers, and on these none does before the last repair; the
/// check of the equations' room below would fail if one did.
///
/// A close frames its 32 repairs into one vector, whose doubling from the first repair's body of
/// 1500 bytes leaves it at 96,000 for 32 repairs of 1514.
fn weigh_flow(order: Order) -> Weighed {
    let mut flow = FecFlow::new();
    arm();
    flow.register();
    let registered = live();

    pause();
    let body = |seq: u32| {
        let mut body = vec![u8::try_from(seq % 251).expect("below 251"); LONGEST];
        body[..4].copy_from_slice(&seq.to_be_bytes());
        body
    };
    // In order, each settles one fate, so each call adds a batch.
    let in_order: u32 = 2048 + 64 + 64;
    let mut sources: Vec<Vec<u8>> = (0..in_order)
        .map(|seq| flow.source(seq, &body(seq)))
        .collect();
    // A skip of more than the fates keep, which settles them all as lost in one call.
    let skipped = in_order + 4096;
    sources.push(flow.source(skipped, &body(skipped)));
    // Repairs over four windows of 64 that never arrived, the ring's whole width after the skip.
    let base = skipped + 1;
    let symbol = |n: u32| {
        let mut symbol = vec![0xa5; LONGEST + 2];
        symbol[2..6].copy_from_slice(&n.to_be_bytes());
        symbol
    };
    let mut repairs = Vec::new();
    for start in [0, 64, 32, 16] {
        for index in 0..32 {
            let n = start * 32 + u32::from(index);
            repairs.push(flow.repair(base + start, 64, index, &symbol(n)));
        }
    }
    let sends: Vec<Vec<u8>> = (0..96u32).map(body).collect();
    resume();

    let mut receive = |flow: &mut FecFlow| {
        for datagram in &mut sources {
            assert_eq!(flow.receive(datagram), 0);
        }
        let ring = flow.room();
        for datagram in &mut repairs {
            assert_eq!(flow.receive(datagram), 0, "garbage recovers nothing");
        }
        ring
    };
    let after_sources = match order {
        Order::SendsFirst => {
            for datagram in &sends {
                flow.send(datagram);
            }
            receive(&mut flow)
        }
        Order::DecoderFirst => {
            let after_sources = receive(&mut flow);
            flow.set_repairs(1);
            for datagram in &sends[..64] {
                flow.send(datagram);
            }
            flow.set_repairs(32);
            for datagram in &sends[64..] {
                flow.send(datagram);
            }
            after_sources
        }
    };
    let full = live();
    let peak = peak();
    let room = flow.room();
    flow.end();
    let after = live();
    pause();
    drop(flow);

    eprintln!(
        "flow, {order:?}: registered {registered}, full {full}, peak {peak}, after its end {after}"
    );
    // The shape, part by part, each against its own figure.
    let symbol = LONGEST + 2;
    // 64 sources and 32 repairs of the largest symbol: fails if fewer than 64 sources go into
    // bursts, if a close computes fewer than 32 repairs, or if a symbol is kept shorter.
    assert_eq!(room.encoder_symbols, 96 * symbol, "{room:?}");
    // The framing buffer after the doubling from 1500: fails if the close stops framing all 32
    // repairs, or if the buffer is reserved to what one close needs.
    assert_eq!(room.framing, 96_000, "{room:?}");
    // The ring holds 128 symbols of the largest size: fails if fewer than 128 sources arrive in
    // the ring, or with shorter ones. Read before the repairs, which leave the ring's room as it
    // was.
    assert_eq!(after_sources.ring, 128 * symbol, "{after_sources:?}");
    assert_eq!(room.ring, 128 * symbol, "{room:?}");
    // All 128 equations held a symbol of the largest size: fails if a garbage equation empties
    // the system before 127 are held.
    assert_eq!(room.equations, 128 * symbol, "{room:?}");
    // The fates' queue grew to 8192 entries and the batches' queue to 4096: fails if no call
    // settles more than 2048 fates at once, or if fewer than 2049 calls each add a batch.
    assert_eq!((room.fates, room.batches), (8192, 4096), "{room:?}");
    assert!(
        after < 4 * KIB,
        "its end frees what the flow held: {after} left"
    );
    Weighed { full, peak }
}

/// A flow filled with its encoder first weighs no more than its documentation states.
#[test]
fn a_flow_filled_encoder_first_weighs_what_its_documentation_says() {
    let Weighed { full, peak } = weigh_flow(Order::SendsFirst);
    assert!(
        peak <= FLOW_WEIGHT,
        "{peak} bytes, full at {full}, past {FLOW_WEIGHT}"
    );
}

/// A flow filled with its decoder first, whose framing buffer moves at the peak, weighs no more than
/// its documentation states.
#[test]
fn a_flow_filled_decoder_first_weighs_what_its_documentation_says() {
    let Weighed { full, peak } = weigh_flow(Order::DecoderFirst);
    assert!(
        peak <= FLOW_WEIGHT,
        "{peak} bytes, full at {full}, past {FLOW_WEIGHT}"
    );
}
