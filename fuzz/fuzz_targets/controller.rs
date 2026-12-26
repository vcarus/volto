//! Arbitrary sequences of the events quinn gives a congestion controller, into the real `bbr`
//! controller through `volto::DrivenController`, with the silence rule's tickets on, as under
//! `silence_sends = true`.
//!
//! The input opens with a big-endian `u16` that picks the path's MTU, then is records, each a
//! header byte and a body. The header's low four bits choose the event; the body is the bytes the
//! event reads, each a big-endian integer. Every record first moves the clock forward by a `u16`
//! step: with its top bit clear a step of that many microseconds, with it set that many
//! milliseconds of the low 15 bits, so up to 32.8 s, which reaches the silence rule's waits and
//! the minimum RTT's lifetime. Times never go back, as quinn's do not.
//!
//! * 0, a send: a `u16` of bytes. The send time joins a list of the last 256.
//! * 1, an ACK: a byte that picks a send from the list, a `u16` of bytes, quinn's smoothed RTT as
//!   a `u24` of microseconds, and bit 4 of the header as app-limited.
//! * 2, the end of an ACK batch: a `u32` of bytes in flight, and bit 4 as app-limited.
//! * 3, a congestion event: a byte that picks a send, a `u16` of bytes lost, and bit 4 as a
//!   persistent congestion.
//! * 4, an MTU update: a `u16`, taken into 1200 to 65527, the range of quinn's MTU.
//! * 5, a reading of the window, as quinn's send path and its pacer read it.
//! * 6, a reading of the metrics.
//! * 7, a copy for a new path, as quinn's `clone_box` for a rebinding: the copy becomes the
//!   current controller and the other is kept.
//! * 8, a return to the kept controller, as quinn does when it restores a validated path.
//! * 9, an active-to-unprotected FEC ceiling transition (`note_unprotected_transition`).
//! * 10 and above, a look of the connection's task, which issues a ticket when the silence is due.
//!
//! A record cut short by the end of the input reads zeros for what is missing.
//!
//! Oracles beyond "no panic", asserted by `DrivenController::check` after every record and by
//! `DrivenController::window` at each reading: the window is at least four packets of the smallest
//! MTU the path has had, or the initial window when that is less; it is the initial window until
//! there is first a delivery-rate sample and a minimum RTT; outside a probe and a recovery after
//! the startup it is at least the initial window; the stored cap and window equal a fresh
//! computation, except between the ACKs of one batch during the first startup; and a reading is
//! the stored window or the `u64::MAX` of a ticket.

#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use volto::DrivenController;

/// quinn's smallest MTU, and the largest UDP payload it takes.
const MTU: std::ops::RangeInclusive<u16> = 1200..=65527;

/// How many send times an ACK or a loss can pick from.
const SENDS: usize = 256;

/// The input, read from the front; past its end it reads zeros.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        let take = N.min(self.0.len());
        out[..take].copy_from_slice(&self.0[..take]);
        self.0 = &self.0[take..];
        out
    }

    fn u8(&mut self) -> u8 {
        self.bytes::<1>()[0]
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.bytes())
    }

    fn u24(&mut self) -> u32 {
        let [a, b, c] = self.bytes();
        u32::from_be_bytes([0, a, b, c])
    }

    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.bytes())
    }
}

fn mtu(value: u16) -> u16 {
    value.clamp(*MTU.start(), *MTU.end())
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let start = Instant::now();
    let mut now = start;
    let mut current = DrivenController::new(now, mtu(input.u16()));
    let mut kept: Option<DrivenController> = None;
    let mut sends: Vec<Instant> = Vec::with_capacity(SENDS);
    let mut next_send = 0;
    let mut packet_number = 0u64;

    while !input.0.is_empty() {
        let header = input.u8();
        let flag = header & 0x10 != 0;
        let step = input.u16();
        now += if step & 0x8000 != 0 {
            Duration::from_millis(u64::from(step & 0x7fff))
        } else {
            Duration::from_micros(u64::from(step))
        };
        // A send time from the list, or now when there is none yet.
        let pick = |index: u8, sends: &[Instant]| {
            if sends.is_empty() {
                now
            } else {
                sends[usize::from(index) % sends.len()]
            }
        };

        match header & 0x0f {
            0 => {
                let bytes = input.u16();
                packet_number += 1;
                current.sent(now, u64::from(bytes), packet_number);
                if sends.len() < SENDS {
                    sends.push(now);
                } else {
                    sends[next_send] = now;
                    next_send = (next_send + 1) % SENDS;
                }
            }
            1 => {
                let sent = pick(input.u8(), &sends);
                let bytes = input.u16();
                let srtt = Duration::from_micros(u64::from(input.u24()));
                current.acked(now, sent, u64::from(bytes), flag, srtt);
            }
            2 => {
                let in_flight = input.u32();
                current.end_acks(now, u64::from(in_flight), flag);
            }
            3 => {
                let sent = pick(input.u8(), &sends);
                let bytes = input.u16();
                current.lost(now, sent, flag, u64::from(bytes));
            }
            4 => current.mtu(mtu(input.u16())),
            5 => {
                assert_ne!(current.window(), 0, "quinn's pacer divides by the window");
            }
            6 => {
                assert_ne!(current.metrics(), 0);
            }
            7 => {
                let copy = current.copy();
                assert_eq!(
                    copy.stored_window(),
                    current.stored_window(),
                    "cloned controller must preserve stored_window"
                );
                let copy_m = copy.metrics();
                assert!(copy_m == copy.stored_window() || copy_m == u64::MAX);
                assert_eq!(
                    copy.metrics(),
                    current.metrics(),
                    "cloned controller must match metrics after any open ticket is consumed"
                );
                kept = Some(std::mem::replace(&mut current, copy));
            }
            8 => {
                if let Some(other) = &mut kept {
                    std::mem::swap(&mut current, other);
                }
            }
            9 => {
                current.note_unprotected_transition();
            }
            _ => {
                if current.look(now) {
                    let first = current.window();
                    if kept.is_none() {
                        assert_eq!(
                            first,
                            u64::MAX,
                            "silence ticket on an unshared watch must grant u64::MAX once"
                        );
                    } else {
                        assert!(first == u64::MAX || first == current.stored_window());
                    }
                    assert_eq!(
                        current.window(),
                        current.stored_window(),
                        "silence ticket must be single-shot"
                    );
                }
            }
        }
        current.check();
        current.check_record();
    }
    current.check_record();
    if let Some(other) = &kept {
        other.check_record();
    }
});
