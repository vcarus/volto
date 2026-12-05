//! The hold of the D115 gate: first flights held until their ClientHello is
//! whole, then judged with an ECH key.
//!
//! This is the state the gate keeps for datagrams nobody has authenticated:
//! the reassembly of a CRYPTO stream across Initial packets, the expiry and
//! eviction of flights, the choice of key by config_id, the HPKE check, and
//! the replay record. The input is a
//! policy byte and then a run of records, each a datagram with the address it
//! came from and how much time passed before it, driven through
//! [`gate::Screening`], which runs the receive path's own code under a clock
//! this target moves.
//!
//! Byte 0 is a policy byte: bit 0 is `require_ech`, bit 1 puts `localhost` on
//! the name list, bit 2 puts the previous key beside the current one, as a
//! server holds it during a key rotation, bit 3 swaps the two keys' places,
//! as the rotation itself does, and bit 4 leaves the server with no ECH key.
//! Bit 5 keeps released datagrams waiting: the target takes them only when
//! the input ends, so they count against `HOLD_TOTAL_BYTES` as they do on the
//! socket until the next receive call, and a run can reach that bound and make
//! the hold evict for it. The other bits of a reload's byte keep their
//! meaning, and its bit 5 is ignored.
//! Then records of one header byte, a big-endian `u16` length, and that many
//! bytes of body. The header's low two bits pick one of four source
//! addresses, bit 2 says how the body is read, and the top five bits are the
//! time that passed before it, in steps of 100 ms, so a run can outlast
//! `HOLD_LIFETIME`.
//!
//! With bit 2 clear the body is the datagram, as it arrived, with one
//! exception: a body of exactly one byte is a reload, and the byte is the
//! policy byte that is in force from then on. That is how the target reaches
//! what a reload does to the hold and the replay record: a flight held under
//! one set of keys and judged under another, a key removed and put back, and
//! the hold emptied when the last key goes. With bit 2 set
//! the body is frames: its first byte picks one of four Destination
//! Connection IDs (low two bits) and the packet number (the other six), its
//! second byte picks the Source Connection ID (bits 0 and 1) and the token
//! (bits 2 and 3) from four fixed values each and sets the two Reserved Bits
//! (bits 4 and 5), and the rest is sealed into a first Initial under the keys
//! that connection ID derives, as [`gate::sealed_initial`] seals one. A body
//! too short for either byte reads it as 0. A mutation of a raw datagram's
//! ciphertext fails the AEAD and the hold never sees it, so the sealed records
//! are how the fuzzer chooses the frames the hold reads: overlapping and
//! disagreeing CRYPTO frames in one packet, empty ones at any offset, frame
//! types no Initial may carry, and ClientHellos it has edited.
//!
//! Oracles beyond "no panic": the table, the byte total and the replay record
//! never exceed their bounds; the byte total, summed again from what the hold
//! holds, equals the running count after every record; the replay record
//! never holds more entries than flights were admitted, across every reload;
//! nothing is held after a reload that leaves no key; a datagram passed or
//! refused gets the verdict the stateless gate gives it; every datagram
//! released is one that was held, from the address it came from, byte for
//! byte; and every flight released is one the rule table admits. That last
//! one reads the flight's ClientHello again from the CRYPTO frames of its
//! released datagrams ([`gate::held_fragments`]), with a reassembly and a rule
//! check of its own: no two values at one offset, a whole ClientHello within
//! `HOLD_HELLO_BYTES`, and then an ECH extension the key opens, or none with
//! `require_ech` off and the name on the list when there is one, all under the
//! policy in force when the flight was released. The oracle
//! tries each of that policy's keys in turn, not the set's lookup by config_id,
//! so ECH under the previous key is admitted only when the policy byte holds
//! that key, and `EchKey::opens` refuses an extension that names another
//! key's config_id before it decrypts. The same oracle reads every Initial
//! packet of the released datagrams again, with a header reader of its own and
//! rustls's Initial keys, and asserts the four rules the hold's `read_alike`
//! holds a flight to, so that quinn reads each packet as the hold read it: no
//! Reserved Bits, the Source Connection ID and the token of the flight's first
//! packet, and a packet number quinn opens the packet under and does not
//! discard as a duplicate. The second byte of a sealed record is how the
//! fuzzer varies the first three between the packets of a flight, and its
//! first byte the number; the seeds carry flights that break each rule, sealed
//! and raw. With bit 5 set the datagrams taken at
//! the end belong to many flights, so the rule table oracle is not run on
//! them; the check that each was held, from its address, still is.
//!
//! The ECH keys are fixed: the current one ([`gate::hold_input_key`],
//! config_id 7) and the previous one ([`gate::hold_input_previous_key`],
//! config_id 8). The seeds written by a test in `tests/it_gate_shapes/seeds.rs`
//! carry ECH that opens under either, in both record forms, which a fuzzer
//! could not produce by luck. The input is read
//! by [`gate::HoldInput`], the same reader that test runs each seed through,
//! so the two cannot read one input differently.
//!
//! The body is `hold/body.rs`, which `tests/it_gate_shapes/seeds.rs` also
//! runs, on the seeds it writes.
//!
//! One byte of input asks for at most one sealed Initial of 1200 bytes per
//! three bytes of record header, which is sealed once, opened by the hold, and
//! opened once more by the oracle when its flight is released.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "hold/body.rs"]
mod body;

fuzz_target!(|data: &[u8]| {
    body::run(data);
});
