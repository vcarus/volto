//! The D142 mask on the datagrams between `bauta` and the server: the server's reading of every
//! datagram that arrives at the port, and `bauta`'s reading of every datagram from the server.
//!
//! With `obfuscation_key` set, the server's layer reads every UDP datagram before the SNI gate and
//! before quinn, so before anything has authenticated, and it keeps state between datagrams: the
//! set of tails of the first datagrams it admitted. The input is a run of datagrams driven through
//! `volto::quic::Unmasking`, which runs the receive function of the socket path on both layers
//! under one fixed key, with a clock this target moves. The datagrams go to one server layer in
//! order, so a run reaches the set's eviction, its replay refusal and its bound.
//!
//! Byte 0 sets the server's clock at the start, in Unix seconds modulo 2^32: the byte times 2^24,
//! plus 0xffff00, so 0xff starts the run 256 seconds before the count wraps, where the layer reads
//! time modulo 2^32. Then records, each one header byte and a body. The header's low two bits are
//! the kind of record. Bits 2 to 6 are a count and bit 7 a direction: the clock moves forward by 8
//! seconds per count, or back by 16, before the record.
//!
//! * Kind 0, a datagram as it arrived: a big-endian `u16` length and that many bytes.
//! * Kind 1, a datagram built and masked under the fixed key, then damaged: a selector byte, a time
//!   byte, a nonce byte, a `u16` position, a byte to XOR, a `u16` length and that many bytes of
//!   payload. The selector's low two bits choose the first packet: a first Initial under `bauta`'s
//!   first connection ID, whose time is the time byte, signed, times 2 seconds from the clock, plus
//!   bit 7 of the selector; an Initial, a short header or a Handshake packet addressed to one of
//!   four connection IDs the server made, chosen by bits 2 and 3. Bits 4 to 6 choose the damage:
//!   none, a byte of the masked datagram flipped, the masked datagram cut short, a byte of the
//!   datagram flipped before the mask, the buffer that arrived last sent again in its place, or a
//!   byte of the time in the connection ID flipped.
//! * Kind 2, a burst of masked first Initials under one first connection ID at one clock reading: a
//!   time byte, a nonce byte, a length byte and that many bytes of body. Each byte of the body
//!   sends 17 datagrams, whose tails carry the byte and their index, so two equal bytes send the
//!   same datagrams again and 241 distinct bytes fill the set and go one past it. The work of a
//!   burst grows with the bytes that ask for it: a datagram costs about 4 microseconds in a release
//!   build, and an input of 8 bytes asks for at most 51.
//! * Kind 3, the datagrams of one receive call, each in a buffer of its own at one clock reading,
//!   as the layer under the mask hands them up (`quic::unbatch`): a count byte, then for each
//!   datagram a `u16` length and that many bytes. The layer never sees datagrams joined in one
//!   buffer, on a socket that joins them or not, so no record joins them.
//!
//! A random datagram fails the mask's own test at once, so kinds 1 and 2 are how a run reaches the
//! paths behind it: an identified datagram unmasked, and a first Initial whose tag, time and tail
//! the server judges.
//!
//! Oracles beyond "no panic":
//!
//! * The server does to each datagram exactly what the module documentation of `quic::obfuscation`
//!   says: plain QUIC and anything it cannot identify, a refused first Initial among them, goes up
//!   byte for byte as it arrived, and anything else goes up as `bauta` would unmask it. The target
//!   decides which from its own reading of the headers and its own model of the set of tails, and
//!   asks the layer only whether a connection ID is the server's.
//! * A first datagram the server admitted is not admitted again while the clock has not moved back
//!   and the time in it is within the window. This is the promise the set exists for, checked
//!   without the set.
//! * The set never holds more than its bound and holds as many tails as the model, after every
//!   buffer; its two records agree, at the end of the run.
//! * Neither the mask nor the unmask changes a length, the last 16 bytes, or a datagram of 16 bytes
//!   or fewer, nor goes past the head of a short header. Each undoes the other for any bytes. A
//!   sent body of 16 bytes or more changes.
//!
//! The body is `obfuscation/body.rs`, which `tests/it_fuzz/obfuscation.rs` also runs, on the seeds
//! it writes to `fuzz/corpus/obfuscation/` and on inputs drawn from a fixed seed.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "obfuscation/body.rs"]
mod body;

fuzz_target!(|data: &[u8]| {
    body::run(data);
});
