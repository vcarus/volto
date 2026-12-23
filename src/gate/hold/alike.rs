//! Packet-number and header parity with quinn-proto 0.11.19 for held Initial flights.

use super::{Arrival, Dropped, Flight};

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
pub(super) struct Numbers {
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
pub(super) fn read_alike(
    flight: Option<&Flight>,
    arrival: &Arrival<'_>,
) -> Result<Option<Numbers>, Dropped> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
