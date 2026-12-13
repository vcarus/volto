//! The connection ID of `bauta`'s first Initial, and the set of tails by which the server refuses a
//! first datagram it admitted before.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

use aws_lc_rs::{constant_time, hmac};
use tracing::debug;

use super::mask::IV_LEN;
use super::{Keys, unix_seconds};
use crate::quicapi::ConnectionId;

/// The bytes of a first connection ID that hold the Unix time in seconds, big-endian, modulo 2^32.
pub(super) const TIME_LEN: usize = 4;

/// The random bytes of a first connection ID, after the time.
pub(super) const NONCE_LEN: usize = 4;

/// The bytes of HMAC-SHA256 over the time and the random bytes that end a first connection ID.
pub(super) const TAG_LEN: usize = 8;

/// The length of the connection ID `bauta` writes into its first Initial.
pub(super) const FIRST_ID_LEN: usize = TIME_LEN + NONCE_LEN + TAG_LEN;

/// How far, in seconds and either way, the time in a first connection ID may be from the server's
/// clock.
///
/// It is wide enough for two clocks that NTP keeps, and for every first Initial quinn sends again
/// during one attempt, which carries the time of the attempt's start and ends at the client's idle
/// timeout of 30 seconds (`transport::CLIENT_IDLE_TIMEOUT`). It is narrow enough that a recorded
/// first datagram is of no use to a prober two minutes later.
pub(super) const WINDOW: u32 = 120;

/// The most tails [`Tails`] holds.
///
/// With a steady clock a tail leaves within `2 * WINDOW` seconds of its arrival. Its time is at
/// most [`WINDOW`] ahead of the clock when it is admitted, and it leaves once the clock is
/// [`WINDOW`] past its time and past the time of every tail before it, each of which was admitted
/// no later. 4096 tails in 240 seconds are 17 admitted first datagrams per second. The `bauta`s of
/// one key send one or two per connection attempt, four with an ML-DSA pin, and as many again each
/// time quinn sends its first flight again: a ClientHello in two datagrams is two more tails. That
/// is far fewer. The set takes about 352 KiB at most: a `VecDeque` of 4096 entries of 20 bytes,
/// 80 KiB, and a `HashSet` of 16,384 buckets of 17 bytes, 272 KiB. A full set needs 8192 buckets,
/// but the marks that leaving tails leave in the table make it double once under churn, after
/// about ten times its size in tails, and the old table is held beside the new one for that
/// moment, 488 KiB in all. `obfuscation::tests::churn_leaves_the_tail_set_at_a_bounded_size` shows
/// that it grows no further.
pub(super) const MAX_TAILS: usize = 4096;

impl Keys {
    /// quinn's provider of the Destination Connection ID of `bauta`'s first
    /// Initial: [`Keys::first_id`] at the time [`unix_seconds`] reads, with
    /// random bytes from the system.
    ///
    /// RFC 9000 section 7.2: "When an Initial packet is sent by a client that has not previously
    /// received an Initial or Retry packet from the server, the client populates the Destination
    /// Connection ID field with an unpredictable value. This Destination Connection ID MUST be at
    /// least 8 bytes in length." The ID is 16 bytes. Its 4 bytes of time are predictable. Its other
    /// 12 bytes, 4 random and 8 of a tag over them under a key, are not predictable to anyone
    /// without the key.
    pub(crate) fn first_ids(self: &Arc<Self>) -> Arc<dyn Fn() -> ConnectionId + Send + Sync> {
        let keys = self.clone();
        Arc::new(move || {
            let mut nonce = [0; NONCE_LEN];
            // aws-lc-rs reads the system's generator, which does not fail once the process runs,
            // and quinn's provider cannot return an error.
            crate::tls::random_bytes(&mut nonce).expect("the system's random number generator");
            ConnectionId::new(&keys.first_id(unix_seconds(), nonce))
        })
    }

    /// The first connection ID of `bauta` at Unix time `now` with the random bytes `nonce`: the
    /// time, the nonce, and the first [`TAG_LEN`] bytes of their HMAC.
    pub(super) fn first_id(&self, now: u32, nonce: [u8; NONCE_LEN]) -> [u8; FIRST_ID_LEN] {
        let mut id = [0; FIRST_ID_LEN];
        let (signed, tag) = id.split_at_mut(TIME_LEN + NONCE_LEN);
        signed[..TIME_LEN].copy_from_slice(&now.to_be_bytes());
        signed[TIME_LEN..].copy_from_slice(&nonce);
        tag.copy_from_slice(&hmac::sign(&self.first_ids, signed).as_ref()[..TAG_LEN]);
        id
    }

    /// Whether `id` is a first connection ID of `bauta`: [`FIRST_ID_LEN`] bytes whose tag verifies.
    /// Only a holder of the key can write one.
    pub(crate) fn is_first_id(&self, id: &[u8]) -> bool {
        <&[u8; FIRST_ID_LEN]>::try_from(id).is_ok_and(|id| self.time_of(id).is_some())
    }

    /// The time in `id`, a first connection ID, when its tag verifies.
    pub(super) fn time_of(&self, id: &[u8; FIRST_ID_LEN]) -> Option<u32> {
        let (signed, tag) = id.split_at(TIME_LEN + NONCE_LEN);
        let want = hmac::sign(&self.first_ids, signed);
        constant_time::verify_slices_are_equal(&want.as_ref()[..TAG_LEN], tag).ok()?;
        let (time, _) = signed.split_first_chunk::<TIME_LEN>()?;
        Some(u32::from_be_bytes(*time))
    }
}

/// How far the server's clock `now` is ahead of `time`, in seconds, read modulo 2^32 so that the
/// count wraps in 2106 without a jump.
pub(super) fn ahead(now: u32, time: u32) -> i32 {
    now.wrapping_sub(time).cast_signed()
}

/// Why the server refuses a masked first Initial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    /// Its connection ID has this length, not [`FIRST_ID_LEN`].
    Length(u8),
    /// The tag in its connection ID does not verify.
    Hmac,
    /// Its time is outside [`WINDOW`]: the server's clock is this many seconds ahead of it, or
    /// behind it when negative.
    Time(i32),
    /// Its tail is one the server admitted and still holds.
    Replay,
    /// [`Tails`] holds [`MAX_TAILS`] tails.
    Full,
}

/// Logs one refused masked first Initial.
///
/// DEBUG: a sender repeats it at will (D97). The fields are the remote address, which any sender
/// can choose, a reason, and one number: the length of the connection ID or the seconds between the
/// two clocks. The length is a byte of the unmasked datagram, and the seconds come from a time
/// under a tag that verified, so only a holder of the key can choose either. No field carries a
/// byte of the key.
pub(super) fn log_refused(remote: SocketAddr, refused: Refused) {
    match refused {
        Refused::Length(length) => debug!(
            %remote,
            reason = "length",
            connection_id_length = length,
            "refusing a masked first Initial: its connection ID is not the length bauta writes"
        ),
        Refused::Hmac => debug!(
            %remote,
            reason = "hmac",
            "refusing a masked first Initial: the tag in its connection ID does not verify"
        ),
        Refused::Time(seconds) => debug!(
            %remote,
            reason = "time",
            server_ahead_seconds = seconds,
            "refusing a masked first Initial: its time is more than two minutes from the \
             server's clock"
        ),
        Refused::Replay => debug!(
            %remote,
            reason = "replay",
            "refusing a masked first Initial: the server admitted the same datagram before"
        ),
        Refused::Full => debug!(
            %remote,
            reason = "full",
            "refusing a masked first Initial: the server holds as many admitted first \
             datagrams as it may"
        ),
    }
}

/// The tails of the masked first datagrams the server admitted, each with the time in its
/// connection ID, held so that the same datagram is not admitted twice.
///
/// A tail leaves only once the time in its datagram is no longer acceptable: the server's clock is
/// more than [`WINDOW`] ahead of it. Tails leave in the order they came, so one whose time is older
/// than an earlier one's waits for that one to leave. With a steady clock a tail is therefore never
/// forgotten while its datagram could be admitted again.
///
/// A clock stepped forward by more than [`WINDOW`] lets every tail go at the next admission, as a
/// restart empties the set. After the clock is stepped back, a datagram recorded in the two minutes
/// before the step can be admitted once. Remembering the highest clock seen would close that, and
/// would let one transient forward error of the clock refuse every `bauta` for as long as the error
/// was large, with nothing to show why.
///
/// When [`MAX_TAILS`] are held, a new first datagram is refused until a tail leaves. Letting the
/// oldest tail go instead would make its datagram admissible again while its time is still
/// acceptable, which is the replay this set exists to refuse. Only a sender with the key fills the
/// set, since a tail enters only after its tag and time pass, and no `bauta` of one key comes near
/// the bound. A sender that holds the key and fills it delays new connections of `bauta` and
/// nothing else.
#[derive(Debug, Default)]
pub(super) struct Tails {
    /// Each held tail with its time, in the order they were admitted.
    pub(super) order: VecDeque<(u32, [u8; IV_LEN])>,
    /// The same tails, to look one up.
    pub(super) held: HashSet<[u8; IV_LEN]>,
}

impl Tails {
    /// Admits `tail`, of a datagram whose time is `time`, at the server's clock `now`, after
    /// letting go of every tail that may leave.
    pub(super) fn admit(&mut self, time: u32, tail: [u8; IV_LEN], now: u32) -> Result<(), Refused> {
        while let Some(&(oldest, gone)) = self.order.front()
            && ahead(now, oldest) > WINDOW.cast_signed()
        {
            self.order.pop_front();
            self.held.remove(&gone);
        }
        if self.held.contains(&tail) {
            return Err(Refused::Replay);
        }
        if self.order.len() >= MAX_TAILS {
            return Err(Refused::Full);
        }
        self.order.push_back((time, tail));
        self.held.insert(tail);
        Ok(())
    }
}
