//! Bounded ring-bitmap of recently claimed Quarter Stream IDs for [`super::Routes`].

/// How many Quarter Stream IDs at and below the mark [`ClaimedWindow`] remembers.
///
/// Our figure, for the count alone: what it decides is which field a dropped datagram adds to,
/// never whether it is delivered. A request overtaken by later claims is one of the requests open
/// at the same time, and those are a few hundred at most (`limits.max_streams_bidi`). A datagram
/// for an id further below than this is counted as ended. The bits are 512 bytes, allocated with
/// the first claim, so only on a connection that has authenticated a CONNECT-UDP request.
pub(super) const CLAIMED_WINDOW: u64 = 4096;

/// The words of 64 bits that hold [`CLAIMED_WINDOW`] bits.
pub(super) const CLAIMED_WORDS: usize = 64;
const _: () = assert!(CLAIMED_WINDOW == 64 * 64 && CLAIMED_WORDS == 64);

/// The highest claimed Quarter Stream ID and a bit for each id from `highest - CLAIMED_WINDOW + 1`
/// to `highest`: set when that id was claimed.
///
/// Indexed by the id modulo [`CLAIMED_WINDOW`]. As `highest` moves up, the bits of the ids it
/// passes are cleared, since each slot held an id that has just left the window.
pub(super) struct ClaimedWindow {
    pub(super) highest: u64,
    bits: [u64; CLAIMED_WORDS],
}

impl ClaimedWindow {
    /// The word and the bit of `quarter_stream_id`.
    fn slot(quarter_stream_id: u64) -> (usize, u64) {
        let index = quarter_stream_id % CLAIMED_WINDOW;
        let word = usize::try_from(index / 64).expect("below CLAIMED_WORDS, so it fits");
        (word, 1 << (index % 64))
    }

    /// A window opened by the connection's first claim.
    pub(super) fn first(quarter_stream_id: u64) -> Box<Self> {
        let mut window = Box::new(Self {
            highest: quarter_stream_id,
            bits: [0; CLAIMED_WORDS],
        });
        let (word, bit) = Self::slot(quarter_stream_id);
        window.bits[word] = bit;
        window
    }

    /// Records the claim of `quarter_stream_id`, advancing `highest` when it is above the mark.
    pub(super) fn record(&mut self, quarter_stream_id: u64) {
        if quarter_stream_id > self.highest {
            let first = self.highest + 1;
            if quarter_stream_id - first >= CLAIMED_WINDOW - 1 {
                self.bits.fill(0);
            } else {
                for id in first..=quarter_stream_id {
                    let (word, bit) = Self::slot(id);
                    self.bits[word] &= !bit;
                }
            }
            self.highest = quarter_stream_id;
        }
        if self.highest - quarter_stream_id < CLAIMED_WINDOW {
            let (word, bit) = Self::slot(quarter_stream_id);
            self.bits[word] |= bit;
        }
    }

    /// Whether `quarter_stream_id`, at or below `self.highest`, was claimed, as far as the window
    /// remembers. An id below the window counts as claimed.
    pub(super) fn was_claimed(&self, quarter_stream_id: u64) -> bool {
        if self.highest - quarter_stream_id >= CLAIMED_WINDOW {
            return true;
        }
        let (word, bit) = Self::slot(quarter_stream_id);
        self.bits[word] & bit != 0
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{CLAIMED_WINDOW, CLAIMED_WORDS, ClaimedWindow};
    use crate::datagram::MAX_QUARTER_STREAM_ID;

    /// Proves over all legal Quarter Stream IDs (`<= 2^60 - 1`) that `ClaimedWindow::slot` always
    /// yields a valid word index and single-bit mask, and that `ClaimedWindow::{first, record,
    /// was_claimed}` matches exact set membership across every 64-bit word boundary and 4096-bit
    /// ring wrap-around (`>= CLAIMED_WINDOW` jumps are exhaustively verified by Tier-1 BFS in
    /// `tests::model_check_claimed_window_against_btreeset_oracle`, D169). Kept inside `src/h3/`
    /// so HTTP/3 internals stay behind `src/h3api.rs` (D78).
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_router_claimed_window_slot_and_record() {
        let qsid: u64 = kani::any();
        kani::assume(qsid <= MAX_QUARTER_STREAM_ID);
        let (word, bit) = ClaimedWindow::slot(qsid);
        assert!(word < CLAIMED_WORDS);
        assert_eq!(bit.count_ones(), 1);

        let first_id: u64 = kani::any();
        let second_id: u64 = kani::any();
        let probe_id: u64 = kani::any();
        kani::assume(
            first_id <= MAX_QUARTER_STREAM_ID
                && second_id <= MAX_QUARTER_STREAM_ID
                && probe_id <= MAX_QUARTER_STREAM_ID,
        );
        // Three symbolic steps from an unrestricted `first_id` cross every 64-bit word boundary
        // and 4096-bit ring wrap-around while keeping CBMC's static loop unwind at 6 iterations.
        kani::assume(second_id <= first_id.saturating_add(3));

        let mut window = ClaimedWindow::first(first_id);
        window.record(second_id);
        assert_eq!(window.highest, first_id.max(second_id));

        kani::assume(probe_id <= window.highest);
        let expected = (window.highest - probe_id >= CLAIMED_WINDOW)
            || probe_id == first_id
            || probe_id == second_id;
        assert_eq!(window.was_claimed(probe_id), expected);
    }
}
