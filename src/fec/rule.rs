//! What the line did to each sequence number, and the repairs per full burst that it asks for.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::{MAX_BURST, SEQ_MASK, distance, is_after};

/// How far past a sequence number the highest seen must be before its fate is recorded, so a
/// datagram reordered by fewer places is not loss.
const REORDER: u32 = 64;

/// The fates kept: 2048 datagrams, a few seconds of a busy flow and enough blocks for the rule to
/// see a 2 percent tail.
const KEPT: usize = 2048;

/// The oldest fate the rule reads, so the answer follows a line whose loss changed.
const MAX_AGE: Duration = Duration::from_secs(60);

/// The fewest fates the rule answers from: with 256, one bad block decides among four.
const MIN_FATES: usize = 512;

/// The share of the sources of whole blocks still lost after repair that the rule aims at.
const TARGET_PERCENT: usize = 2;

/// The most repairs sent per source recovered that the rule accepts for a count. At 4 repairs per
/// 32 sources this is 1 percent of loss fully recovered, so a cleaner line gets 0 without a floor
/// of its own. At 32 repairs it asks repair to remove at least 8 points of loss, so loss that comes
/// only in runs longer than a block's repairs gets 0 at every count, however the target reads.
const REPAIRS_PER_RECOVERY: usize = 12;

/// The most repairs per full burst: one per source.
pub(crate) const MOST: u8 = 32;

/// The repairs per full burst the rule chooses from, smallest first and `MOST` last; steps of 8
/// above 16, where the loss of the lines sits, and halvings below.
const CANDIDATES: [u8; 5] = [4, 8, 16, 24, MOST];

/// need(w, R), the repairs a burst of w sources sends when its encoding window holds no other
/// source: row w - 1, the column of R in [`CANDIDATES`].
///
/// p(R) is the highest independent loss rate at which a block of `MAX_BURST` sources and R repairs
/// leaves at most `TARGET_PERCENT` of its sources unrecovered, under the replay's model of
/// [`repairs`]: a block recovers every lost source when at most r of its symbols are lost, and none
/// otherwise. need(w, R) is the fewest repairs r with which a block of w sources at loss p(R)
/// leaves at most that share. `tests::need_is_its_definition` computes every entry again.
const NEED: [[u8; CANDIDATES.len()]; MAX_BURST] = [
    [1, 1, 2, 3, 4],
    [1, 2, 3, 4, 5],
    [1, 2, 4, 5, 6],
    [2, 2, 4, 6, 8],
    [2, 3, 5, 7, 9],
    [2, 3, 5, 8, 10],
    [2, 3, 6, 8, 11],
    [2, 3, 6, 9, 12],
    [2, 4, 7, 10, 13],
    [2, 4, 7, 10, 14],
    [2, 4, 8, 11, 15],
    [2, 4, 8, 12, 15],
    [3, 5, 9, 12, 16],
    [3, 5, 9, 13, 17],
    [3, 5, 9, 14, 18],
    [3, 5, 10, 14, 19],
    [3, 5, 10, 15, 20],
    [3, 6, 11, 16, 21],
    [3, 6, 11, 16, 22],
    [3, 6, 12, 17, 23],
    [3, 6, 12, 18, 23],
    [4, 7, 12, 18, 24],
    [4, 7, 13, 19, 25],
    [4, 7, 13, 20, 26],
    [4, 7, 14, 20, 27],
    [4, 7, 14, 21, 28],
    [4, 8, 14, 21, 28],
    [4, 8, 15, 22, 29],
    [4, 8, 15, 23, 30],
    [4, 8, 16, 23, 31],
    [4, 8, 16, 24, 32],
    [4, 8, 16, 24, 32],
];

/// need(w, R) of [`NEED`] for a window of `window` sources, 1 to `MAX_BURST`, and `repairs` per
/// full burst, 1 to `MOST`. An R that is no candidate reads the column of the smallest candidate
/// above it, held to R: the peer asked for at most R repairs per burst, and every entry of a
/// candidate's column is at most that candidate. The hold keeps need(w, R) at least
/// `ceil(R * w / 32)`, since that share is at most R.
pub(super) fn need(window: usize, repairs: u8) -> usize {
    let column = CANDIDATES
        .iter()
        .position(|&candidate| candidate >= repairs)
        .expect("at most MOST");
    usize::from(NEED[window - 1][column].min(repairs))
}

/// The highest sequence number seen, and which of the `REORDER` up to it arrived.
struct Pending {
    highest: u32,
    /// Bit d: `highest - d` arrived.
    arrived: u64,
    /// The low bits of `arrived` that stand for a sequence number at or after the first seen.
    known: u32,
}

/// The fates of a flow's sequence numbers, oldest first: whether each arrived by itself.
///
/// It holds at most `KEPT` fates of a byte and `KEPT` batches of 24 bytes, one per call that
/// settled any, so about 50 KiB in a steady flow; the queues' growth may hold up to twice that.
pub(crate) struct Fates {
    pending: Option<Pending>,
    fates: VecDeque<bool>,
    /// When each batch of `fates` was recorded and how many it holds, oldest first.
    batches: VecDeque<(Instant, usize)>,
    /// The sequence numbers settled as arrived and as lost since the start, never reset.
    settled: (u64, u64),
}

impl Fates {
    /// The room of the fates' queue and of the batches' queue, in entries, for the test that weighs
    /// a flow.
    pub(crate) fn room(&self) -> (usize, usize) {
        (self.fates.capacity(), self.batches.capacity())
    }

    pub(crate) fn new() -> Self {
        Self {
            pending: None,
            fates: VecDeque::with_capacity(KEPT),
            batches: VecDeque::new(),
            settled: (0, 0),
        }
    }

    /// Notes that `seq` arrived by itself at `now`, and records the fates it settles.
    ///
    /// A sequence number ahead of the highest by less than half the sequence space is after it,
    /// however far: every number it passes but the last `REORDER` is settled as lost, up to 2^24
    /// at once, of which the newest `KEPT` are kept, and the rule then answers 0 until real fates
    /// replace them. Only the flow's own peer reaches this, since a datagram must pass the check
    /// under the flow's keys first, and a peer that skips numbers loses its own protection.
    pub(crate) fn arrived(&mut self, seq: u32, now: Instant) {
        if seq > SEQ_MASK {
            return;
        }
        let Some(pending) = &mut self.pending else {
            self.pending = Some(Pending {
                highest: seq,
                arrived: 1,
                known: 1,
            });
            return;
        };
        let behind = distance(seq, pending.highest);
        if behind < REORDER {
            pending.arrived |= 1 << behind;
            return;
        }
        if !is_after(seq, pending.highest) {
            return;
        }
        let ahead = distance(pending.highest, seq);
        let before = self.fates.len();
        for d in (REORDER.saturating_sub(ahead)..pending.known).rev() {
            let arrived = pending.arrived >> d & 1 == 1;
            self.fates.push_back(arrived);
            if arrived {
                self.settled.0 += 1;
            } else {
                self.settled.1 += 1;
            }
        }
        let skipped = ahead.saturating_sub(REORDER);
        self.settled.1 += u64::from(skipped);
        let skipped = usize::try_from(skipped).map_or(KEPT, |n| n.min(KEPT));
        self.fates.extend(std::iter::repeat_n(false, skipped));
        pending.arrived = pending.arrived.checked_shl(ahead).unwrap_or(0) | 1;
        pending.known = REORDER.min(pending.known + ahead);
        pending.highest = seq;

        let recorded = self.fates.len() - before;
        if recorded > 0 {
            self.batches.push_back((now, recorded));
        }
        let mut excess = self.fates.len().saturating_sub(KEPT);
        self.fates.drain(..excess);
        while excess > 0
            && let Some((_, count)) = self.batches.front_mut()
        {
            let taken = excess.min(*count);
            *count -= taken;
            excess -= taken;
            if *count == 0 {
                self.batches.pop_front();
            }
        }
    }

    /// How many sequence numbers were settled as arrived and as lost since the start. A source the
    /// decoder recovered did not arrive by itself, so it is among the lost.
    pub(crate) fn settled(&self) -> (u64, u64) {
        self.settled
    }

    /// Clears the sliding fate window and reorder state while preserving cumulative `settled`
    /// counts and queue capacities, used when wire framing resumes after dormancy.
    pub(crate) fn reset_window(&mut self) {
        self.pending = None;
        self.fates.clear();
        self.batches.clear();
    }

    /// The highest sequence number that arrived, `None` before the first.
    pub(crate) fn highest(&self) -> Option<u32> {
        self.pending.as_ref().map(|pending| pending.highest)
    }

    /// The fates recorded at most `MAX_AGE` before `now`, oldest first.
    pub(crate) fn recent(&self, now: Instant) -> impl Iterator<Item = bool> + Clone {
        let count: usize = self
            .batches
            .iter()
            .rev()
            .take_while(|(at, _)| now.saturating_duration_since(*at) <= MAX_AGE)
            .map(|(_, count)| count)
            .sum();
        self.fates.range(self.fates.len() - count..).copied()
    }
}

/// The repairs per full burst of `MAX_BURST` sources that `fates`, oldest first, ask for; `None`
/// when they are too few to judge.
///
/// The choice is the smallest of `CANDIDATES` whose replay leaves at most `TARGET_PERCENT` of the
/// sources lost, and `MOST` if none does. A count pays when its replay recovered a source for every
/// `REPAIRS_PER_RECOVERY` repairs sent. The choice is the answer if it pays. Otherwise the answer is
/// the smallest candidate below the choice that pays, and 0 if none does. So one run of loss longer
/// than any candidate's repairs, which keeps every candidate above the target and the choice at
/// `MOST`, does not turn off the count that recovers the rest of the line's loss; loss that comes
/// only in such runs pays at no candidate and still gets 0.
///
/// Each candidate is replayed at most once: the replays of the candidates below the choice were
/// made on the way to it and are kept, so the worst case is still one replay per candidate.
///
/// The replay is our own model: disjoint blocks of `MAX_BURST` sources, each followed by its r
/// repairs and recovered when at most r of its symbols are lost. It is not a bound on the window
/// code in either direction. The window code's repairs also reach back into earlier bursts, which
/// recovers losses the model counts as lost. The same reach adds the sources an earlier burst left
/// missing to the unknowns of a later burst's repairs, which can leave unrecovered a burst the
/// model counts as recovered. The counts of the close line say on a real line whether the answer
/// fits.
pub(crate) fn repairs(fates: impl Iterator<Item = bool> + Clone) -> Option<u8> {
    if fates.clone().count() < MIN_FATES {
        return None;
    }
    let mut replays: [Replay; CANDIDATES.len()] = Default::default();
    let mut chosen = CANDIDATES.len() - 1;
    for (index, r) in CANDIDATES.into_iter().enumerate() {
        let replayed = replay(fates.clone(), usize::from(r));
        let met = replayed.unrecovered * 100 <= TARGET_PERCENT * replayed.blocks * MAX_BURST;
        replays[index] = replayed;
        if met {
            chosen = index;
            break;
        }
    }
    let pays = |index: usize| {
        let replayed = &replays[index];
        replayed.recovered * REPAIRS_PER_RECOVERY
            >= replayed.blocks * usize::from(CANDIDATES[index])
    };
    let answer = if pays(chosen) {
        Some(chosen)
    } else {
        (0..chosen).find(|&index| pays(index))
    };
    Some(answer.map_or(0, |index| CANDIDATES[index]))
}

/// The lost sources of whole blocks when `fates` carry blocks of `MAX_BURST` sources followed by
/// `r` repairs; a trailing partial block is not counted.
#[derive(Debug, Default, PartialEq)]
struct Replay {
    blocks: usize,
    /// Lost sources of the blocks repair recovers, those with at most `r` of their symbols lost.
    recovered: usize,
    /// Lost sources of the other blocks.
    unrecovered: usize,
}

fn replay(fates: impl Iterator<Item = bool>, r: usize) -> Replay {
    let mut replayed = Replay::default();
    let (mut position, mut lost_sources, mut lost) = (0, 0, 0);
    for arrived in fates {
        if !arrived {
            lost += 1;
            lost_sources += usize::from(position < MAX_BURST);
        }
        position += 1;
        if position == MAX_BURST + r {
            replayed.blocks += 1;
            if lost > r {
                replayed.unrecovered += lost_sources;
            } else {
                replayed.recovered += lost_sources;
            }
            (position, lost_sources, lost) = (0, 0, 0);
        }
    }
    replayed
}

#[cfg(test)]
mod tests;
