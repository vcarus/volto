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

/// The most repairs sent per source recovered that the rule accepts. At 4 repairs per 32 sources
/// this is 1 percent of loss fully recovered, so a cleaner line gets 0 without a floor of its own.
/// At 32 repairs it asks repair to remove at least 8 points of loss, so loss in runs longer than a
/// block's repairs gets 0 however the target reads.
const REPAIRS_PER_RECOVERY: usize = 12;

/// The most repairs per full burst: one per source.
pub(crate) const MOST: u8 = 32;

/// The repairs per full burst the rule chooses from, smallest first and `MOST` last; steps of 8
/// above 16, where the loss of the lines sits, and halvings below.
const CANDIDATES: [u8; 5] = [4, 8, 16, 24, MOST];

/// The highest sequence number seen, and which of the `REORDER` up to it arrived.
struct Pending {
    highest: u32,
    /// Bit d: `highest - d` arrived.
    arrived: u64,
    /// The low bits of `arrived` that stand for a sequence number at or after the first seen.
    known: u32,
}

/// The fates of a flow's sequence numbers, oldest first: whether each arrived by itself.
pub(crate) struct Fates {
    pending: Option<Pending>,
    fates: VecDeque<bool>,
    /// When each batch of `fates` was recorded and how many it holds, oldest first.
    batches: VecDeque<(Instant, usize)>,
    /// The sequence numbers settled as arrived and as lost since the start, never reset.
    settled: (u64, u64),
}

impl Fates {
    pub(crate) fn new() -> Self {
        Self {
            pending: None,
            fates: VecDeque::with_capacity(KEPT),
            batches: VecDeque::new(),
            settled: (0, 0),
        }
    }

    /// Notes that `seq` arrived by itself at `now`, and records the fates it settles.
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
/// sources lost, and `MOST` if none does. It stands only if its replay recovered a source for every
/// `REPAIRS_PER_RECOVERY` repairs sent; otherwise the answer is 0.
///
/// The replay is our own model of the code: disjoint blocks of `MAX_BURST` sources, each followed
/// by its r repairs and recovered when at most r of its symbols are lost. The window code recovers
/// at least what that model does wherever the repairs outnumber the losses, but for the rare draw
/// of coefficients that leaves a system short of rank, since its repairs also reach back into
/// earlier bursts. So the answer errs towards more repair, and the counts of the close line say on
/// real lines whether a smaller answer would do.
pub(crate) fn repairs(fates: impl Iterator<Item = bool> + Clone) -> Option<u8> {
    if fates.clone().count() < MIN_FATES {
        return None;
    }
    let mut chosen = (0, Replay::default());
    for r in CANDIDATES {
        chosen = (r, replay(fates.clone(), usize::from(r)));
        if chosen.1.unrecovered * 100 <= TARGET_PERCENT * chosen.1.blocks * MAX_BURST {
            break;
        }
    }
    let (r, replayed) = chosen;
    let enough = replayed.recovered * REPAIRS_PER_RECOVERY >= replayed.blocks * usize::from(r);
    Some(if enough { r } else { 0 })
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
