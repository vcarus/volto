use super::super::tests::{Rng, fixture};
use super::*;
use crate::fec::{SEQ_MASK, add};

/// Feeds `seqs` to fresh fates at `now`, one call each.
fn fates_of(seqs: impl IntoIterator<Item = u32>, now: Instant) -> Fates {
    let mut fates = Fates::new();
    for seq in seqs {
        fates.arrived(seq, now);
    }
    fates
}

/// `count` fates with each lost at `per_mille` per mille, independently.
fn independent(count: usize, per_mille: u64, seed: u64) -> Vec<bool> {
    let mut rng = Rng::new(seed);
    (0..count).map(|_| rng.next() % 1000 >= per_mille).collect()
}

/// `count` fates lost in runs of 20 to 60, after gaps that make the loss 3 percent on average.
fn runs(count: usize, seed: u64) -> Vec<bool> {
    let mut rng = Rng::new(seed);
    let mut fates = Vec::with_capacity(count);
    while fates.len() < count {
        let run = rng.within(20..=60);
        let gap = run * 97 / 3;
        fates.extend(std::iter::repeat_n(true, rng.within(gap / 2..=gap * 3 / 2)));
        fates.extend(std::iter::repeat_n(false, run));
    }
    fates.truncate(count);
    fates
}

#[test]
fn the_recorded_line_asks_for_16_or_more_over_every_window() {
    let fates = fixture("independent-27-percent.txt");
    for len in [MIN_FATES, KEPT] {
        for window in fates.windows(len) {
            let r = repairs(window.iter().copied());
            assert!(r.is_some_and(|r| r >= 16), "{r:?} over {len} fates");
        }
    }
}

#[test]
fn a_block_is_recovered_with_at_most_r_of_its_symbols_lost() {
    let block = |lost: usize| (0..36).map(move |i| i >= lost);
    let replayed = |blocks, recovered, unrecovered| Replay {
        blocks,
        recovered,
        unrecovered,
    };
    assert_eq!(replay(block(4), 4), replayed(1, 4, 0));
    assert_eq!(replay(block(5), 4), replayed(1, 0, 5));
    assert_eq!(replay(block(3).chain(block(5)), 4), replayed(2, 3, 5));
    assert_eq!(
        replay(block(5).chain(block(36).take(35)), 4),
        replayed(1, 0, 5)
    );
}

#[test]
fn a_clean_line_asks_for_none() {
    assert_eq!(repairs(std::iter::repeat_n(true, KEPT)), Some(0));
}

#[test]
fn too_few_fates_give_no_answer() {
    assert_eq!(
        repairs(independent(MIN_FATES - 1, 270, 1).into_iter()),
        None
    );
    assert!(repairs(independent(MIN_FATES, 270, 1).into_iter()).is_some());
}

#[test]
fn loss_of_3_percent_in_runs_of_20_to_60_asks_for_none() {
    for seed in 0..20 {
        assert_eq!(
            repairs(runs(40_000, seed).into_iter()),
            Some(0),
            "seed {seed}"
        );
    }
}

#[test]
fn independent_loss_of_half_a_percent_asks_for_none() {
    for seed in 0..20 {
        let r = repairs(independent(KEPT, 5, seed).into_iter());
        assert_eq!(r, Some(0), "seed {seed}");
    }
}

#[test]
fn independent_loss_of_3_percent_asks_for_4() {
    for seed in 0..20 {
        assert_eq!(
            repairs(independent(KEPT, 30, seed).into_iter()),
            Some(4),
            "seed {seed}"
        );
    }
}

#[test]
fn a_fate_waits_until_64_past_and_reordering_inside_that_is_not_loss() {
    let now = Instant::now();
    let fates = fates_of([0, 2, 1, 4, 64], now);
    assert_eq!(fates.recent(now).collect::<Vec<_>>(), [true]);
    let fates = fates_of([0, 2, 1, 4, 64, 3, 68], now);
    assert_eq!(
        fates.recent(now).collect::<Vec<_>>(),
        [true, true, true, true, true]
    );
    let fates = fates_of([0, 2, 1, 4, 64, 68, 3], now);
    assert_eq!(
        fates.recent(now).collect::<Vec<_>>(),
        [true, true, true, false, true]
    );
}

#[test]
fn a_gap_is_recorded_as_lost_in_order() {
    let now = Instant::now();
    let fates = fates_of([0, 100, SEQ_MASK + 1], now);
    let expected: Vec<bool> = std::iter::once(true).chain([false; 36]).collect();
    assert_eq!(fates.recent(now).collect::<Vec<_>>(), expected);
}

#[test]
fn fates_follow_the_sequence_across_the_wrap() {
    let now = Instant::now();
    let fates = fates_of((0..200).map(|n| add(SEQ_MASK - 10, n)), now);
    assert_eq!(fates.recent(now).collect::<Vec<_>>(), [true; 136]);
}

#[test]
fn the_newest_kept_fates_and_the_last_minute_are_read() {
    let start = Instant::now();
    let later = start + MAX_AGE + Duration::from_secs(1);
    let mut fates = fates_of(0..3000, start);
    assert_eq!(fates.recent(start).count(), KEPT);
    for seq in 3000..3100 {
        fates.arrived(seq, later);
    }
    assert_eq!(fates.recent(later).count(), 100);
    assert_eq!(fates.recent(start + MAX_AGE).count(), KEPT);
    assert_eq!(
        fates.batches.iter().map(|(_, count)| count).sum::<usize>(),
        KEPT
    );
}

#[test]
fn the_recorded_line_through_fates() {
    let line = fixture("independent-27-percent.txt");
    let arrived = (0..)
        .zip(&line)
        .filter(|(_, arrived)| **arrived)
        .map(|(seq, _)| seq);
    let now = Instant::now();
    let fates = fates_of(arrived, now);
    let highest = line
        .iter()
        .rposition(|arrived| *arrived)
        .expect("one arrived");
    let settled = &line[..=highest - 64];
    assert!(
        fates
            .recent(now)
            .eq(settled[settled.len() - KEPT..].iter().copied())
    );
}
