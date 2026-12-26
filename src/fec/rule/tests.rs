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

/// The target of [`repairs`] as a share.
fn target() -> f64 {
    f64::from(u8::try_from(TARGET_PERCENT).expect("a percentage")) / 100.0
}

/// The share of a block's sources left unrecovered in the replay's model, for a block of `w`
/// sources and `r` repairs whose symbols are each lost independently at `p`: a source is left when
/// it is lost and so are at least `r` of the other `w - 1 + r` symbols of its block.
fn unrecovered(w: usize, r: usize, p: f64) -> f64 {
    let n = w - 1 + r;
    let power = |x: f64, k: usize| x.powi(i32::try_from(k).expect("small"));
    let choose = |k: usize| {
        (0..k).fold(1.0, |product, i| {
            product * f64::from(u32::try_from(n - i).expect("small"))
                / f64::from(u32::try_from(i + 1).expect("small"))
        })
    };
    let tail: f64 = (r..=n)
        .map(|lost| choose(lost) * power(p, lost) * power(1.0 - p, n - lost))
        .sum();
    p * tail
}

/// p(R): the lower end of a bisection for the highest loss at which a full block with `r` repairs
/// leaves at most the target. The bisection keeps only points that meet the target, so p(R) does.
fn loss_at_target(r: usize) -> f64 {
    let (mut low, mut high) = (0.0, 1.0);
    for _ in 0..60 {
        let middle = (low + high) / 2.0;
        if unrecovered(MAX_BURST, r, middle) <= target() {
            low = middle;
        } else {
            high = middle;
        }
    }
    low
}

/// Every entry of [`NEED`] is computed again from its definition. An entry rests on two
/// comparisons with the target: its count meets it and one repair fewer does not. Each must miss
/// the target by more than a millionth of it, so no rounding in the last digits can move an entry;
/// the closest is about a thousandth. The one exception is the full block at its own R, which
/// meets the target because p(R) does.
#[test]
fn need_is_its_definition() {
    for (column, &r) in CANDIDATES.iter().enumerate() {
        let r = usize::from(r);
        let p = loss_at_target(r);
        for w in 1..=MAX_BURST {
            let need = (0..)
                .find(|&n| unrecovered(w, n, p) <= target())
                .expect("a count that meets the target");
            assert_eq!(usize::from(NEED[w - 1][column]), need, "need({w}, {r})");
            for n in need.saturating_sub(1)..=need {
                if (w, n) == (MAX_BURST, r) {
                    continue;
                }
                let margin = (unrecovered(w, n, p) - target()).abs() / target();
                assert!(margin > 1e-6, "need({w}, {r}) at {n} repairs: {margin:e}");
            }
        }
    }
}

/// A burst alone in its window never sends fewer repairs than the `ceil(R * k / 32)` of a burst
/// whose window reaches back, and never more than the R of its column, what the peer asked per
/// burst.
#[test]
fn need_is_at_least_the_share_and_at_most_r() {
    for (column, &r) in CANDIDATES.iter().enumerate() {
        let r = usize::from(r);
        for k in 1..=MAX_BURST {
            let need = usize::from(NEED[k - 1][column]);
            let share = (r * k).div_ceil(MAX_BURST);
            assert!((share..=r).contains(&need), "need({k}, {r}) = {need}");
        }
    }
}

/// The rule before a smaller candidate could stand in for a choice that does not pay: the choice
/// or 0. Kept to show that the rule changes only answers that were 0.
fn reference_repairs(fates: impl Iterator<Item = bool> + Clone) -> Option<u8> {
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

/// Every 20th of `KEPT` fates lost, and a run of 49 lost from `start`.
fn every_20th_and_a_run_of_49(start: usize) -> Vec<bool> {
    (0..KEPT)
        .map(|i| i % 20 != 19 && !(start..start + 49).contains(&i))
        .collect()
}

/// A line that loses every 20th datagram, which 4 repairs recover in full, and one run of 49 at
/// any of 52 places. The run keeps every candidate above the target, so the choice is `MOST`, which
/// does not pay on 5 percent of loss; the reference answered 0 at most places.
#[test]
fn one_long_run_among_loss_that_4_recover_asks_for_4_or_more() {
    assert_eq!(repairs((0..KEPT).map(|i| i % 20 != 19)), Some(4));
    let mut zeros = 0;
    for start in (0..52).map(|n| n * 37) {
        let fates = every_20th_and_a_run_of_49(start);
        let before = reference_repairs(fates.iter().copied()).expect("enough fates");
        let after = repairs(fates.iter().copied()).expect("enough fates");
        if before == 0 {
            zeros += 1;
            assert_eq!(after, 4, "run at {start}");
        } else {
            assert_eq!(after, before, "run at {start}");
        }
    }
    assert!(zeros > 26, "{zeros} of 52 answered 0 before");
}

/// `count` fates from a two-state chain: after an arrival a run of loss starts at `start_ppm` per
/// million, and each loss ends its run at 1 in `mean_run`.
fn chain(count: usize, start_ppm: u64, mean_run: u64, rng: &mut Rng) -> Vec<bool> {
    let mut losing = false;
    (0..count)
        .map(|_| {
            losing = if losing {
                !rng.next().is_multiple_of(mean_run)
            } else {
                rng.next() % 1_000_000 < start_ppm
            };
            !losing
        })
        .collect()
}

/// The start rate of [`chain`] that gives loss of `per_mille` in runs of `mean_run` on average.
fn start_ppm(per_mille: u64, mean_run: u64) -> u64 {
    per_mille * 1_000_000 / ((1000 - per_mille) * mean_run)
}

/// The new rule answers as the reference wherever the reference answers above 0, over independent
/// loss of 0 to 40 percent, loss in runs of mean 2 to 80, and the two together.
#[test]
fn only_an_answer_of_0_moves() {
    let mut rng = Rng::new(0x00f2);
    let kinds = ["independent", "runs", "mixture"];
    let mut moved = [[0usize; CANDIDATES.len()]; 3];
    let mut generated = [0usize; 3];
    let mut held = [0usize; 3];
    for n in 0..3000 {
        let kind = n % 3;
        let fates: Vec<bool> = match kind {
            0 => {
                let per_mille = u64::try_from(rng.within(0..=400)).expect("small");
                (0..KEPT).map(|_| rng.next() % 1000 >= per_mille).collect()
            }
            1 => {
                let per_mille = u64::try_from(rng.within(1..=300)).expect("small");
                let mean_run = u64::try_from(rng.within(2..=80)).expect("small");
                chain(KEPT, start_ppm(per_mille, mean_run), mean_run, &mut rng)
            }
            _ => {
                let independent = u64::try_from(rng.within(1..=100)).expect("small");
                let per_mille = u64::try_from(rng.within(1..=150)).expect("small");
                let mean_run = u64::try_from(rng.within(2..=80)).expect("small");
                let runs = chain(KEPT, start_ppm(per_mille, mean_run), mean_run, &mut rng);
                runs.into_iter()
                    .map(|arrived| arrived && rng.next() % 1000 >= independent)
                    .collect()
            }
        };
        generated[kind] += 1;
        let before = reference_repairs(fates.iter().copied()).expect("enough fates");
        let after = repairs(fates.iter().copied()).expect("enough fates");
        if before != 0 {
            assert_eq!(after, before, "sequence {n}, {}", kinds[kind]);
            held[kind] += 1;
        } else if after != 0 {
            let column = CANDIDATES
                .iter()
                .position(|&r| r == after)
                .expect("a candidate");
            moved[kind][column] += 1;
        }
    }
    for kind in 0..3 {
        println!(
            "{}: {} sequences, {} answers above 0 held, answers of 0 that moved to \
             {CANDIDATES:?}: {:?}",
            kinds[kind], generated[kind], held[kind], moved[kind]
        );
    }
}

/// `count` fates lost in runs of 40 to 200, after gaps that make the loss `percent` on average.
fn long_runs(count: usize, percent: usize, seed: u64) -> Vec<bool> {
    let mut rng = Rng::new(seed);
    let mut fates = Vec::with_capacity(count);
    while fates.len() < count {
        let run = rng.within(40..=200);
        let gap = run * (100 - percent) / percent;
        fates.extend(std::iter::repeat_n(true, rng.within(gap / 2..=gap * 3 / 2)));
        fates.extend(std::iter::repeat_n(false, run));
    }
    fates.truncate(count);
    fates
}

/// Loss that comes only in runs longer than a block's repairs pays at no candidate, as it paid at
/// none under the reference. At 30 percent the runs are close together, and a window of `KEPT`
/// whose runs fall near 40 can pay at `MOST` under both rules, so there the two are only compared.
#[test]
fn loss_only_in_runs_of_40_to_200_asks_for_none() {
    for percent in [1, 3, 10, 20, 30] {
        for seed in 0..20 {
            for count in [KEPT, 40_000] {
                let fates = long_runs(count, percent, seed);
                let after = repairs(fates.iter().copied());
                let case = format!("{percent} percent, seed {seed}, {count} fates");
                assert_eq!(after, reference_repairs(fates.iter().copied()), "{case}");
                if percent < 30 {
                    assert_eq!(after, Some(0), "{case}");
                }
            }
        }
    }
}

/// `Fates::settled` saturates both arrived and lost counts (including skipped gaps) at `u64::MAX`.
#[test]
fn fates_settled_saturates_at_u64_max() {
    let now = Instant::now();
    let mut fates = Fates::new();
    fates.window.settled = (u64::MAX, u64::MAX);

    // Arrive seq 0, skip seq 1, then advance past `REORDER` to settle both an arrived entry (0),
    // a lost pending entry (1), and skipped gaps beyond `REORDER`.
    fates.arrived(0, now);
    fates.arrived(2, now);
    fates.arrived(REORDER + 10, now);

    assert_eq!(fates.settled(), (u64::MAX, u64::MAX));
    fates.assert_invariants();
}
