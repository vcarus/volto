use std::time::Instant;

use super::*;
use crate::congestion::min_rtt::Probe;
use crate::congestion::test_support::{BANDWIDTH, MIN_RTT, end_acks, estimated, interval};
use crate::quicapi::congestion::Controller;

/// [`WINDOW_PACKETS`] at an MTU of 1200, in bytes.
const PACKETS: u64 = 2_400_000;

/// One sample interval that acknowledged and lost these bytes.
fn gain_interval(g: &mut Gain, acked: u64, lost: u64) {
    g.on_interval((acked, lost), false, false, ESTIMATE, PACKETS, 0);
}

#[test]
fn the_divisor_of_the_trial_windows_is_their_count() {
    assert_eq!(u64::try_from(TRIAL_WINDOWS), Ok(TRIAL_WINDOWS_U64));
}

/// `n` loss windows that each lost `loss_ppm`.
fn windows(g: &mut Gain, n: usize, loss_ppm: u64) {
    for _ in 0..n {
        g.on_window(loss_ppm, ESTIMATE, false);
    }
}

/// Four loss windows of four intervals that each acknowledged 2.4 MB and lost 600 kB, a fifth of
/// the bytes, with the base loss at `base_ppm`.
fn lossy_windows(g: &mut Gain, base_ppm: u64) {
    for _ in 0..16 {
        g.on_interval(
            (2_400_000, 600_000),
            false,
            false,
            ESTIMATE,
            PACKETS,
            base_ppm,
        );
    }
}

#[test]
fn a_loss_window_is_judged_by_its_loss_above_the_base_loss() {
    let mut g = settled();
    lossy_windows(&mut g, 0);
    assert_eq!(g.permille, 1050, "1250 x 0.8 is under the floor");

    let mut g = settled();
    lossy_windows(&mut g, 200_000);
    assert_eq!(
        (g.permille, g.trial, g.recent),
        (1250, None, [0; TRIAL_WINDOWS]),
        "a fifth lost at a base loss of a fifth is no loss"
    );

    let mut g = settled();
    lossy_windows(&mut g, 180_000);
    assert_eq!(
        g.recent, [20_000; TRIAL_WINDOWS],
        "2 percent above the base"
    );
    assert_eq!(g.permille, 1225, "1250 x 0.98");
}

#[test]
fn four_windows_that_lost_under_one_percent_leave_the_gain() {
    let mut g = settled();
    windows(&mut g, 4, 9_999);
    assert_eq!((g.permille, g.trial), (1250, None));
    windows(&mut g, 40, 9_999);
    assert_eq!((g.permille, g.trial), (1250, None));
}

#[test]
fn four_windows_that_lost_one_percent_start_a_trial_of_the_gain_the_path_carried() {
    let mut g = settled();
    windows(&mut g, 3, 10_000);
    assert_eq!((g.permille, g.trial), (1250, None), "three are too few");
    windows(&mut g, 1, 10_000);
    assert_eq!(g.permille, 1237, "1250 x 0.99");

    let mut g = settled();
    for loss_ppm in [60_000, 100_000, 80_000, 80_000] {
        g.on_window(loss_ppm, ESTIMATE, false);
    }
    assert_eq!(g.permille, 1150, "1250 x 0.92, by the mean of the four");
    assert_eq!(
        g.trial,
        Some(Trial {
            from: 1250,
            loss_ppm: 80_000,
            lowest_ppm: 60_000,
            windows: 0,
            judged_ppm: 0
        })
    );
    assert_eq!(g.reference, ESTIMATE, "the guard's reference");
    assert_eq!(g.settle, SETTLE_INTERVALS, "a change of gain settles");
}

#[test]
fn a_window_without_loss_among_the_four_starts_no_trial() {
    let mut g = settled();
    for loss_ppm in [80_000, 0, 80_000, 80_000] {
        g.on_window(loss_ppm, ESTIMATE, false);
    }
    assert_eq!((g.permille, g.trial), (1250, None), "6 percent together");
    windows(&mut g, 1, 80_000);
    assert_eq!(
        g.permille, 1250,
        "the window without loss is still one of the four"
    );
    windows(&mut g, 1, 80_000);
    assert_eq!(g.permille, 1150);
}

#[test]
fn a_trial_never_goes_under_the_floor_and_never_moves_the_gain_by_under_a_hundredth() {
    let mut g = settled();
    windows(&mut g, 4, 200_000);
    assert_eq!(g.permille, 1050, "1250 x 0.8 is 1000, under the floor");

    let mut g = lowered(1060);
    windows(&mut g, 4, 50_000);
    assert_eq!(g.permille, 1050, "a step of 10 is tried");

    let mut g = lowered(1059);
    windows(&mut g, 4, 50_000);
    assert_eq!(g.permille, 1059, "a step of 9 is not");
    assert_eq!(g.trial, None);
    assert_eq!(
        g.up_wait,
        FIRST_HOLD - 4,
        "the windows count towards the hold"
    );

    let mut g = Gain {
        floor: 1200,
        floor_wait: MAX_WAIT,
        ..settled()
    };
    windows(&mut g, 4, 80_000);
    assert_eq!(g.permille, 1200, "a raised floor holds the trial up");
}

#[test]
fn windows_that_lost_more_than_a_queue_can_start_no_trial() {
    let mut g = settled();
    windows(&mut g, 4, 280_001);
    assert_eq!(
        (g.permille, g.trial),
        (1250, None),
        "1250 x 0.719999 is 899"
    );
    windows(&mut g, 1, 280_000);
    assert_eq!(
        g.permille, 1050,
        "the mean, cut to a whole part per million, is 28 percent: 900, tried, at the floor"
    );

    let mut g = lowered(1100);
    windows(&mut g, 4, 190_000);
    assert_eq!((g.permille, g.trial), (1100, None), "1100 x 0.81 is 891");
}

#[test]
fn a_lower_gain_is_kept_when_four_windows_lose_less_than_any_before_and_no_more_than_the_middle() {
    // 1250 at 8 percent carried 1150, so at 1150 the queue rule predicts no loss and the middle is
    // 4 percent.
    let mut g = settled();
    g.backoff = 64;
    windows(&mut g, 4, 80_000);
    windows(&mut g, 2, 300_000);
    assert_eq!(
        (g.permille, g.trial.map(|t| (t.windows, t.judged_ppm))),
        (1150, Some((2, 0))),
        "the first two windows are left out"
    );
    windows(&mut g, 3, 40_000);
    assert_eq!(g.trial.map(|t| t.windows), Some(5), "still on trial");
    windows(&mut g, 1, 40_000);
    assert_eq!(g.trial, None);
    assert_eq!(g.permille, 1150, "kept");
    assert_eq!(
        g.backoff, FIRST_BACKOFF,
        "a kept gain starts the backoff again"
    );
    assert_eq!(g.up_wait, FIRST_HOLD);
    assert_eq!(
        g.settle, SETTLE_INTERVALS,
        "set by the change, not by keeping it"
    );

    // The sum of the four one part per million above four times the middle.
    let mut g = settled();
    windows(&mut g, 4, 80_000);
    windows(&mut g, 5, 40_000);
    windows(&mut g, 1, 40_001);
    assert_eq!((g.permille, g.trial), (1250, None), "refused");

    // 1250 at 20 percent carried 1000. At the floor, 1050, the rule predicts 1 - 1000/1050, 4.762
    // percent, and the middle is 12.381 percent.
    let mut g = settled();
    windows(&mut g, 4, 200_000);
    windows(&mut g, 6, 123_810);
    assert_eq!((g.trial, g.permille), (None, 1050));
}

#[test]
fn a_lower_gain_is_refused_by_the_first_judged_window_that_does_not_lose_less() {
    let before = [50_000, 110_000, 80_000, 80_000];
    let tried = || {
        let mut g = settled();
        for loss_ppm in before {
            g.on_window(loss_ppm, ESTIMATE, false);
        }
        assert_eq!(g.permille, 1150);
        windows(&mut g, 2, 0);
        g
    };
    let mut g = tried();
    windows(&mut g, 1, 49_999);
    assert_eq!(g.permille, 1150, "under the lowest of the four: on trial");
    let mut g = tried();
    windows(&mut g, 1, 50_000);
    assert_eq!(
        (g.permille, g.trial),
        (1250, None),
        "the lowest of the four again: refused at once"
    );
    let mut g = tried();
    windows(&mut g, 3, 0);
    windows(&mut g, 1, 50_000);
    assert_eq!(
        (g.permille, g.trial),
        (1250, None),
        "the last one decides too"
    );
}

#[test]
fn a_refused_lower_gain_waits_sixteen_windows_and_the_wait_doubles() {
    let mut g = settled();
    windows(&mut g, 4, 20_000);
    assert_eq!(g.permille, 1225, "1250 x 0.98");
    windows(&mut g, 2, 20_000);
    assert_eq!(g.permille, 1225, "left out");
    windows(&mut g, 1, 20_000);
    assert_eq!((g.permille, g.trial), (1250, None), "random loss: refused");
    assert_eq!((g.down_wait, g.backoff), (16, 32));
    assert_eq!(g.settle, SETTLE_INTERVALS);

    for _ in 0..15 {
        windows(&mut g, 1, 20_000);
        assert_eq!(g.permille, 1250, "no trial during the wait");
    }
    windows(&mut g, 1, 20_000);
    assert_eq!(g.permille, 1225, "the sixteenth window after the refusal");
    windows(&mut g, 3, 20_000);
    assert_eq!((g.permille, g.down_wait, g.backoff), (1250, 32, 64));

    g.backoff = MAX_WAIT;
    g.down_wait = 0;
    windows(&mut g, 4, 20_000);
    assert_eq!(g.permille, 1225, "the four windows since the refusal");
    windows(&mut g, 3, 20_000);
    assert_eq!((g.down_wait, g.backoff), (MAX_WAIT, MAX_WAIT));
}

#[test]
fn a_lowered_gain_is_tried_one_step_higher_after_the_hold() {
    let mut g = lowered(1100);
    for _ in 0..15 {
        g.on_window(0, ESTIMATE, false);
        assert_eq!((g.permille, g.trial), (1100, None));
    }
    g.on_window(5_000, ESTIMATE, false);
    assert_eq!(g.permille, 1150);
    assert_eq!(
        g.trial,
        Some(Trial {
            from: 1100,
            loss_ppm: 5_000,
            lowest_ppm: 0,
            windows: 0,
            judged_ppm: 0
        })
    );

    let mut g = lowered(1225);
    g.up_wait = 1;
    g.on_window(0, ESTIMATE, false);
    assert_eq!(g.permille, 1250, "never above 1.25");

    let mut g = settled();
    for _ in 0..40 {
        g.on_window(0, ESTIMATE, false);
    }
    assert_eq!(
        (g.permille, g.trial, g.up_wait),
        (1250, None, FIRST_HOLD),
        "nothing to raise at 1.25"
    );
}

#[test]
fn a_higher_gain_is_refused_when_the_loss_reaches_the_middle_and_the_hold_doubles() {
    // 1100 without loss carried 1100. At 1150 the rule predicts 1 - 1100/1150, 4.3479 percent, and
    // the middle is 2.1739 percent.
    let tried = || {
        let mut g = lowered(1100);
        g.up_wait = 1;
        g.on_window(0, ESTIMATE, false);
        g
    };
    let mut g = tried();
    g.on_window(21_739, ESTIMATE, false);
    assert_eq!(
        (g.permille, g.trial),
        (1100, None),
        "the queue is still short"
    );
    assert_eq!((g.hold, g.up_wait), (32, 32));

    let mut g = tried();
    g.on_window(21_738, ESTIMATE, false);
    assert_eq!((g.permille, g.trial), (1150, None), "kept");
    assert_eq!((g.hold, g.up_wait), (16, 16));

    let mut g = tried();
    g.hold = MAX_WAIT;
    g.on_window(21_739, ESTIMATE, false);
    assert_eq!((g.hold, g.up_wait), (MAX_WAIT, MAX_WAIT));
}

#[test]
fn a_gain_back_at_the_top_starts_the_hold_again() {
    let mut g = lowered(1225);
    g.hold = 64;
    g.up_wait = 1;
    g.on_window(0, ESTIMATE, false);
    assert_eq!(g.permille, 1250);
    g.on_window(0, ESTIMATE, false);
    assert_eq!((g.trial, g.hold), (None, FIRST_HOLD));
}

#[test]
fn a_lowered_gain_is_given_up_when_the_estimate_falls_under_three_quarters() {
    let mut g = lowered(1100);
    g.on_window(0, ESTIMATE + 4, false);
    assert_eq!(g.reference, ESTIMATE + 4, "the reference is the highest");
    g.on_window(0, 13_500_003, false);
    assert_eq!(g.permille, 1100, "exactly three quarters holds");
    g.on_window(0, 13_500_002, false);
    assert_eq!(g.permille, 1250, "given up");
    assert_eq!(g.floor, 1150, "no later trial goes that low");
    assert_eq!((g.down_wait, g.backoff), (16, 32));
    assert_eq!(g.hold, FIRST_HOLD);

    // The guard also ends a trial, and its floor never passes 1.25.
    let mut g = settled();
    windows(&mut g, 4, 20_000);
    g.on_window(0, ESTIMATE / 2, false);
    assert_eq!((g.permille, g.trial, g.floor), (1250, None, 1250));
    g.down_wait = 0;
    windows(&mut g, 4, 200_000);
    assert_eq!(g.permille, 1250, "with the floor at 1.25 nothing is tried");

    // At 1.25 there is no guard: the reference is taken when a trial starts.
    let mut g = Gain {
        reference: ESTIMATE,
        ..settled()
    };
    g.on_window(0, 1, false);
    assert_eq!((g.permille, g.floor), (1250, 1050));
    for _ in 0..4 {
        g.on_window(80_000, 1_000, false);
    }
    assert_eq!((g.permille, g.reference), (1150, 1_000));
}

#[test]
fn a_loss_window_is_four_settled_intervals_and_2000_packets() {
    let mut g = Gain::default();
    for _ in 0..8 {
        gain_interval(&mut g, 0, 9_000_000);
        assert_eq!(g.permille, 1250, "eight intervals after a startup");
    }
    assert_eq!((g.acked, g.lost, g.intervals, g.settle), (0, 0, 0, 0));
    for _ in 0..3 {
        gain_interval(&mut g, 588_000, 12_000);
    }
    assert_eq!((g.permille, g.intervals), (1250, 3), "three intervals");
    gain_interval(&mut g, 588_000, 12_000);
    assert_eq!((g.acked, g.lost, g.intervals), (0, 0, 0), "a new window");
    assert_eq!(
        (g.recent_len, g.recent[TRIAL_WINDOWS - 1]),
        (1, 20_000),
        "2 percent of 2.4 MB lost"
    );
    for _ in 0..12 {
        gain_interval(&mut g, 588_000, 12_000);
    }
    assert_eq!(g.permille, 1225, "four such windows");

    let mut g = settled();
    for _ in 0..4 {
        gain_interval(&mut g, 480_000, 100_000);
    }
    assert_eq!(
        (g.permille, g.intervals),
        (1250, 4),
        "2.32 MB is under 2000 packets"
    );
    gain_interval(&mut g, 79_999, 0);
    assert_eq!(g.recent_len, 0, "one byte short");
    gain_interval(&mut g, 1, 0);
    assert_eq!(
        (g.recent_len, g.recent[TRIAL_WINDOWS - 1]),
        (1, 166_666),
        "0.4 MB of 2.4 MB lost"
    );
}

#[test]
fn a_probe_leaves_its_intervals_and_the_two_after_it_out_of_the_loss_window() {
    let mut g = settled();
    for _ in 0..3 {
        gain_interval(&mut g, 600_000, 200_000);
    }
    g.on_interval((600_000, 200_000), true, false, ESTIMATE, PACKETS, 0);
    assert_eq!((g.permille, g.intervals, g.acked, g.lost), (1250, 0, 0, 0));
    assert_eq!(g.settle, SETTLE_INTERVALS);
    for _ in 0..5 {
        gain_interval(&mut g, 600_000, 200_000);
    }
    assert_eq!(g.recent_len, 0, "two settle intervals and three counted");
    gain_interval(&mut g, 600_000, 200_000);
    assert_eq!((g.recent_len, g.recent[TRIAL_WINDOWS - 1]), (1, 250_000));
}

#[test]
fn a_connection_too_slow_for_a_loss_window_goes_back_to_the_top() {
    let mut g = lowered(1100);
    g.trial = Some(Trial {
        from: 1150,
        loss_ppm: 50_000,
        lowest_ppm: 40_000,
        windows: 3,
        judged_ppm: 0,
    });
    for _ in 0..31 {
        gain_interval(&mut g, 1_000, 1_000);
    }
    assert_eq!((g.permille, g.intervals), (1100, 31));
    gain_interval(&mut g, 1_000, 1_000);
    assert_eq!((g.permille, g.trial, g.intervals), (1250, None, 0));
    assert_eq!((g.acked, g.lost), (0, 0));

    let mut g = settled();
    for _ in 0..32 {
        gain_interval(&mut g, 1_000, 1_000);
    }
    assert_eq!(g, settled(), "at 1.25 the window is only dropped");

    // The windows before it are dropped as well: a later one would be measured against a transfer
    // that has ended.
    let mut g = settled();
    windows(&mut g, 3, 80_000);
    assert_eq!(g.recent_len, 3);
    for _ in 0..32 {
        gain_interval(&mut g, 1_000, 1_000);
    }
    assert_eq!((g.permille, g.recent_len), (1250, 0));
    windows(&mut g, 1, 80_000);
    assert_eq!((g.permille, g.trial), (1250, None));
}

/// A refused trial of 1.25 itself doubles the hold like any other.
#[test]
fn a_refused_trial_of_the_top_gain_doubles_the_hold() {
    let mut g = lowered(1225);
    g.hold = 64;
    g.up_wait = 1;
    g.on_window(0, ESTIMATE, false);
    assert_eq!(
        (g.permille, g.hold),
        (1250, 64),
        "on trial: the hold stands"
    );
    g.on_window(30_000, ESTIMATE, false);
    assert_eq!((g.permille, g.hold, g.up_wait), (1225, 128, 128));
}

#[test]
fn a_connection_too_slow_for_a_loss_window_drops_a_trial_of_the_top_gain() {
    let mut g = lowered(1200);
    g.hold = 64;
    g.up_wait = 1;
    g.on_window(0, ESTIMATE, false);
    assert!(g.trial.is_some() && g.permille == 1250);
    g.settle = 0;
    for _ in 0..32 {
        gain_interval(&mut g, 1_000, 0);
    }
    assert_eq!((g.permille, g.trial, g.hold), (1250, None, FIRST_HOLD));
}

#[test]
fn a_floor_the_guard_raised_comes_down_a_step_every_256_windows() {
    let mut g = lowered(1100);
    g.on_window(0, ESTIMATE / 2, false);
    assert_eq!((g.floor, g.floor_wait), (1150, MAX_WAIT));
    for _ in 0..255 {
        g.on_window(0, ESTIMATE, false);
    }
    assert_eq!(g.floor, 1150);
    g.on_window(0, ESTIMATE, false);
    assert_eq!((g.floor, g.floor_wait), (1100, MAX_WAIT));
    for _ in 0..256 {
        g.on_window(0, ESTIMATE, false);
    }
    assert_eq!(g.floor, 1050, "back at the lowest gain");
    for _ in 0..600 {
        g.on_window(0, ESTIMATE, false);
    }
    assert_eq!(g.floor, 1050, "and never under it");
    assert_eq!(g.permille, 1250);
}

#[test]
fn a_mostly_app_limited_window_can_refuse_a_higher_gain_and_cannot_keep_one() {
    let mut g = lowered(1100);
    for _ in 0..40 {
        g.on_window(0, ESTIMATE, true);
    }
    assert_eq!(
        (g.permille, g.up_wait),
        (1100, FIRST_HOLD),
        "no count towards the hold"
    );

    g.up_wait = 1;
    g.on_window(0, ESTIMATE, false);
    assert_eq!(g.permille, 1150, "on trial");
    g.on_window(0, ESTIMATE, true);
    assert_eq!(g.permille, 1150);
    assert!(
        g.trial.is_some(),
        "not kept on a window that did not fill the queue"
    );
    g.on_window(21_739, ESTIMATE, true);
    assert_eq!((g.permille, g.trial), (1100, None), "refused all the same");

    // Lowering does not wait for a window that is not app-limited: behind a short queue nearly half
    // of all intervals are app-limited.
    let mut g = settled();
    for _ in 0..4 {
        g.on_window(80_000, ESTIMATE, true);
    }
    assert_eq!(g.permille, 1150);
    for _ in 0..6 {
        g.on_window(0, ESTIMATE, true);
    }
    assert_eq!((g.permille, g.trial), (1150, None), "kept");
}

#[test]
fn a_loss_window_is_mostly_app_limited_when_over_half_of_its_intervals_are() {
    let run = |limited: u8| {
        let mut g = lowered(1100);
        g.up_wait = 1;
        for i in 0..4 {
            g.on_interval((600_000, 0), false, i < limited, ESTIMATE, PACKETS, 0);
        }
        g.permille
    };
    assert_eq!(run(2), 1150, "half: the window counts towards the hold");
    assert_eq!(run(3), 1100, "three of four: it does not");

    // A window that needs eight intervals for its packets.
    let long = |limited: u8| {
        let mut g = lowered(1100);
        g.up_wait = 1;
        for i in 0..8 {
            g.on_interval((300_000, 0), false, i < limited, ESTIMATE, PACKETS, 0);
        }
        g.permille
    };
    assert_eq!(long(4), 1150, "half of eight");
    assert_eq!(long(5), 1100, "five of eight");
}

#[test]
fn a_probe_does_not_shorten_the_intervals_left_out_after_a_startup() {
    let mut g = Gain::default();
    gain_interval(&mut g, 0, 0);
    g.on_interval((0, 0), true, false, ESTIMATE, PACKETS, 0);
    assert_eq!(g.settle, 7);
    let mut g = settled();
    g.on_interval((0, 0), true, false, ESTIMATE, PACKETS, 0);
    assert_eq!(g.settle, SETTLE_INTERVALS);
}

/// The loss window's 2000 packets are packets of the current MTU.
#[test]
fn the_loss_window_counts_packets_of_the_current_mtu() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.mtu = 1400;
    c.gain = settled();
    end_acks(&mut c, t0, false);
    let mut t = t0;
    // 2000 packets of 1400 bytes are 2.8 MB. Each interval acknowledges 0.65 MB and loses 0.05 MB,
    // so the window closes with the fourth.
    for _ in 0..3 {
        c.on_congestion_event(t, t - MIN_RTT, false, 50_000);
        t = interval(&mut c, t, 6_500_000, false);
    }
    assert_eq!((c.gain.permille, c.gain.intervals), (1250, 3));
    c.on_congestion_event(t, t - MIN_RTT, false, 50_000);
    t = interval(&mut c, t, 6_500_000, false);
    assert_eq!(c.gain.recent_len, 1, "a window");
    for _ in 0..12 {
        c.on_congestion_event(t, t - MIN_RTT, false, 50_000);
        t = interval(&mut c, t, 6_500_000, false);
    }
    assert_eq!(c.gain.permille, 1160, "1250 x (1 - 0.2 / 2.8)");

    let mut c = estimated(t0);
    c.mtu = 1500;
    c.gain = settled();
    end_acks(&mut c, t, false);
    for _ in 0..4 {
        c.on_congestion_event(t, t - MIN_RTT, false, 50_000);
        t = interval(&mut c, t, 6_500_000, false);
    }
    assert_eq!(
        (c.gain.recent_len, c.gain.intervals),
        (0, 4),
        "2.8 MB is under 2000 packets of 1500"
    );
}

/// The controller feeds the loss windows from its ACKs and losses, and its cap follows the gain.
#[test]
fn the_stored_window_follows_the_steady_gain() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.mtu = 1200;
    c.gain = settled();
    end_acks(&mut c, t0, false);
    let mut t = t0;
    // Three loss windows of four intervals and three intervals of the fourth.
    for _ in 0..15 {
        c.on_congestion_event(t, t - MIN_RTT, false, 125_000);
        t = interval(&mut c, t, BANDWIDTH, false);
        assert_eq!(c.cap, Some(1_125_000), "1.25 x 15 MB/s x 60 ms");
    }
    c.on_congestion_event(t, t - MIN_RTT, false, 125_000);
    interval(&mut c, t, BANDWIDTH, false);
    // 125 kB lost for 1.5 MB acknowledged is 7.6923 percent.
    assert_eq!(c.gain.permille, 1153, "1250 x 0.923077");
    assert_eq!(c.cap, Some(1_037_700), "1.153 x 15 MB/s x 60 ms");
}

#[test]
fn the_gain_starts_again_when_the_startup_gain_returns() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    end_acks(&mut c, t0, false);
    c.gain = lowered(1100);
    c.gain.floor = 1150;
    let t = interval(&mut c, t0, BANDWIDTH, false);
    assert_eq!(c.gain.permille, 1100, "kept while the startup has ended");
    c.startup.ended = false;
    interval(&mut c, t, BANDWIDTH, false);
    assert_eq!(c.gain, Gain::default());
}

/// The record counts each firing of the guard. 2000 packets of 1200 bytes are 2.4 MB, so four
/// intervals at 15 MB/s close a loss window. Its estimate of 15 MB/s is under three quarters of a
/// reference of 30 MB/s and above three quarters of one of 18 MB/s.
#[test]
fn the_record_counts_each_firing_of_the_guard() {
    let run = |reference: u64| {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        end_acks(&mut c, t0, false);
        c.gain = Gain {
            reference,
            ..lowered(1100)
        };
        let mut t = t0;
        for _ in 0..4 {
            t = interval(&mut c, t, BANDWIDTH, false);
        }
        let fired = (c.gain.permille, c.record().gain_guard_firings);
        // The windows after it add nothing: at 1.25 there is no guard, and at 1.1 the estimate
        // holds.
        for _ in 0..12 {
            t = interval(&mut c, t, BANDWIDTH, false);
        }
        assert_eq!(
            c.record().gain_guard_firings,
            fired.1,
            "one count per firing"
        );
        // A startup sets the gain back to its default and leaves the count.
        c.startup.ended = false;
        interval(&mut c, t, BANDWIDTH, false);
        assert_eq!(c.gain, Gain::default());
        assert_eq!(
            c.record().gain_guard_firings,
            fired.1,
            "kept past a startup"
        );
        fired
    };
    assert_eq!(run(2 * BANDWIDTH), (1250, 1), "the estimate fell: fired");
    assert_eq!(run(ESTIMATE), (1100, 0), "the estimate held: no firing");
}

/// A probe's intervals count as probing for the gain as well.
#[test]
fn a_probe_restarts_the_controllers_loss_window() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    end_acks(&mut c, t0, false);
    c.gain.settle = 0;
    let t = interval(&mut c, t0, BANDWIDTH, false);
    assert_eq!(c.gain.intervals, 1);
    c.probe = Some(Probe {
        min: MIN_RTT,
        phase: crate::congestion::min_rtt::ProbePhase::Draining,
    });
    interval(&mut c, t, BANDWIDTH, false);
    assert_eq!((c.gain.intervals, c.gain.settle), (0, SETTLE_INTERVALS));
}
