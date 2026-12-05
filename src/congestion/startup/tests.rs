use std::time::Instant;

use crate::congestion::Bbr;
use crate::congestion::rate::SAMPLES;
use crate::congestion::test_support::{
    BANDWIDTH, FLOOR, MIN_RTT, end_acks, interval, share_interval, starting,
};
use crate::quicapi::congestion::Controller;

#[test]
fn a_new_connection_uses_the_startup_gain_until_three_samples_have_not_grown_by_a_quarter() {
    let mut c = starting();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    t = interval(&mut c, t, 1_000_000, false);
    assert_eq!(c.cap(), Some(FLOOR), "2.885 x 60 kB is below the floor");
    for rate in [10_000_000, 20_000_000, 40_000_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert_eq!(c.cap(), Some(6_924_000), "2.885 x 40 MB/s x 60 ms");

    // Two samples below 1.25 x 40 MB/s, then one exactly at it.
    t = interval(&mut c, t, 49_000_000, false);
    t = interval(&mut c, t, 49_000_000, false);
    t = interval(&mut c, t, 50_000_000, false);
    assert!(!c.startup.ended, "a rise of exactly a quarter is growth");
    assert_eq!(c.cap(), Some(8_655_000), "2.885 x 50 MB/s x 60 ms");

    t = interval(&mut c, t, 62_000_000, false);
    t = interval(&mut c, t, 62_000_000, false);
    for _ in 0..SAMPLES {
        t = interval(&mut c, t, 1_000_000, true);
    }
    assert!(
        !c.startup.ended,
        "app-limited samples are not part of the test"
    );
    t = interval(&mut c, t, 62_000_000, false);
    assert!(c.startup.ended, "the third sample below 62.5 MB/s");
    assert_eq!(c.cap(), Some(4_650_000), "1.25 x 62 MB/s x 60 ms");

    interval(&mut c, t, 200_000_000, false);
    assert_eq!(
        c.cap(),
        Some(15_000_000),
        "growth does not bring the startup back"
    );
}
#[test]
fn a_congestion_event_without_growth_ends_the_startup_even_when_app_limited() {
    let mut c = starting();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    t = interval(&mut c, t, 10_000_000, false);

    c.on_congestion_event(t, t - MIN_RTT, false, 1200);
    t = interval(&mut c, t, 20_000_000, true);
    assert!(
        !c.startup.ended,
        "loss while the estimate grows by a quarter"
    );

    t = interval(&mut c, t, 20_000_000, false);
    assert!(
        !c.startup.ended,
        "the event belonged to the previous interval"
    );

    // An ECN mark arrives as a congestion event with no lost bytes.
    c.on_congestion_event(t, t - MIN_RTT, false, 0);
    interval(&mut c, t, 20_000_000, true);
    assert!(c.startup.ended);
    assert_eq!(c.cap(), Some(1_500_000), "1.25 x 20 MB/s x 60 ms");
}
/// Runs one sample interval like [`interval`] that also loses a quarter
/// of the bytes it acknowledges, a fifth of all its bytes.
fn lossy_interval(c: &mut Bbr, start: Instant, rate: u64) -> Instant {
    share_interval(c, start, rate, 200_000)
}
#[test]
fn a_first_startup_ends_as_it_did_before_the_base_loss() {
    for before in [false, true] {
        let mut c = starting();
        if before {
            c.before_base_loss();
        }
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        for rate in [10_000_000, 20_000_000, 40_000_000] {
            t = lossy_interval(&mut c, t, rate);
            assert!(!c.startup.ended, "growth");
        }
        c.on_congestion_event(t, t - MIN_RTT, false, 1200);
        interval(&mut c, t, 40_000_000, false);
        assert!(
            c.startup.ended,
            "with no base loss read, any lost byte in an interval without growth ends it"
        );
    }
}
#[test]
fn with_a_base_loss_the_startup_ends_above_one_and_a_half_times_it() {
    let mut c = starting();
    c.base.push(200_000);
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    for rate in [10_000_000, 20_000_000, 40_000_000] {
        t = lossy_interval(&mut c, t, rate);
    }
    t = share_interval(&mut c, t, 40_000_000, 290_000);
    assert!(!c.startup.ended, "29 percent is not above 1.5 x 20 percent");
    share_interval(&mut c, t, 40_000_000, 310_000);
    assert!(c.startup.ended, "31 percent is");
}
/// A startup whose first interval acknowledges `first` bytes and grows
/// the estimate from nothing, and whose second acknowledges `second`
/// bytes, does not grow it by a quarter, and has a congestion event that
/// loses `lost` bytes, an ECN mark when `lost` is zero.
fn two_intervals(first: u64, second: u64, lost: u64, app_limited: bool) -> Bbr {
    let mut c = starting();
    let mut t = Instant::now();
    end_acks(&mut c, t, app_limited);
    if app_limited {
        // An app-limited interval runs the test only with a congestion
        // event.
        c.on_congestion_event(t, t - MIN_RTT, false, 0);
    }
    t = interval(&mut c, t, first * 10, app_limited);
    assert!(!c.startup.ended, "growth");
    c.on_congestion_event(t, t - MIN_RTT, false, lost);
    interval(&mut c, t, second * 10, app_limited);
    c
}
#[test]
fn a_loss_ends_the_startup_only_once_it_has_counted_100_packets() {
    // 100 packets of 1200 bytes are 120 kB.
    let c = two_intervals(50_000, 50_000, 18_800, false);
    assert!(!c.startup.ended, "118.8 kB counted, 99 packets");
    let c = two_intervals(50_000, 50_000, 20_000, false);
    assert!(c.startup.ended, "120 kB counted, 100 packets");
}
#[test]
fn an_ecn_mark_ends_the_startup_only_once_it_has_counted_100_packets() {
    let c = two_intervals(59_400, 59_400, 0, false);
    assert!(!c.startup.ended, "99 packets");
    let c = two_intervals(59_400, 60_600, 0, false);
    assert!(c.startup.ended, "100 packets");
    // A handshake: app-limited intervals of a few packets, the second
    // with a mark.
    let c = two_intervals(2_400, 2_400, 0, true);
    assert!(!c.startup.ended, "a marked handshake");
}
#[test]
fn three_intervals_without_growth_end_a_startup_under_100_packets() {
    let mut c = starting();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    // 1 kB per interval.
    for _ in 0..3 {
        t = interval(&mut c, t, 10_000, false);
        assert!(!c.startup.ended);
    }
    interval(&mut c, t, 10_000, false);
    assert!(c.startup.ended, "three samples without growth, on 4 kB");
}
/// A controller whose startup ended at 15 MB/s by three samples without
/// growth, and whose estimate has since fallen to `rate` through ten
/// intervals at that rate. Returns it and when its last interval ended.
fn fallen_to(rate: u64) -> (Bbr, Instant) {
    let mut c = starting();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    for _ in 0..4 {
        t = interval(&mut c, t, BANDWIDTH, false);
    }
    assert!(c.startup.ended, "three samples without growth");
    for _ in 0..SAMPLES {
        t = interval(&mut c, t, rate, false);
    }
    assert_eq!(c.rate.max(), Some(rate));
    (c, t)
}
#[test]
fn the_startup_gain_returns_after_three_rises_from_below_half_the_peak() {
    let (mut c, mut t) = fallen_to(2_000_000);
    t = interval(&mut c, t, 2_200_000, false);
    // An app-limited sample in the run neither counts nor breaks it.
    t = interval(&mut c, t, 1_000_000, true);
    t = interval(&mut c, t, 2_400_000, false);
    assert!(c.startup.ended, "two rises");
    assert_eq!(
        c.cap(),
        Some(240_000),
        "1.25 x 2.4 MB/s x 60 ms is below the floor"
    );

    t = interval(&mut c, t, 4_000_000, false);
    assert!(!c.startup.ended, "the third rise");
    assert_eq!(c.cap(), Some(692_400), "2.885 x 4 MB/s x 60 ms");

    // It ends by the rules of the first startup: three samples in a row
    // without a rise of a quarter since the estimate last grew.
    t = interval(&mut c, t, 10_000_000, false);
    for _ in 0..2 {
        t = interval(&mut c, t, 12_000_000, false);
    }
    assert!(!c.startup.ended, "10 MB/s grew, 12 MB/s twice did not");
    t = interval(&mut c, t, 12_000_000, false);
    assert!(c.startup.ended);
    assert_eq!(c.cap(), Some(900_000), "1.25 x 12 MB/s x 60 ms");

    // And it can return again after the next fall.
    for _ in 0..SAMPLES {
        t = interval(&mut c, t, 1_000_000, false);
    }
    for rate in [1_100_000, 1_200_000, 1_300_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert!(!c.startup.ended, "15 MB/s is still the peak");
}
#[test]
fn the_startup_gain_does_not_return_without_a_fall_below_half_or_three_rises_in_a_row() {
    // From 8 MB/s, above half of the 15 MB/s peak, three rises.
    let (mut c, mut t) = fallen_to(8_000_000);
    for rate in [10_000_000, 12_500_000, 16_000_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert!(c.startup.ended, "the estimate had not fallen to half");

    // From 2 MB/s, a run of rises broken by a sample that does not raise
    // the estimate.
    let (mut c, mut t) = fallen_to(2_000_000);
    for rate in [3_000_000, 4_000_000, 3_900_000, 5_000_000, 6_000_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert!(c.startup.ended, "3.9 MB/s leaves the estimate at 4 MB/s");
    interval(&mut c, t, 7_000_000, false);
    assert!(
        !c.startup.ended,
        "5, 6 and 7 MB/s are three rises from below 7.5 MB/s"
    );

    // The rise has to start below half the peak, not at it.
    let (mut c, mut t) = fallen_to(6_000_000);
    for rate in [7_000_000, 7_500_000, 8_000_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert!(c.startup.ended, "the third rise starts at 7.5 MB/s");

    // App-limited samples alone never bring it back.
    let (mut c, mut t) = fallen_to(2_000_000);
    for rate in [3_000_000, 4_000_000, 5_000_000, 7_000_000] {
        t = interval(&mut c, t, rate, true);
    }
    assert!(c.startup.ended);
}
#[test]
fn a_returned_startup_keeps_the_peak_and_the_last_estimate() {
    // The peak stays at 15 MB/s: after the returned startup has ended at
    // 5 MB/s, three rises below 7.5 MB/s bring it back again.
    let (mut c, mut t) = fallen_to(2_000_000);
    for rate in [3_000_000, 4_000_000, 5_000_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert!(!c.startup.ended);
    for _ in 0..3 {
        t = interval(&mut c, t, 5_000_000, false);
    }
    assert!(c.startup.ended, "three samples without growth");
    for rate in [5_500_000, 6_000_000, 6_500_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert!(!c.startup.ended, "15 MB/s is still the peak");

    // The last estimate is the one the startup returned at: when only an
    // app-limited interval follows before it ends, a sample that leaves
    // the estimate at 5 MB/s is not a rise.
    let (mut c, mut t) = fallen_to(2_000_000);
    for rate in [3_000_000, 4_000_000, 5_000_000] {
        t = interval(&mut c, t, rate, false);
    }
    c.on_congestion_event(t, t - MIN_RTT, false, 1200);
    t = interval(&mut c, t, 5_000_000, true);
    assert!(c.startup.ended);
    for rate in [5_000_000, 5_500_000, 6_000_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert!(c.startup.ended, "two rises, not three");
}
#[test]
fn a_congestion_event_without_growth_ends_a_returned_startup() {
    let (mut c, mut t) = fallen_to(2_000_000);
    for rate in [3_000_000, 4_000_000, 5_000_000] {
        t = interval(&mut c, t, rate, false);
    }
    assert!(!c.startup.ended);
    c.on_congestion_event(t, t - MIN_RTT, false, 1200);
    interval(&mut c, t, 5_500_000, true);
    assert!(c.startup.ended);
}
