use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use super::*;
use crate::congestion::gain::CWND_GAIN_PERMILLE;
use crate::congestion::test_support::{
    BANDWIDTH, MIN_RTT, SRTT, ack, end_acks, estimated, interval, ms, share_interval, starting,
};
use crate::quicapi::congestion::Controller;

#[test]
fn a_startup_that_lost_five_percent_starts_the_first_probe_at_the_next_ack() {
    // A startup that loses `ppm` of its bytes and ends at its first interval without growth, with
    // `reading` kept or not.
    let ended = |ppm: u64, reading: bool| {
        let mut c = starting();
        if reading {
            c.base.push(0);
        }
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        for rate in [10_000_000, 20_000_000, 40_000_000, 40_000_000] {
            t = share_interval(&mut c, t, rate, ppm);
        }
        assert!(c.startup.ended);
        (c, t)
    };

    let (mut c, t) = ended(51_000, false);
    assert!(c.probes.probe_due);
    ack(&mut c, t + ms(1), ms(70), 0, true);
    assert!(c.probe.is_none(), "an app-limited ACK does not start it");
    ack(&mut c, t + ms(2), ms(70), 0, false);
    assert!(c.probe.is_some(), "the next ACK does, 10 s early");
    assert!(!c.probes.probe_due);

    let (c, _) = ended(49_000, false);
    assert!(
        !c.probes.probe_due,
        "4.9 percent waits for the minimum RTT to expire"
    );
    let (c, _) = ended(51_000, true);
    assert!(!c.probes.probe_due, "a reading is kept");
}

/// Closes one reading on `c`: a probe entered at `t` after a round trip of 100 ms in which 150 kB
/// arrived, holding its window for 200 ms from 10 ms after it, with `acked` bytes arriving and
/// `lost` lost, a ratio under 0.75. Returns when it closed.
fn reading(c: &mut Bbr, t: Instant, acked: u64, lost: u64) -> Instant {
    c.base.enter(t, ms(100));
    c.base.on_ack(t - ms(50), 150_000);
    c.base.begin(t + ms(10));
    c.base.span_ends(t + ms(210));
    c.base.on_ack(t + ms(10), acked);
    c.base.on_loss(t + ms(10), lost);
    let closed = t + ms(210) + SRTT * 2;
    end_acks(c, closed, false);
    closed
}

#[test]
fn a_first_reading_is_confirmed_by_a_probe_ten_intervals_later() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.startup.ended = true;
    let mut t = reading(&mut c, t0, 150_000, 30_000);
    assert_eq!(c.base.ppm(), 166_666);
    assert_eq!(
        c.probes.confirm,
        Some(CONFIRM_INTERVALS),
        "from zero to 16.7 percent"
    );
    for _ in 0..CONFIRM_INTERVALS - 1 {
        t = interval(&mut c, t, BANDWIDTH, false);
        assert!(!c.probes.probe_due);
    }
    // The next ACK would start the probe, so the interval is closed by hand.
    let end = t + SRTT;
    c.record_ack(end, end - MIN_RTT, BANDWIDTH / 10, false, SRTT);
    end_acks(&mut c, end, false);
    assert!(c.probes.probe_due, "the tenth interval");
    assert_eq!(c.probes.confirm, None, "once");

    // A further reading while the base loss is in force is not confirmed.
    let mut c = estimated(t0);
    c.startup.ended = true;
    c.base.push(200_000);
    reading(&mut c, t0, 150_000, 30_000);
    assert_eq!(c.probes.confirm, None, "not from zero");
    // Nor is a first reading under 5 percent.
    let mut c = estimated(t0);
    c.startup.ended = true;
    reading(&mut c, t0, 150_000, 6_000);
    assert_eq!(c.base.ppm(), 38_461);
    assert_eq!(c.probes.confirm, None, "3.8 percent");
}

#[test]
fn a_short_early_probe_makes_the_next_one_due_when_it_counted_a_quarter_reading_and_lost_five_percent()
 {
    // A startup that lost 5.1 percent, then its early probe, in which the packets sent while it
    // held its window had `acked` bytes acknowledged and `lost` bytes lost, and those sent in the
    // 60 ms before it was entered had `before` bytes acknowledged.
    let early = |before: u64, acked: u64, lost: u64| {
        let mut c = starting();
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        for rate in [10_000_000, 20_000_000, 40_000_000, 40_000_000] {
            t = share_interval(&mut c, t, rate, 51_000);
        }
        assert!(c.probes.repeat && c.probes.probe_due);
        let t1 = t + ms(2);
        ack(&mut c, t1, ms(70), 0, false);
        c.on_end_acks(t1, 0, false, None);
        assert!(
            c.probe.as_ref().is_some_and(|p| p.clock().is_some()),
            "drained"
        );
        assert!(!c.probes.probe_due);
        ack(&mut c, t1 + ms(50), ms(100), before, false);
        ack(&mut c, t1 + ms(100), MIN_RTT, acked, false);
        c.on_congestion_event(t1 + ms(100), t1 + ms(50), false, lost);
        end_acks(&mut c, t1 + ms(200), false);
        assert!(c.probe.is_none());
        end_acks(&mut c, t1 + ms(400), false);
        c
    };

    // As much arriving before as in the probe: a ratio of 0.3.
    let c = early(28_500, 28_500, 1_500);
    assert!(
        c.probes.probe_due && c.probes.repeat,
        "25 packets of 1200 bytes with 5 percent lost: the next is due"
    );
    let c = early(29_000, 29_000, 1_000);
    assert!(
        !c.probes.probe_due && !c.probes.repeat,
        "under 5 percent lost: the repeat ends"
    );
    let c = early(28_000, 28_000, 1_999);
    assert!(
        !c.probes.probe_due && !c.probes.repeat,
        "under 25 packets: one early probe"
    );
    let c = early(150_000, 150_000, 0);
    assert!(c.base.has_reading());
    assert!(
        !c.probes.probe_due && !c.probes.repeat,
        "a kept reading stops the repeat"
    );
    // A third as much arriving before: a ratio of 0.9.
    let c = early(9_500, 28_500, 1_500);
    assert!(matches!(
        c.last_closed,
        Some((_, Closed::Unverified { .. }))
    ));
    assert!(
        !c.probes.probe_due && !c.probes.repeat,
        "arrivals that did not fall end the repeat"
    );
}

#[test]
fn unprotected_transition_clears_stale_base_loss_and_arms_probe_in_steady_state() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.startup.ended = true;
    for _ in 0..4 {
        c.base.push(10_000);
    }
    c.probes.confirm = Some(5);
    assert_eq!(c.base.ppm(), 10_000);

    c.watch().note_unprotected_transition();
    end_acks(&mut c, t0 + SRTT, false);

    assert!(!c.base.has_reading(), "stale FEC-masked readings cleared");
    assert_eq!(c.base.ppm(), 0);
    assert_eq!(c.probes.confirm, None);
    assert!(
        c.probes.probe_due && c.probes.repeat,
        "early unprotected probe armed"
    );

    // Consuming the epoch once does not re-trigger on subsequent ACK batches.
    c.probes.probe_due = false;
    c.probes.repeat = false;
    end_acks(&mut c, t0 + 2 * SRTT, false);
    assert!(!c.probes.probe_due && !c.probes.repeat);
}

#[test]
fn unprotected_transition_mid_startup_waits_until_startup_ends() {
    let mut c = starting();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    t = share_interval(&mut c, t, 10_000_000, 10_000);
    // FEC cuts off during Startup while cumulative loss is still below 5 percent.
    c.watch().note_unprotected_transition();
    t = share_interval(&mut c, t, 20_000_000, 10_000);
    assert!(!c.startup.ended);
    assert!(!c.probes.probe_due, "must not probe mid-Startup");

    for rate in [40_000_000, 40_000_000, 40_000_000] {
        t = share_interval(&mut c, t, rate, 10_000);
    }
    assert!(c.startup.ended);
    assert!(
        c.startup.lost_ppm() < c.base.early_probe_ppm(),
        "startup loss alone would not have armed an early probe"
    );
    assert!(
        c.probes.probe_due && c.probes.repeat,
        "deferred unprotected transition arms early probe when Startup ends"
    );
}

#[test]
fn unprotected_transition_during_active_probe_waits_for_probe_to_finish() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.startup.ended = true;
    c.base.push(10_000);
    c.probes.probe_due = true;
    // Enter ProbeRTT on an ACK above min_rtt.
    let t1 = t0 + ms(20);
    ack(&mut c, t1, ms(70), 1200, false);
    c.on_end_acks(t1, 0, false, None);
    assert!(c.probe.is_some());
    assert!(!c.probes.probe_due);

    // Cutoff arrives mid-probe: probe continues and stale reading is not cleared yet.
    c.watch().note_unprotected_transition();
    end_acks(&mut c, t1 + ms(50), false);
    assert!(c.probe.is_some());
    assert!(c.base.has_reading());
    assert!(!c.probes.probe_due);

    // Once a packet sent during the probe is acknowledged and PROBE_TIME elapses, the probe ends,
    // the mixed reading is discarded, and a clean unprotected probe is armed immediately.
    ack(&mut c, t1 + ms(100), MIN_RTT, 1200, false);
    end_acks(&mut c, t1 + ms(250), false);
    assert!(c.probe.is_none());
    assert!(!c.base.has_reading());
    assert!(!c.base.open());
    assert!(c.probes.probe_due && c.probes.repeat);
}

/// Closes one `SRTT` interval on `c` with a single ACK carrying `rtt`, returning the end instant.
fn rtt_interval(
    c: &mut Bbr,
    start: Instant,
    rtt: Duration,
    rate: u64,
    app_limited: bool,
) -> Instant {
    let end = start + SRTT;
    ack(c, end, rtt, rate / 10, app_limited);
    end_acks(c, end, app_limited);
    end
}

#[test]
fn rtt_inflated_accounts_for_self_queue_base_loss_and_extremes() {
    // At gain = 1.25 and base_ppm = 0, the gain threshold is 1375 permille: 60 ms * 1.375 = 82.5 ms.
    let at_threshold = Duration::from_micros(82_500);
    assert!(!rtt_inflated(
        at_threshold,
        MIN_RTT,
        CWND_GAIN_PERMILLE,
        0,
        0,
        BANDWIDTH,
    ));
    assert!(rtt_inflated(
        at_threshold + Duration::from_nanos(1),
        MIN_RTT,
        CWND_GAIN_PERMILLE,
        0,
        0,
        BANDWIDTH,
    ));

    // At base_ppm = 200_000 (20 percent), surviving gain is 1250 * 1.05 = 1312 permille, plus 125
    // margin = 1437 permille: 60 ms * 1.437 = 86.22 ms.
    let loss_threshold = Duration::from_micros(86_220);
    assert!(!rtt_inflated(
        loss_threshold,
        MIN_RTT,
        CWND_GAIN_PERMILLE,
        200_000,
        0,
        BANDWIDTH,
    ));
    assert!(rtt_inflated(
        loss_threshold + Duration::from_nanos(1),
        MIN_RTT,
        CWND_GAIN_PERMILLE,
        200_000,
        0,
        BANDWIDTH,
    ));

    // Little's Law window-drain check: a 13 Mbit/s (1.625 MB/s) path held at the 240 kB floor
    // drains its own window in 147.7 ms (> 90.8 ms -> false), whereas a 32 Mbit/s path decayed to
    // 2.0 MB/s at 240 kB floor drains in 120 ms (<= 120 ms -> true).
    assert!(!rtt_inflated(
        Duration::from_micros(90_800),
        MIN_RTT,
        CWND_GAIN_PERMILLE,
        0,
        240_000,
        1_625_000,
    ));
    assert!(rtt_inflated(
        ms(120),
        MIN_RTT,
        CWND_GAIN_PERMILLE,
        0,
        240_000,
        2_000_000,
    ));

    // Zero min_rtt, zero estimate, samples at or below min_rtt, and extreme values never panic.
    assert!(!rtt_inflated(
        ms(100),
        Duration::ZERO,
        CWND_GAIN_PERMILLE,
        0,
        240_000,
        BANDWIDTH,
    ));
    assert!(!rtt_inflated(
        ms(120),
        MIN_RTT,
        CWND_GAIN_PERMILLE,
        0,
        240_000,
        0,
    ));
    assert!(!rtt_inflated(MIN_RTT, MIN_RTT, 0, 0, 0, BANDWIDTH));
    assert!(!rtt_inflated(
        Duration::MAX,
        Duration::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    ));
    assert!(rtt_inflated(
        Duration::MAX,
        Duration::from_nanos(1),
        CWND_GAIN_PERMILLE,
        0,
        0,
        1,
    ));
}

#[test]
fn eleven_inflated_steady_intervals_trigger_early_probe_well_before_lifetime() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    end_acks(&mut c, t0, false);
    // Close the initial MIN_RTT interval opened by `estimated(t0)` before RTT rises.
    let mut t = interval(&mut c, t0, BANDWIDTH, false);
    assert_eq!(c.inflation.streaks(), 0);

    // Ten inflated intervals are not enough (guarantees pre-drop rate::SAMPLES = 10 slots expire).
    for i in 1..INFLATION_INTERVALS {
        t = rtt_interval(&mut c, t, ms(120), BANDWIDTH, false);
        assert_eq!(c.inflation.streaks(), i);
        assert!(!c.probes.probe_due);
        assert!(c.probe.is_none());
    }

    // The 11th interval (~1.1 s after t0, ~8.9 s before MIN_RTT_LIFETIME) arms the early probe.
    t = rtt_interval(&mut c, t, ms(120), BANDWIDTH, false);
    assert!(t.duration_since(t0) < Duration::from_secs(2));
    assert!(c.probes.probe_due);
    assert!(c.inflation.probed());
    assert_eq!(c.inflation.streaks(), 0);

    // The next non-app-limited ACK enters ProbeRTT immediately.
    ack(&mut c, t + ms(2), ms(120), 1200, false);
    assert!(c.probe.is_some());
    assert!(!c.probes.probe_due);
}

#[test]
fn inflation_probe_fires_at_most_once_until_min_rtt_lowers() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    end_acks(&mut c, t0, false);
    let mut t = interval(&mut c, t0, BANDWIDTH, false);

    // Trigger the single early probe after 11 inflated intervals at 120 ms (> 82.5 ms).
    for _ in 0..INFLATION_INTERVALS {
        t = rtt_interval(&mut c, t, ms(120), BANDWIDTH, false);
    }
    assert!(c.probes.probe_due);

    // Complete ProbeRTT recording a raised min_rtt of 90 ms (e.g. competing CUBIC queue).
    let probe_start = t + ms(2);
    ack(&mut c, probe_start, ms(90), 1200, false);
    c.on_end_acks(probe_start, 0, false, None);
    assert!(c.probe.is_some());
    ack(&mut c, probe_start + ms(90), ms(90), 1200, false);
    end_acks(&mut c, probe_start + ms(200), false);
    assert!(c.probe.is_none());
    assert_eq!(c.min_rtt.map(|(min, _)| min), Some(ms(90)));
    assert!(
        c.inflation.probed(),
        "raising min_rtt must keep single-shot latch armed"
    );

    // Close the probe's base-loss reading so steady state resumes.
    t = probe_start + ms(200) + 2 * SRTT;
    end_acks(&mut c, t, false);
    assert!(!c.base.open());

    // Even 15 further inflated intervals at 130 ms (> 1.375 * 90 ms = 123.75 ms) do not re-arm
    // an early probe while min_rtt has not lowered.
    for _ in 0..15 {
        t = rtt_interval(&mut c, t, ms(130), BANDWIDTH, false);
        assert!(
            !c.probes.probe_due,
            "must not probe repeatedly against a standing competing-flow queue"
        );
    }

    // Lowering min_rtt (e.g. peer uplink ProbeRTT dip via 3 LowSamples arrivals) resets the latch.
    for offset in [2, 4, 6] {
        ack(&mut c, t + ms(offset), ms(60), 1200, false);
    }
    assert_eq!(c.min_rtt.map(|(min, _)| min), Some(ms(60)));
    assert!(!c.inflation.probed());
    // Finish the interval that carried the 60 ms dip before counting 11 inflated intervals.
    t = rtt_interval(&mut c, t, ms(60), BANDWIDTH, false);

    // After min_rtt lowered, 11 inflated intervals arm a fresh early probe.
    for _ in 0..INFLATION_INTERVALS {
        t = rtt_interval(&mut c, t, ms(120), BANDWIDTH, false);
    }
    assert!(c.probes.probe_due);
}

#[test]
fn uninflated_or_non_steady_interval_resets_streak_while_app_limited_inflated_holds() {
    let mut det = InflationProbe::default();
    for _ in 0..5 {
        assert!(!det.on_interval(true, false, Some(true)));
    }
    assert_eq!(det.streaks(), 5);

    // App-limited inflated interval or missing sample neither increments nor resets.
    assert!(!det.on_interval(true, true, Some(true)));
    assert!(!det.on_interval(true, false, None));
    assert_eq!(det.streaks(), 5);

    // Seeing an un-inflated RTT resets even when app-limited.
    assert!(!det.on_interval(true, true, Some(false)));
    assert_eq!(det.streaks(), 0);

    // Non-steady interval (Startup, active Probe, or open BaseLoss reading) resets streak.
    for _ in 0..4 {
        assert!(!det.on_interval(true, false, Some(true)));
    }
    assert_eq!(det.streaks(), 4);
    assert!(!det.on_interval(false, false, Some(true)));
    assert_eq!(det.streaks(), 0);
}

/// Exhaustive Tier-1 BFS model check over all reachable `(streaks, probed)` states of
/// [`InflationProbe`] across every symbolic action: `min_rtt_lowered`, `min_rtt_raised_or_equal`,
/// `probe_or_startup`, and `steady_interval(app_limited, inflated)` (D108, D169).
#[test]
fn model_check_inflation_probe_state_space() {
    #[derive(Clone, Copy)]
    enum Action {
        MinRttLowered,
        MinRttRaisedOrEqual,
        ProbeOrStartup {
            app_limited: bool,
            inflated: Option<bool>,
        },
        SteadyInterval {
            app_limited: bool,
            inflated: Option<bool>,
        },
    }

    let mut actions = vec![Action::MinRttLowered, Action::MinRttRaisedOrEqual];
    for app_limited in [false, true] {
        for inflated in [None, Some(false), Some(true)] {
            actions.push(Action::ProbeOrStartup {
                app_limited,
                inflated,
            });
            actions.push(Action::SteadyInterval {
                app_limited,
                inflated,
            });
        }
    }

    let init = InflationProbe::default();
    let mut visited = BTreeSet::from([init]);
    let mut queue = VecDeque::from([init]);
    let mut fire_transitions = 0usize;

    while let Some(state) = queue.pop_front() {
        assert!(state.streaks() < INFLATION_INTERVALS);
        assert!(!state.probed() || state.streaks() == 0);

        for &action in &actions {
            let mut next = state;
            let fired = match action {
                Action::MinRttLowered => {
                    next.on_min_rtt_lowered();
                    assert_eq!(next.streaks(), 0);
                    assert!(!next.probed());
                    false
                }
                Action::MinRttRaisedOrEqual => {
                    // Raising or keeping min_rtt does not touch the detector.
                    false
                }
                Action::ProbeOrStartup {
                    app_limited,
                    inflated,
                } => {
                    let f = next.on_interval(false, app_limited, inflated);
                    assert!(!f);
                    assert_eq!(next.streaks(), 0);
                    assert_eq!(next.probed(), state.probed());
                    f
                }
                Action::SteadyInterval {
                    app_limited,
                    inflated,
                } => {
                    let f = next.on_interval(true, app_limited, inflated);
                    let expected_fire = !app_limited
                        && inflated == Some(true)
                        && !state.probed()
                        && state.streaks() + 1 == INFLATION_INTERVALS;
                    assert_eq!(f, expected_fire);
                    if state.probed() {
                        assert!(!f, "single-shot latch must prevent repeated firing");
                        assert!(next.probed());
                    }
                    if inflated == Some(false) {
                        assert_eq!(next.streaks(), 0);
                    }
                    f
                }
            };
            if fired {
                fire_transitions += 1;
                assert!(next.probed() && next.streaks() == 0);
            }
            assert!(next.streaks() < INFLATION_INTERVALS);
            assert!(!next.probed() || next.streaks() == 0);
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    // Reachable states: `probed == false` with `streaks in 0..INFLATION_INTERVALS`, plus the
    // single latched state `(streaks = 0, probed = true)`.
    assert_eq!(visited.len(), usize::from(INFLATION_INTERVALS) + 1);
    assert_eq!(fire_transitions, 1);
}

#[test]
fn mid_interval_flight_drain_by_loss_preserves_uninflated_interval_min_rtt() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    end_acks(&mut c, t0, false);
    let mut t = interval(&mut c, t0, BANDWIDTH, false);

    // Build 5 inflated steady-state intervals (`120 ms` RTT > `1.375 * 60 ms`).
    for _ in 0..5 {
        t = rtt_interval(&mut c, t, ms(120), BANDWIDTH, false);
    }
    assert_eq!(c.inflation.streaks(), 5);

    // Early in the 6th interval, an un-inflated ACK arrives (`62 ms` RTT), leaving 12 kB in flight
    // that is then declared lost (`unsent` becomes 0 while `rate.bytes > 0`, so `rate.resume()`
    // leaves the interval open). Sending again and closing the interval later with an inflated ACK
    // must keep the 62 ms reading and reset `streaks` to 0.
    t += ms(20);
    c.record_ack(t, t - ms(62), 12_000, false, SRTT);
    c.on_end_acks(t, 12_000, false, None);
    c.on_congestion_event(t + ms(1), t - ms(50), false, 12_000);
    c.on_sent(t + ms(2), 12_000, 100);

    let _ = rtt_interval(&mut c, t, ms(120), BANDWIDTH, false);
    assert_eq!(c.inflation.streaks(), 0);
}
