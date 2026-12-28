//! The asserted scenarios.

use std::time::Duration;

use super::path::{Handshake, Outage, Scenario};
use super::report::{Report, both, nanos, run, seconds_of, series, to_f64};
use super::sim::Sim;
use super::{SEEDS, V4_EPISODES};
use crate::congestion::INITIAL_WINDOW;
use crate::congestion::min_rtt::MIN_RTT_LIFETIME;
use crate::congestion::silence::{INTERVAL, SENDS_PER_SILENCE};

/// The connection window Surge advertises, 16 MiB. A run without a rate limit ends when the window
/// reaches it.
const CLIENT_WINDOW: u64 = 16 * 1024 * 1024;

/// S1 to S3 (V2): paths that drop a quarter to a third of the packets, with no rate limit, for 20
/// s.
///
/// Before, the first congestion event ends the startup, the cap is at its floor for most of the
/// run, and the send rate is within 10 percent of the recorded one. After, the startup ends at the
/// same event, and having lost more than 5 percent it starts the first probe at once. Every run
/// after keeps a base-loss reading. A run whose reading is kept within 2 s reaches
/// [`CLIENT_WINDOW`] within 20 s. A probe at the floor on a path with a long RTT counts under 100
/// packets, so its reading can come later, and for such a run the window is printed and not
/// asserted.
#[test]
fn paths_that_drop_a_quarter_to_a_third_without_a_limit() {
    for (name, rtt_ms, drop_share, recorded) in [
        ("S1", 64, 0.33, 28.2),
        ("S2", 151, 0.24, 11.7),
        ("S3", 90, 0.23, 20.0),
    ] {
        for seed in SEEDS {
            let mut sc = Scenario::new(rtt_ms, drop_share, seed);
            sc.seconds = 20;
            sc.stop_window = Some(CLIENT_WINDOW);
            let (before, after) = both(name, sc, series());
            assert!(
                (before.send - recorded).abs() <= recorded * 0.1,
                "{name} seed {seed}: before sends {:.1}, recorded {recorded}",
                before.send
            );
            assert!(before.stopped.is_none(), "{name} seed {seed}: before");
            assert!(
                before.floor_share > 0.5,
                "{name} seed {seed}: before, the cap was at the floor {:.2} of the time",
                before.floor_share
            );
            assert!(
                !after.readings.is_empty(),
                "{name} seed {seed}: after, no base-loss reading was kept"
            );
            if after.readings.first().is_some_and(|&(at, _)| at <= 2.0) {
                assert!(
                    after.stopped.is_some(),
                    "{name} seed {seed}: after, the window did not reach 16 MiB in 20 s"
                );
            }
        }
    }
}

/// P1: a handshake of four flights of three packets that loses the last packet of each of its first
/// two flights, on a path that drops 0.24 at 151 ms (the lab trace), 0.23 at 85 ms or 0.30 at 250
/// ms. Two congestion events in a row, the second in an interval without growth, end the startup
/// before any bulk data is acknowledged, on a dozen packets; one lost packet does not, because the
/// first interval that runs the test always grows from zero.
///
/// Before, the startup ends in the handshake. After, it runs until it has counted 100 packets, past
/// the handshake, and the base loss acts within 5 s. Before's bound is zero, so its base loss never
/// acts.
#[test]
fn a_handshake_that_loses_packets_does_not_end_the_startup() {
    for (name, rtt_ms, drop_share) in [("P1a", 151, 0.24), ("P1b", 85, 0.23), ("P1c", 250, 0.30)] {
        let rtt = Duration::from_millis(rtt_ms);
        let mut sc = Scenario::new(rtt_ms, drop_share, 1);
        sc.seconds = 6;
        sc.handshake = Some(Handshake {
            packets: 3,
            flights: 4,
            bulk: rtt * 4,
        });
        sc.drop_packets = &[2, 5];
        let (before, after) = both(name, sc, series());
        let handshake = (rtt * 5).as_secs_f64();
        assert!(
            before.startup_end.is_some_and(|t| t <= handshake),
            "{name}: before, the startup ends in the handshake, not at {:?}",
            before.startup_end
        );
        assert!(
            after.startup_end.is_some_and(|t| t > handshake),
            "{name}: after, the startup ends past the handshake, not at {:?}",
            after.startup_end
        );
        let acts = after.readings.iter().find(|&&(_, p)| p > 0.0);
        assert!(
            acts.is_some_and(|&(at, _)| at <= 5.0),
            "{name}: after, the base loss acts at {acts:?}"
        );
    }
}

/// V3: a policer of 191.5 Mbit/s at 55 ms with a bucket of 0.25, 1 and 4 MB and no other loss. Both
/// deliver at least 98 percent of the policer's rate. Without random drop the seed changes nothing.
#[test]
fn a_policer_at_191_mbit_s_and_55_ms() {
    for depth in [0.25e6, 1e6, 4e6] {
        let name = format!("V3 depth {:.2} MB", depth / 1e6);
        let sc = Scenario::new(55, 0.0, 1).policer(191.5, depth);
        let (before, after) = both(&name, sc, series());
        for r in [before, after] {
            assert!(r.delivered >= 0.98 * 191.5, "{name}: {:.1}", r.delivered);
        }
    }
}

/// S8 with the steady gain pinned at 1.05 and at 1.25, on the controller as it was before the base
/// loss. Asserts per seed that 1.05 delivers under 60 percent of what 1.25 does.
#[test]
fn a_short_queue_with_2_percent_dropped_at_a_pinned_gain() {
    for seed in SEEDS {
        let mut delivered = [0.0; 2];
        for (i, pinned) in [1050, 1250].into_iter().enumerate() {
            let mut sc = Scenario::new(60, 0.02, seed).queue(150.0, 50e3).before();
            sc.pinned_gain = Some(pinned);
            delivered[i] = run(&format!("S8 pinned {pinned}"), sc, series()).delivered;
        }
        assert!(
            delivered[0] < 0.6 * delivered[1],
            "S8 seed {seed}: {delivered:?}"
        );
    }
}

/// Behind a slow policer on a path that drops nothing, the first sample of the startup already
/// loses, because the initial window is paced above the path's rate. Asserts that the base loss
/// stays zero and that sent over delivered is within 0.02 of the controller before the base loss,
/// over 30 s from the start.
#[test]
fn slow_policers_on_paths_without_base_loss_read_none() {
    for (name, rtt_ms, mbps) in [
        ("30 Mbit/s at 60 ms", 60, 30.0),
        ("10 Mbit/s at 200 ms", 200, 10.0),
    ] {
        for seed in SEEDS {
            let mut sc = Scenario::new(rtt_ms, 0.0, seed).policer(mbps, 20e3);
            sc.seconds = 30;
            sc.warmup = 0;
            let (before, after) = both(name, sc, series());
            assert!(
                after.base == 0.0,
                "{name} seed {seed}: base loss {}",
                after.base
            );
            let ratio = |r: &Report| r.send / r.delivered;
            assert!(
                (ratio(&after) - ratio(&before)).abs() <= 0.02,
                "{name} seed {seed}: sent over delivered {:.3} after, {:.3} before",
                ratio(&after),
                ratio(&before)
            );
        }
    }
}

/// On a clean policer the base loss is zero during the first startup, so the startup ends as it did
/// before the base loss was read. Asserts that its lost bytes and the time it ends are the same as
/// before, exactly.
#[test]
fn a_clean_policer_ends_the_first_startup_as_before() {
    for (rtt_ms, mbps, depth) in [(55, 191.5, 1e6), (60, 30.0, 20e3), (200, 10.0, 20e3)] {
        for seed in SEEDS {
            let mut sc = Scenario::new(rtt_ms, 0.0, seed).policer(mbps, depth);
            sc.seconds = 5;
            sc.warmup = 0;
            let name = format!("{mbps} Mbit/s at {rtt_ms} ms");
            let (before, after) = both(&name, sc, false);
            assert_eq!(
                (before.startup_lost, before.startup_end),
                (after.startup_lost, after.startup_end),
                "{name} seed {seed}"
            );
        }
    }
}

/// Behind a policer whose burst allowance is several times what it passes in a round trip, the
/// startup measures several times the token rate, and the estimate keeps that sample for ten
/// intervals. A probe at half of such an estimate is above the path's rate and reads its own loss.
/// Asserts, over 30 s from the start, that a reading closed and that every reading kept is under
/// 0.02.
///
/// Sent over delivered is not asserted. Each probe behind such a policer lets the bucket fill while
/// it holds half the window, and the window overshoots when it opens again, before the base loss as
/// after. The early probe adds one such episode, which in `line_sim` raised sent over delivered
/// over 30 s by up to 0.03 behind 30 Mbit/s and once by 0.09 behind 60 Mbit/s.
#[test]
fn a_policer_with_a_large_burst_allowance_reads_no_base_loss() {
    for mbps in [30.0, 60.0] {
        for seed in SEEDS {
            let mut sc = Scenario::new(60, 0.0, seed).policer(mbps, 4e6);
            sc.seconds = 30;
            sc.warmup = 0;
            let name = format!("{mbps} Mbit/s with 4 MB");
            let (_, after) = both(&name, sc, series());
            assert!(
                !after.closes.is_empty(),
                "{name} seed {seed}: no reading closed"
            );
            for &(at, share) in &after.readings {
                assert!(
                    share < 0.02,
                    "{name} seed {seed}: read {share:.3} at {at:.2} s"
                );
            }
        }
    }
}

/// A recorded sequence is read from its starting point, each byte holds for the stretch, and the
/// sequence starts again at its end.
#[test]
fn a_recorded_sequence_is_read_in_order_and_starts_again() {
    let fates = |sc: Scenario, count: usize| -> Vec<bool> {
        (0..count).map(|n| sc.traced_drop(n)).collect()
    };
    let mut sc = Scenario::new(60, 0.0, 1);
    assert_eq!(fates(sc, 3), [false; 3], "no sequence drops nothing");
    sc.trace = Some(b"1101");
    assert_eq!(
        fates(sc, 8),
        [false, false, true, false, false, false, true, false],
        "the third of every four"
    );
    sc.trace_start = 2;
    assert_eq!(
        fates(sc, 6),
        [true, false, false, false, true, false],
        "from the third byte on"
    );
    sc.trace_start = 0;
    sc.trace_stretch = 2;
    assert_eq!(
        fates(sc, 10),
        [
            false, false, false, false, true, true, false, false, false, false
        ],
        "each byte for two packets in a row"
    );
}

/// A sender that a client window holds under the path's rate loses exactly what the recorded
/// sequence drops: a quarter of its packets when the sequence drops every fourth, whatever the
/// stretch.
#[test]
fn a_held_sender_loses_what_the_recorded_sequence_drops() {
    for stretch in [1, 3] {
        let mut sc = Scenario::new(60, 0.0, 1);
        sc.seconds = 12;
        sc.warmup = 2;
        sc.client_window = Some(600_000);
        sc.trace = Some(b"1110");
        sc.trace_stretch = stretch;
        let report = run(&format!("sequence stretch {stretch}"), sc, false);
        assert!(
            (report.lost_share - 0.25).abs() < 0.01,
            "stretch {stretch}: lost {:.3}",
            report.lost_share
        );
    }
}

/// A clean path whose acknowledgements reach the sender in clumps, here 50 ms apart on a round trip
/// of 65 ms, holds the sender at its floor, and the record at close shows it: most of the time the
/// window held the sender was spent at the floor without loss, on a connection that had delivered
/// several times what the floor carries. With acknowledgements every 2 ms the same path spends no
/// time at the floor.
///
/// The first half asserts what the controller does today, which is a fault and not a rule: the
/// window is sized by the minimum RTT, and a packet stays in it for as long as it is in flight.
/// When that is repaired, the first half changes.
#[test]
fn acknowledgements_in_clumps_hold_the_sender_at_the_floor_and_the_record_shows_it() {
    // What the floor sends on this path when a window turns over once per round trip, in bytes per
    // second.
    let floor_rate = INITIAL_WINDOW * 1000 / 65;
    for seed in SEEDS {
        let mut sc = Scenario::new(65, 0.0, seed).policer(150.0, 1e6);
        sc.ack_batch = Duration::from_millis(50);
        let r = run("clumps of 50 ms", sc, false);
        let held = r.record.window_limited.as_secs_f64();
        assert!(
            held >= 40.0,
            "seed {seed}: the window held the sender for {held} s of 60"
        );
        assert!(
            r.record.floor_lossless.as_secs_f64() >= 0.6 * held,
            "seed {seed}: {:?}",
            r.record
        );
        assert!(
            r.record.peak >= 4 * floor_rate,
            "seed {seed}: {:?}",
            r.record
        );
        assert!(
            r.delivered <= 40.0,
            "seed {seed}: delivered {}",
            r.delivered
        );
        // The cause, as the record reads it: the window took more minimum RTTs to deliver its own
        // size than the steady gain of 1.25 allows, and part of that is the time the acknowledged
        // bytes were in flight.
        let (turnover, flight) = (r.record.turnover_permille(), r.record.flight_permille());
        println!("clumps seed {seed}: turnover {turnover:?} in flight {flight:?}");
        assert!(turnover >= Some(1300), "seed {seed}: turnover {turnover:?}");
        assert!(flight >= Some(1150), "seed {seed}: in flight {flight:?}");

        let r = run(
            "no clumps",
            Scenario::new(65, 0.0, seed).policer(150.0, 1e6),
            false,
        );
        assert!(r.record.window_limited.as_secs_f64() >= 40.0, "seed {seed}");
        assert_eq!(
            r.record.floor,
            Duration::ZERO,
            "seed {seed}: {:?}",
            r.record
        );
        assert!(
            r.delivered >= 140.0,
            "seed {seed}: delivered {}",
            r.delivered
        );
        let (turnover, flight) = (r.record.turnover_permille(), r.record.flight_permille());
        println!("no clumps seed {seed}: turnover {turnover:?} in flight {flight:?}");
        assert!(
            turnover >= Some(1000) && turnover <= Some(1200),
            "seed {seed}: turnover {turnover:?}"
        );
        assert!(
            flight >= Some(1000) && flight <= Some(1100),
            "seed {seed}: in flight {flight:?}"
        );
    }
}

/// What the sender of [`idle_gap`] has to deliver after the idle span: 20 MB, several windows on
/// every line it runs.
const RESUMED_TRANSFER: u64 = 20_000_000;

/// A bulk transfer of 10 s, an idle span of `gap` seconds, and a second bulk transfer of 20 s on
/// the same connection, at 85 ms behind a policer of 200 Mbit/s and 1 MB that drops `drop_share`.
/// The means are those of the last 10 s. With `rtt_after_ms` the path's RTT is that from 12 s on,
/// inside the idle span.
fn idle_gap(gap: u64, drop_share: f64, rtt_after_ms: Option<u64>, seed: u64) -> Scenario {
    let mut sc = Scenario::new(85, drop_share, seed).policer(200.0, 1e6);
    sc.seconds = 30 + gap;
    sc.warmup = 20 + gap;
    sc.idle = Some((Duration::from_secs(10), Duration::from_secs(10 + gap)));
    sc.resumed_transfer = Some(RESUMED_TRANSFER);
    if let Some(ms) = rtt_after_ms {
        let step: &'static [(u64, Duration)] =
            Box::leak(vec![(12, Duration::from_millis(ms))].into_boxed_slice());
        sc.rtt_steps = step;
    }
    sc
}

/// One line of [`idle_gap`]'s figures after the idle span.
fn print_resumed(name: &str, sc: &Scenario, r: &Report) {
    let seed = sc.seed;
    let resumed = sc.idle.map_or(0, |(_, until)| nanos(until));
    let after = |t: f64| t >= seconds_of(resumed);
    let readings: Vec<String> = r
        .readings
        .iter()
        .filter(|(t, _)| after(*t))
        .map(|(t, p)| format!("{p:.3}@{t:.2}"))
        .collect();
    let probes: Vec<String> = r
        .probes
        .iter()
        .filter(|t| after(**t))
        .map(|t| format!("{t:.2}"))
        .collect();
    let min_rtt: Vec<String> = r
        .min_rtt_changes
        .iter()
        .filter(|(t, _, _)| after(*t))
        .map(|(t, v, _)| format!("{v:.1}@{t:.2}"))
        .take(4)
        .collect();
    println!(
        "IDLE {name} seed {seed}: first 1/2/5 s {:.1}/{:.1}/{:.1} MB, 20 MB in {}, \
         last 10 s {:.1} Mbit/s, window-limited {:.2} s floor {:.2} s lossless {:.2} s, \
         readings after {}, probes after {}, min rtt after {}",
        r.resumed[0],
        r.resumed[1],
        r.resumed[2],
        r.resumed_transfer
            .map_or_else(|| "never".to_owned(), |t| format!("{t:.3} s")),
        r.delivered_end,
        r.record.window_limited.as_secs_f64(),
        r.record.floor.as_secs_f64(),
        r.record.floor_lossless.as_secs_f64(),
        readings.join(" "),
        probes.join(" "),
        min_rtt.join(" "),
    );
}

/// A connection that is idle for 5 s or 15 s between two bulk transfers, on a clean line, on lines
/// that drop 0.15 and 0.23, and with the RTT raised from 85 to 150 ms during the idle span.
#[test]
fn an_idle_gap_between_two_transfers() {
    for gap in [5, 15] {
        for (name, drop_share, rtt_after) in [
            ("clean", 0.0, None),
            ("0.15", 0.15, None),
            ("0.23", 0.23, None),
            ("clean, RTT 150 ms after", 0.0, Some(150)),
            ("0.15, RTT 150 ms after", 0.15, Some(150)),
        ] {
            for seed in SEEDS {
                let sc = idle_gap(gap, drop_share, rtt_after, seed);
                let name = format!("gap {gap} s, {name}");
                let r = run(&format!("idle {name}"), sc, false);
                print_resumed(&name, &sc, &r);
                let busy = Duration::from_secs(sc.seconds - gap);
                assert!(
                    r.record.window_limited < busy,
                    "{name} seed {seed}: the idle span counted as window-limited: {:?}",
                    r.record
                );
                let carried = 200.0 * (1.0 - drop_share);
                assert!(
                    r.delivered_end >= 0.95 * carried,
                    "{name} seed {seed}: the last 10 s delivered {:.1} of {carried:.1}",
                    r.delivered_end
                );
                // Over the minimum RTT's lifetime, the first ACK after the gap that is a reading
                // starts a probe, and the probe takes a raised RTT at once.
                let resumed = to_f64(10 + gap);
                if gap > MIN_RTT_LIFETIME.as_secs() {
                    assert!(
                        r.probes.iter().any(|&t| t >= resumed && t < resumed + 0.5),
                        "{name} seed {seed}: probes {:?}",
                        r.probes
                    );
                    if let Some(ms) = rtt_after {
                        let taken = r.min_rtt_changes.iter().find(|c| c.0 >= resumed);
                        assert!(
                            taken.is_some_and(
                                |&(t, v, _)| t < resumed + 1.0 && v >= 0.95 * to_f64(ms)
                            ),
                            "{name} seed {seed}: the first minimum after the gap {taken:?}"
                        );
                    }
                }
            }
        }
    }
}

/// The same run twice gives the same numbers.
#[test]
fn a_run_depends_only_on_its_scenario() {
    let mut sc = Scenario::new(64, 0.33, 7).policer(100.0, 1e6);
    sc.episodes = Some(V4_EPISODES);
    let a = Sim::new(sc).run();
    let b = Sim::new(sc).run();
    assert_eq!(
        a.seconds
            .iter()
            .map(|s| (s.sent, s.delivered, s.lost))
            .collect::<Vec<_>>(),
        b.seconds
            .iter()
            .map(|s| (s.sent, s.delivered, s.lost))
            .collect::<Vec<_>>()
    );
}

/// An outage of `length` seconds in both directions from 12 s, on a path of 30 ms behind a queue of
/// `mbps` and `depth` bytes, run for 40 s after it. From `step_ms`, the path's RTT is that from the
/// outage's end on.
fn outage(mbps: f64, depth: f64, length: u64, step_ms: Option<u64>, seed: u64) -> Scenario {
    let mut sc = Scenario::new(30, 0.0, seed).queue(mbps, depth);
    sc.seconds = 52 + length;
    sc.warmup = 0;
    sc.outage = Some(Outage {
        at: Duration::from_secs(12),
        length: Duration::from_secs(length),
        in_probe: false,
        both: true,
        pass: None,
    });
    if let Some(ms) = step_ms {
        sc.rtt_steps = Box::leak(vec![(12 + length, Duration::from_millis(ms))].into_boxed_slice());
    }
    sc
}

/// How long after `from` seconds the sender first sent half of what `mbps` carries in a span of 100
/// ms, in seconds.
fn back_after(r: &Report, from: u64, mbps: f64) -> Option<f64> {
    share_after(r, from, mbps, 0.5)
}

/// How long after `from` seconds the sender first sent `share` of what `mbps` carries in a span of
/// 100 ms, in seconds.
fn share_after(r: &Report, from: u64, mbps: f64, share: f64) -> Option<f64> {
    let packets = mbps * 1e6 / 8.0 / 1436.0 / 10.0 * share;
    r.spans[usize::try_from(from * 10).unwrap_or(usize::MAX)..]
        .iter()
        .position(|s| f64::from(s.0) >= packets.max(2.0))
        .map(|i| to_f64(u64::try_from(i).unwrap_or(u64::MAX)) / 10.0)
}

/// Outages of 2 to 30 s in both directions at 13 and 1 Mbit/s. The first ACK after the outage
/// acknowledges packets sent before it, and their samples are no reading, so the probe that is
/// due after 10 s starts on a later batch, once quinn has declared the packets of the outage lost.
/// Before, the probe started on that first ACK with the lost packets still counted in flight, and
/// nothing was sent until the probe timeout fired: 13.8 s after an outage of 15 s at 13 Mbit/s,
/// 15.3 s at 1 Mbit/s, and at 1 Mbit/s after 30 s not within the run.
#[test]
fn an_outage_in_both_directions_does_not_hold_the_sender_after_it() {
    for (mbps, depth) in [(13.0, 50e3), (1.0, 20e3)] {
        for length in [2, 5, 15, 30] {
            for seed in SEEDS {
                let sc = outage(mbps, depth, length, None, seed);
                let r = run(&format!("outage {length} s at {mbps} Mbit/s"), sc, false);
                let back = back_after(&r, 12 + length, mbps);
                println!(
                    "OUTAGE {length} s at {mbps} Mbit/s seed {seed}: half rate after {back:?} s, \
                     samples after the silence {}, probes {:?}",
                    r.record.silence_samples, r.probes
                );
                assert!(
                    back.is_some_and(|b| b < 2.0),
                    "{length} s at {mbps} Mbit/s seed {seed}: half rate after {back:?} s"
                );
            }
        }
    }
}

/// Outages of 15 and 30 s in both directions at 13 and 1 Mbit/s in which the packets sent from 0.5
/// to 1 s into the outage get through: a pair of probe-timeout packets. The run checks that one
/// did. The ACK direction stays dead, so the first ACK after the outage acknowledges that pair with
/// a sample of nearly the outage's length. The simulator drops a packet by its send time, so the
/// packets the path carried before the outage are delivered and acknowledged after it. What stays
/// in flight is what was lost and not yet declared lost: the packets the queue dropped just before
/// the outage and the other probe-timeout packets of the outage. quinn's loss delay of 1.25 times
/// that sample keeps them there. The sample is no reading, so no probe starts on it. With the
/// sample read as a reading, the probe started on it and held the window below them: at 13 Mbit/s,
/// 107 packets and 154 kB in flight against a window of 26 kB, until quinn declared the first of
/// them lost 2.9 s after the outage. Half the rate came back 4.1 to 4.3 s after an outage of 15 s
/// and 8.2 to 8.8 s after one of 30 s at 13 Mbit/s, and 14.5 to 30.4 s at 1 Mbit/s.
///
/// With the task of `silence` and the probe ended by its round trip, half the rate came back 0.3 to
/// 0.4 s after an outage of 15 s and 0.6 to 0.7 s after one of 30 s at 13 Mbit/s, and at once at 1
/// Mbit/s. Without the task it came back 0.4 to 0.5 and 1.0 s after them at 13 Mbit/s.
#[test]
fn an_outage_that_lets_an_early_probe_timeout_pair_through_does_not_hold_the_sender_after_it() {
    for (mbps, depth) in [(13.0, 50e3), (1.0, 20e3)] {
        for length in [15, 30] {
            for seed in SEEDS {
                let mut sc = outage(mbps, depth, length, None, seed);
                if let Some(o) = &mut sc.outage {
                    o.pass = Some((Duration::from_millis(500), Duration::from_secs(1)));
                }
                let r = run(
                    &format!("outage {length} s at {mbps} Mbit/s, a pair through"),
                    sc,
                    false,
                );
                assert!(
                    r.passed > 0,
                    "{length} s at {mbps} Mbit/s seed {seed}: no packet got through the outage"
                );
                let back = back_after(&r, 12 + length, mbps);
                println!(
                    "PAIR {length} s at {mbps} Mbit/s seed {seed}: half rate after {back:?} s, \
                     sends past the window {}",
                    r.record.silence_sends
                );
                assert!(
                    back.is_some_and(|b| b <= 0.9),
                    "{length} s at {mbps} Mbit/s, a pair through, seed {seed}: half rate after \
                     {back:?} s"
                );
            }
        }
    }
}

/// Outages of 15 and 30 s in both directions at 13 Mbit/s, on paths of 30 and 60 ms. The probe due
/// after the outage starts at the second batch after it, and quinn's smoothed RTT then holds an
/// eighth of the outage. A probe timed by it held the window at half for 1.7 s after 15 s and 3.3 s
/// after 30 s, and the full rate came back only when it ended. Ended by its round trip, the probe
/// lasts 200 ms or more as the ACKs come, and with the task of `silence` the full rate came back
/// 0.3 to 0.8 s after the outage. These cells are where the probe's length was most of the wait
/// for the full rate, about 70 percent, and no recovery after a loss held the sender. What is left
/// is quinn's pacer, which paces at the inflated smoothed RTT. A probe of a fixed 200 ms passes
/// this test too; the unit tests of `min_rtt` hold the round trip.
#[test]
fn a_probe_after_an_outage_does_not_last_the_smoothed_rtt() {
    for rtt in [30, 60] {
        for length in [15, 30] {
            for seed in SEEDS {
                let mut sc = outage(13.0, 50e3, length, None, seed);
                sc.rtt = Duration::from_millis(rtt);
                let r = run(
                    &format!("outage {length} s at 13 Mbit/s and {rtt} ms"),
                    sc,
                    false,
                );
                let full = share_after(&r, 12 + length, 13.0, 0.9);
                println!(
                    "PROBE {length} s at {rtt} ms seed {seed}: full rate after {full:?} s, sends \
                     past the window {}",
                    r.record.silence_sends
                );
                assert!(
                    full.is_some_and(|t| t <= 1.5),
                    "{length} s at {rtt} ms seed {seed}: the full rate after {full:?} s"
                );
            }
        }
    }
}

/// An outage of `tenths` tenths of a second on the path to the receiver alone, from 12 s, on a path
/// of 60 ms behind a queue of `mbps` and `depth` bytes, run for 30 s after it. The ACKs of what the
/// path carried before it come back, and none comes after them until a packet sent after the
/// outage reaches the receiver.
fn downlink_outage(mbps: f64, depth: f64, tenths: u64, seed: u64) -> Scenario {
    let mut sc = Scenario::new(60, 0.0, seed).queue(mbps, depth);
    sc.seconds = 42 + tenths.div_ceil(10);
    sc.warmup = 0;
    sc.outage = Some(Outage {
        at: Duration::from_secs(12),
        length: Duration::from_millis(tenths * 100),
        in_probe: false,
        both: false,
        pass: None,
    });
    sc
}

/// The first 100 ms span from `from` tenths of a second on in which `enough` holds of the packets
/// sent, as seconds after `from`.
fn span_after(r: &Report, from: u64, enough: impl Fn(u32) -> bool) -> Option<f64> {
    r.spans[usize::try_from(from).unwrap_or(usize::MAX)..]
        .iter()
        .position(|s| enough(s.0))
        .map(|i| to_f64(u64::try_from(i).unwrap_or(u64::MAX)) / 10.0)
}

/// Outages of 3.5 to 25 s on the path to the receiver alone, at 13 and 26 Mbit/s, the lab's `out*`
/// cells at the simulator's rates. Without the task of `silence.rs` nothing is sent after the
/// outage until quinn's probe timeout expires, and its period doubles at each expiry, so the wait
/// depends on where the outage's end falls between two expiries: half the rate came back 0.2 to
/// 14.9 s after the end over these runs. With the task, one packet goes past the full window a
/// second after the last ACK and then one per 1.5 s, the task's longest wait, which the simulator
/// takes every time. The first packet after the outage went out within 1.0 s of its end and half
/// the rate came back within 1.4 s, in every run. The sends past the window are one per second of
/// the outage at most.
#[test]
fn a_full_window_sends_within_the_longest_wait_of_the_end_of_an_outage() {
    let mut worst_without: f64 = 0.0;
    for (mbps, depth) in [(13.0, 50e3), (26.0, 50e3)] {
        for tenths in [35, 70, 150, 250] {
            for seed in SEEDS {
                let end = 120 + tenths;
                let half = mbps * 1e6 / 8.0 / 1436.0 / 10.0 / 2.0;
                let name = format!("downlink outage {tenths} tenths at {mbps} Mbit/s");
                let r = run(&name, downlink_outage(mbps, depth, tenths, seed), false);
                let first = span_after(&r, end, |sent| sent > 0);
                let back = span_after(&r, end, |sent| f64::from(sent) >= half);
                println!(
                    "SILENCE {name} seed {seed}: first send after {first:?} s, half rate after \
                     {back:?} s, sends past the window {}, probe timeouts {}",
                    r.record.silence_sends, r.timeouts
                );
                assert!(
                    first.is_some_and(|f| f <= 1.5),
                    "{name} seed {seed}: first send after {first:?} s"
                );
                assert!(
                    back.is_some_and(|b| b <= 2.5),
                    "{name} seed {seed}: half rate after {back:?} s"
                );
                assert!(
                    r.record.silence_sends <= tenths / 10 + 1,
                    "{name} seed {seed}: {} sends past the window",
                    r.record.silence_sends
                );
                let mut sc = downlink_outage(mbps, depth, tenths, seed);
                sc.watch = false;
                let r = run(&format!("{name} without the task"), sc, false);
                let first = span_after(&r, end, |sent| sent > 0);
                let back = span_after(&r, end, |sent| f64::from(sent) >= half);
                println!(
                    "SILENCE {name} seed {seed} without the task: first send after {first:?} s, \
                     half rate after {back:?} s, probe timeouts {}",
                    r.timeouts
                );
                assert_eq!(r.record.silence_sends, 0);
                worst_without = worst_without.max(back.unwrap_or(f64::INFINITY));
            }
        }
    }
    // Whether an expiry falls soon after the outage's end is a matter of chance, so the cells
    // without the task are judged together.
    assert!(
        worst_without > 4.0,
        "without the task the longest wait for half the rate was {worst_without} s"
    );
}

/// A peer that is gone without a close: the path to it drops everything from 12 s to the end of a
/// run of 60 s, as an idle timeout of 48 s would. The sender lets one packet past its window a
/// second after the last ACK and then one per 1.5 s, the task's longest wait, until the 20th about
/// 29.5 s into the silence. While the rule sends, quinn's probe timeout stops expiring once its
/// period is longer than the wait; after the 20th send it expires again. It expired once between
/// the first send and the 20th, and three times after the 20th, 1.6, 4.9 and 11.3 to 11.4 s later.
#[test]
fn a_peer_gone_without_a_close_gets_twenty_packets_and_then_quinns_probes() {
    for seed in SEEDS {
        let mut sc = downlink_outage(26.0, 50e3, 480, seed);
        sc.seconds = 60;
        let r = run("peer gone", sc, false);
        let last = r.silence_sends_at.last().copied().unwrap_or(f64::INFINITY);
        let after: Vec<f64> = r
            .timeouts_at
            .iter()
            .filter(|&&t| t > last)
            .map(|t| t - last)
            .collect();
        let during = r
            .timeouts_at
            .iter()
            .filter(|&&t| r.silence_sends_at.first().is_some_and(|&f| t > f) && t < last)
            .count();
        println!(
            "SILENCE peer gone seed {seed}: sends past the window {}, the last at {last:.1} s, \
             probe timeouts {} ({during} between the first and the last send, after the last at \
             {after:.1?} s)",
            r.record.silence_sends, r.timeouts
        );
        assert_eq!(
            r.record.silence_sends, SENDS_PER_SILENCE,
            "seed {seed}: sends past the window in 48 s"
        );
        assert!(
            after.len() >= 3 && after[0] <= 2.0,
            "seed {seed}: probe timeouts {after:.1?} s after the last send past the window"
        );
    }
}

/// An outage on the path to the receiver alone that ends after the 20th send past the window, with
/// the task's shortest wait, 1.0 s, so that the 20th send comes soonest, about 20 s into the
/// silence. quinn's probe timeout, whose expiries the sends had held off, takes over. An outage of
/// 24 s from 12 s: the 20th send at 32.1 s, quinn's expiries at 33.9 to 34.0 s and 37.7 s, the
/// first packet after the outage 1.6 to 1.7 s after its end and half the rate 1.9 to 2.0 s after
/// it.
#[test]
fn an_outage_that_outlasts_the_sends_past_the_window_ends_at_quinns_next_expiry() {
    for seed in SEEDS {
        let tenths = 240;
        let end = 120 + tenths;
        let half = 13.0 * 1e6 / 8.0 / 1436.0 / 10.0 / 2.0;
        let mut sc = downlink_outage(13.0, 50e3, tenths, seed);
        sc.wait = INTERVAL;
        let r = run("outage past the sends", sc, false);
        let first = span_after(&r, end, |sent| sent > 0);
        let back = span_after(&r, end, |sent| f64::from(sent) >= half);
        let last = r.silence_sends_at.last().copied().unwrap_or(f64::INFINITY);
        println!(
            "SILENCE outage past the sends seed {seed}: sends past the window {}, the last at \
             {last:.1} s, probe timeouts at {:.1?} s, first send after {first:?} s, half rate \
             after {back:?} s",
            r.record.silence_sends, r.timeouts_at
        );
        assert_eq!(r.record.silence_sends, SENDS_PER_SILENCE, "seed {seed}");
        assert!(
            last < to_f64(end) / 10.0,
            "seed {seed}: the last send at {last} s"
        );
        assert!(
            back.is_some_and(|b| b <= 4.0),
            "seed {seed}: half rate after {back:?} s"
        );
    }
}

/// An outage of 15 s at whose end the path's RTT rises from 30 to 200 ms, and the same rise
/// without an outage. The first batch after the outage is no reading; the next is, and the probe
/// it starts takes the new minimum within 2 s of the outage's end. Before, the probe started on the
/// first batch and held the sender, and the new minimum came 15 s after the outage. The rise alone
/// is larger than the smoothed RTT plus the time between batches, so its first batch is no reading
/// too, which costs one batch. When the rise alone brings the new minimum depends on where the
/// minimum's 10 s lifetime falls, so it is printed and not compared.
#[test]
fn a_path_slower_after_an_outage_is_measured_soon() {
    let taken = |r: &Report, from: u64| {
        r.min_rtt_changes
            .iter()
            .find(|c| c.0 >= to_f64(from) && c.1 >= 190.0)
            .map(|c| c.0 - to_f64(from))
    };
    for seed in SEEDS {
        let r = run(
            "outage, then 200 ms",
            outage(13.0, 50e3, 15, Some(200), seed),
            false,
        );
        let after_outage = taken(&r, 27);
        let mut sc = outage(13.0, 50e3, 15, Some(200), seed);
        sc.outage = None;
        let r = run("200 ms from 27 s", sc, false);
        let after_rise = taken(&r, 27);
        println!(
            "SLOWER seed {seed}: new minimum after the outage {after_outage:?} s, after the rise \
             alone {after_rise:?} s, samples after a silence in the rise alone {}",
            r.record.silence_samples
        );
        assert!(
            after_outage.is_some_and(|t| t < 2.0),
            "seed {seed}: after the outage {after_outage:?}"
        );
        assert!(
            r.record.silence_samples <= 2,
            "seed {seed}: the rise alone {:?}",
            r.record
        );
    }
}

/// The cases in which the rule must read nothing as a silence. A sender idle for 20 s on a path
/// that did not get slower: the first batch after the idle span ends a silence, but its samples are
/// no longer than the limit, so they are readings. ACKs 25 ms apart behind a queue of 5 ms: every
/// sample is above the minimum by more than the gap before it, which a test on the sample's excess
/// would read as a silence. A reverse direction that drops 30 percent of the ACK batches when they
/// are 2 ms apart: no run of lost batches spans the smoothed RTT.
#[test]
fn an_idle_sender_sparse_acks_and_lost_acks_are_no_silence() {
    for seed in SEEDS {
        let mut idle = Scenario::new(30, 0.0, seed).queue(13.0, 50e3);
        idle.seconds = 50;
        idle.idle = Some((Duration::from_secs(10), Duration::from_secs(30)));
        let mut sparse_13 = Scenario::new(30, 0.0, seed).queue(13.0, 8125.0);
        sparse_13.ack_batch = Duration::from_millis(25);
        let mut sparse_150 = Scenario::new(30, 0.0, seed).queue(150.0, 93_750.0);
        sparse_150.ack_batch = Duration::from_millis(25);
        let mut lost_13 = Scenario::new(30, 0.0, seed).queue(13.0, 50e3);
        lost_13.ack_loss = 0.3;
        let mut lost_150 = Scenario::new(30, 0.0, seed).queue(150.0, 300e3);
        lost_150.ack_loss = 0.3;
        for (name, sc) in [
            ("idle 20 s", idle),
            ("ACKs 25 ms apart at 13 Mbit/s", sparse_13),
            ("ACKs 25 ms apart at 150 Mbit/s", sparse_150),
            ("30 percent of the ACKs lost at 13 Mbit/s", lost_13),
            ("30 percent of the ACKs lost at 150 Mbit/s", lost_150),
        ] {
            let r = run(name, sc, false);
            assert_eq!(
                r.record.silence_samples, 0,
                "{name} seed {seed}: {:?}",
                r.record
            );
        }
    }
}

/// ACK batches 25 ms apart behind a queue of 5 ms, with 30 percent of them lost. Two lost in a row
/// span more than the limit, so the rule sets aside thousands of samples in a run of 60 s. Those
/// samples measure the lost ACKs, and the later packets of the same batch are readings, so the
/// probes still start and the rate holds. Measured with the rule switched off, the probe starts and
/// the rates were the same to the last digit.
#[test]
fn lost_acks_25_ms_apart_set_samples_aside_and_change_nothing() {
    for (mbps, depth, least) in [(13.0, 8125.0, 6.0), (150.0, 93_750.0, 25.0)] {
        for seed in SEEDS {
            let mut sc = Scenario::new(30, 0.0, seed).queue(mbps, depth);
            sc.ack_batch = Duration::from_millis(25);
            sc.ack_loss = 0.3;
            let name = format!("30 percent of the ACKs lost, 25 ms apart, at {mbps} Mbit/s");
            let r = run(&name, sc, false);
            let later: Vec<&f64> = r.probes.iter().filter(|&&t| t >= 10.0).collect();
            assert!(
                r.record.silence_samples > 0,
                "{name} seed {seed}: the rule set nothing aside"
            );
            assert!(
                later.len() >= 2,
                "{name} seed {seed}: probes after 10 s {later:?}"
            );
            assert!(
                r.delivered_end >= least,
                "{name} seed {seed}: the last 10 s delivered {:.2} Mbit/s",
                r.delivered_end
            );
        }
    }
}

/// D150 bulk-ceiling cutoff to D117 BaseLoss handoff: a 150 Mbit/s, 60 ms policed path runs at 1
/// percent residual loss for 45 s (filling all 4 BaseLoss slots with ~1 percent readings) and then
/// steps to 23 percent unmasked base loss at 45 s. Without `note_unprotected_transition`, the four
/// stale low readings pin `BaseLoss::ppm()` near 1 percent while waiting out regular 10 s probes,
/// collapsing delivered rate near the floor for over 20 s. With `note_unprotected_transition` at
/// 45 s, an immediate unprotected probe reads the ~23 percent base loss within 2.5 s and holds high
/// bulk goodput across 45..60 s.
#[test]
fn fec_unprotected_handoff_recovers_from_23_percent_loss_step() {
    let mean_delivered = |r: &Report, from: usize, to: usize| {
        let bytes: u64 = r.seconds[from..to].iter().map(|s| s.delivered).sum();
        to_f64(bytes) * 8.0 / 1e6 / to_f64(u64::try_from(to - from).unwrap_or(1))
    };
    let first_high_base_after = |r: &Report, from: usize| {
        r.seconds[from..]
            .iter()
            .position(|s| s.nanos > 0.0 && s.base / s.nanos >= 0.15)
    };
    for seed in SEEDS {
        let mut without = Scenario::new(60, 0.01, seed).policer(150.0, 1e6);
        without.drop_steps = &[(45, 0.23)];
        without.seconds = 70;
        let r_without = run("FEC cutoff without handoff", without, false);

        let mut with = without;
        with.unprotected_at = Some(Duration::from_secs(45));
        let r_with = run("FEC cutoff with handoff", with, false);

        let without_mbps = mean_delivered(&r_without, 45, 60);
        let with_mbps = mean_delivered(&r_with, 45, 60);
        let without_delay = first_high_base_after(&r_without, 45);
        let with_reading = r_with
            .readings
            .iter()
            .find(|&&(at, ppm)| at >= 45.0 && ppm >= 0.15)
            .map(|&(at, _)| at - 45.0);
        println!(
            "FEC_HANDOFF seed {seed}: without={without_mbps:.1} Mbit/s (high base after \
             {without_delay:?} s), with={with_mbps:.1} Mbit/s (reading after {with_reading:?} s)"
        );
        assert!(
            without_delay.is_none_or(|s| s >= 20),
            "seed {seed}: without handoff recovered too early at +{without_delay:?} s"
        );
        assert!(
            without_mbps < 50.0,
            "seed {seed}: without handoff should collapse near floor, got {without_mbps:.1} Mbit/s"
        );
        assert!(
            with_reading.is_some_and(|dt| dt < 2.5),
            "seed {seed}: with handoff did not read 23% base loss within 2.5 s: {with_reading:?}"
        );
        assert!(
            with_mbps >= 80.0,
            "seed {seed}: with handoff delivered only {with_mbps:.1} Mbit/s across 45..60 s"
        );
    }
}

/// After a warm 150 Mbit/s connection spends 2 s (~33 RTTs, > SAMPLES = 10) app-limited at a
/// 2-packet trickle window and then resumes bulk sending, pre-burst trickle ACKs arriving with
/// `app_limited = false` must not expire the warm bandwidth estimate.
#[test]
fn burst_resume_after_app_limited_trickle_keeps_warm_bandwidth_estimate() {
    for seed in SEEDS {
        let mut sc = Scenario::new(60, 0.0, seed).policer(150.0, 1e6);
        sc.seconds = 12;
        sc.warmup = 0;
        sc.app_limited_window = Some((Duration::from_secs(5), Duration::from_secs(7), 2 * 1436));
        let r = run("burst resume after app-limited trickle", sc, false);
        let est_at_7 = r.seconds[7].estimate / r.seconds[7].nanos.max(1.0);
        let delivered_7_10: u64 = r.seconds[7..10].iter().map(|s| s.delivered).sum();
        let mbps_7_10 = to_f64(delivered_7_10) * 8.0 / 1e6 / 3.0;
        println!(
            "BURST_RESUME seed {seed}: estimate at 7..8 s = {est_at_7:.1} Mbit/s, delivered \
             7..10 s = {mbps_7_10:.1} Mbit/s"
        );
        assert!(
            est_at_7 >= 100.0,
            "seed {seed}: warm estimate collapsed on burst resume to {est_at_7:.1} Mbit/s"
        );
        assert!(
            mbps_7_10 >= 120.0,
            "seed {seed}: post-resume delivered rate dropped to {mbps_7_10:.1} Mbit/s"
        );
    }
}

/// Asymmetric bidirectional upload onset at both 100 Mbit/s (375 kB queue) and 32 Mbit/s (160 kB
/// queue, where the estimate decays onto the 240 kB `INITIAL_WINDOW` floor by Interval 10): a 60 ms
/// base RTT path experiences +60 ms of return-path ACK delay from t = 4 s to t = 30 s, interrupted
/// by 200 ms peer uplink `ProbeRTT` drains at 10.0..10.2 s and 20.0..20.2 s. Without guarded early
/// `ProbeRTT` on sustained steady-state RTT inflation, `min_rtt` stays pinned at 60 ms and
/// downlink goodput collapses toward the 240 kB / 120 ms floor (~16 Mbit/s).
#[test]
fn asymmetric_return_queue_delay_recovers_downlink_goodput() {
    const RETURN_DELAYS: &[(Duration, Duration, Duration)] = &[
        (
            Duration::from_secs(4),
            Duration::from_secs(10),
            Duration::from_millis(60),
        ),
        (
            Duration::from_millis(10_200),
            Duration::from_secs(20),
            Duration::from_millis(60),
        ),
        (
            Duration::from_millis(20_200),
            Duration::from_secs(30),
            Duration::from_millis(60),
        ),
    ];
    for (mbps, queue_bytes, min_delivered) in [(100.0, 375e3, 85.0), (32.0, 160e3, 25.0)] {
        for seed in SEEDS {
            let mut sc = Scenario::new(60, 0.0, seed).queue(mbps, queue_bytes);
            sc.seconds = 30;
            sc.warmup = 4;
            sc.return_delay_spans = RETURN_DELAYS;
            let r = run(
                &format!("asymmetric return queue delay {mbps} Mbit/s"),
                sc,
                false,
            );
            println!(
                "BIDIR_RETURN_DELAY {mbps:.0} Mbit/s seed {seed}: delivered={:.1} Mbit/s, \
                 floor_share={:.2}, probes={:.2?}",
                r.delivered, r.floor_share, r.probes
            );
            assert!(
                r.delivered >= min_delivered,
                "{mbps:.0} Mbit/s seed {seed}: downlink collapsed under return-path queue delay \
                 to {:.1} Mbit/s (expected >= {min_delivered:.1})",
                r.delivered
            );
        }
    }
}

/// Premise test (`rfall60`, D108): after a forward rate drop from 150 to 30 Mbit/s behind a 1100
/// kB deep queue at 60 ms propagation RTT (at t = 5 s, midway through `MIN_RTT_LIFETIME`), waiting
/// `INFLATION_INTERVALS > rate::SAMPLES` ensures pre-drop bandwidth slots expire before any early
/// probe runs, so `ProbeRTT` drains the forward queue to zero and records the true propagation RTT
/// rather than a false queued `min_rtt`.
#[test]
fn forward_rate_drop_behind_deep_queue_records_no_false_min_rtt() {
    for seed in SEEDS {
        let mut sc = Scenario::new(60, 0.0, seed).queue(150.0, 1_100e3);
        sc.seconds = 25;
        sc.warmup = 8;
        sc.queue_rate_steps = &[(5, 30.0)];
        let r = run("rfall60 deep queue", sc, false);
        let max_min_rtt = r
            .min_rtt_changes
            .iter()
            .filter(|&&(t, _, _)| t >= 5.0)
            .map(|&(_, v, _)| v)
            .fold(0.0_f64, f64::max);
        println!(
            "RFALL60 seed {seed}: delivered={:.1} Mbit/s, max_min_rtt_after_drop={max_min_rtt:.1} \
             ms, probes={:.2?}",
            r.delivered, r.probes
        );
        assert!(
            max_min_rtt <= 75.0,
            "seed {seed}: false queued min_rtt recorded after rate drop: {max_min_rtt:.1} ms \
             (changes: {:?})",
            r.min_rtt_changes
        );
        assert!(
            r.delivered >= 26.0,
            "seed {seed}: rfall60 delivered only {:.1} Mbit/s",
            r.delivered
        );
    }
}
