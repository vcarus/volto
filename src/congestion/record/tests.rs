use std::time::{Duration, Instant};

use super::*;
use crate::congestion::Bbr;
use crate::congestion::min_rtt::{MIN_RTT_LIFETIME, Probe};
use crate::congestion::rate::SAMPLES;
use crate::congestion::test_support::{
    FLOOR, MIN_RTT, SRTT, ack, capped, end_acks, interval, ms, starting,
};
use crate::quicapi::congestion::Controller;

/// The four counts of [`Record`] that the floor is read from.
fn floor_counts(c: &Bbr) -> (Duration, Duration, Duration, u64) {
    let r = c.record();
    (r.window_limited, r.floor, r.floor_lossless, r.peak)
}

/// The record line has a target of its own, so a filter that turns it on leaves the line per
/// delivery-rate sample off: `volto::congestion=debug` would write one of those per sample on a
/// production host.
#[test]
fn the_record_line_can_be_turned_on_without_the_sample_lines() {
    let run = |filter: &str| {
        crate::logfmt::captured(filter, || {
            let mut c = capped();
            let mut t = Instant::now();
            end_acks(&mut c, t, false);
            for _ in 0..3 {
                t = interval(&mut c, t, 2_000_000, false);
            }
            c.record()
                .log_at_close("192.0.2.1:443".parse().expect("an address"));
        })
    };

    let logged = run("info,volto::congestion::record=debug");
    let records: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("controller record at close"))
        .collect();
    assert_eq!(records.len(), 1, "one record line; log was:\n{logged}");
    assert!(
        records[0].contains(" DEBUG volto::congestion::record: ")
            && records[0].contains("remote=192.0.2.1:443 window_limited_ms=300 "),
        "the line is at its own target and starts with `remote`: {}",
        records[0]
    );
    assert!(
        records[0]
            .rsplit(' ')
            .next()
            .is_some_and(|field| field == "gain_guard_firings=0"),
        "the line ends with the count of the guard's firings: {}",
        records[0]
    );
    assert!(
        records[0].contains(" silence_sends=0 gain_guard_firings=0"),
        "the count of sends past the window during a silence comes before it: {}",
        records[0]
    );
    assert!(
        !logged.contains("bbr sample"),
        "no per-sample line under the record's target; log was:\n{logged}"
    );

    // The target above it is what turns the per-sample line on, so the first half is not passing
    // for want of samples.
    let logged = run("info,volto::congestion=debug");
    assert!(logged.contains("bbr sample"), "log was:\n{logged}");
    assert!(
        logged.contains("controller record at close"),
        "log was:\n{logged}"
    );

    assert!(run("info").is_empty(), "both are debug lines");
}

/// What the record line reports of the controller. 2 MB/s at 60 ms is a bandwidth-delay product of
/// 120 kB, so the cap is at its floor; 10 MB/s gives 750 kB.
#[test]
fn the_record_counts_the_time_the_window_held_the_sender_and_the_part_at_the_floor() {
    let mut c = capped();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);

    // There is no cap before the first sample, so no floor yet.
    t = interval(&mut c, t, 2_000_000, false);
    assert_eq!(
        floor_counts(&c),
        (SRTT, Duration::ZERO, Duration::ZERO, 2_000_000)
    );
    assert_eq!(c.cap, Some(FLOOR));

    // At the floor, and nothing lost.
    t = interval(&mut c, t, 2_000_000, false);
    // At the floor, with a loss.
    c.on_congestion_event(t, t - MIN_RTT, false, 1200);
    t = interval(&mut c, t, 2_000_000, false);
    assert_eq!(floor_counts(&c), (3 * SRTT, 2 * SRTT, SRTT, 2_000_000));

    // An app-limited interval is the application's, not the window's.
    t = interval(&mut c, t, 2_000_000, true);
    assert_eq!(c.record().window_limited, 3 * SRTT);

    // The interval that raises the estimate closed with the cap still at the floor; the next one
    // closes above it.
    t = interval(&mut c, t, 10_000_000, false);
    interval(&mut c, t, 10_000_000, false);
    assert_eq!(floor_counts(&c), (5 * SRTT, 3 * SRTT, 2 * SRTT, 10_000_000));
}

/// The interval that the ACK entering a probe closes is counted with the cap and the window in
/// force before the entry. 5 MB/s at 60 ms is a bandwidth-delay product of 300 kB: the steady cap
/// is 375 kB, above the floor, and the probe's is 150 kB, under it. The ACK that finds the minimum
/// RTT expired went into the sample before the probe existed, so its interval is the window's, and
/// the window was not at the floor.
#[test]
fn the_interval_a_probes_entry_closes_is_counted_with_the_cap_before_the_probe() {
    let t0 = Instant::now();
    let mut c = capped();
    c.rate.samples = [5_000_000; SAMPLES];
    ack(&mut c, t0, MIN_RTT, 0, false);
    end_acks(&mut c, t0, false);
    assert_eq!(c.cap, Some(375_000));
    let before = c.record();

    let t1 = t0 + MIN_RTT_LIFETIME + ms(1);
    ack(&mut c, t1, ms(90), 500_000, false);
    assert!(c.probe.is_some(), "the minimum RTT expired");
    assert_eq!(c.cap, Some(150_000), "the probe's cap is under the floor");
    end_acks(&mut c, t1, false);

    let after = c.record();
    let counted = after.window_limited - before.window_limited;
    assert!(counted > Duration::ZERO, "the interval is counted");
    assert_eq!(
        after.floor, before.floor,
        "the window was above the floor for all of it"
    );
    // The window times the interval in per mille of the minimum RTT.
    assert_eq!(
        after.window_time - before.window_time,
        375_000 * counted.as_micros() * 1000 / MIN_RTT.as_micros(),
        "and its turnover is that of the steady window"
    );
}

/// A connection idle for 30 s and then held by its window again counts the interval from its first
/// send after the gap, not the gap, whether its last ACK batch emptied the flight or the loss
/// declared after it did. That batch closed an interval, so the one after it holds no ACK that
/// found the sender app-limited.
#[test]
fn an_idle_gap_is_not_counted_as_time_the_window_held_the_sender() {
    for left in [0, 2_400] {
        let mut c = capped();
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        t = interval(&mut c, t, 2_000_000, false);
        ack(&mut c, t + SRTT, MIN_RTT, 200_000, false);
        t += SRTT;
        c.on_end_acks(t, left, false, None);
        if left > 0 {
            c.on_congestion_event(t, t - MIN_RTT, false, left);
        }
        assert_eq!(c.record().window_limited, 2 * SRTT);

        let resumed = t + Duration::from_secs(30);
        c.on_sent(resumed, 1200, 1000);
        let first = resumed + MIN_RTT;
        ack(&mut c, first, MIN_RTT, 24_000, false);
        c.on_end_acks(first, 200_000, false, None);
        interval(&mut c, first, 2_000_000, false);
        let r = c.record();
        assert_eq!(
            r.window_limited,
            3 * SRTT + MIN_RTT,
            "{left} bytes left: from the send after the gap: {r:?}"
        );
        assert_eq!(
            c.rate.max(),
            Some(2_000_000),
            "{left} bytes left: no sample over the gap"
        );
    }
}

/// An ACK frame that acknowledges only an ACK-only packet, after the batch that emptied the flight
/// and within one smoothed RTT of it, finds the sender with nothing to send and so app-limited. The
/// gap that follows restarts the interval at the first send after it, and that interval is the
/// window's: the flag from before the gap does not carry into it.
#[test]
fn an_app_limited_ack_before_an_idle_gap_does_not_mark_the_interval_after_it() {
    let mut c = capped();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    t = interval(&mut c, t, 2_000_000, false);
    ack(&mut c, t + SRTT, MIN_RTT, 200_000, false);
    t += SRTT;
    c.on_end_acks(t, 0, false, None);
    assert_eq!(c.record().window_limited, 2 * SRTT);
    c.on_end_acks(t + ms(10), 0, true, None);

    let resumed = t + Duration::from_secs(30);
    c.on_sent(resumed, 1200, 1000);
    let first = resumed + MIN_RTT;
    ack(&mut c, first, MIN_RTT, 24_000, false);
    c.on_end_acks(first, 200_000, false, None);
    interval(&mut c, first, 2_000_000, false);
    let r = c.record();
    assert_eq!(
        r.window_limited,
        3 * SRTT + MIN_RTT,
        "the interval from the send after the gap counts: {r:?}"
    );
}

/// quinn calls `on_sent` for a datagram that carries only ACK frames too. Such a packet is not in
/// flight and is never acknowledged, so an ACK-only send in the gap does not start the interval: it
/// starts at the send of the first packet acknowledged after the gap. The peer acknowledging that
/// ACK-only packet ends an ACK batch with nothing acknowledged, which closes no interval either.
#[test]
fn an_ack_only_send_in_an_idle_gap_does_not_start_the_interval() {
    for (left, peer_acks) in [(0, false), (2_400, false), (0, true), (2_400, true)] {
        let mut c = capped();
        let mut t = Instant::now();
        end_acks(&mut c, t, false);
        t = interval(&mut c, t, 2_000_000, false);
        ack(&mut c, t + SRTT, MIN_RTT, 200_000, false);
        t += SRTT;
        c.on_end_acks(t, left, false, None);
        if left > 0 {
            c.on_congestion_event(t, t - MIN_RTT, false, left);
        }
        assert_eq!(c.record().window_limited, 2 * SRTT);

        // An ACK-only packet 1 s into the gap, and the peer's ACK of it 2 s into the gap.
        c.on_sent(t + Duration::from_secs(1), 50, 900);
        if peer_acks {
            c.on_end_acks(t + Duration::from_secs(2), 0, false, None);
        }

        let resumed = t + Duration::from_secs(30);
        c.on_sent(resumed, 1200, 1000);
        let first = resumed + MIN_RTT;
        ack(&mut c, first, MIN_RTT, 24_000, false);
        c.on_end_acks(first, 200_000, false, None);
        interval(&mut c, first, 2_000_000, false);
        let r = c.record();
        assert_eq!(
            r.window_limited,
            3 * SRTT + MIN_RTT,
            "{left} bytes left, peer acks {peer_acks}: from the data send after the gap: {r:?}"
        );
        assert_eq!(
            c.rate.max(),
            Some(2_000_000),
            "{left} bytes left: no sample over the gap"
        );
    }
}

/// The means of [`Record`], over the same intervals.
#[test]
fn the_record_reads_the_time_in_flight_the_base_loss_and_the_gain_as_means() {
    let mut c = capped();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    let r = c.record();
    assert_eq!(
        (
            r.flight_permille(),
            r.base_loss_mean(),
            r.base_loss_highest(),
            r.gain_mean()
        ),
        (None, None, None, None),
        "nothing counted yet"
    );

    // One interval whose bytes were all in flight for one minimum RTT, at the top gain and without
    // a base loss. The window of 240 kB was held for 100 ms, which is 400 kB of window per minimum
    // RTT of 60 ms, and 200 kB were delivered: two minimum RTTs per window.
    t = interval(&mut c, t, 2_000_000, false);
    let r = c.record();
    assert_eq!(
        (
            r.flight_permille(),
            r.base_loss_mean(),
            r.base_loss_highest(),
            r.gain_mean()
        ),
        (Some(1000), Some(0), Some(0), Some(1250))
    );
    assert_eq!(r.turnover_permille(), Some(2000));

    // A second one of the same length: a third of its bytes were in flight for one minimum RTT and
    // two thirds for two, a base loss of 0.10 is in force and the gain is 1.05. Of the bytes of
    // both intervals, half were in flight for two minimum RTTs.
    assert!(c.base.push(100_000));
    c.gain.permille = 1_050;
    let end = t + SRTT;
    ack(&mut c, end, MIN_RTT, 100_000, false);
    ack(&mut c, end, 2 * MIN_RTT, 300_000, false);
    end_acks(&mut c, end, false);
    let r = c.record();
    assert_eq!(r.window_limited, 2 * SRTT);
    assert_eq!(
        (
            r.flight_permille(),
            r.base_loss_mean(),
            r.base_loss_highest(),
            r.gain_mean()
        ),
        (Some(1500), Some(50_000), Some(100_000), Some(1150))
    );
    assert_eq!(
        r.turnover_permille(),
        Some(1333),
        "the same window for twice the time, and 600 kB delivered"
    );

    // An app-limited interval adds nothing, and its bytes do not wait for the next one.
    let end = end + SRTT;
    ack(&mut c, end, 3 * MIN_RTT, 400_000, true);
    end_acks(&mut c, end, true);
    let end = end + SRTT;
    ack(&mut c, end, MIN_RTT, 200_000, false);
    end_acks(&mut c, end, false);
    assert_eq!(c.record().window_limited, 3 * SRTT);
    assert_eq!(
        c.record().flight_permille(),
        Some(1375),
        "800 kB, 300 of them for two minimum RTTs"
    );
}

#[test]
fn the_record_leaves_out_a_startup_and_a_probe() {
    // A startup: its window is not the steady one.
    let mut c = starting();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    t = interval(&mut c, t, 2_000_000, false);
    assert!(!c.startup.ended);
    assert_eq!(c.record(), Record::default());

    // A probe: it holds the window low on purpose, and its ACKs count as app-limited.
    let mut c = capped();
    end_acks(&mut c, t, false);
    t = interval(&mut c, t, 2_000_000, false);
    let before = c.record();
    c.probe = Some(Probe {
        min: MIN_RTT,
        phase: crate::congestion::min_rtt::ProbePhase::Draining,
    });
    interval(&mut c, t, 2_000_000, false);
    assert_eq!(c.record(), before);
}

#[test]
fn record_count_saturates_on_extreme_flight_and_window_products() {
    let mut record = Record::default();
    record.count(super::Counted {
        length: Duration::MAX,
        rate: u64::MAX,
        at_floor: false,
        lossless: true,
        window: u64::MAX,
        flight: (1, u128::MAX),
        min_rtt: Duration::from_micros(1),
        base_loss_ppm: 400_000,
        gain_permille: 1_250,
    });
    assert_eq!(record.peak, u64::MAX);
    assert!(record.flight.0 >= 1);
}
