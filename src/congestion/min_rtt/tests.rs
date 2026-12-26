use std::time::Instant;

use super::*;
use crate::congestion::rate::SAMPLES;

use crate::congestion::test_support::{
    BANDWIDTH, MIN_RTT, SRTT, ack, end_acks, estimated, interval, ms,
};
use crate::quicapi::congestion::Controller;

/// The equal sample here is exact. On a real clock one almost never is, and the lifetime is
/// renewed by a confirmed lower minimum, or else a probe comes every 10 s.
#[test]
fn the_minimum_rtt_is_renewed_by_a_sample_at_or_below_it_and_expires_after_10_s() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    ack(&mut c, t0 + ms(1_000), ms(70), 0, false);
    assert_eq!(c.cap, Some(1_125_000), "a higher sample leaves it");
    ack(&mut c, t0 + ms(4_998), ms(55), 0, false);
    ack(&mut c, t0 + ms(4_999), ms(55), 0, false);
    assert_eq!(c.cap, Some(1_125_000), "two lower arrivals leave it");
    ack(&mut c, t0 + ms(5_000), ms(55), 0, false);
    assert_eq!(c.cap, Some(1_031_250), "the third replaces it");
    ack(&mut c, t0 + ms(9_000), ms(55), 0, false);

    // The equal sample at 9 s renewed it, so 10 s after that it still holds.
    ack(&mut c, t0 + ms(19_000), ms(70), 0, false);
    assert!(c.probe.is_none());
    assert_eq!(c.cap, Some(1_031_250));

    ack(&mut c, t0 + ms(19_001), ms(70), 0, false);
    assert!(
        c.probe.is_some(),
        "expired, so a higher sample starts a probe"
    );
    assert_eq!(
        c.min_rtt.map(|(min, _)| min),
        Some(ms(55)),
        "and is not taken"
    );
}

/// A probe that is due while the previous probe's reading is still open waits for it to close,
/// so that the open reading is compared with its own round trip before the probe and is not
/// dropped.
#[test]
fn a_probe_waits_for_the_previous_reading_to_close() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let t1 = t0 + ms(10_001);
    ack(&mut c, t1, ms(120), 0, false);
    c.on_end_acks(t1, 0, false, None);
    ack(&mut c, t1 + MIN_RTT, MIN_RTT, 0, false);
    let ended = t1 + ms(200);
    c.on_end_acks(ended, 0, false, None);
    assert!(c.probe.is_none(), "the probe ended");

    c.probes.probe_due = true;
    ack(&mut c, ended + ms(10), ms(130), 0, false);
    assert!(
        c.probe.is_none(),
        "the reading closes two smoothed RTTs after the probe"
    );
    let closes = ended + 2 * SRTT;
    c.on_end_acks(closes, 0, false, None);
    assert_eq!(c.last_closed.map(|(at, _)| at), Some(closes));
    ack(&mut c, closes + ms(1), ms(130), 0, false);
    assert!(c.probe.is_some(), "the probe starts once it has closed");
}

#[test]
fn an_app_limited_ack_does_not_start_a_probe() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    ack(&mut c, t0 + ms(11_000), ms(90), 0, true);
    assert!(c.probe.is_none());
    assert_eq!(c.cap, Some(1_125_000));

    ack(&mut c, t0 + ms(12_000), ms(90), 0, false);
    assert!(c.probe.is_some());
}

#[test]
fn a_probe_holds_the_window_at_half_the_bdp_and_at_least_four_packets() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    ack(&mut c, t0 + ms(10_001), ms(120), 0, false);

    assert_eq!(c.cap, Some(450_000), "15 MB/s x 60 ms / 2");

    c.rate.samples = [10_000; SAMPLES];
    c.refresh();
    assert_eq!(c.window(), 4 * 1200, "half of 600 bytes is less");
    c.on_mtu_update(1452);
    assert_eq!(c.window(), 4 * 1452);
}

/// A probe ends at the first ACK batch at which 200 ms have passed since in-flight data fell to its
/// window and a packet sent since then has been acknowledged with a sample that is a reading.
#[test]
fn a_probe_ends_200_ms_and_one_round_trip_after_in_flight_falls_to_its_window() {
    let t0 = Instant::now();
    let probing = |t1: Instant| {
        let mut c = estimated(t0);
        ack(&mut c, t1, ms(120), 0, false);
        c.on_end_acks(t1 + ms(5_000), 450_001, false, None);
        assert!(
            c.probe.as_ref().is_some_and(|p| p.clock().is_none()),
            "not drained yet"
        );
        c.on_end_acks(t1 + ms(5_001), 450_000, false, None);
        c
    };
    let t1 = t0 + ms(10_001);
    let drained = t1 + ms(5_001);

    // A packet sent at the clock's start comes back after 120 ms; the time is up 80 ms later.
    let mut c = probing(t1);
    ack(&mut c, drained + ms(120), ms(120), 0, false);
    end_acks(&mut c, drained + ms(199), false);
    assert_eq!(c.cap, Some(450_000), "200 ms have not passed");
    end_acks(&mut c, drained + ms(200), false);
    assert!(c.probe.is_none());
    assert_eq!(c.cap, Some(2_250_000), "1.25 x 15 MB/s x 120 ms");

    // A smoothed RTT of 300 ms does not lengthen it.
    let mut c = probing(t1);
    c.record_ack(drained + ms(60), drained, 0, false, ms(300));
    end_acks(&mut c, drained + ms(200), false);
    assert!(c.probe.is_none(), "the smoothed RTT sets no length");

    // Packets sent before the clock's start complete no round trip, however late they come.
    let mut c = probing(t1);
    ack(&mut c, drained + ms(150), ms(160), 0, false);
    end_acks(&mut c, drained + ms(300), false);
    assert!(c.probe.is_some(), "no packet sent since the start is back");
    // A round trip of 400 ms ends the probe when it comes back.
    ack(&mut c, drained + ms(400), ms(400), 0, false);
    end_acks(&mut c, drained + ms(400), false);
    assert!(c.probe.is_none(), "200 ms and a round trip");

    // A sender with nothing to send: the first ACK of what it sends 5 s later ends the probe.
    let mut c = probing(t1);
    end_acks(&mut c, drained + ms(1_000), false);
    assert!(c.probe.is_some());
    let resumed = drained + ms(5_000);
    ack(&mut c, resumed + MIN_RTT, MIN_RTT, 0, false);
    end_acks(&mut c, resumed + MIN_RTT, false);
    assert!(c.probe.is_none(), "the first ACK after the idle span");

    // A probe whose packets do not come back ends at the first batch 10 s after its start.
    let mut c = probing(t1);
    end_acks(&mut c, drained + MIN_RTT_LIFETIME - ms(1), false);
    assert!(c.probe.is_some());
    end_acks(&mut c, drained + MIN_RTT_LIFETIME, false);
    assert!(c.probe.is_none(), "the bound");
}

/// A packet sent at the probe's clock start whose ACK waits out a silence is acknowledged, but its
/// sample is set aside, so it completes no round trip. The next batch's reading does.
#[test]
fn a_sample_set_aside_after_a_silence_completes_no_round_trip_of_the_probe() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let last = batches(&mut c, t0 + ms(9_600), t0 + ms(10_000), MIN_RTT + ms(1));
    ack(&mut c, last + ms(2), ms(120), 0, false);
    let clock = last + ms(2);
    c.on_end_acks(clock, 0, false, None);
    assert!(c.probe.as_ref().is_some_and(|p| p.clock().is_some()));

    let back = clock + ms(3_000);
    c.record_ack(back, clock, 0, false, SRTT);
    end_acks(&mut c, back, false);
    assert_eq!(c.record.silence_samples, 1);
    assert!(
        c.probe.as_ref().is_some_and(|p| !p.round_seen()),
        "set aside: no round trip"
    );
    ack(&mut c, back + ms(2), MIN_RTT, 0, false);
    end_acks(&mut c, back + ms(2), false);
    assert!(c.probe.is_none(), "the next batch is a reading");
}

#[test]
fn the_new_minimum_is_the_third_lowest_arrival_of_the_probe_even_above_the_old_one() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    // The path RTT has risen from 60 to 150 ms.
    let t1 = t0 + ms(10_001);
    ack(&mut c, t1, ms(160), 0, false);
    ack(&mut c, t1 + ms(10), ms(150), 0, false);
    ack(&mut c, t1 + ms(20), ms(155), 0, false);
    end_acks(&mut c, t1 + ms(20), false);
    ack(&mut c, t1 + ms(100), ms(152), 0, false);
    assert_eq!(
        c.cap,
        Some(450_000),
        "the probe window uses the old minimum"
    );
    // A packet sent after the clock's start at t1 + 20 ms comes back: the probe's round trip.
    ack(&mut c, t1 + ms(215), ms(156), 0, false);
    end_acks(&mut c, t1 + ms(220), false);

    assert!(c.probe.is_none());
    assert_eq!(
        c.min_rtt,
        Some((ms(155), t1 + ms(220))),
        "of 160, 150, 155, 152 and 156"
    );
    assert_eq!(c.cap, Some(2_906_250), "1.25 x 15 MB/s x 155 ms");
}

#[test]
fn a_probe_with_under_three_arrivals_takes_its_lowest_sample() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let t1 = t0 + ms(10_001);
    ack(&mut c, t1, ms(160), 0, false);
    end_acks(&mut c, t1, false);
    // A packet sent after the clock's start, the second arrival and the probe's round trip.
    ack(&mut c, t1 + ms(210), ms(150), 0, false);
    end_acks(&mut c, t1 + ms(210), false);
    assert!(c.probe.is_none());
    assert_eq!(c.min_rtt, Some((ms(150), t1 + ms(210))));
}

/// quinn hands every ACK of one endpoint poll the same `now`. A poll that was held up gives
/// samples that are too short, all under that `now`.
#[test]
fn the_samples_of_one_arrival_time_do_not_lower_the_minimum() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let held = t0 + ms(1_000);
    for rtt in [37, 38, 37, 39] {
        ack(&mut c, held, ms(rtt), 0, false);
    }
    assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));
    assert_eq!(c.cap, Some(1_125_000));
    // A second held-up poll within the second does not confirm it either.
    ack(&mut c, held + ms(500), ms(37), 0, false);
    assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));
    // A sample at the minimum renews it and leaves the two waiting.
    ack(&mut c, held + ms(600), MIN_RTT, 0, false);
    assert_eq!(c.min_rtt, Some((MIN_RTT, held + ms(600))));
    assert_eq!(c.low.0.iter().flatten().count(), 2);
    // A third arrival exactly a second after the first confirms them.
    ack(&mut c, held + ms(1_000), ms(39), 0, false);
    assert_eq!(c.min_rtt, Some((ms(39), held + ms(1_000))));
}

#[test]
fn a_lower_minimum_is_the_highest_of_three_arrivals_within_a_second() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let t1 = t0 + ms(1_000);
    ack(&mut c, t1, ms(40), 0, false);
    ack(&mut c, t1, ms(38), 0, false);
    ack(&mut c, t1 + ms(5), ms(50), 0, false);
    assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));
    ack(&mut c, t1 + ms(9), ms(45), 0, false);
    assert_eq!(
        c.min_rtt,
        Some((ms(50), t1 + ms(9))),
        "of 38, 50 and 45, each the lowest of its arrival"
    );
    assert_eq!(c.cap, Some(937_500), "1.25 x 15 MB/s x 50 ms");
    assert_eq!(c.low, LowSamples::default(), "the next one starts again");

    // An arrival more than a second old no longer counts.
    let mut c = estimated(t0);
    ack(&mut c, t1, ms(40), 0, false);
    ack(&mut c, t1 + ms(500), ms(40), 0, false);
    ack(&mut c, t1 + ms(1_001), ms(40), 0, false);
    assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));
    ack(&mut c, t1 + ms(1_400), ms(40), 0, false);
    assert_eq!(c.min_rtt, Some((ms(40), t1 + ms(1_400))));
}

#[test]
fn samples_taken_during_a_probe_do_not_lower_the_estimate() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let mut t = t0 + ms(10_001);
    ack(&mut c, t, ms(120), 0, false);
    assert!(c.probe.is_some());

    // In-flight data stays above the probe window, so the probe goes on, and every interval
    // delivers a tenth of the estimated rate without finding the sender app-limited.
    for _ in 0..2 * SAMPLES {
        t += SRTT;
        ack(&mut c, t, MIN_RTT, 150_000, false);
        c.on_end_acks(t, 10_000_000, false, None);
    }
    assert!(
        c.probe.as_ref().is_some_and(|p| p.clock().is_none()),
        "still probing"
    );
    assert_eq!(c.rate.max(), Some(BANDWIDTH));

    // After the probe the same samples count.
    c.on_end_acks(t, 0, false, None);
    t += ms(200);
    ack(&mut c, t, MIN_RTT, 0, false);
    c.on_end_acks(t, 0, false, None);
    assert!(c.probe.is_none());
    for _ in 0..SAMPLES {
        t = interval(&mut c, t, 1_500_000, false);
    }
    assert_eq!(c.rate.max(), Some(1_500_000));
}

/// ACK batches 2 ms apart from `from`, each with one sample of `rtt`, until `until`. Returns
/// when the last one arrived.
fn batches(c: &mut Bbr, from: Instant, until: Instant, rtt: Duration) -> Instant {
    let mut at = from;
    while at + ms(2) <= until {
        at += ms(2);
        ack(c, at, rtt, 0, false);
    }
    at
}

/// After an outage of 15 s the first ACK acknowledges packets sent before it. Their samples
/// are the outage's length and are no reading, so the minimum, though expired, starts no probe
/// on them. The next batch, 2 ms later, is a reading and starts it.
#[test]
fn a_sample_that_waited_out_a_silence_starts_no_probe_and_the_next_reading_does() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    // Batches 2 ms apart above the minimum, which they leave as it is.
    let last = batches(&mut c, t0 + ms(9_000), t0 + ms(9_400), MIN_RTT + ms(1));
    assert!(c.probe.is_none());

    let back = last + ms(15_000);
    ack(&mut c, back, ms(15_000) + MIN_RTT, 0, false);
    assert!(
        c.probe.is_none(),
        "the sample across the silence starts no probe"
    );
    assert_eq!(c.record.silence_samples, 1);
    assert_eq!(
        c.min_rtt,
        Some((MIN_RTT, t0)),
        "and leaves the minimum and its age"
    );

    ack(&mut c, back + ms(2), MIN_RTT + ms(1), 0, false);
    assert!(c.probe.is_some(), "the next batch is a reading");
    assert_eq!(c.record.silence_samples, 1);
}

/// A batch that ends a silence also acknowledges packets sent near its end. Their samples
/// waited less than the limit and are readings, here one that starts the probe at once.
#[test]
fn a_packet_of_the_same_batch_that_did_not_wait_out_the_silence_is_a_reading() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let last = batches(&mut c, t0 + ms(9_000), t0 + ms(9_400), MIN_RTT + ms(1));

    let back = last + ms(15_000);
    ack(&mut c, back, ms(15_000) + MIN_RTT, 0, false);
    ack(&mut c, back, MIN_RTT + ms(1), 0, false);
    assert_eq!(c.record.silence_samples, 1);
    assert!(c.probe.is_some());
}

/// The rule reads the wait for an ACK against the smoothed RTT and the time between batches,
/// not against the minimum. A sample above the minimum by more than the time since the batch
/// before is a reading while ACKs keep arriving: here every sample is 30 ms above it, and
/// batches come every 2 ms.
#[test]
fn a_sample_above_the_minimum_by_more_than_the_gap_is_a_reading() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let last = batches(&mut c, t0 + ms(9_000), t0 + ms(10_000), MIN_RTT + ms(30));
    assert!(c.probe.is_none());
    ack(&mut c, last + ms(2), MIN_RTT + ms(30), 0, false);
    assert!(c.probe.is_some(), "the minimum expired at 10 s");
    assert_eq!(c.record.silence_samples, 0);
}

/// One ACK batch at `at` with one sample of `rtt`, with quinn's smoothed RTT at 60 ms, the path of
/// the outage below.
fn batch_at_60_ms(c: &mut Bbr, at: Instant, rtt: Duration) {
    c.record_ack(at, at - rtt, 0, false, MIN_RTT);
}

/// An outage of 15 s on a path of 60 ms whose ACKs come 8 ms apart, so the limit is 69 ms. The bulk
/// sent before it was lost, and one of quinn's probe-timeout packets, sent 0.71 s after the last
/// batch, got through. The first ACK after the outage acknowledges that packet with a sample of
/// 14.29 s. It waited for most of the silence, so it is no reading and starts no probe. A probe
/// started on it would hold the window at half the bandwidth-delay product while quinn, with a loss
/// delay of 1.25 times that sample, still counts the lost bulk in flight.
#[test]
fn a_packet_sent_early_in_the_silence_and_acknowledged_at_its_end_is_no_reading() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let mut last = t0 + ms(8_000);
    while last < t0 + ms(9_400) {
        last += ms(8);
        batch_at_60_ms(&mut c, last, MIN_RTT + ms(1));
    }
    assert!(c.probe.is_none());

    let back = last + ms(15_000);
    batch_at_60_ms(&mut c, back, ms(15_000) + MIN_RTT);
    batch_at_60_ms(&mut c, back, ms(14_288));
    assert!(
        c.probe.is_none(),
        "a sample of 14.29 s across the silence starts no probe"
    );
    assert_eq!(c.record.silence_samples, 2);
    assert_eq!(c.min_rtt, Some((MIN_RTT, t0)));

    batch_at_60_ms(&mut c, back + ms(8), MIN_RTT + ms(1));
    assert!(c.probe.is_some(), "the next batch is a reading");
}

/// After an idle span the first batch is a silence too. When the path got slower by more than the
/// limit meanwhile, here from 60 to 300 ms during 15 s idle, the first batch gives no reading and
/// the next batch, 2 ms later, starts the probe that the expired minimum calls for. When the path
/// did not get slower, the first batch after the idle span is a reading and starts it.
#[test]
fn the_first_batch_after_an_idle_span_is_no_reading_only_when_the_path_got_slower() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let last = batches(&mut c, t0 + ms(9_000), t0 + ms(9_400), MIN_RTT + ms(1));
    let resumed = last + ms(15_000);
    ack(&mut c, resumed + ms(300), ms(300), 1200, false);
    assert_eq!(c.record.silence_samples, 1);
    assert!(c.probe.is_none());
    ack(&mut c, resumed + ms(302), ms(300), 1200, false);
    assert_eq!(c.record.silence_samples, 1);
    assert!(c.probe.is_some(), "the second batch is a reading");

    let mut c = estimated(t0);
    let last = batches(&mut c, t0 + ms(9_000), t0 + ms(9_400), MIN_RTT + ms(1));
    let resumed = last + ms(15_000);
    ack(&mut c, resumed + ms(61), MIN_RTT + ms(1), 1200, false);
    assert_eq!(c.record.silence_samples, 0);
    assert!(c.probe.is_some());
}

/// One ACK batch at `at` with one sample of `rtt`, given quinn's smoothed RTT `srtt` as it was
/// before the batch, and quinn's smoothed RTT after it, updated by an eighth of the sample as RFC
/// 6298 does.
fn lagging_batch(c: &mut Bbr, at: Instant, rtt: Duration, srtt: Duration) -> Duration {
    c.record_ack(at, at - rtt, 0, false, srtt);
    (srtt * 7 + rtt) / 8
}

/// The path's RTT rose from 61 to 230 ms. A window sized for the old RTT is acknowledged in clumps
/// a round trip apart, with a gap of 170 ms between them, while quinn's smoothed RTT still lags
/// near the old value. The lowest sample of the batch before is the new round trip, so a gap
/// shorter than it is no silence, and the clump's sample starts the probe that the expired minimum
/// calls for. With the smoothed RTT alone the limit would be about 157 ms and the clump would be
/// set aside.
#[test]
fn a_gap_shorter_than_the_latest_round_trip_is_no_silence_while_the_smoothed_rtt_lags() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let mut srtt = MIN_RTT + ms(1);
    let mut at = t0 + ms(8_000);
    // Batches 2 ms apart at the old RTT bring the smoothed time between batches down to 2 ms.
    while at < t0 + ms(9_800) {
        at += ms(2);
        srtt = lagging_batch(&mut c, at, MIN_RTT + ms(1), srtt);
    }
    // The first batch after the rise is a silence of 170 ms, and its sample is set aside.
    at += ms(170);
    srtt = lagging_batch(&mut c, at, ms(230), srtt);
    assert_eq!(c.record.silence_samples, 1);
    // The rest of the clump, still before the minimum expires at 10 s.
    for _ in 0..4 {
        at += ms(2);
        srtt = lagging_batch(&mut c, at, ms(230), srtt);
    }
    assert!(c.probe.is_none());
    assert!(srtt < ms(150), "quinn's smoothed RTT still lags: {srtt:?}");

    // The next clump, a round trip after the first.
    at += ms(170);
    assert!(at > t0 + ms(10_000));
    lagging_batch(&mut c, at, ms(230), srtt);
    assert_eq!(
        c.record.silence_samples, 1,
        "a gap shorter than the latest round trip is no silence"
    );
    assert!(c.probe.is_some(), "the clump's sample starts the probe");
}

/// During an active probe after the entry interval has already closed (`before_probe == None`), an
/// ACK-only batch (`on_end_acks` with `app_limited == false` and no `record_ack` calls) must still
/// be treated as app-limited so it never stores a zero rate sample or advances `Record`.
#[test]
fn ack_only_interval_during_active_probe_stays_app_limited() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    end_acks(&mut c, t0, false);
    let mut at = t0 + ms(11_000);
    // Enter a probe and close the entry interval while keeping `in_flight` above the probe window
    // so `probe` stays active in `Draining` after `before_probe` is consumed.
    ack(&mut c, at, MIN_RTT + ms(5), 24_000, false);
    c.on_end_acks(at, 900_000, false, None);
    assert!(c.probe.is_some() && c.before_probe.is_none());
    let record_before = c.record();
    let zeros_before = c.rate.samples.iter().filter(|&&s| s == 0).count();

    // One smoothed RTT later an ACK-only batch closes with `app_limited == false`.
    at += SRTT;
    c.on_end_acks(at, 900_000, false, None);
    let zeros_after = c.rate.samples.iter().filter(|&&s| s == 0).count();
    assert_eq!(zeros_after, zeros_before, "probe ACK-only batch stored 0");
    assert_eq!(
        c.record(),
        record_before,
        "probe interval counted in Record"
    );
}
