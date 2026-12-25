use super::*;
use crate::congestion::LOSS_DELAY_EXTRA_PERMILLE;
use crate::congestion::test_support::{MIN_RTT, SRTT, ack, end_acks, estimated, ms};
use crate::quicapi::congestion::Controller;

#[test]
fn the_base_loss_is_the_lowest_of_the_last_four_readings() {
    let mut b = BaseLoss::default();
    assert_eq!(b.ppm(), 0, "no reading");
    for ppm in [200_000, 300_000, 250_000, 220_000] {
        b.push(ppm);
    }
    assert_eq!(b.ppm(), 200_000);
    b.push(260_000);
    assert_eq!(b.ppm(), 220_000, "the reading of 200 000 is the oldest");
    for _ in 0..READINGS {
        b.push(600_000);
    }
    assert_eq!(b.ppm(), BOUND_PPM, "kept, and held at the bound");
}

#[test]
fn a_reading_counts_the_packets_sent_while_the_probe_held_its_window() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    // The round trip before the probe, from 110 to 10 ms before it.
    b.enter(t0 - ms(10), ms(100));
    b.on_ack(t0 - ms(50), 400_000);
    b.begin(t0);
    b.span_ends(t0 + ms(200));
    b.on_ack(t0 - ms(1), 1_000_000);
    b.on_loss(t0 - ms(1), 1_000_000);
    b.on_ack(t0, 150_000);
    b.on_loss(t0 + ms(10), 50_000);
    b.on_ack(t0 + ms(199), 50_000);
    b.on_loss(t0 + ms(200), 1_000_000);
    assert_eq!(
        b.close(t0 + ms(399), SRTT, 120_000),
        Closed::No,
        "not two SRTT yet"
    );
    assert_eq!(
        b.close(t0 + ms(400), SRTT, 120_000),
        Closed::Kept {
            ratio_ppm: 250_000,
            share_ppm: 200_000
        },
        "1 MB/s arrived in the probe, 4 MB/s before it"
    );
    assert_eq!(b.ppm(), 200_000, "50 kB lost of 250 kB");
    b.on_loss(t0 + ms(100), 1_000_000);
    assert_eq!(b.ppm(), 200_000, "the reading is closed");
}

/// One probe entered at `t` after a round trip of 100 ms in which `before` bytes arrived, and held
/// for 200 ms from 10 ms after it, in which `acked` bytes arrived and `lost` were lost; closed two
/// smoothed RTTs after it ended, with readings of 120 kB. Returns what `close` did.
fn probe_after(b: &mut BaseLoss, t: Instant, before: u64, acked: u64, lost: u64) -> Closed {
    b.enter(t, ms(100));
    b.on_ack(t - ms(50), before);
    b.begin(t + ms(10));
    b.span_ends(t + ms(210));
    b.on_ack(t + ms(10), acked);
    b.on_loss(t + ms(10), lost);
    b.close(t + ms(410), SRTT, 120_000)
}

/// [`probe_after`] with as much arriving before the probe as in it, which is half the rate: a ratio
/// of 0.5.
fn probe(b: &mut BaseLoss, t: Instant, acked: u64, lost: u64) -> Closed {
    probe_after(b, t, acked, acked, lost)
}

#[test]
fn a_reading_is_kept_only_when_what_arrived_fell_with_what_was_sent() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    assert_eq!(
        probe_after(&mut b, t0, 100_000, 150_000, 30_000),
        Closed::Kept {
            ratio_ppm: 750_000,
            share_ppm: 166_666
        },
        "0.75 MB/s arrived in the probe, 1 MB/s before it"
    );
    assert_eq!(b.ppm(), 166_666);
    let mut b = BaseLoss::default();
    assert_eq!(
        probe_after(&mut b, t0, 98_000, 150_000, 30_000),
        Closed::Unverified {
            ratio_ppm: Some(765_306),
            sent_ppm: Some(918_367)
        },
        "above 0.75: the probe was not under the path's rate"
    );
    assert!(!b.has_reading());
    assert_eq!(
        probe_after(&mut b, t0 + ms(1_000), 0, 150_000, 30_000),
        Closed::Unverified {
            ratio_ppm: None,
            sent_ppm: None
        },
        "nothing arrived before the probe"
    );
}

/// One probe as in [`probe_after`], with `before_lost` bytes lost of the round trip before it as
/// well.
fn probe_sent(b: &mut BaseLoss, t: Instant, before: (u64, u64), acked: u64, lost: u64) -> Closed {
    b.enter(t, ms(100));
    b.on_ack(t - ms(50), before.0);
    b.on_loss(t - ms(50), before.1);
    b.begin(t + ms(10));
    b.span_ends(t + ms(210));
    b.on_ack(t + ms(10), acked);
    b.on_loss(t + ms(10), lost);
    b.close(t + ms(410), SRTT, 120_000)
}

#[test]
fn a_probe_that_lowered_the_sending_but_not_the_arrivals_clears_the_base_loss() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    assert!(b.push(200_000));
    b.carry = (30_000, 3_000);
    // Before: 1 MB/s arrived of 1.25 MB/s sent. In the probe: 0.95 MB/s arrived of 1 MB/s sent, a
    // sending ratio of 0.8.
    assert_eq!(
        probe_sent(&mut b, t0, (100_000, 25_000), 190_000, 10_000),
        Closed::Unverified {
            ratio_ppm: Some(950_000),
            sent_ppm: Some(800_000)
        },
        "the sending did not fall to 0.75: it says nothing"
    );
    assert_eq!(b.ppm(), 200_000);
    assert_eq!(b.carry, (30_000, 3_000));
    // 0.9 MB/s arrived of 0.9 MB/s sent: a sending ratio of 0.72.
    assert_eq!(
        probe_sent(&mut b, t0 + ms(10_000), (100_000, 25_000), 180_000, 0),
        Closed::Cleared {
            ratio_ppm: 900_000,
            sent_ppm: 720_000
        },
        "the sending fell and the arrivals did not"
    );
    assert_eq!(b.ppm(), 0, "the readings are cleared");
    assert!(!b.has_reading());
    assert_eq!(b.carry, (0, 0), "and the carry");
    // Both fell: verified as before.
    assert!(matches!(
        probe_sent(&mut b, t0 + ms(20_000), (100_000, 25_000), 100_000, 50_000),
        Closed::Kept { .. }
    ));
}

#[test]
fn an_unverified_reading_does_not_count_as_empty_and_is_not_carried() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    assert!(b.push(200_000));
    for i in 0..3 {
        probe(&mut b, t0 + ms(10_000 * i), 20_000, 0);
    }
    assert_eq!(b.carry, (60_000, 0));
    assert!(matches!(
        probe_after(&mut b, t0 + ms(30_000), 10_000, 20_000, 5_000),
        Closed::Unverified { .. }
    ));
    assert_eq!(b.carry, (60_000, 0), "not carried");
    assert_eq!(b.ppm(), 200_000, "not the fourth empty probe");
    assert!(matches!(
        probe(&mut b, t0 + ms(40_000), 20_000, 0),
        Closed::Short { cleared: true, .. }
    ));
    assert_eq!(b.ppm(), 0, "this one is");
}

#[test]
fn a_reading_of_three_quarters_or_more_is_dropped_and_one_above_the_bound_is_held_at_it() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    assert_eq!(
        probe(&mut b, t0, 10_000, 990_000),
        Closed::Dropped { cleared: false },
        "an outage reads 0.99"
    );
    assert_eq!(b.ppm(), 0, "the base loss does not move");
    assert!(!b.push(750_000));
    assert!(b.push(749_999));
    assert_eq!(b.ppm(), BOUND_PPM, "a reading of 0.75 is used as 0.40");
    assert!(b.push(300_000));
    assert_eq!(b.ppm(), 300_000);
}

#[test]
fn a_short_reading_is_carried_and_completes_at_the_next_probe() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    assert_eq!(
        probe(&mut b, t0, 100_000, 19_999),
        Closed::Short {
            own: 119_999,
            lost_ppm: 166_659,
            ratio_ppm: 500_000,
            cleared: false
        }
    );
    assert_eq!(b.ppm(), 0, "nothing kept yet");
    assert_eq!(
        probe(&mut b, t0 + ms(1_000), 50_000, 30_001),
        Closed::Kept {
            ratio_ppm: 500_000,
            share_ppm: 250_000
        }
    );
    assert_eq!(b.ppm(), 250_000, "50 kB lost of 200 kB over both probes");
    assert_eq!(b.carry, (0, 0), "the carry starts again");
}

/// The debug line of a reading prints its outcome, so this is what tells a reader what one probe
/// read when an earlier, lower reading is in force.
#[test]
fn a_kept_reading_reports_its_own_share_and_not_the_base_loss_in_force() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    probe(&mut b, t0, 900_000, 100_000);
    assert_eq!(
        probe(&mut b, t0 + ms(10_000), 750_000, 250_000),
        Closed::Kept {
            ratio_ppm: 500_000,
            share_ppm: 250_000
        }
    );
    assert_eq!(b.ppm(), 100_000, "the lower of the two readings");
}

#[test]
fn a_short_probe_that_lost_three_quarters_is_not_carried() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    assert!(matches!(probe(&mut b, t0, 60_000, 0), Closed::Short { .. }));
    assert_eq!(
        probe(&mut b, t0 + ms(1_000), 10_000, 40_000),
        Closed::Dropped { cleared: false },
        "80 percent of its own bytes"
    );
    assert_eq!(b.carry, (60_000, 0), "the carry is what it was");
    assert_eq!(
        probe(&mut b, t0 + ms(2_000), 60_000, 20_000),
        Closed::Kept {
            ratio_ppm: 500_000,
            share_ppm: 142_857
        }
    );
    assert_eq!(b.ppm(), 142_857, "20 kB lost of 140 kB, without the outage");
}

#[test]
fn four_probes_in_a_row_without_a_kept_reading_clear_the_base_loss_and_the_carry() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    assert_eq!(
        probe(&mut b, t0, 800_000, 200_000),
        Closed::Kept {
            ratio_ppm: 500_000,
            share_ppm: 200_000
        }
    );
    assert_eq!(b.ppm(), 200_000);
    for i in 1..4 {
        assert!(matches!(
            probe(&mut b, t0 + ms(10_000 * i), 20_000, 0),
            Closed::Short { cleared: false, .. }
        ));
        assert_eq!(b.ppm(), 200_000, "after {i} short probes");
    }
    assert_eq!(
        probe(&mut b, t0 + ms(40_000), 20_000, 0),
        Closed::Short {
            own: 20_000,
            lost_ppm: 0,
            ratio_ppm: 500_000,
            cleared: true
        },
        "the fourth clears"
    );
    assert_eq!((b.ppm(), b.carry), (0, (0, 0)));
    assert!(
        matches!(
            probe(&mut b, t0 + ms(50_000), 100_000, 0),
            Closed::Short { .. }
        ),
        "100 kB alone, the 80 kB before it are gone"
    );

    // A kept reading starts the count again.
    let mut b = BaseLoss::default();
    assert!(b.push(200_000));
    for i in 0..3 {
        probe(&mut b, t0 + ms(10_000 * i), 20_000, 0);
    }
    assert_eq!(
        probe(&mut b, t0 + ms(30_000), 800_000, 200_000),
        // 200 kB lost of 1060 kB: the three short probes carried 60 kB.
        Closed::Kept {
            ratio_ppm: 500_000,
            share_ppm: 188_679
        }
    );
    for i in 4..7 {
        probe(&mut b, t0 + ms(10_000 * i), 20_000, 0);
    }
    assert_eq!(
        b.ppm(),
        188_679,
        "the kept reading took the 60 kB carried before it, 200 kB lost of 1.06 MB, \
             and three short probes since then clear nothing"
    );
}

#[test]
fn the_steady_window_covers_the_base_loss_and_the_probe_and_the_startup_do_not() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.base.push(200_000);
    c.refresh();
    assert_eq!(
        c.cap,
        Some(1_476_562),
        "1.125 MB x (1 + 0.25 x 0.2) / (1 - 0.2)"
    );
    c.base.push(500_000);
    c.refresh();
    assert_eq!(c.cap, Some(1_476_562), "the lowest of the readings");

    let mut c = estimated(t0);
    c.base.push(400_000);
    c.refresh();
    assert_eq!(
        c.cap,
        Some(2_062_500),
        "1.125 MB x (1 + 0.25 x 0.4) / (1 - 0.4), the bound"
    );

    ack(&mut c, t0 + ms(10_001), ms(120), 0, false);
    assert_eq!(c.cap, Some(450_000), "the probe window is half the BDP");

    let mut c = estimated(t0);
    c.startup.ended = false;
    c.base.push(200_000);
    c.refresh();
    assert_eq!(c.cap, Some(2_596_500), "2.885 x 15 MB/s x 60 ms");
}

#[test]
fn a_probe_reads_the_base_loss_of_the_packets_sent_while_it_held_its_window() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let t1 = t0 + ms(10_001);
    ack(&mut c, t1, ms(120), 0, false);
    c.on_end_acks(t1, 0, false, None);
    assert!(
        c.probe.as_ref().is_some_and(|p| p.clock().is_some()),
        "drained"
    );

    // A packet sent before the probe held its window does not count.
    ack(&mut c, t1 + ms(50), MIN_RTT, 1_000_000, false);
    c.on_congestion_event(t1 + ms(50), t1 - ms(10), false, 1_000_000);
    ack(&mut c, t1 + ms(100), MIN_RTT, 400_000, false);
    c.on_congestion_event(t1 + ms(100), t1 + ms(10), false, 75_000);
    end_acks(&mut c, t1 + ms(100), false);
    end_acks(&mut c, t1 + ms(200), false);
    assert!(c.probe.is_none());
    // A packet sent before the probe ended, declared lost after it.
    c.on_congestion_event(t1 + ms(300), t1 + ms(150), false, 25_000);
    end_acks(&mut c, t1 + ms(399), false);
    assert_eq!(c.base.ppm(), 0, "the reading is still open");
    let cap = c.cap.expect("a cap");

    end_acks(&mut c, t1 + ms(400), false);
    assert_eq!(c.base.ppm(), 200_000, "100 kB lost of 500 kB");
    assert_eq!(c.cap, Some(cap * 21 / 16), "(1 + 0.25 x 0.2) / (1 - 0.2)");
}

/// A sender that goes idle in a probe ends it at the next ACK batch, long after the end of its
/// span. The reading still spans the probe's own time, so it is judged by the arrivals of that
/// time. It closes two smoothed RTTs after that batch.
#[test]
fn a_probe_that_outlasts_its_acks_is_read_over_its_own_span() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let t1 = t0 + ms(10_001);
    ack(&mut c, t1, ms(120), 0, false);
    c.on_end_acks(t1, 0, false, None);
    // 1 MB/s arrives of the round trip before the probe, and of the probe's 200 ms.
    ack(&mut c, t1 + ms(30), MIN_RTT, 60_000, false);
    ack(&mut c, t1 + ms(150), MIN_RTT, 90_000, false);
    ack(&mut c, t1 + ms(190), MIN_RTT, 110_000, false);
    end_acks(&mut c, t1 + ms(190), false);
    assert!(c.probe.is_some(), "the last batch before the span's end");

    // The sender resumes 30 s later. The batch that ends the probe acknowledges a packet sent after
    // the span's end, which the reading does not count.
    let late = t1 + ms(30_000);
    ack(&mut c, late, MIN_RTT, 1_000_000, false);
    end_acks(&mut c, late, false);
    assert!(c.probe.is_none());
    assert!(
        c.base.open(),
        "the batch that ended the probe does not close its reading"
    );
    end_acks(&mut c, late + 2 * SRTT, false);
    assert_eq!(
        c.last_closed,
        Some((
            late + 2 * SRTT,
            Closed::Unverified {
                ratio_ppm: Some(1_000_000),
                sent_ppm: Some(1_000_000)
            }
        )),
        "as much arrived in the probe as before it"
    );
}

/// An outage inside the span outlasts the probe. The batch after it ends the probe, and quinn
/// declares the span's packets lost after that batch, so the reading is still open to count them.
#[test]
fn the_losses_an_outage_reveals_after_the_probe_ended_are_read() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let t1 = t0 + ms(10_001);
    ack(&mut c, t1, ms(120), 0, false);
    c.on_end_acks(t1, 0, false, None);
    let until = t1 + ms(200);
    ack(&mut c, t1 + ms(30), MIN_RTT, 60_000, false);
    ack(&mut c, t1 + ms(150), MIN_RTT, 40_000, false);
    end_acks(&mut c, t1 + ms(150), false);

    // The first ACK after the outage acknowledges a packet sent after the span, ends the probe,
    // and only then are the span's packets declared lost, as quinn orders the calls.
    let late = until + ms(2_000);
    ack(&mut c, late, MIN_RTT, 1_200, false);
    end_acks(&mut c, late, false);
    assert!(c.probe.is_none());
    c.on_congestion_event(late, until - ms(50), false, 160_000);
    assert_eq!(
        c.last_closed, None,
        "the reading is open when the losses come"
    );

    end_acks(&mut c, late + 2 * SRTT - ms(1), false);
    assert_eq!(c.last_closed, None, "not before two smoothed RTTs");
    end_acks(&mut c, late + 2 * SRTT, false);
    assert_eq!(
        c.last_closed,
        Some((late + 2 * SRTT, Closed::Dropped { cleared: false })),
        "160 kB lost of 200 kB: an outage"
    );
    assert!(!c.base.has_reading());
}

#[test]
fn the_time_threshold_the_window_covers_is_quinns() {
    assert_eq!(
        LOSS_DELAY_EXTRA_PERMILLE, 250,
        "LOSS_TIME_THRESHOLD is 1.25"
    );
}

/// A probe whose sender had nothing to send from the clock's start and resumed 10 s later. The
/// first batch after the idle span is set aside, so the bound ends the probe there without its
/// round trip. The reading spans the probe's first 200 ms, in which nothing was sent: it counts
/// neither that batch nor the flight sent after the idle span. The minimum is the probe's entering
/// sample, since no reading was taken in the probe.
#[test]
fn a_probe_ended_by_the_bound_after_an_idle_span_reads_only_its_first_200_ms() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    // Batches 2 ms apart, so that the time between batches is short and the batch after the idle
    // span ends a silence.
    let mut at = t0 + ms(9_600);
    while at + ms(2) <= t0 + ms(10_000) {
        at += ms(2);
        ack(&mut c, at, MIN_RTT + ms(1), 0, false);
    }
    let entry = at + ms(2);
    ack(&mut c, entry, ms(120), 0, false);
    c.on_end_acks(entry, 0, false, None);
    assert!(c.probe.as_ref().is_some_and(|p| p.clock() == Some(entry)));

    // The sender resumes 10.1 s after the clock's start. The first batch acknowledges 30 kB of it
    // with samples above the limit: they are set aside.
    let resumed = entry + ms(10_100);
    let back = resumed + ms(150);
    c.record_ack(back, resumed, 30_000, false, SRTT);
    end_acks(&mut c, back, false);
    assert_eq!(c.record.silence_samples, 1);
    assert!(c.probe.is_none(), "the bound ends the probe");
    assert_eq!(c.min_rtt, Some((ms(120), back)), "the entering sample");
    let reading = c.base.reading.expect("a reading");
    assert_eq!(reading.until, Some(entry + PROBE_TIME));
    assert_eq!(
        (reading.acked, reading.lost),
        (0, 0),
        "nothing sent in the first 200 ms"
    );

    // The rest of the flight sent after the idle span.
    c.record_ack(back + ms(10), resumed + ms(5), 60_000, false, SRTT);
    c.on_congestion_event(back + ms(20), resumed + ms(10), false, 20_000);
    end_acks(&mut c, back + ms(20), false);
    let reading = c.base.reading.expect("a reading");
    assert_eq!((reading.acked, reading.lost), (0, 0), "sent after the span");
}

/// A probe that ends without its round trip has a span of 200 ms from its clock's start, however
/// late the batch that ends it.
#[test]
fn a_probe_ended_without_its_round_trip_spans_200_ms() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    b.enter(t0 - ms(10), ms(100));
    b.begin(t0);
    b.on_ack(t0 + ms(100), 50_000);
    b.on_ack(t0 + ms(300), 70_000);
    b.on_loss(t0 + ms(300), 70_000);
    b.probe_ended(t0 + ms(10_000));
    let reading = b.reading.expect("a reading");
    assert_eq!(reading.until, Some(t0 + PROBE_TIME));
    assert_eq!(reading.ended, Some(t0 + ms(10_000)));
    assert_eq!(
        (reading.acked, reading.lost),
        (50_000, 0),
        "sent in the first 200 ms"
    );
}

/// While the probe does not know its round trip, a set-aside ACK and a loss pass of packets sent
/// after the span's eventual end are not counted. The round trip that comes later ends the span at
/// 200 ms, before they were sent.
#[test]
fn an_open_span_counts_no_packet_sent_after_its_eventual_end() {
    let t0 = Instant::now();
    let mut b = BaseLoss::default();
    b.enter(t0 - ms(10), ms(100));
    b.begin(t0);
    b.on_ack(t0 + ms(150), 40_000);
    b.on_ack(t0 + ms(250), 60_000);
    b.on_loss(t0 + ms(260), 500_000);
    b.span_ends(t0 + PROBE_TIME.max(ms(120)));
    let reading = b.reading.expect("a reading");
    assert_eq!((reading.acked, reading.lost), (40_000, 0));
}

#[test]
fn share_ppm_handles_large_sums_without_saturating() {
    assert_eq!(share_ppm(u64::MAX, u64::MAX, 1), Some(500_000));
    assert_eq!(share_ppm(u64::MAX, 0, 1), Some(0));
    assert_eq!(share_ppm(0, u64::MAX, 1), Some(1_000_000));
}
