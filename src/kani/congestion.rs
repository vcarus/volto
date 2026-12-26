use std::time::Duration;

use crate::congestion::{
    Arrivals, CWND_GAIN_PERMILLE, DeliveryRate, FAILED_WINDOW, GAIN_FLOOR_PERMILLE, Gain,
    INITIAL_WINDOW, LowSamples, MIN_WINDOW_PACKETS, Silence, Startup, cap_for, guarded_window,
    share_ppm, step_recovery_window,
};

/// Proves that `congestion::cap_for` never panics or overflows, always respects the floor bounds
/// (`>= INITIAL_WINDOW` outside a probe, `>= MIN_WINDOW_PACKETS * mtu` during a probe) across
/// extreme 64-bit bandwidth and 600 s RTT corners as well as symbolic domains, and is
/// monotonically non-decreasing in `base_ppm` in steady state (D117, D121, D169).
#[kani::proof]
#[kani::unwind(6)]
fn proof_congestion_compute_cap_bounds_and_no_overflow() {
    // 1. Extreme 64-bit bandwidth x 600 s RTT x MTU x base_ppm corner matrix (keeping `__udivti3`
    // bit-widths compact so CaDiCaL proves overflow-freedom in sub-second time).
    let bw_idx: usize = kani::any();
    let rtt_idx: usize = kani::any();
    let base_idx: usize = kani::any();
    let gain_step: u8 = kani::any();
    let mtu_idx: usize = kani::any();
    let startup_ended: bool = kani::any();
    let probing: bool = kani::any();
    kani::assume(bw_idx < 5 && rtt_idx < 5 && base_idx < 3 && gain_step <= 4 && mtu_idx < 3);

    let bandwidth = [0, 1, 18_750_000, u64::from(u32::MAX), u64::MAX][bw_idx];
    let min_rtt = [
        Duration::ZERO,
        Duration::from_micros(1),
        Duration::from_millis(60),
        Duration::from_secs(600),
        Duration::MAX,
    ][rtt_idx];
    let base_ppm = [0, 166_667, 400_000][base_idx];
    let gain_permille = GAIN_FLOOR_PERMILLE + u64::from(gain_step) * 50;
    let mtu = [1_200, 1_436, 65_527][mtu_idx];

    let cap = cap_for(
        bandwidth,
        min_rtt,
        gain_permille,
        base_ppm,
        mtu,
        startup_ended,
        probing,
    );
    if probing {
        assert!(cap >= MIN_WINDOW_PACKETS * mtu);
    } else {
        assert!(cap >= INITIAL_WINDOW);
    }

    // 2. Monotonicity in `base_ppm` in steady state (`b1 <= b2` -> `c1 <= c2` by induction over
    // adjacent steps across `0..=400_000` ppm, including the `1/6` threshold `166_667` ppm).
    let bw2_idx: usize = kani::any();
    let b_step: usize = kani::any();
    kani::assume(bw2_idx < 4 && b_step < 9);
    let bw2 = [0, 1_500_000, 18_750_000, 125_000_000][bw2_idx];
    let rtt2 = Duration::from_millis(60);
    let bases = [
        0, 50_000, 100_000, 150_000, 166_667, 200_000, 250_000, 300_000, 350_000, 400_000,
    ];
    let c1 = cap_for(
        bw2,
        rtt2,
        CWND_GAIN_PERMILLE,
        bases[b_step],
        1_200,
        true,
        false,
    );
    let c2 = cap_for(
        bw2,
        rtt2,
        CWND_GAIN_PERMILLE,
        bases[b_step + 1],
        1_200,
        true,
        false,
    );
    assert!(c1 <= c2);
}

/// Proves that `Gain::carried`, `Gain::predicted_loss_ppm`, and `base_loss::share_ppm` never panic
/// or overflow and always stay within their mathematical range (`carried <= permille`,
/// `predicted_loss_ppm <= 1_000_000`, `share_ppm <= 1_000_000`) across `u64::MAX` boundaries and
/// symbolic domains (D117, D169).
#[kani::proof]
#[kani::unwind(6)]
fn proof_congestion_share_ppm_and_predicted_loss_totality() {
    // 1. Extreme u64 corners for `Gain::carried` and `Gain::predicted_loss_ppm`.
    let p_idx: usize = kani::any();
    let l_idx: usize = kani::any();
    let t_idx: usize = kani::any();
    kani::assume(p_idx < 5 && l_idx < 5 && t_idx < 5);
    let permille = [0, 1, GAIN_FLOOR_PERMILLE, CWND_GAIN_PERMILLE, u64::MAX][p_idx];
    let loss_corner = [0, 10_000, 500_000, 1_000_000, u64::MAX][l_idx];
    let to_corner = [0, 1, GAIN_FLOOR_PERMILLE, CWND_GAIN_PERMILLE, u64::MAX][t_idx];
    assert!(Gain::carried(permille, loss_corner) <= permille);
    assert!(Gain::predicted_loss_ppm(permille, loss_corner, to_corner) <= 1_000_000);

    // 2. Symbolic steady-gain and loss grid.
    let from_step = kani::any::<u8>() & 0x07;
    let to_step = kani::any::<u8>() & 0x07;
    let loss_step = kani::any::<u8>() & 0x1f;
    kani::assume(from_step <= 4 && to_step <= 4);
    let from_u64 = GAIN_FLOOR_PERMILLE + u64::from(from_step) * 50;
    let to_u64 = GAIN_FLOOR_PERMILLE + u64::from(to_step) * 50;
    let loss_sym = u64::from(loss_step) * 40_000;
    assert!(Gain::carried(from_u64, loss_sym) <= from_u64);
    assert!(Gain::predicted_loss_ppm(from_u64, loss_sym, to_u64) <= 1_000_000);

    // 3. `share_ppm` across `u64::MAX` overflow corners and compact symbolic ratios. Route extreme
    // `u64::MAX` operands through symbolic indices so CBMC bit-blasts the 128-bit division to SAT
    // rather than invoking CBMC 6.11.0's `BigInt::div` constant folder (`SIGFPE` on >64-bit
    // constant dividends divided by >=2^63 constant divisors).
    let a_idx: usize = kani::any();
    let b_idx: usize = kani::any();
    let c_idx: usize = kani::any();
    kani::assume(a_idx < 4 && b_idx < 4 && c_idx < 4);
    let a_corner = [0, 1, u64::MAX - 1, u64::MAX][a_idx];
    let l_corner = [0, 1, u64::MAX - 1, u64::MAX][b_idx];
    let least_c = [0, 1, 120_000, u64::MAX][c_idx];
    match share_ppm(a_corner, l_corner, least_c) {
        None => assert!(
            u128::from(a_corner) + u128::from(l_corner) == 0
                || u128::from(a_corner) + u128::from(l_corner) < u128::from(least_c)
        ),
        Some(ppm) => {
            assert!(ppm <= 1_000_000);
            if a_corner == 0 {
                assert_eq!(ppm, 1_000_000);
            } else if l_corner == 0 {
                assert_eq!(ppm, 0);
            } else if a_corner == l_corner {
                assert_eq!(ppm, 500_000);
            }
        }
    }

    let a_sym = u64::from(kani::any::<u8>() & 0x0f);
    let l_sym = u64::from(kani::any::<u8>() & 0x0f);
    let least_sym = u64::from(kani::any::<u8>() & 0x1f);
    match share_ppm(a_sym, l_sym, least_sym) {
        None => assert!(a_sym + l_sym == 0 || a_sym + l_sym < least_sym),
        Some(ppm) => assert!(ppm <= 1_000_000),
    }
}

/// Proves `LowSamples` 3-distinct-timestamp confirmation and lifetime expiry invariants and
/// `Arrivals` same-batch minimum tracking and silence-limit detection over sub-second nanosecond
/// `u32` stamps with zero OS syscalls (D108, D169).
#[kani::proof]
#[kani::unwind(6)]
fn proof_congestion_arrivals_and_low_samples_invariants() {
    let stamp = || u32::from(kani::any::<u8>() & 0x0f);
    let dur = || Duration::new(0, u32::from(kani::any::<u8>() & 0x0f));

    // 1. LowSamples across 3 symbolic arrival steps with lifetime expiry and same-stamp dedup.
    let (t1, t2, t3) = (stamp(), stamp(), stamp());
    let (d1, d2, d3) = (dur(), dur(), dur());
    let life_ns = stamp();
    let life = Some(Duration::new(0, life_ns));

    let mut low = LowSamples::<u32>::default();
    assert_eq!(low.confirmed(), None);
    low.add(t1, d1, life);
    assert_eq!(low.confirmed(), None);
    low.add(t2, d2, life);
    assert_eq!(low.confirmed(), None);
    low.add(t3, d3, life);

    let all_distinct = t1 != t2 && t1 != t3 && t2 != t3;
    let none_expired = t2.saturating_sub(t1) <= life_ns
        && t3.saturating_sub(t1) <= life_ns
        && t3.saturating_sub(t2) <= life_ns;
    if all_distinct && none_expired {
        assert_eq!(low.confirmed(), Some(d1.max(d2).max(d3)));
        let d3_alt = dur();
        low.add(t3, d3_alt, None);
        assert_eq!(low.confirmed(), Some(d1.max(d2).max(d3.min(d3_alt))));
    } else {
        assert_eq!(low.confirmed(), None);
    }

    // 2. Arrivals across 3 symbolic (now, srtt, rtt) steps.
    let (now1, now2, now3) = (stamp(), stamp(), stamp());
    let (srtt1, srtt2, srtt3) = (dur(), dur(), dur());
    let (a_rtt1, a_rtt2, a_rtt3) = (dur(), dur(), dur());

    let mut arrivals = Arrivals::<u32>::default();
    arrivals.on_ack(now1, srtt1, a_rtt1);
    assert_eq!(arrivals.lowest(), Some(a_rtt1));
    assert_eq!(arrivals.interval(), None);
    assert!(!arrivals.silent(a_rtt1));

    arrivals.on_ack(now2, srtt2, a_rtt2);
    if now2 == now1 {
        assert_eq!(arrivals.lowest(), Some(a_rtt1.min(a_rtt2)));
        assert_eq!(arrivals.interval(), None);
    } else {
        assert_eq!(arrivals.lowest(), Some(a_rtt2));
        assert_eq!(
            arrivals.interval(),
            Some(Duration::new(0, now2.saturating_sub(now1)))
        );
    }
    assert!(!arrivals.silent(a_rtt2));

    let prev_lowest = arrivals.lowest();
    let prev_interval = arrivals.interval();
    arrivals.on_ack(now3, srtt3, a_rtt3);
    if now3 == now2 {
        assert_eq!(arrivals.lowest(), Some(prev_lowest.unwrap().min(a_rtt3)));
        assert_eq!(arrivals.interval(), prev_interval);
    } else {
        let gap3 = Duration::new(0, now3.saturating_sub(now2));
        let probe_rtt = dur();
        if let Some(pi) = prev_interval {
            let limit = srtt3.max(prev_lowest.unwrap_or_default()) + pi;
            assert_eq!(
                arrivals.silent(probe_rtt),
                gap3 > limit && probe_rtt > limit
            );
        } else {
            assert!(!arrivals.silent(probe_rtt));
        }
    }
}

/// Proves over symbolic 3-interval delivery trajectories on `DeliveryRate<u32>` that:
/// - `on_end_acks` never panics or divides by zero;
/// - an app-limited or active-probe ACK-only batch (`bytes == 0, app_limited == true`, `C-B1`)
///   never stores a lower sample or overwrites a positive bandwidth estimate;
/// - any packet whose `sent <= last_app_limited` forces its closing interval to `app_limited =
///   true`, whereas a non-app-limited interval whose packets were sent strictly after
///   `last_app_limited` stores its sample unconditionally (D169).
#[kani::proof]
#[kani::unwind(12)]
fn proof_delivery_rate_last_app_limited_guard() {
    let round = Duration::from_micros(10);
    let mut rate = DeliveryRate::<u32>::default();

    // Open the initial measurement interval at t = 1_000 ns (1 us).
    assert!(rate.on_end_acks(1_000, false, round).is_none());

    // Step 1: establish a warm positive estimate over a 10 us round at t = 11_000 ns.
    let warm_bytes = u64::from((kani::any::<u8>() & 0x0f) + 1) * 1_000;
    rate.on_ack(11_000, 2_000, warm_bytes, false);
    let s1 = rate
        .on_end_acks(11_000, false, round)
        .expect("10 us round closes");
    assert!(!s1.app_limited && s1.stored && s1.rate >= 100_000_000);
    let warm_max = rate.max().expect("positive warm estimate");

    // Step 2: symbolic app-limited or ACK-only probe interval closing at t = 21_000 ns (`C-B1`).
    let ack2_present: bool = kani::any();
    let ack2_limited: bool = kani::any();
    let end2_limited: bool = kani::any();
    kani::assume((ack2_present && ack2_limited) || end2_limited);
    if ack2_present {
        let small_bytes = u64::from(kani::any::<u8>() & 0x03);
        rate.on_ack(18_000, 12_000, small_bytes, ack2_limited);
    }
    let s2 = rate
        .on_end_acks(21_000, end2_limited, round)
        .expect("second 10 us round closes");
    assert!(s2.app_limited);
    assert!(!s2.stored, "lower/zero app-limited sample must not store");
    assert_eq!(rate.max(), Some(warm_max));

    // Step 3: burst resumes (`app_limited = false` at ACK arrival t = 31_000 ns), acknowledging a
    // packet sent either at/before `last_app_limited` or strictly after it.
    let last_lim: u32 = if end2_limited { 21_000 } else { 18_000 };
    let sent_before_or_at: bool = kani::any();
    let sent3 = if sent_before_or_at {
        last_lim - u32::from(kani::any::<u8>() & 0x07)
    } else {
        last_lim + 1 + u32::from(kani::any::<u8>() & 0x07)
    };
    let bytes3 = u64::from((kani::any::<u8>() & 0x03) + 1) * 100;
    rate.on_ack(31_000, sent3, bytes3, false);
    let s3 = rate
        .on_end_acks(31_000, false, round)
        .expect("third 10 us round closes");
    if sent_before_or_at {
        assert!(
            s3.app_limited && !s3.stored,
            "packet sent <= last_app_limited must stay app-limited"
        );
        assert_eq!(rate.max(), Some(warm_max));
    } else {
        assert!(
            !s3.app_limited && s3.stored,
            "packet sent > last_app_limited must store when not app-limited"
        );
    }
}

/// Proves over extreme 64-bit `u64::MAX` corners and compact symbolic byte counts, bandwidth
/// estimates, and thresholds that `Startup::{on_ack, on_loss, on_interval, lost_ppm}` never panic
/// or overflow, always keep `lost_ppm() <= 1_000_000`, and restart startup after 3 consecutive
/// non-app-limited rises from `< 50%` of `peak` (D117, D169).
#[kani::proof]
#[kani::unwind(4)]
fn proof_congestion_startup_no_overflow_and_restart_bounds() {
    // 1. Extreme 64-bit corner matrix (keeping `__udivti3` bit-widths compact so CaDiCaL solves
    // 128-bit division in sub-second time while verifying `u64::MAX` saturation and product
    // bounds).
    let corners = [0, 1, 1_000_000, u64::from(u32::MAX), u64::MAX];
    let a1_idx: usize = kani::any();
    let l1_idx: usize = kani::any();
    let e1_idx: usize = kani::any();
    let x_idx: usize = kani::any();
    let m_idx: usize = kani::any();
    kani::assume(a1_idx < 5 && l1_idx < 5 && e1_idx < 5 && x_idx < 5 && m_idx < 5);

    let acked_c = corners[a1_idx];
    let lost_c = corners[l1_idx];
    let est_c = corners[e1_idx];
    let exit_c = corners[x_idx];
    let least_c = corners[m_idx];
    let app_lim_c: bool = kani::any();
    let ecn_c: bool = kani::any();

    let mut corner = Startup::default();
    corner.on_ack(acked_c);
    corner.on_ack(acked_c);
    if ecn_c {
        corner.on_loss(0);
    }
    if lost_c > 0 {
        corner.on_loss(lost_c);
        corner.on_loss(lost_c);
    }
    let (got_acked, got_lost) = corner.on_interval(est_c, app_lim_c, exit_c, least_c);
    assert_eq!(got_acked, acked_c.saturating_add(acked_c));
    assert_eq!(got_lost, lost_c.saturating_add(lost_c));
    assert!(corner.lost_ppm() <= 1_000_000);

    // 2. Two-interval compact symbolic trace exercising `on_interval` and `lost_ppm`.
    let acked1 = u64::from(kani::any::<u8>() & 0x0f);
    let acked2 = u64::from(kani::any::<u8>() & 0x0f);
    let lost1 = u64::from(kani::any::<u8>() & 0x0f);
    let lost2 = u64::from(kani::any::<u8>() & 0x0f);
    let estimate1 = u64::from(kani::any::<u8>());
    let estimate2 = u64::from(kani::any::<u8>());
    let exit_above_ppm = u64::from(kani::any::<u8>()) * 10_000;
    let least = u64::from(kani::any::<u8>() & 0x1f);
    let app_limited1: bool = kani::any();
    let app_limited2: bool = kani::any();
    let ecn_mark1: bool = kani::any();
    let ecn_mark2: bool = kani::any();

    let mut startup = Startup::default();
    startup.on_ack(acked1);
    if ecn_mark1 {
        startup.on_loss(0);
    }
    if lost1 > 0 {
        startup.on_loss(lost1);
    }
    assert_eq!(
        startup.on_interval(estimate1, app_limited1, exit_above_ppm, least),
        (acked1, lost1)
    );
    assert!(startup.lost_ppm() <= 1_000_000);

    startup.on_ack(acked2);
    if ecn_mark2 {
        startup.on_loss(0);
    }
    if lost2 > 0 {
        startup.on_loss(lost2);
    }
    assert_eq!(
        startup.on_interval(estimate2, app_limited2, exit_above_ppm, least),
        (acked2, lost2)
    );
    assert!(startup.lost_ppm() <= 1_000_000);

    // 3. Restart boundary check: after exiting from `peak`, 3 consecutive non-app-limited strict
    // rises starting from `< 50%` of `peak` restart startup (including `peak` near `u64::MAX`).
    let mut restart = Startup::default();
    let high_peak: bool = kani::any();
    let base_peak = u64::from(kani::any::<u8>());
    kani::assume(base_peak >= 10);
    let peak = if high_peak {
        u64::MAX - u64::from(kani::any::<u8>())
    } else {
        base_peak
    };
    let r0 = u64::from(kani::any::<u8>());
    let r1 = u64::from(kani::any::<u8>());
    let r2 = u64::from(kani::any::<u8>());
    let r3 = u64::from(kani::any::<u8>());
    kani::assume(r0 < r1 && r1 < r2 && r2 < r3);
    kani::assume(u128::from(r2) * 100 < u128::from(peak) * 50);

    restart.on_interval(peak, false, 0, 0);
    restart.on_loss(0);
    restart.on_interval(r0, false, 0, 0);
    assert!(restart.ended);
    restart.on_interval(r1, false, 0, 0);
    assert!(restart.ended);
    restart.on_interval(r2, false, 0, 0);
    assert!(restart.ended);
    restart.on_interval(r3, false, 0, 0);
    assert!(!restart.ended);
}

/// Proves over all 2^320 `(in_flight, acked, lost, mtu, prev_window)` 64-bit inputs and recovery
/// flags with zero heap allocation or symbolic division that `step_recovery_window` never panics
/// or overflows, stays `None` when `!had_recovery && lost == 0`, exits to `None` whenever
/// `had_recovery && lost == 0 && acked_after_last_loss`, and enforces both
/// `window >= MIN_WINDOW_PACKETS.saturating_mul(mtu)` and
/// `window >= in_flight.saturating_add(acked)` whenever `Some` is returned (D117, D169).
#[kani::proof]
fn proof_congestion_recovery_window_floor_and_exit() {
    let in_flight: u64 = kani::any();
    let acked: u64 = kani::any();
    let lost: u64 = kani::any();
    let mtu: u64 = kani::any();
    let prev_window: u64 = kani::any();
    let had_recovery: bool = kani::any();
    let acked_after_began: bool = kani::any();
    let acked_after_last_loss: bool = kani::any();

    let prev = had_recovery.then_some(prev_window);
    let result = step_recovery_window(
        prev,
        in_flight,
        acked,
        lost,
        mtu,
        acked_after_began,
        acked_after_last_loss,
    );

    if !had_recovery && lost == 0 {
        assert!(result.is_none());
    } else if had_recovery && lost == 0 && acked_after_last_loss {
        assert!(result.is_none());
    } else {
        let (window, refresh_last_loss) = result.expect("recovery must be active");
        assert!(window >= MIN_WINDOW_PACKETS.saturating_mul(mtu));
        assert!(window >= in_flight.saturating_add(acked));
        assert_eq!(refresh_last_loss, !had_recovery || lost > 0);
    }
}

/// Proves that `guarded_window` always releases `u64::MAX` once closing (taking precedence over
/// `failed`), returns a positive `FAILED_WINDOW` when failed and not closing, and returns `None`
/// while healthy, and that `Arrivals::<u32>::on_ack` never panics or overflows across extreme
/// `Duration` corners up to `Duration::MAX` (D169).
#[kani::proof]
fn proof_guarded_window_release_and_arrivals_saturation() {
    let closing: bool = kani::any();
    let failed: bool = kani::any();
    let window = guarded_window(closing, failed);
    if closing {
        assert_eq!(window, Some(u64::MAX));
    } else if failed {
        assert_eq!(window, Some(FAILED_WINDOW));
        assert!(FAILED_WINDOW > 0);
    } else {
        assert_eq!(window, None);
    }

    let corners = [
        Duration::ZERO,
        Duration::from_secs(1),
        Duration::MAX / 7,
        Duration::MAX,
    ];
    let s1: usize = kani::any();
    let r1: usize = kani::any();
    let s2: usize = kani::any();
    let r2: usize = kani::any();
    let s3: usize = kani::any();
    let r3: usize = kani::any();
    kani::assume(s1 < 4 && r1 < 4 && s2 < 4 && r2 < 4 && s3 < 4 && r3 < 4);

    let t1: u32 = kani::any();
    let t2: u32 = kani::any();
    let t3: u32 = kani::any();

    let mut arrivals = Arrivals::<u32>::default();
    arrivals.on_ack(t1, corners[s1], corners[r1]);
    arrivals.on_ack(t2, corners[s2], corners[r2]);
    arrivals.on_ack(t3, corners[s3], corners[r3]);
    let _ = arrivals.silent(corners[r3]);
}

/// Proves over all symbolic 64-bit `(bytes_in_flight, silence_bytes_in_flight, window, mtu)`
/// inputs with zero heap allocation or loops that `Silence::counted_in_flight` saturates cleanly,
/// `Silence::is_full_window` never overflows near `u64::MAX`, monotonicity in `in_flight` and
/// `mtu` and anti-monotonicity in `window` hold, and silence probes cannot self-sustain fullness
/// once organic in-flight drops below `window - FULL_SLACK * mtu` (D158, D169).
#[kani::proof]
#[kani::unwind(2)]
fn proof_silence_is_full_and_counted_in_flight_bounds() {
    let bytes_in_flight: u64 = kani::any();
    let silence_bytes_in_flight: u64 = kani::any();
    let window: u64 = kani::any();
    let mtu: u64 = kani::any();

    let organic = Silence::counted_in_flight(bytes_in_flight, silence_bytes_in_flight);
    assert_eq!(
        organic,
        bytes_in_flight.saturating_sub(silence_bytes_in_flight)
    );
    assert!(organic <= bytes_in_flight);
    if silence_bytes_in_flight >= bytes_in_flight {
        assert_eq!(organic, 0);
    }

    let slack = Silence::FULL_SLACK_PACKETS.saturating_mul(mtu);
    let full_organic = Silence::is_full_window(organic, window, mtu);
    assert_eq!(full_organic, organic.saturating_add(slack) >= window);

    // Subtracting silence probes can never make a non-full window appear full, and organic bytes
    // strictly below `window - FULL_SLACK * mtu` always clear fullness even if `bytes_in_flight`
    // (including silence probes) exceeds `window`.
    let full_total = Silence::is_full_window(bytes_in_flight, window, mtu);
    if !full_total {
        assert!(!full_organic);
    }
    if window > slack && organic < window - slack {
        assert!(!full_organic);
    }

    // Monotonicity in `in_flight` and `mtu`, anti-monotonicity in `window`.
    let higher_in_flight: u64 = kani::any();
    kani::assume(higher_in_flight >= organic);
    if full_organic {
        assert!(Silence::is_full_window(higher_in_flight, window, mtu));
    }

    let higher_window: u64 = kani::any();
    kani::assume(higher_window >= window);
    if Silence::is_full_window(organic, higher_window, mtu) {
        assert!(full_organic);
    }

    let higher_mtu: u64 = kani::any();
    kani::assume(higher_mtu >= mtu);
    if full_organic {
        assert!(Silence::is_full_window(organic, window, higher_mtu));
    }
}
