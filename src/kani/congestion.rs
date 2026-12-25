use std::time::Duration;

use crate::congestion::{
    Arrivals, CWND_GAIN_PERMILLE, GAIN_FLOOR_PERMILLE, Gain, INITIAL_WINDOW, LowSamples,
    MIN_WINDOW_PACKETS, cap_for, share_ppm,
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
    kani::assume(bw_idx < 5 && rtt_idx < 4 && base_idx < 3 && gain_step <= 4 && mtu_idx < 3);

    let bandwidth = [0, 1, 18_750_000, u64::from(u32::MAX), u64::MAX][bw_idx];
    let min_rtt = [
        Duration::ZERO,
        Duration::from_micros(1),
        Duration::from_millis(60),
        Duration::from_secs(600),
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
