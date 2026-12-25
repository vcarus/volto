//! Bounded uniform random sampling for timer jitter and handshake size randomization.
//!
//! All helpers derive randomness from AWS-LC via [`crate::tls::random_bytes`] and map a 64-bit
//! draw onto `min..=max` with [`sample_u64`]. When the generator fails, every helper falls back to
//! `max`, the conservative upper bound.

use std::time::Duration;

/// Maps a 64-bit uniform draw `rand` into `min..=max` without loops or overflow.
///
/// Uses Lemire's fixed-point multiply-shift (`(rand * (span + 1)) >> 64`), whose worst-case bias
/// is at most `span / 2^64` (below `10^-15` for millisecond or byte spans). Returns `max` when
/// `min >= max`.
pub(crate) fn sample_u64(min: u64, max: u64, rand: u64) -> u64 {
    if min >= max {
        return max;
    }
    let span = max - min;
    if span == u64::MAX {
        return rand;
    }
    let offset = (u128::from(rand) * (u128::from(span) + 1)) >> 64;
    min + u64::try_from(offset).unwrap_or(0)
}

/// Draws a `u64` uniformly in `min..=max`, returning `max` when `min >= max` or the RNG fails.
pub(crate) fn range_u64(min: u64, max: u64) -> u64 {
    if min >= max {
        return max;
    }
    let mut bytes = [0_u8; 8];
    match crate::tls::random_bytes(&mut bytes) {
        Ok(()) => sample_u64(min, max, u64::from_le_bytes(bytes)),
        Err(_) => max,
    }
}

/// Draws a `u16` uniformly in `min..=max`, returning `max` when `min >= max` or the RNG fails.
pub(crate) fn range_u16(min: u16, max: u16) -> u16 {
    u16::try_from(range_u64(u64::from(min), u64::from(max))).unwrap_or(max)
}

/// Draws a `usize` uniformly in `min..=max`, returning `max` when `min >= max` or the RNG fails.
pub(crate) fn range_usize(min: usize, max: usize) -> usize {
    if min >= max {
        return max;
    }
    let (Ok(lo), Ok(hi)) = (u64::try_from(min), u64::try_from(max)) else {
        return max;
    };
    usize::try_from(range_u64(lo, hi)).unwrap_or(max)
}

/// Draws a [`Duration`] uniformly in `min..=max` at microsecond resolution, returning `max` when
/// `min >= max`, when either endpoint exceeds `u64::MAX` microseconds, or when the RNG fails.
pub(crate) fn between(min: Duration, max: Duration) -> Duration {
    if min >= max {
        return max;
    }
    let (Ok(lo), Ok(hi)) = (
        u64::try_from(min.as_micros()),
        u64::try_from(max.as_micros()),
    ) else {
        return max;
    };
    if lo >= hi {
        return max;
    }
    Duration::from_micros(range_u64(lo, hi)).clamp(min, max)
}

/// Sleeps for a duration drawn uniformly from `min..=max`.
pub(crate) async fn sleep_between(min: Duration, max: Duration) {
    tokio::time::sleep(between(min, max)).await;
}

#[cfg(kani)]
mod kani_proofs {
    use super::sample_u64;

    /// Proves that `sample_u64` never overflows and always stays inside `min..=max` (or returns
    /// `max` when `min >= max`) across degenerate ranges, `0..=u64::MAX`, low and near-`u64::MAX`
    /// windows, and boundary plus symbolic high/low-byte `rand` draws.
    #[kani::proof]
    fn proof_jitter_sample_bounds() {
        // Degenerate (`min >= max`) and full-domain (`0..=u64::MAX`) paths over unconstrained u64.
        let raw_a: u64 = kani::any();
        let raw_b: u64 = kani::any();
        let raw_rand: u64 = kani::any();
        if raw_a >= raw_b {
            assert_eq!(sample_u64(raw_a, raw_b, raw_rand), raw_b);
        }
        assert_eq!(sample_u64(0, u64::MAX, raw_rand), raw_rand);

        // Lemire scaling path over 8-bit windows anchored at 0 and at `u64::MAX - 255`.
        let near_top: bool = kani::any();
        let base = if near_top {
            u64::MAX - u64::from(u8::MAX)
        } else {
            0
        };
        let lo: u8 = kani::any();
        let hi: u8 = kani::any();
        let min = base + u64::from(lo);
        let max = base + u64::from(hi);

        let r_hi: u8 = kani::any();
        let r_lo: u8 = kani::any();
        let rand = (u64::from(r_hi) << 56) | u64::from(r_lo);

        let out_zero = sample_u64(min, max, 0);
        let out_mid = sample_u64(min, max, rand);
        let out_max = sample_u64(min, max, u64::MAX);

        if min >= max {
            assert_eq!(out_zero, max);
            assert_eq!(out_mid, max);
            assert_eq!(out_max, max);
        } else {
            assert_eq!(out_zero, min);
            assert_eq!(out_max, max);
            assert!(min <= out_mid && out_mid <= max);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn sample_u64_respects_bounds_and_extremes() {
        // Degenerate ranges return `max`.
        assert_eq!(sample_u64(10, 10, 0), 10);
        assert_eq!(sample_u64(10, 10, u64::MAX), 10);
        assert_eq!(sample_u64(20, 10, 12345), 10);
        assert_eq!(sample_u64(u64::MAX, 0, u64::MAX), 0);

        // Full u64 range returns `rand` directly without overflow.
        for rand in [0, 1, 42, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
            assert_eq!(sample_u64(0, u64::MAX, rand), rand);
        }

        // Near-max ranges do not overflow.
        assert_eq!(sample_u64(u64::MAX - 5, u64::MAX, 0), u64::MAX - 5);
        assert_eq!(sample_u64(u64::MAX - 5, u64::MAX, u64::MAX), u64::MAX);

        // Endpoints map 0 -> min and u64::MAX -> max; monotonic in rand.
        for (min, max) in [(0, 1), (100, 105), (1200, 1360), (8_000_000, 12_000_000)] {
            assert_eq!(sample_u64(min, max, 0), min);
            assert_eq!(sample_u64(min, max, u64::MAX), max);
            let mut prev = min;
            for step in 0..=16_u64 {
                let rand = step.saturating_mul(u64::MAX / 16);
                let out = sample_u64(min, max, rand);
                assert!((min..=max).contains(&out));
                assert!(out >= prev);
                prev = out;
            }
        }
    }

    #[test]
    fn range_helpers_stay_in_bounds_and_vary() {
        assert_eq!(range_u64(7, 7), 7);
        assert_eq!(range_u64(9, 7), 7);
        assert_eq!(range_u16(1200, 1200), 1200);
        assert_eq!(range_u16(1360, 1200), 1200);
        assert_eq!(range_usize(5, 5), 5);
        assert_eq!(range_usize(10, 5), 5);

        let mut seen_u16 = HashSet::new();
        for _ in 0..64 {
            let v = range_u16(1200, 1360);
            assert!((1200..=1360).contains(&v));
            seen_u16.insert(v);
        }
        assert!(seen_u16.len() > 1, "expected varying draws in 1200..=1360");

        let mut seen_usize = HashSet::new();
        for _ in 0..64 {
            let v = range_usize(0, 480);
            assert!(v <= 480);
            seen_usize.insert(v);
        }
        assert!(seen_usize.len() > 1, "expected varying draws in 0..=480");
    }

    #[test]
    fn between_respects_bounds_and_varies() {
        let lo = Duration::from_secs(8);
        let hi = Duration::from_secs(12);
        assert_eq!(between(lo, lo), lo);
        assert_eq!(between(hi, lo), lo);

        let mut seen = HashSet::new();
        for _ in 0..64 {
            let d = between(lo, hi);
            assert!((lo..=hi).contains(&d), "{d:?} out of {lo:?}..={hi:?}");
            seen.insert(d);
        }
        assert!(seen.len() > 1, "expected varying durations in 8..=12 s");
    }
}
