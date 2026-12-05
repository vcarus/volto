//! The test helpers that more than one test module of the controller uses.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::rate::SAMPLES;
use super::{Bbr, BbrConfig};
use crate::quicapi::congestion::{Controller, ControllerFactory};

/// The sample interval in these tests: one smoothed RTT.
pub(super) const SRTT: Duration = Duration::from_millis(100);

/// The controller the default factory builds at `mtu`.
pub(super) fn build(mtu: u16) -> Bbr {
    *Arc::new(BbrConfig)
        .build(Instant::now(), mtu)
        .into_any()
        .downcast::<Bbr>()
        .expect("the factory builds a Bbr")
}

pub(super) fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub(super) const MIN_RTT: Duration = Duration::from_millis(60);
/// [`INITIAL_WINDOW`], 200 packets of 1200 bytes, which is the floor of the
/// cap outside a probe.
pub(super) const FLOOR: u64 = 240_000;
/// The bandwidth estimate of [`estimated`], 120 Mbit/s.
pub(super) const BANDWIDTH: u64 = 15_000_000;
impl Bbr {
    /// The stored window limit; `None` before there is a delivery-rate
    /// sample and a minimum RTT to compute it from.
    pub(super) fn cap(&self) -> Option<u64> {
        self.cap
    }
}
/// A controller as the default factory builds it, still in its startup.
pub(super) fn starting() -> Bbr {
    build(1200)
}
/// [`starting`] with the startup ended, so that the cap is 1.25 times the
/// bandwidth-delay product.
pub(super) fn capped() -> Bbr {
    let mut c = starting();
    c.startup.ended = true;
    c.slow_start = None;
    c
}
/// A controller whose bandwidth estimate is [`BANDWIDTH`] in every slot, so
/// that the empty samples a test's batch ends add do not lower it, and
/// whose minimum RTT is [`MIN_RTT`], taken at `t0`. Its cap is 1.125 MB.
pub(super) fn estimated(t0: Instant) -> Bbr {
    let mut c = capped();
    c.rate.samples = [BANDWIDTH; SAMPLES];
    ack(&mut c, t0, MIN_RTT, 0, false);
    c
}
/// An ACK at `at` of `bytes` sent `rtt` before it.
pub(super) fn ack(c: &mut Bbr, at: Instant, rtt: Duration, bytes: u64, app_limited: bool) {
    c.record_ack(at, at - rtt, bytes, app_limited, SRTT);
}
pub(super) fn end_acks(c: &mut Bbr, at: Instant, app_limited: bool) {
    c.on_end_acks(at, 0, app_limited, None);
}
/// Runs one sample interval of `SRTT`, starting where the previous one
/// ended, whose sample is `rate` bytes per second, and returns when it
/// ended. `SRTT` is a tenth of a second, so the interval acknowledges a
/// tenth of `rate`.
pub(super) fn interval(c: &mut Bbr, start: Instant, rate: u64, app_limited: bool) -> Instant {
    let end = start + SRTT;
    ack(c, end, MIN_RTT, rate / 10, app_limited);
    end_acks(c, end, app_limited);
    end
}
/// Runs one sample interval like [`interval`] that loses `ppm` of all its
/// bytes.
pub(super) fn share_interval(c: &mut Bbr, start: Instant, rate: u64, ppm: u64) -> Instant {
    let acked = rate / 10;
    let lost = acked * ppm / (1_000_000 - ppm);
    c.on_congestion_event(start, start - MIN_RTT, false, lost);
    interval(c, start, rate, false)
}
