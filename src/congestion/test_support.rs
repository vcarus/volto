//! The test helpers that more than one test module of the controller uses.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{Bbr, BbrConfig};
use crate::quicapi::congestion::ControllerFactory;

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
