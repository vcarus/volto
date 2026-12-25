//! Per-endpoint refusal counters and periodic refusal summaries for [`super::Server`].
//!
//! Pre-handshake drops in the obfuscation layer and SNI/ECH gate, connection-cap refusals, and
//! failed or timed-out QUIC handshakes are logged individually at `debug` so a peer cannot amplify
//! production log volume (D97). Counting them per endpoint in lock-free atomics and writing one
//! `info` summary every [`REFUSAL_SUMMARY_PERIOD`] when any counter moved keeps refusal bursts
//! visible at the shipped `info` level at a fixed cost of at most one line per minute.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tracing::info;

use crate::gate::{Dropped, Refusal};

/// How often [`super::Server::run`] writes a summary of pre-handshake and handshake refusals when
/// at least one refusal happened during the interval.
pub const REFUSAL_SUMMARY_PERIOD: Duration = Duration::from_secs(60);

/// Number of refusal classes tracked in [`Refusals`].
pub(super) const CLASS_COUNT: usize = 10;

const MASK_TIME: usize = 0;
const MASK_OTHER: usize = 1;
const GATE_ECH_REQUIRED: usize = 2;
const GATE_ECH_FAILED: usize = 3;
const GATE_SNI: usize = 4;
const GATE_REPLAY: usize = 5;
const GATE_OTHER: usize = 6;
const FULL_REFUSED: usize = 7;
const HANDSHAKE_FAILED: usize = 8;
const HANDSHAKE_TIMEOUT: usize = 9;

/// Per-endpoint monotonic counters for pre-handshake and handshake refusals.
///
/// Held in an `Arc` by one [`super::Server`] and shared with its socket layers so concurrent
/// server instances stay isolated. Counter updates use `Ordering::Relaxed` and never lock;
/// `last_summarised` is locked only once per [`REFUSAL_SUMMARY_PERIOD`] on the accept loop.
#[derive(Debug, Default)]
pub(crate) struct Refusals {
    counters: [AtomicU64; CLASS_COUNT],
    last_summarised: Mutex<[u64; CLASS_COUNT]>,
}

impl Refusals {
    /// Increments the counter for one refusal class.
    fn inc(&self, class: usize) {
        self.counters[class].fetch_add(1, Ordering::Relaxed);
    }

    /// Records a masked first Initial refused because its timestamp was outside the clock window.
    pub(crate) fn record_mask_time(&self) {
        self.inc(MASK_TIME);
    }

    /// Records a masked first Initial refused for any reason other than clock skew (bad length,
    /// invalid HMAC tag, replayed tail, or full tail table).
    pub(crate) fn record_mask_other(&self) {
        self.inc(MASK_OTHER);
    }

    /// Records a stateless SNI/ECH gate refusal.
    pub(crate) fn record_gate_refusal(&self, refusal: &Refusal) {
        let class = match refusal {
            Refusal::OtherName(_) => GATE_SNI,
            Refusal::Version(_)
            | Refusal::ShortConnectionId(_)
            | Refusal::Frames
            | Refusal::TooLong
            | Refusal::Conflict
            | Refusal::NotClientHello
            | Refusal::Anonymous => GATE_OTHER,
        };
        self.inc(class);
    }

    /// Records a first flight dropped by the ECH gate hold.
    pub(crate) fn record_gate_drop(&self, dropped: &Dropped) {
        let class = match dropped {
            Dropped::EchRequired => GATE_ECH_REQUIRED,
            Dropped::EchNotOpened => GATE_ECH_FAILED,
            Dropped::OtherName(_) => GATE_SNI,
            Dropped::Replayed => GATE_REPLAY,
            Dropped::NotClientHello
            | Dropped::UnreadableExtensions
            | Dropped::TooLong
            | Dropped::Conflict
            | Dropped::Frames
            | Dropped::Unmatched
            | Dropped::Anonymous
            | Dropped::Expired
            | Dropped::Evicted
            | Dropped::TooBig => GATE_OTHER,
        };
        self.inc(class);
    }

    /// Records a connection refused at `limits.max_connections`.
    pub(crate) fn record_full_refused(&self) {
        self.inc(FULL_REFUSED);
    }

    /// Records a QUIC or TLS handshake that ended with an error.
    pub(crate) fn record_handshake_failed(&self) {
        self.inc(HANDSHAKE_FAILED);
    }

    /// Records a QUIC handshake that did not complete within the handshake deadline.
    pub(crate) fn record_handshake_timeout(&self) {
        self.inc(HANDSHAKE_TIMEOUT);
    }

    /// Returns a relaxed snapshot of every cumulative refusal counter in class order.
    pub(super) fn snapshot(&self) -> [u64; CLASS_COUNT] {
        std::array::from_fn(|index| self.counters[index].load(Ordering::Relaxed))
    }

    /// Logs one `info` summary of the refusals recorded since the last call, or nothing when every
    /// delta is zero.
    pub(crate) fn summarise_interval(&self) {
        let current = self.snapshot();
        let deltas = {
            let mut last = self
                .last_summarised
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let deltas: [u64; CLASS_COUNT] =
                std::array::from_fn(|index| current[index].saturating_sub(last[index]));
            *last = current;
            deltas
        };
        let total: u64 = deltas.iter().sum();
        if total == 0 {
            return;
        }
        let [
            mask_time,
            mask_other,
            gate_ech_required,
            gate_ech_failed,
            gate_sni,
            gate_replay,
            gate_other,
            full_refused,
            handshake_failed,
            handshake_timeout,
        ] = deltas;
        info!(
            log_id = "m4r8k2p9",
            total,
            mask_time,
            mask_other,
            gate_ech_required,
            gate_ech_failed,
            gate_sni,
            gate_replay,
            gate_other,
            full_refused,
            handshake_failed,
            handshake_timeout,
            "summarised pre-handshake and handshake refusals"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarise_interval_reports_only_non_zero_deltas() {
        let refusals = Refusals::default();
        let empty = crate::logfmt::captured("info", || refusals.summarise_interval());
        assert!(empty.is_empty(), "zero deltas must write no line: {empty}");

        refusals.record_mask_time();
        refusals.record_mask_other();
        refusals.record_gate_drop(&Dropped::EchRequired);
        refusals.record_gate_drop(&Dropped::EchNotOpened);
        refusals.record_gate_refusal(&Refusal::OtherName(b"wrong.example".to_vec()));
        refusals.record_gate_drop(&Dropped::OtherName(b"other.example".to_vec()));
        refusals.record_gate_drop(&Dropped::Replayed);
        refusals.record_gate_refusal(&Refusal::Version(0xdead_beef));
        refusals.record_full_refused();
        refusals.record_handshake_failed();
        refusals.record_handshake_timeout();

        let first = crate::logfmt::captured("info", || refusals.summarise_interval());
        assert_eq!(first.matches("m4r8k2p9").count(), 1, "{first}");
        for expected in [
            "total=11",
            "mask_time=1",
            "mask_other=1",
            "gate_ech_required=1",
            "gate_ech_failed=1",
            "gate_sni=2",
            "gate_replay=1",
            "gate_other=1",
            "full_refused=1",
            "handshake_failed=1",
            "handshake_timeout=1",
            "summarised pre-handshake and handshake refusals",
        ] {
            assert!(first.contains(expected), "missing {expected} in {first}");
        }

        let quiet = crate::logfmt::captured("info", || refusals.summarise_interval());
        assert!(
            quiet.is_empty(),
            "a quiet interval after activity must write no line: {quiet}"
        );
    }
}
