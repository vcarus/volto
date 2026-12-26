//! Per-endpoint refusal counters and periodic refusal summaries for [`super::Server`].
//!
//! Pre-handshake drops in the obfuscation layer and SNI/ECH gate, connection-cap refusals, and
//! failed or timed-out QUIC handshakes are logged individually at `debug` so a peer cannot amplify
//! production log volume (D97). Counting them per endpoint in lock-free atomics and writing one
//! `info` summary every [`REFUSAL_SUMMARY_PERIOD`] when any counter moved keeps refusal bursts
//! visible at the shipped `info` level at a fixed cost of at most one line per minute.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tracing::info;

use super::fec::Flows;
use super::roster::Roster;
use super::unauthenticated::UnauthenticatedTotal;
use crate::gate::{Dropped, Refusal};
use crate::quicapi;

/// How often [`super::Server::run`] writes a summary of pre-handshake and handshake refusals when
/// at least one refusal happened during the interval.
pub const REFUSAL_SUMMARY_PERIOD: Duration = Duration::from_secs(60);

/// Number of refusal classes tracked in [`Refusals`].
const CLASS_COUNT: usize = 12;

const MASK_TIME: usize = 0;
const MASK_OTHER: usize = 1;
const GATE_ECH_REQUIRED: usize = 2;
const GATE_ECH_FAILED: usize = 3;
const GATE_SNI: usize = 4;
const GATE_REPLAY: usize = 5;
const GATE_OTHER: usize = 6;
const FULL_REFUSED: usize = 7;
const HANDSHAKE_PEER: usize = 8;
const HANDSHAKE_CRYPTO: usize = 9;
const HANDSHAKE_OTHER: usize = 10;
const HANDSHAKE_TIMEOUT: usize = 11;

/// Whether a raw 62-bit QUIC transport error code lies in the RFC 9000 section 20.1
/// `CRYPTO_ERROR` range (`0x0100..=0x01ff`).
pub(crate) const fn is_crypto_error_raw(raw: u64) -> bool {
    raw & !0xff == 0x0100
}

/// Whether `code` lies in the RFC 9000 section 20.1 `CRYPTO_ERROR` range (`0x0100..=0x01ff`).
pub(crate) fn is_crypto_error(code: quicapi::TransportErrorCode) -> bool {
    is_crypto_error_raw(u64::from(code))
}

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
    /// Number of mutually exclusive refusal classes tracked by [`Refusals`].
    #[cfg(test)]
    pub(crate) const CLASS_COUNT: usize = CLASS_COUNT;

    /// Increments the counter for one refusal class, saturating at `u64::MAX` so cumulative
    /// readings and `take_interval_deltas` stay monotonic.
    fn inc(&self, class: usize) {
        let _ = self.counters[class]
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1));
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

    /// Records a QUIC or TLS handshake that ended with an error, split into peer-sent non-TLS
    /// closes, TLS cryptographic alerts (`CRYPTO_ERROR`), and all other transport or local errors
    /// (D168).
    pub(crate) fn record_handshake_failed(&self, error: &quicapi::ConnectionError) {
        let class = match error {
            quicapi::ConnectionError::ApplicationClosed(_) => HANDSHAKE_PEER,
            quicapi::ConnectionError::ConnectionClosed(close) => {
                if is_crypto_error(close.error_code) {
                    HANDSHAKE_CRYPTO
                } else {
                    HANDSHAKE_PEER
                }
            }
            quicapi::ConnectionError::TransportError(err) if is_crypto_error(err.code) => {
                HANDSHAKE_CRYPTO
            }
            quicapi::ConnectionError::VersionMismatch
            | quicapi::ConnectionError::TransportError(_)
            | quicapi::ConnectionError::Reset
            | quicapi::ConnectionError::TimedOut
            | quicapi::ConnectionError::LocallyClosed
            | quicapi::ConnectionError::CidsExhausted => HANDSHAKE_OTHER,
        };
        self.inc(class);
    }

    /// Records a QUIC handshake that did not complete within the handshake deadline.
    pub(crate) fn record_handshake_timeout(&self) {
        self.inc(HANDSHAKE_TIMEOUT);
    }

    /// Returns a relaxed snapshot of every cumulative refusal counter in class order.
    pub(crate) fn snapshot(&self) -> [u64; CLASS_COUNT] {
        std::array::from_fn(|index| self.counters[index].load(Ordering::Relaxed))
    }

    /// Computes per-class deltas since the previous summary and advances `last_summarised`.
    pub(crate) fn take_interval_deltas(&self) -> [u64; CLASS_COUNT] {
        let current = self.snapshot();
        let mut last = self
            .last_summarised
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let deltas: [u64; CLASS_COUNT] =
            std::array::from_fn(|index| current[index].saturating_sub(last[index]));
        *last = current;
        deltas
    }

    /// Logs one `info` summary of the refusals recorded since the last call, or nothing when every
    /// delta is zero.
    pub(super) fn summarise_interval(&self) {
        let deltas = self.take_interval_deltas();
        let total: u64 = deltas.iter().copied().fold(0u64, u64::saturating_add);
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
            handshake_peer,
            handshake_crypto,
            handshake_other,
            handshake_timeout,
        ] = deltas;
        let handshake_failed = handshake_peer
            .saturating_add(handshake_crypto)
            .saturating_add(handshake_other);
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
            handshake_peer,
            handshake_crypto,
            handshake_other,
            handshake_timeout,
            "summarised pre-handshake and handshake refusals"
        );
    }
}

/// A lightweight handle for logging a live status snapshot of one [`super::Server`] endpoint.
///
/// Cloned by the binary's `SIGUSR1` handler so an operator can inspect active connection counts,
/// unauthenticated receive charge, active FEC flows, and cumulative refusal counters on demand.
#[derive(Clone)]
pub struct StatusHandle {
    endpoint: quicapi::Endpoint,
    roster: Arc<Roster>,
    unauthenticated: UnauthenticatedTotal,
    fec: Option<Flows>,
    refusals: Arc<Refusals>,
}

impl StatusHandle {
    /// Builds a handle reading from one [`super::Server`]'s endpoint state.
    pub(super) fn new(
        endpoint: quicapi::Endpoint,
        roster: Arc<Roster>,
        unauthenticated: UnauthenticatedTotal,
        fec: Option<Flows>,
        refusals: Arc<Refusals>,
    ) -> Self {
        Self {
            endpoint,
            roster,
            unauthenticated,
            fec,
            refusals,
        }
    }

    /// Writes one `info` line with the endpoint's live connection counts, unauthenticated receive
    /// charge, total and active FEC flow counts, and cumulative refusal counters.
    pub fn log_snapshot(&self) {
        let open_connections = self.endpoint.open_connections();
        let (living_slots, total_slots) = self.roster.counts();
        let closing_slots = total_slots.saturating_sub(living_slots);
        let unauthenticated_charge = self.unauthenticated.current_bytes();
        let fec_flows = self.fec.as_ref().map_or(0, Flows::len);
        let (fec_active_senders, fec_active_receivers) =
            self.fec.as_ref().map_or((0, 0), Flows::active_counts);
        let [
            refused_mask_time,
            refused_mask_other,
            refused_gate_ech_required,
            refused_gate_ech_failed,
            refused_gate_sni,
            refused_gate_replay,
            refused_gate_other,
            refused_full,
            refused_handshake_peer,
            refused_handshake_crypto,
            refused_handshake_other,
            refused_handshake_timeout,
        ] = self.refusals.snapshot();
        let refused_handshake_failed = refused_handshake_peer
            .saturating_add(refused_handshake_crypto)
            .saturating_add(refused_handshake_other);
        info!(
            log_id = "p6n3v8t4",
            open_connections,
            living_slots,
            closing_slots,
            unauthenticated_charge,
            fec_flows,
            fec_active_senders,
            fec_active_receivers,
            refused_mask_time,
            refused_mask_other,
            refused_gate_ech_required,
            refused_gate_ech_failed,
            refused_gate_sni,
            refused_gate_replay,
            refused_gate_other,
            refused_full,
            refused_handshake_failed,
            refused_handshake_peer,
            refused_handshake_crypto,
            refused_handshake_other,
            refused_handshake_timeout,
            "live server status"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transport_error(code: quicapi::TransportErrorCode) -> quicapi::ConnectionError {
        quicapi::ConnectionError::TransportError(quicapi::crypto::TransportError {
            code,
            frame: None,
            reason: String::new(),
        })
    }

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
        refusals.record_handshake_failed(&quicapi::application_closed(0, "abort"));
        refusals.record_handshake_failed(&transport_error(quicapi::TransportErrorCode::crypto(40)));
        refusals.record_handshake_failed(&quicapi::ConnectionError::TimedOut);
        refusals.record_handshake_timeout();

        let first = crate::logfmt::captured("info", || refusals.summarise_interval());
        assert_eq!(first.matches("m4r8k2p9").count(), 1, "{first}");
        // `total` sums the 12 mutually exclusive slots (9 other + 3 handshake sub-counters + 1
        // timeout = 13) without double-counting the derived `handshake_failed` sum.
        for expected in [
            "total=13",
            "mask_time=1",
            "mask_other=1",
            "gate_ech_required=1",
            "gate_ech_failed=1",
            "gate_sni=2",
            "gate_replay=1",
            "gate_other=1",
            "full_refused=1",
            "handshake_failed=3",
            "handshake_peer=1",
            "handshake_crypto=1",
            "handshake_other=1",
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

    #[test]
    fn handshake_failed_classifies_every_connection_error_variant() {
        let peer_cases = [
            quicapi::application_closed(0, "staggered flight aborted"),
            quicapi::transport_closed(quicapi::TransportErrorCode::NO_ERROR, "done"),
            quicapi::transport_closed(quicapi::TransportErrorCode::PROTOCOL_VIOLATION, "bad"),
            quicapi::transport_closed(quicapi::TransportErrorCode::APPLICATION_ERROR, "app"),
        ];
        for error in &peer_cases {
            let refusals = Refusals::default();
            refusals.record_handshake_failed(error);
            let line = crate::logfmt::captured("info", || refusals.summarise_interval());
            for expected in [
                "total=1",
                "handshake_failed=1",
                "handshake_peer=1",
                "handshake_crypto=0",
                "handshake_other=0",
            ] {
                assert!(
                    line.contains(expected),
                    "peer case {error:?}: missing {expected} in {line}"
                );
            }
        }

        let crypto_cases = [
            transport_error(quicapi::TransportErrorCode::crypto(0)),
            transport_error(quicapi::TransportErrorCode::crypto(40)),
            transport_error(quicapi::TransportErrorCode::crypto(0xff)),
            quicapi::transport_closed(quicapi::TransportErrorCode::crypto(0), "min alert"),
            quicapi::transport_closed(quicapi::TransportErrorCode::crypto(112), "sni alert"),
            quicapi::transport_closed(quicapi::TransportErrorCode::crypto(0xff), "max alert"),
        ];
        for error in &crypto_cases {
            let refusals = Refusals::default();
            refusals.record_handshake_failed(error);
            let line = crate::logfmt::captured("info", || refusals.summarise_interval());
            for expected in [
                "total=1",
                "handshake_failed=1",
                "handshake_peer=0",
                "handshake_crypto=1",
                "handshake_other=0",
            ] {
                assert!(
                    line.contains(expected),
                    "crypto case {error:?}: missing {expected} in {line}"
                );
            }
        }

        let other_cases = [
            quicapi::ConnectionError::VersionMismatch,
            transport_error(quicapi::TransportErrorCode::NO_ERROR),
            transport_error(quicapi::TransportErrorCode::PROTOCOL_VIOLATION),
            transport_error(quicapi::TransportErrorCode::APPLICATION_ERROR),
            quicapi::ConnectionError::Reset,
            quicapi::ConnectionError::TimedOut,
            quicapi::ConnectionError::LocallyClosed,
            quicapi::ConnectionError::CidsExhausted,
        ];
        for error in &other_cases {
            let refusals = Refusals::default();
            refusals.record_handshake_failed(error);
            let line = crate::logfmt::captured("info", || refusals.summarise_interval());
            for expected in [
                "total=1",
                "handshake_failed=1",
                "handshake_peer=0",
                "handshake_crypto=0",
                "handshake_other=1",
            ] {
                assert!(
                    line.contains(expected),
                    "other case {error:?}: missing {expected} in {line}"
                );
            }
        }
    }

    #[tokio::test]
    async fn status_snapshot_reports_handshake_sub_counters_and_sum() {
        let endpoint = quicapi::Endpoint::client("127.0.0.1:0".parse().expect("loopback"))
            .expect("client endpoint");
        let refusals = Arc::new(Refusals::default());
        refusals.record_handshake_failed(&quicapi::application_closed(0, "abort"));
        refusals.record_handshake_failed(&quicapi::transport_closed(
            quicapi::TransportErrorCode::NO_ERROR,
            "bye",
        ));
        refusals.record_handshake_failed(&transport_error(quicapi::TransportErrorCode::crypto(40)));
        refusals.record_handshake_failed(&quicapi::ConnectionError::Reset);
        refusals.record_handshake_timeout();

        let status = StatusHandle::new(
            endpoint,
            Arc::new(Roster::new()),
            UnauthenticatedTotal::default(),
            None,
            refusals,
        );
        let line = crate::logfmt::captured("info", || status.log_snapshot());
        assert_eq!(line.matches("p6n3v8t4").count(), 1, "{line}");
        for expected in [
            "fec_flows=0",
            "fec_active_senders=0",
            "fec_active_receivers=0",
            "refused_handshake_failed=4",
            "refused_handshake_peer=2",
            "refused_handshake_crypto=1",
            "refused_handshake_other=1",
            "refused_handshake_timeout=1",
            "live server status",
        ] {
            assert!(line.contains(expected), "missing {expected} in {line}");
        }
    }

    #[tokio::test]
    async fn status_snapshot_reports_live_and_dormant_fec_flow_counts() {
        let endpoint = quicapi::Endpoint::client("127.0.0.1:0".parse().expect("loopback"))
            .expect("client endpoint");
        let flows = Flows::for_tests();
        let status = StatusHandle::new(
            endpoint,
            Arc::new(Roster::new()),
            UnauthenticatedTotal::default(),
            Some(flows.clone()),
            Arc::new(Refusals::default()),
        );

        let flow1 = flows.assign().expect("first flow");
        let flow2 = flows.assign().expect("second flow");
        let both_active = crate::logfmt::captured("info", || status.log_snapshot());
        for expected in [
            "fec_flows=2",
            "fec_active_senders=2",
            "fec_active_receivers=2",
        ] {
            assert!(
                both_active.contains(expected),
                "missing {expected} in {both_active}"
            );
        }

        flow1.set_sending_framed(false);
        flow2.set_sending_framed(false);
        flow2.set_receiving_framed(false);
        let dormant = crate::logfmt::captured("info", || status.log_snapshot());
        for expected in [
            "fec_flows=2",
            "fec_active_senders=0",
            "fec_active_receivers=1",
        ] {
            assert!(
                dormant.contains(expected),
                "missing {expected} in {dormant}"
            );
        }

        drop(flow2);
        let after_drop = crate::logfmt::captured("info", || status.log_snapshot());
        for expected in [
            "fec_flows=1",
            "fec_active_senders=0",
            "fec_active_receivers=1",
        ] {
            assert!(
                after_drop.contains(expected),
                "missing {expected} in {after_drop}"
            );
        }
    }

    #[tokio::test]
    async fn refusal_summary_and_snapshot_sums_saturate_at_u64_max() {
        let refusals = Arc::new(Refusals::default());
        refusals.counters[MASK_TIME].store(5, Ordering::Relaxed);
        refusals.counters[HANDSHAKE_PEER].store(u64::MAX, Ordering::Relaxed);
        refusals.counters[HANDSHAKE_CRYPTO].store(1, Ordering::Relaxed);
        refusals.counters[HANDSHAKE_OTHER].store(2, Ordering::Relaxed);

        let max = u64::MAX;
        let summary = crate::logfmt::captured("info", || refusals.summarise_interval());
        assert!(
            summary.contains(&format!("total={max}"))
                && summary.contains(&format!("handshake_failed={max}")),
            "expected saturating sums in summary: {summary}"
        );

        let endpoint = quicapi::Endpoint::client("127.0.0.1:0".parse().expect("loopback"))
            .expect("client endpoint");
        let status = StatusHandle::new(
            endpoint,
            Arc::new(Roster::new()),
            UnauthenticatedTotal::default(),
            None,
            refusals,
        );
        let snapshot = crate::logfmt::captured("info", || status.log_snapshot());
        assert!(
            snapshot.contains(&format!("refused_handshake_failed={max}")),
            "expected saturating sum in snapshot: {snapshot}"
        );
    }

    #[test]
    fn refusals_inc_saturates_at_u64_max() {
        let refusals = Refusals::default();
        refusals.counters[MASK_TIME].store(u64::MAX - 1, Ordering::Relaxed);
        refusals.record_mask_time();
        refusals.record_mask_time();
        assert_eq!(refusals.snapshot()[MASK_TIME], u64::MAX);
        assert_eq!(refusals.take_interval_deltas()[MASK_TIME], u64::MAX);
        assert_eq!(refusals.take_interval_deltas()[MASK_TIME], 0);
    }
}
