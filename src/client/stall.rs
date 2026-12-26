//! The rule that detects a connection that has stopped hearing from the server after sending: the
//! stall rule.
//!
//! When a peer or relay silently drops a connection (a server restart without a matching Stateless
//! Reset token, a NAT rebinding, or a transient path cut), quinn's idle timer waits up to
//! `CLIENT_IDLE_TIMEOUT` (30 s) before closing the connection, and every new SOCKS5 request during
//! that window lands on the dead connection.
//!
//! This rule watches whether the server has answered since the connection sent an ack-eliciting
//! frame. It uses [`tokio::time::Instant`], whose clock stops during machine sleep on macOS
//! (`CLOCK_UPTIME_RAW`) and Linux (`CLOCK_MONOTONIC`), so machine sleep does not advance the
//! unanswered timer (D156). After [`STALL_PROBE_AFTER`] of unanswered sending it queues one
//! two-byte HTTP/3 keep-alive frame to distinguish a genuinely dead path from an idle one. After
//! [`STALL_AFTER`] without any received datagram it marks the connection stalled so
//! `Link::connect` opens a replacement connection for new requests while leaving open tunnels on
//! the old connection undisturbed.
//!
//! `Connection::stats` reads the congestion controller's window, which would consume an open D158
//! silence ticket (`crate::congestion::Watch::has_open_ticket`). Polling uses
//! `crate::congestion::stats_if_no_open_ticket` so `stats()` is skipped while a ticket is open and
//! still advances the unanswered clock, since a silence ticket is only issued after a second or
//! more of full-window silence without ACKs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::time::Instant;
use tracing::debug;

use crate::h3api::ClientConnection;
use crate::quicapi;

/// How often `Link::log_end` polls [`StallRule::poll`].
pub(super) const STALL_CHECK_INTERVAL: Duration = Duration::from_millis(500);

/// Unanswered awake time after an ack-eliciting send before sending one active keep-alive probe.
pub(crate) const STALL_PROBE_AFTER: Duration = Duration::from_millis(1500);

/// Unanswered awake time after an ack-eliciting send before marking the connection stalled so new
/// requests open a replacement connection.
pub(crate) const STALL_AFTER: Duration = Duration::from_secs(4);

/// Sums every ack-eliciting frame counter in `stats.frame_tx`. Per RFC 9002 section 2, all frames
/// other than `ACK`, `PADDING`, and `CONNECTION_CLOSE` are ack-eliciting (`PADDING` has no counter
/// in `FrameStats`).
fn eliciting(stats: &quicapi::ConnectionStats) -> u64 {
    let f = &stats.frame_tx;
    0u64.saturating_add(f.ack_frequency)
        .saturating_add(f.crypto)
        .saturating_add(f.data_blocked)
        .saturating_add(f.datagram)
        .saturating_add(u64::from(f.handshake_done))
        .saturating_add(f.immediate_ack)
        .saturating_add(f.max_data)
        .saturating_add(f.max_stream_data)
        .saturating_add(f.max_streams_bidi)
        .saturating_add(f.max_streams_uni)
        .saturating_add(f.new_connection_id)
        .saturating_add(f.new_token)
        .saturating_add(f.path_challenge)
        .saturating_add(f.path_response)
        .saturating_add(f.ping)
        .saturating_add(f.reset_stream)
        .saturating_add(f.retire_connection_id)
        .saturating_add(f.stream_data_blocked)
        .saturating_add(f.streams_blocked_bidi)
        .saturating_add(f.streams_blocked_uni)
        .saturating_add(f.stop_sending)
        .saturating_add(f.stream)
}

/// What one observation of the connection's counters tells [`StallRule`] to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StepOutcome {
    pub(crate) stalled: bool,
    pub(crate) send_probe: bool,
}

/// Pure `Instant`-free state machine behind [`StallRule`], driven by received datagram and sent
/// ack-eliciting frame counts plus elapsed awake [`Duration`] since the connection opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Inner {
    last_rx: u64,
    baseline_eliciting: u64,
    unanswered_since: Option<Duration>,
    probed: bool,
}

impl Inner {
    pub(crate) fn new(last_rx: u64, baseline_eliciting: u64) -> Self {
        Self {
            last_rx,
            baseline_eliciting,
            unanswered_since: None,
            probed: false,
        }
    }

    /// Advances the state machine for a new `(rx_datagrams, tx_eliciting)` sample at `now`
    /// (elapsed awake time since the connection opened).
    pub(crate) fn step(
        &mut self,
        rx_datagrams: u64,
        tx_eliciting: u64,
        now: Duration,
    ) -> StepOutcome {
        if rx_datagrams != self.last_rx {
            self.last_rx = rx_datagrams;
            self.baseline_eliciting = tx_eliciting;
            self.unanswered_since = None;
            self.probed = false;
            return StepOutcome {
                stalled: false,
                send_probe: false,
            };
        }
        if tx_eliciting > self.baseline_eliciting && self.unanswered_since.is_none() {
            self.unanswered_since = Some(now);
        }
        let Some(since) = self.unanswered_since else {
            return StepOutcome {
                stalled: false,
                send_probe: false,
            };
        };
        let silent = now.saturating_sub(since);
        let send_probe = !self.probed && silent >= STALL_PROBE_AFTER;
        if send_probe {
            self.probed = true;
        }
        StepOutcome {
            stalled: silent >= STALL_AFTER,
            send_probe,
        }
    }

    /// Advances the unanswered clock without reading `quic.stats()` when an open D158 silence
    /// ticket is present. `Watch` only issues a ticket after at least one second of full-window
    /// silence without ACKs, so starting the timer at `now` is conservative and never fires early.
    pub(crate) fn note_open_ticket(&mut self, now: Duration) -> bool {
        let since = *self.unanswered_since.get_or_insert(now);
        now.saturating_sub(since) >= STALL_AFTER
    }
}

/// The stall rule of one connection.
pub(super) struct StallRule {
    quic: quicapi::Connection,
    origin: Instant,
    stalled: AtomicBool,
    inner: Mutex<Inner>,
}

impl StallRule {
    /// Seeds the rule from `quic`'s opening `stats` snapshot taken at `opened` right after its
    /// handshake completes.
    pub(super) fn new(
        quic: quicapi::Connection,
        stats: &quicapi::ConnectionStats,
        opened: Instant,
    ) -> Self {
        Self {
            quic,
            origin: opened,
            stalled: AtomicBool::new(false),
            inner: Mutex::new(Inner::new(stats.udp_rx.datagrams, eliciting(stats))),
        }
    }

    /// Elapsed awake time since this rule was created.
    fn elapsed(&self) -> Duration {
        Instant::now().saturating_duration_since(self.origin)
    }

    /// Polls `quic`'s progress every [`STALL_CHECK_INTERVAL`], queueing one keep-alive probe at
    /// [`STALL_PROBE_AFTER`] and marking the connection stalled at [`STALL_AFTER`]. Skips
    /// `quic.stats()` while a D158 silence ticket is open so the ticket stays available for
    /// quinn's driver.
    pub(super) fn poll(&self, weak: &Weak<ClientConnection>, server: &str) {
        let now = self.elapsed();
        let Some(stats) = crate::congestion::stats_if_no_open_ticket(&self.quic) else {
            let stalled = {
                let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                inner.note_open_ticket(now)
            };
            self.update_stalled(stalled, server);
            return;
        };
        let outcome = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.step(stats.udp_rx.datagrams, eliciting(&stats), now)
        };
        self.update_stalled(outcome.stalled, server);
        if outcome.send_probe
            && let Some(conn) = weak.upgrade()
        {
            let _ = conn.send_keep_alive();
        }
    }

    /// Whether the connection is currently considered stalled.
    ///
    /// Fast-paths `false` without touching `quic.stats()`. When `true` and no D158 silence ticket
    /// is open, re-checks `quic.stats()` once so a datagram that arrived within the last
    /// [`STALL_CHECK_INTERVAL`] clears the stall and avoids an unnecessary replacement handshake.
    pub(super) fn is_stalled(&self) -> bool {
        if !self.stalled.load(Ordering::Relaxed) {
            return false;
        }
        let Some(stats) = crate::congestion::stats_if_no_open_ticket(&self.quic) else {
            return true;
        };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if stats.udp_rx.datagrams != inner.last_rx {
            inner.step(stats.udp_rx.datagrams, eliciting(&stats), self.elapsed());
            self.stalled.store(false, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn update_stalled(&self, now_stalled: bool, server: &str) {
        let was_stalled = self.stalled.swap(now_stalled, Ordering::Relaxed);
        if !was_stalled && now_stalled {
            debug!(
                %server,
                "the connection has not heard from the server since sending; new requests open a replacement connection"
            );
        } else if was_stalled && !now_stalled {
            debug!(
                %server,
                "the stalled connection heard from the server again"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_silence_never_probes_or_stalls() {
        let mut inner = Inner::new(10, 5);
        for second in [1, 2, 4, 10, 60] {
            let out = inner.step(10, 5, Duration::from_secs(second));
            assert_eq!(
                out,
                StepOutcome {
                    stalled: false,
                    send_probe: false
                },
                "at {second} s"
            );
        }
    }

    #[test]
    fn unanswered_send_probes_once_stalls_at_threshold_and_clears_on_rx() {
        let mut inner = Inner::new(10, 5);

        // First ack-eliciting send starts the unanswered clock.
        assert_eq!(
            inner.step(10, 6, Duration::ZERO),
            StepOutcome {
                stalled: false,
                send_probe: false
            }
        );
        // Before STALL_PROBE_AFTER: neither probe nor stall.
        assert_eq!(
            inner.step(10, 6, Duration::from_millis(1499)),
            StepOutcome {
                stalled: false,
                send_probe: false
            }
        );
        // At STALL_PROBE_AFTER: send_probe fires once.
        assert_eq!(
            inner.step(10, 6, STALL_PROBE_AFTER),
            StepOutcome {
                stalled: false,
                send_probe: true
            }
        );
        // Subsequent ticks before STALL_AFTER do not re-send the probe.
        assert_eq!(
            inner.step(10, 7, Duration::from_millis(3999)),
            StepOutcome {
                stalled: false,
                send_probe: false
            }
        );
        // At STALL_AFTER: stalled becomes true.
        assert_eq!(
            inner.step(10, 7, STALL_AFTER),
            StepOutcome {
                stalled: true,
                send_probe: false
            }
        );
        // A single received datagram clears the stall and resets the probe state.
        assert_eq!(
            inner.step(11, 7, Duration::from_secs(5)),
            StepOutcome {
                stalled: false,
                send_probe: false
            }
        );
        // A later unanswered send starts a fresh cycle and probes again at STALL_PROBE_AFTER.
        let second_start = Duration::from_secs(6);
        assert_eq!(
            inner.step(11, 8, second_start),
            StepOutcome {
                stalled: false,
                send_probe: false
            }
        );
        assert_eq!(
            inner.step(11, 8, second_start + STALL_PROBE_AFTER),
            StepOutcome {
                stalled: false,
                send_probe: true
            }
        );
    }

    #[test]
    fn eliciting_excludes_ack_and_connection_close_and_counts_others() {
        let mut stats = quicapi::ConnectionStats::default();
        assert_eq!(eliciting(&stats), 0);

        stats.frame_tx.acks = 42;
        stats.frame_tx.connection_close = 3;
        assert_eq!(eliciting(&stats), 0);

        stats.frame_tx.stream = 1;
        assert_eq!(eliciting(&stats), 1);
        stats.frame_tx.datagram = 2;
        assert_eq!(eliciting(&stats), 3);
        stats.frame_tx.ping = 4;
        assert_eq!(eliciting(&stats), 7);
        stats.frame_tx.max_data = 5;
        assert_eq!(eliciting(&stats), 12);
        stats.frame_tx.handshake_done = 1;
        assert_eq!(eliciting(&stats), 13);
    }

    #[tokio::test]
    async fn open_silence_ticket_is_not_consumed_by_stall_poll() {
        let mut client_transport = quicapi::TransportConfig::default();
        client_transport
            .congestion_controller_factory(std::sync::Arc::new(crate::congestion::BbrConfig));
        let (server_config, mut client_config) =
            crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        client_config.transport_config(std::sync::Arc::new(client_transport));
        let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
            .expect("bind server");
        let addr = server.local_addr().expect("server addr");
        let accept = tokio::spawn(async move {
            let incoming = server.accept().await.expect("incoming");
            incoming.await.expect("server handshake")
        });
        let mut client =
            quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("bind client");
        client.set_default_client_config(client_config);
        let quic = client
            .connect(addr, "localhost")
            .expect("connect")
            .await
            .expect("client handshake");
        let _server_conn = accept.await.expect("accept task");

        let watch = crate::congestion::watch_of(&quic).expect("bbr watch");
        // Open a ticket directly via `Watch::open_ticket_for_test` so the test does not depend on
        // loopback socket buffer sizes.
        let rule = StallRule::new(quic.clone(), &quic.stats(), Instant::now());
        let weak: Weak<ClientConnection> = Weak::new();
        assert!(!watch.has_open_ticket());

        watch.open_ticket_for_test();
        assert!(watch.has_open_ticket());

        rule.poll(&weak, "127.0.0.1:0");
        assert!(
            watch.has_open_ticket(),
            "StallRule::poll must not consume an open D158 silence ticket via quic.stats()"
        );
        assert!(
            !rule.is_stalled(),
            "not yet stalled on the first open-ticket tick"
        );
        assert!(watch.has_open_ticket());
    }
}
