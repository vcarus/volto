//! The rule that ends a connection whose server has most likely ended it while the machine slept:
//! the sleep rule.
//!
//! The premise: the server ends a connection once it has heard nothing from the client for the idle
//! timeout, [`CLIENT_IDLE_TIMEOUT`], since the client's transport parameters set it and the
//! server's default is longer, and it sends nothing to say so. The client cannot see when the
//! server last heard from it. It knows when it last heard from the server, and on a live path that
//! is close to the same moment: its keep-alive draws an acknowledgement every
//! `CLIENT_KEEP_ALIVE_INTERVAL` of 10 s at most.
//!
//! quinn's own idle timer runs on the clock that stops during a sleep, so after a wake it waits for
//! up to the whole timeout of awake time, while every request in that time gets a SOCKS5 success
//! and then silence. So the rule closes the connection when a silence of [`CLIENT_IDLE_TIMEOUT`] or
//! more, on the clock that counts the machine's sleep (`crate::quic::clocks`), had
//! [`SLEEP_IN_A_SILENCE`] or more of sleep in it, 10 s summed over the silence. It looks at two
//! silences: the one from the connection's last receive to now, and the last silence of the whole
//! endpoint that the receive layer recorded between two receives of datagrams in the short header
//! form (`crate::quic::received`).
//!
//! The second is there for the datagrams the system holds through a sleep. A datagram that arrived
//! as the machine fell asleep, or during the sleep, is read by quinn at the wake, so the
//! connection's last receive is then the wake, whatever the server did during the sleep. The layer
//! compares each receive with the one before it, so the silence before such a datagram is recorded
//! when the datagram is read. A gap of the endpoint is a silence of every connection open during
//! it, from the gap's start or the connection's opening, whichever is later: none of them received
//! anything in that time. So the rule closes a connection open for a recorded gap of the timeout
//! with 10 s of sleep in it, whatever was read after the wake. The connection's own count is not
//! needed for a gap, as it is for the last receive. No time window after the wake is used.
//!
//! A silence with less than 10 s of sleep in it closes nothing, and the gap before a receive is not
//! recorded then. quinn's idle timer ends such a connection after 30 s of awake time past the later
//! of the last receive and the first send after it, so up to 40 s after the last receive on an idle
//! connection, plus the sleep. A path that comes back before that timer ends the connection keeps
//! it. After a silence of 30 s or more with 10 s of sleep or more in it, a path that comes back
//! does not keep the connection: the gap is recorded at the first receive, and the rule closes on
//! it.
//!
//! Where the premise is false, and what follows:
//!
//! - The server's idle timer restarts at its own first keep-alive after the client's last datagram,
//!   20 s by its default, so the server ends a connection 30 to about 50 s after it last heard from
//!   the client. A connection the rule closes after a silence of 30 to 50 s with a sleep in it may
//!   still have been open there. That close cuts every tunnel open on the connection, and the next
//!   request opens a new connection with one handshake. A server that did answer after a long
//!   sleep is closed all the same, since its answer reads like a held datagram.
//! - On a path that carries the server's datagrams and loses the client's, the client hears the
//!   server's keep-alive, so neither the rule nor quinn's idle timer closes the connection until
//!   the server has ended it.
//! - A datagram from elsewhere that reads as a short header ends the endpoint's silence. It can
//!   split a gap in two and keep both under the timeout, which only leaves the connection to
//!   quinn's idle timer.
//! - A forward step of the clock that counts sleep reads as a sleep (`crate::quic::clocks`). A step
//!   of 10 s or more closes the connection once the silence it falls in, step included, reaches
//!   30 s: at once when the step and the time since the last receive add up to 30 s, and never on
//!   a live path that receives again before that. A step of under 10 s closes nothing.

use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use crate::quic::clocks::{Reading, SLEEP_IN_A_SILENCE};
use crate::quic::{CLIENT_IDLE_TIMEOUT, Gap};
use crate::quicapi;

/// The sleep rule of one connection.
///
/// The time the connection last received is the reading the endpoint's outermost layer took at
/// the last receive call that brought a datagram in the short header form
/// (`crate::quic::ClientEndpoint::received`), taken when the connection's own count of received
/// datagrams has moved since the rule last looked. A reading that the connection's count does not
/// confirm, from a stray datagram or from another connection of the endpoint, is not taken. A
/// reading later than the connection's own last receive only delays the rule, and quinn's idle
/// timer then ends the connection.
///
/// A gap the layer recorded needs no count: during it the endpoint received no short header, so
/// no connection did. Its part after the rule's own start, the completed handshake, is a silence
/// of this connection. A gap that ended before that start is no silence of it.
///
/// The close is quinn's local close, so it sends one CONNECTION_CLOSE, as any close by this end
/// does. A server that has forgotten the connection drops it, and sends nothing back.
///
/// The connection is checked when a request asks the link for it, and on every jittered keep-alive
/// tick (`crate::quic::CLIENT_KEEP_ALIVE_MIN..=CLIENT_KEEP_ALIVE_MAX`) of awake time by the task
/// that writes its end, which closes it and opens nothing.
pub(super) struct SleepRule {
    received: crate::quic::Received,
    quic: quicapi::Connection,
    /// The reading when the handshake completed.
    opened: Reading,
    heard: Mutex<Heard>,
    /// The silence the rule found, once it has closed the connection.
    closed: OnceLock<Silence>,
}

/// When a connection last heard from the server, as the rule knows it.
#[derive(Clone, Copy, Debug)]
struct Heard {
    /// The connection's count of received datagrams when the rule last looked.
    count: u64,
    /// The time of its last receive.
    at: Reading,
}

impl Heard {
    /// The connection has received `count` datagrams, and the endpoint's last receive of a short
    /// header was at `last`. The time moves to `last` only when the count has moved.
    fn update(&mut self, count: u64, last: Option<Reading>) {
        if count == self.count {
            return;
        }
        self.count = count;
        if let Some(last) = last
            && last.awake() > self.at.awake()
        {
            self.at = last;
        }
    }
}

/// A silence of [`CLIENT_IDLE_TIMEOUT`] or more with [`SLEEP_IN_A_SILENCE`] or more slept during
/// it, as the rule closes on: the connection's silence from its last receive to `now`, or else the
/// part of `gap` after the connection opened at `opened`.
fn closing(heard: &Heard, opened: Reading, gap: Option<Gap>, now: Reading) -> Option<Silence> {
    let silence = |from: Reading, to: Reading| {
        Some(Silence {
            passed: from.passed_until(to),
            slept: from.slept_until(to),
        })
        .filter(|silence| {
            silence.passed >= CLIENT_IDLE_TIMEOUT && silence.slept >= SLEEP_IN_A_SILENCE
        })
    };
    silence(heard.at, now).or_else(|| {
        let gap = gap?;
        let from = if gap.began.awake() < opened.awake() {
            opened
        } else {
            gap.began
        };
        silence(from, gap.ended)
    })
}

/// A silence the rule closed a connection on: the time it lasted, and the part of it the machine
/// slept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Silence {
    passed: Duration,
    slept: Duration,
}

impl Silence {
    /// The time slept during the silence.
    pub(super) fn slept(self) -> Duration {
        self.slept
    }
}

impl SleepRule {
    /// The rule for `quic`, which has completed its handshake now, on an endpoint whose outermost
    /// layer records `received`.
    pub(super) fn new(received: crate::quic::Received, quic: quicapi::Connection) -> Self {
        let opened = received.now();
        received.anchor(opened);
        let heard = Heard {
            count: quic.stats().udp_rx.datagrams,
            at: opened,
        };
        Self {
            received,
            quic,
            opened,
            heard: Mutex::new(heard),
            closed: OnceLock::new(),
        }
    }

    /// Closes the connection on a silence of [`CLIENT_IDLE_TIMEOUT`] or more with a sleep in it,
    /// by [`closing`]. Whether the rule has closed it, now or before.
    pub(super) fn check(&self) -> bool {
        if self.closed.get().is_some() {
            return true;
        }
        if self.quic.close_reason().is_some() {
            return false;
        }
        let silence = {
            let mut heard = self.heard.lock().unwrap_or_else(PoisonError::into_inner);
            let (last, gap) = self.received.stamps();
            if let Some(stats) = crate::congestion::stats_if_no_open_ticket(&self.quic) {
                heard.update(stats.udp_rx.datagrams, last);
            }
            closing(&heard, self.opened, gap, self.received.now())
        };
        let Some(silence) = silence else {
            return false;
        };
        if self.closed.set(silence).is_ok() {
            self.quic.close(
                crate::h3api::varint(crate::h3api::Code::H3_NO_ERROR),
                b"nothing came from the server for the idle timeout, while the machine slept",
            );
        }
        true
    }

    /// The silence the rule found, if it closed the connection.
    pub(super) fn closed(&self) -> Option<Silence> {
        self.closed.get().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::clocks::tests::at;

    type Origin = tokio::time::Instant;

    /// What the rule closes on for `heard`, opened at `origin`, with no gap recorded, at `now`.
    fn closes(heard: &Heard, origin: Origin, now: Reading) -> Option<Silence> {
        closing(heard, at(origin, 0, 0), None, now)
    }

    /// Awake, the rule closes nothing, however long the silence: on a live path the connection
    /// receives at least once in each keep-alive interval, and on a path that dies the silence
    /// passes 30 s and then 40 s with no sleep in it, and quinn's idle timer ends the connection.
    /// Less than 10 s of sleep in the silence changes nothing.
    #[test]
    fn awake_the_rule_closes_nothing() {
        let origin = Origin::now();
        let mut heard = Heard {
            count: 0,
            at: at(origin, 0, 0),
        };
        // A receive at every 10 s, 600 s long, and checks at every 7 s.
        for second in 1..=600 {
            if second % 10 == 0 {
                heard.update(second / 10, Some(at(origin, second, 0)));
            }
            if second % 7 == 0 {
                assert_eq!(
                    closes(&heard, origin, at(origin, second, 0)),
                    None,
                    "at {second} s"
                );
            }
        }
        // The path dies after the receive at 600 s.
        for second in [629, 630, 635, 640, 700, 4000] {
            assert_eq!(
                closes(&heard, origin, at(origin, second, 0)),
                None,
                "at {second} s"
            );
        }
        // Half a second of it slept is no sleep, and 9 s are too few.
        let half = Reading::new(
            origin + Duration::from_millis(639_500),
            Some(Duration::from_secs(640)),
        );
        assert_eq!(closes(&heard, origin, half), None);
        assert_eq!(closes(&heard, origin, at(origin, 631, 9)), None);
        assert_eq!(closes(&heard, origin, at(origin, 640, 9)), None);
    }

    /// The sleep is summed over the silence: four sleeps of 3 s with awake time between them, in a
    /// silence of 30 s or more, close the connection, and three do not.
    #[test]
    fn short_sleeps_in_one_silence_add_up() {
        let origin = Origin::now();
        let heard = Heard {
            count: 0,
            at: at(origin, 0, 0),
        };
        // 5 s awake, then 3 s asleep, three times: 24 s of silence, 9 s slept.
        for nth in 1..=3 {
            assert_eq!(closes(&heard, origin, at(origin, 5 * nth, 3 * nth)), None);
        }
        // 10 s awake more: 34 s of silence, still 9 s slept.
        assert_eq!(closes(&heard, origin, at(origin, 25, 9)), None);
        // A fourth sleep of 3 s: 37 s of silence, 12 s slept.
        let silence = closes(&heard, origin, at(origin, 25, 12)).expect("the rule closes");
        assert_eq!(silence.slept(), Duration::from_secs(12));
    }

    /// A sleep counts from the connection's last receive: a short sleep that ends a silence of the
    /// timeout closes, and a receive after the wake keeps the connection.
    #[test]
    fn a_sleep_counts_from_the_last_receive() {
        let origin = Origin::now();
        let mut heard = Heard {
            count: 0,
            at: at(origin, 0, 0),
        };
        heard.update(1, Some(at(origin, 8, 0)));
        // A sleep of 25 s 6 s after that receive: 31 s of silence.
        let silence = closes(&heard, origin, at(origin, 14, 25)).expect("the rule closes");
        assert_eq!(silence.slept(), Duration::from_secs(25));
        // A receive after the wake.
        heard.update(2, Some(at(origin, 14, 25)));
        assert_eq!(closes(&heard, origin, at(origin, 15, 25)), None);
        // Two sleeps separated by a receive do not add up.
        heard.update(3, Some(at(origin, 20, 25)));
        assert_eq!(closes(&heard, origin, at(origin, 25, 40)), None);
        heard.update(4, Some(at(origin, 26, 40)));
        assert_eq!(closes(&heard, origin, at(origin, 27, 60)), None);
        // Two sleeps with no receive between them do.
        let silence = closes(&heard, origin, at(origin, 28, 70)).expect("the rule closes");
        assert_eq!(silence.slept(), Duration::from_secs(30));
    }

    /// The endpoint's reading moves the time only with the connection's own count: a datagram from
    /// elsewhere, or another connection's, keeps a silent connection silent.
    #[test]
    fn a_receive_the_connection_did_not_count_is_not_taken() {
        let origin = Origin::now();
        let mut heard = Heard {
            count: 5,
            at: at(origin, 0, 0),
        };
        heard.update(5, Some(at(origin, 20, 0)));
        // 25 s awake and 10 s asleep since the last receive the connection counted.
        assert!(closes(&heard, origin, at(origin, 25, 10)).is_some());
        // A reading older than the one held does not move it back.
        heard.update(6, Some(at(origin, 10, 0)));
        heard.update(7, Some(at(origin, 5, 0)));
        heard.update(8, None);
        assert_eq!(heard.at.awake(), origin + Duration::from_secs(10));
    }

    /// A gap recorded after the connection opened closes it, though the connection's own last
    /// receive is the wake. A gap that began before the connection opened counts from the opening.
    #[test]
    fn a_gap_after_the_opening_closes() {
        let origin = Origin::now();
        let opened = at(origin, 10, 0);
        let mut heard = Heard {
            count: 0,
            at: opened,
        };
        // Received at 12 s, then an hour asleep, and a datagram read at the wake.
        heard.update(1, Some(at(origin, 13, 3600)));
        let gap = Gap {
            began: at(origin, 12, 0),
            ended: at(origin, 13, 3600),
        };
        let now = at(origin, 14, 3600);
        let silence = closing(&heard, opened, Some(gap), now).expect("the rule closes");
        assert_eq!(silence.slept(), Duration::from_secs(3600));
        // The same gap, for a connection opened at its end.
        assert_eq!(closing(&heard, at(origin, 13, 3600), Some(gap), now), None);
        assert_eq!(closing(&heard, opened, None, now), None);
        // A gap that began before the connection opened counts from the opening.
        let early = Gap {
            began: at(origin, 5, 0),
            ended: at(origin, 13, 3600),
        };
        let silence = closing(&heard, opened, Some(early), now).expect("the rule closes");
        assert_eq!(silence.slept(), Duration::from_secs(3600));
        // From the opening, the silence is under the timeout.
        let short = Gap {
            began: at(origin, 5, 0),
            ended: at(origin, 13, 25),
        };
        assert_eq!(closing(&heard, opened, Some(short), now), None);
    }

    #[tokio::test]
    async fn open_silence_ticket_is_not_consumed_by_sleep_check() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut client_transport = quicapi::TransportConfig::default();
        client_transport.congestion_controller_factory(Arc::new(crate::congestion::BbrConfig));
        let (server_config, mut client_config) =
            crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        client_config.transport_config(Arc::new(client_transport));
        let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
            .expect("bind server");
        let server_addr = server.local_addr().expect("server addr");
        let accept = tokio::spawn(async move {
            let incoming = server.accept().await.expect("incoming");
            incoming.await.expect("server handshake")
        });

        // A one-hop UDP forwarder so we can blackhole the path after handshake and fill the
        // client's congestion window (`Silence::full == true`).
        let forward_client = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind forwarder");
        let forward_addr = forward_client.local_addr().expect("forwarder addr");
        let forward_server = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind forwarder server leg");
        let cut = Arc::new(AtomicBool::new(false));
        let cut_task = Arc::clone(&cut);
        let proxy_task = tokio::spawn(async move {
            let mut client_peer = None;
            let mut c2s = [0u8; 2048];
            let mut s2c = [0u8; 2048];
            loop {
                tokio::select! {
                    Ok((n, from)) = forward_client.recv_from(&mut c2s) => {
                        client_peer = Some(from);
                        if !cut_task.load(Ordering::Relaxed) {
                            let _ = forward_server.send_to(&c2s[..n], server_addr).await;
                        }
                    }
                    Ok((n, _)) = forward_server.recv_from(&mut s2c) => {
                        if let Some(peer) = client_peer && !cut_task.load(Ordering::Relaxed) {
                            let _ = forward_client.send_to(&s2c[..n], peer).await;
                        }
                    }
                }
            }
        });

        let mut client =
            quicapi::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("bind client");
        client.set_default_client_config(client_config);
        let quic = client
            .connect(forward_addr, "localhost")
            .expect("connect")
            .await
            .expect("client handshake");
        let _server_conn = accept.await.expect("accept task");

        let watch = crate::congestion::watch_of(&quic).expect("bbr watch");
        let (_, ep_config) =
            crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let endpoint = crate::quic::client_endpoint(
            None,
            ep_config,
            crate::quic::Datapath::Socket,
            None,
            false,
            Duration::from_millis(333),
            0,
        )
        .expect("client endpoint");
        let rule = SleepRule::new(endpoint.received().clone(), quic.clone());

        // Cut the path and fill the client's congestion window so `Silence::full` becomes true.
        cut.store(true, Ordering::Relaxed);
        let mut send = quic.open_uni().await.expect("open uni");
        let filler = tokio::spawn(async move {
            let _ = send.write_all(&vec![0x5a; 256 * 1024]).await;
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while watch.due().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("congestion window fills on blackholed path");

        watch.open_ticket_for_test();
        assert!(watch.has_open_ticket());

        assert!(!rule.check());
        assert!(
            watch.has_open_ticket(),
            "SleepRule::check must not consume an open D158 silence ticket via quic.stats()"
        );
        assert_eq!(
            super::super::link::tx_work(&quic),
            None,
            "tx_work must skip quic.stats() while a D158 silence ticket is open"
        );
        assert!(
            watch.has_open_ticket(),
            "tx_work must not consume an open D158 silence ticket"
        );
        filler.abort();
        proxy_task.abort();
    }
}
