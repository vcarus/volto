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

use crate::quic::clocks::{ClockPoint, Reading, SLEEP_IN_A_SILENCE};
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
pub(crate) struct Heard<R = Reading> {
    /// The connection's count of received datagrams when the rule last looked.
    pub(crate) count: u64,
    /// The time of its last receive.
    pub(crate) at: R,
}

impl<R: ClockPoint> Heard<R> {
    /// The connection has received `count` datagrams, and the endpoint's last receive of a short
    /// header was at `last`. The time moves to `last` only when the count has moved.
    pub(crate) fn update(&mut self, count: u64, last: Option<R>) {
        if count == self.count {
            return;
        }
        self.count = count;
        if let Some(last) = last
            && last.awake_is_after(self.at)
        {
            self.at = last;
        }
    }
}

/// Generic core of [`closing`] over any [`ClockPoint`], shared with zero-syscall Kani proofs
/// (D169).
pub(crate) fn closing_points<R: ClockPoint>(
    heard: &Heard<R>,
    opened: R,
    gap: Option<(R, R)>,
    now: R,
) -> Option<Silence> {
    let silence = |from: R, to: R| {
        Some(Silence {
            passed: from.passed_until(to),
            slept: from.slept_until(to),
        })
        .filter(|silence| {
            silence.passed >= CLIENT_IDLE_TIMEOUT && silence.slept >= SLEEP_IN_A_SILENCE
        })
    };
    silence(heard.at, now).or_else(|| {
        let (began, ended) = gap?;
        let from = if opened.awake_is_after(began) {
            opened
        } else {
            began
        };
        silence(from, ended)
    })
}

/// A silence of [`CLIENT_IDLE_TIMEOUT`] or more with [`SLEEP_IN_A_SILENCE`] or more slept during
/// it, as the rule closes on: the connection's silence from its last receive to `now`, or else the
/// part of `gap` after the connection opened at `opened`.
fn closing(heard: &Heard, opened: Reading, gap: Option<Gap>, now: Reading) -> Option<Silence> {
    closing_points(heard, opened, gap.map(|gap| (gap.began, gap.ended)), now)
}

/// A silence the rule closed a connection on: the time it lasted, and the part of it the machine
/// slept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Silence {
    passed: Duration,
    slept: Duration,
}

impl Silence {
    /// The total time elapsed during the silence, sleep included.
    #[cfg(any(test, kani))]
    pub(crate) fn passed(self) -> Duration {
        self.passed
    }

    /// The time slept during the silence.
    pub(crate) fn slept(self) -> Duration {
        self.slept
    }
}

impl SleepRule {
    /// The rule for `quic`, which has completed its handshake now with opening counters `stats`,
    /// on an endpoint whose outermost layer records `received`.
    pub(super) fn new(
        received: crate::quic::Received,
        quic: quicapi::Connection,
        stats: &quicapi::ConnectionStats,
    ) -> Self {
        let opened = received.now();
        received.anchor(opened);
        let heard = Heard {
            count: stats.udp_rx.datagrams,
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
        let stats = crate::congestion::stats_if_no_open_ticket(&self.quic);
        self.check_with_stats(stats.as_ref())
    }

    /// Like [`SleepRule::check`], reusing a caller-provided [`quicapi::ConnectionStats`] snapshot
    /// (or `None` when an open D158 silence ticket prevented taking one) so keep-alive ticks lock
    /// quinn's connection state once.
    pub(super) fn check_with_stats(&self, stats: Option<&quicapi::ConnectionStats>) -> bool {
        if self.closed.get().is_some() {
            return true;
        }
        if self.quic.close_reason().is_some() {
            return false;
        }
        let silence = {
            let mut heard = self.heard.lock().unwrap_or_else(PoisonError::into_inner);
            let (last, gap) = self.received.stamps();
            if let Some(stats) = stats {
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
mod tests;
