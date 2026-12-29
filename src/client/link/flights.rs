//! The QUIC handshake of an attempt: the first flights it sends, and its looks at the clocks for a
//! sleep. Of the link it takes the endpoint and the SNI, and of the link's state nothing: the
//! caller holds the lock, the count of failures and the wait after a failure. It records how far it
//! has come in the attempt's [`Progress`] and [`Step`], and derives [`ATTEMPT_SLEEP`] from
//! [`HANDSHAKE_TIMEOUT`].
//!
//! An attempt sends one QUIC first flight, and more on two occasions, up to [`MAX_FLIGHTS`] in all.
//! While no datagram has come back from the server, it sends another at each of
//! [`SILENT_FLIGHTS_AT`]. On a path event it sends another, at most [`EVENT_FLIGHTS`] times and
//! [`EVENT_FLIGHT_SPACING`] after the flight before. Each flight is a whole new QUIC connection
//! attempt, like the first, and a separate connection at the server. The first flight whose
//! handshake completes ends the attempt with its connection, and the others are closed. A flight
//! whose handshake fails is dropped while another is in progress, and the attempt fails with the
//! error of the last flight to fail.

use std::net::SocketAddr;
use std::sync::MutexGuard;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::{HANDSHAKE_TIMEOUT, Progress, Step, saturating_deadline};
use crate::quic::ClientEndpoint;
use crate::quic::clocks::Reading;
use crate::quicapi;

/// Base centers for when an attempt sends another first flight, counted from its first flight, if
/// it has received no datagram from the server by then ([`ClientEndpoint::handshake_datagrams`]).
/// Each attempt draws its actual offsets uniformly around these centers using
/// [`SILENT_FLIGHT_SPREADS`] (`1.5..2.1 s` and `4.5..6.5 s`).
///
/// With the default `initial_rtt_ms` of 333, quinn sends a first flight again at about 1, 3 and 7 s
/// after it: its probe timeout starts near 1 s and doubles each time. A path that was dead when the
/// attempt began and returns between two of those is otherwise used only at the next. Each jittered
/// window sits strictly between two of them: 1.5 to 2.1 s between 1 and 3 s, and 4.5 to 6.5 s
/// between 3 and 7 s.
///
/// On a path that stays dead for the whole attempt, quinn sends each of the three flights again on
/// its own schedule: the first at 0, 1, 3 and 7 s, the second around 1.8, 2.8, 4.8 and 8.8 s, and
/// the third around 5.5, 6.5 and 8.5 s. That is about 11 sends of a first flight in the 10 s of the
/// attempt, where one flight made 4, each of at least two datagrams of 1200 bytes, and one padded
/// CONNECTION_CLOSE for each flight closed at the end.
///
/// While nothing has come back, no server holds state for the flights that are lost, and a flight
/// that arrives costs the server one accept. After a datagram has come back the path works, and a
/// second flight would only add a second handshake on the server.
pub(crate) const SILENT_FLIGHTS_AT: [Duration; 2] =
    [Duration::from_millis(1800), Duration::from_millis(5500)];

/// Half-width jitter spreads around [`SILENT_FLIGHTS_AT`]: `1500..=2100 ms` sits strictly between
/// quinn's 1 s and 3 s PTOs (and below 2.5 s), and `4500..=6500 ms` sits strictly between 3 s and 7
/// s PTOs.
const SILENT_FLIGHT_SPREADS: [Duration; 2] =
    [Duration::from_millis(300), Duration::from_millis(1000)];

/// The most first flights an attempt sends on path events ([`ClientEndpoint::path_events`]). A path
/// event on the Network.framework datapath says that a flow is ready or viable again, so a flight
/// sent at once takes the path that has just come back. None come on a plain socket.
pub(crate) const EVENT_FLIGHTS: usize = 2;

/// The least time from one flight of an attempt to a flight sent on a path event. A flow reports
/// ready and viable in two reports when its path comes back, and one flight serves both. An event
/// inside the spacing has the flight sent when the spacing ends.
pub(crate) const EVENT_FLIGHT_SPACING: Duration = Duration::from_millis(500);

/// The most first flights one attempt sends: the first, the two of [`SILENT_FLIGHTS_AT`], and one
/// of the [`EVENT_FLIGHTS`]; or the first and three of the others in any mix.
pub(crate) const MAX_FLIGHTS: usize = 4;

/// The time slept since an attempt began after which the attempt fails.
///
/// The server ends a handshake in progress once it has heard nothing for the idle timeout the two
/// ends agree on. quinn takes the client's transport parameters from its first Initial, so that is
/// at most the client's [`crate::quic::CLIENT_IDLE_TIMEOUT`] of 30 s, and less on a server whose
/// `max_idle_timeout` is lower. During an attempt the client sends a few seconds apart at most:
/// quinn resends a first flight at its probe timeouts, about 1, 3 and 7 s after it, and on a dead
/// path the flights of [`SILENT_FLIGHTS_AT`] come between those. So a sleep under 20 s most likely
/// leaves the server holding the flights it received. The 20 s is 30 s less the attempt's
/// [`HANDSHAKE_TIMEOUT`] of 10 s: a margin of our choosing, wider than the gaps between sends.
///
/// After a longer sleep the server may have dropped every flight, and every probe timeout of
/// quinn's flights stood still for the sleep. The SOCKS5 clients of the requests waiting behind the
/// attempt have most likely given up during the sleep, so the attempt fails, and they are refused.
/// Their connection, opened after the wake, would only carry requests that nobody waits for. The
/// wait after the failure holds no request back, because the machine slept since the attempt began
/// ([`FIRST_RETRY_DELAY`](super::state::FIRST_RETRY_DELAY)): the next request starts an attempt at
/// once.
///
/// The sleep counts from the attempt's start, the reading [`Retry`](super::state::Retry) keeps,
/// before the lookup, so shorter sleeps add up. The attempt's [`HANDSHAKE_TIMEOUT`] runs on tokio's
/// clock, which stops during a sleep. The attempt looks at the clocks when its flights begin, at
/// each event of its flights, a completed handshake included, and at least every
/// [`ATTEMPT_CLOCK_CHECK`] of awake time. So an attempt lasts at most 10 s of awake time and under
/// 20 s of sleep, plus at most [`ATTEMPT_CLOCK_CHECK`] of awake time after the wake that reaches 20
/// s. A sleep during the lookup is seen before the first flight is sent, and a sleep during the
/// HTTP/3 step, which waits for nothing from the server, is not looked for.
pub(super) const ATTEMPT_SLEEP: Duration =
    crate::quic::CLIENT_IDLE_TIMEOUT.saturating_sub(HANDSHAKE_TIMEOUT);

/// How often an attempt reads the clocks for [`ATTEMPT_SLEEP`] when nothing else wakes it. After a
/// wake during its flights, the attempt fails within this much awake time.
pub(super) const ATTEMPT_CLOCK_CHECK: Duration = Duration::from_secs(1);

/// Where a first flight of an attempt has got to.
enum Flight {
    /// The server's answer has been read, its TLS ServerHello and the extensions after it, when
    /// `answered`; otherwise the handshake has failed before any of it was read.
    Ready {
        connecting: quicapi::Connecting,
        answered: bool,
    },
    /// The QUIC handshake has ended.
    Done(Result<quicapi::Connection, quicapi::ConnectionError>),
}

/// When an attempt sends its first flights after the first, by the rules of the module
/// documentation.
#[derive(Debug)]
pub(crate) struct Plan {
    /// When the first flight was sent.
    started: Instant,
    /// When the last flight was sent.
    last: Instant,
    /// The flights sent.
    sent: usize,
    /// Jittered silent-flight offsets drawn around [`SILENT_FLIGHTS_AT`].
    offsets: [Duration; 2],
    /// The offsets of `offsets` that have passed.
    passed: usize,
    /// The flights sent on path events.
    on_events: usize,
    /// Whether a path event waits for the spacing to end.
    waiting: bool,
}

impl Plan {
    /// The plan of an attempt whose first flight was sent at `now`, with jittered silent-flight
    /// offsets drawn around [`SILENT_FLIGHTS_AT`] using [`SILENT_FLIGHT_SPREADS`].
    fn new(now: Instant) -> Self {
        let offsets = std::array::from_fn(|i| {
            let base = SILENT_FLIGHTS_AT[i];
            let spread = SILENT_FLIGHT_SPREADS[i];
            crate::jitter::between(base.saturating_sub(spread), base.saturating_add(spread))
        });
        Self {
            started: now,
            last: now,
            sent: 1,
            offsets,
            passed: 0,
            on_events: 0,
            waiting: false,
        }
    }

    /// Deterministic constructor for unit tests verifying flight-scheduling rules at exact offsets.
    #[cfg(test)]
    pub(crate) fn with_offsets(now: Instant, offsets: [Duration; 2]) -> Self {
        Self {
            started: now,
            last: now,
            sent: 1,
            offsets,
            passed: 0,
            on_events: 0,
            waiting: false,
        }
    }

    /// Flights sent so far, for model checking (D169).
    #[cfg(test)]
    pub(crate) fn sent_count(&self) -> usize {
        self.sent
    }

    /// Path-event flights sent so far, for model checking (D169).
    #[cfg(test)]
    pub(crate) fn on_events_count(&self) -> usize {
        self.on_events
    }

    /// When the next offset of `offsets` passes, while one is left and a flight may still be sent.
    pub(crate) fn next_offset(&self) -> Option<Instant> {
        let offset = self.offsets.get(self.passed)?;
        (self.sent < MAX_FLIGHTS).then(|| saturating_deadline(self.started, *offset))
    }

    /// The next offset has passed. Whether to send a flight: only when the attempt has received
    /// nothing, as `silent` says.
    pub(crate) fn offset_passed(&mut self, silent: bool) -> bool {
        self.passed = self.passed.saturating_add(1);
        silent && self.sent < MAX_FLIGHTS
    }

    /// Whether a path event may lead to a flight.
    pub(crate) fn takes_events(&self) -> bool {
        !self.waiting && self.on_events < EVENT_FLIGHTS && self.sent < MAX_FLIGHTS
    }

    /// A path event has come.
    pub(crate) fn event(&mut self) {
        self.waiting = true;
    }

    /// When the flight of a path event is sent: at once, or when the spacing after the last flight
    /// ends.
    pub(crate) fn event_flight_at(&self) -> Option<Instant> {
        self.waiting
            .then(|| saturating_deadline(self.last, EVENT_FLIGHT_SPACING))
    }

    /// A flight was sent at `now`, on a path event when `on_event`. It goes on the path as it is
    /// now, so a path event that waits is served by it.
    pub(crate) fn sent(&mut self, now: Instant, on_event: bool) {
        self.sent = self.sent.saturating_add(1);
        self.last = now;
        if on_event {
            self.on_events = self.on_events.saturating_add(1);
        }
        self.waiting = false;
    }
}

/// Which timer deadline wakes [`quic_handshake`] next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WakeKind {
    Clock,
    EventFlight,
    Offset,
}

/// Selects the earliest timer deadline for [`quic_handshake`], breaking ties in the biased
/// priority order `Clock` > `EventFlight` > `Offset`.
fn next_wake(
    clock_at: Instant,
    event_flight: Option<Instant>,
    offset: Option<Instant>,
) -> (Instant, WakeKind) {
    let mut best = (clock_at, WakeKind::Clock);
    if let Some(at) = event_flight
        && at < best.0
    {
        best = (at, WakeKind::EventFlight);
    }
    if let Some(at) = offset
        && at < best.0
    {
        best = (at, WakeKind::Offset);
    }
    best
}

/// The QUIC handshake of an attempt to `remote` on `endpoint`, with `sni`: its first flights, as
/// the module documentation says, until one of them completes, the last in progress fails, or the
/// machine has slept for [`ATTEMPT_SLEEP`] since the attempt began, at `began`. It records in
/// `progress` the step it is in and the flights it has sent. The other flights are closed before it
/// returns, and so they are when the attempt is dropped at its deadline: each is a task of a set
/// that aborts its tasks when it is dropped, and quinn closes a connection whose handle is dropped.
pub(super) async fn quic_handshake<'p>(
    endpoint: &ClientEndpoint,
    sni: &str,
    remote: SocketAddr,
    progress: &impl Fn() -> MutexGuard<'p, Progress>,
    began: Reading,
) -> Result<quicapi::Connection> {
    let received = endpoint.received();
    // [`ATTEMPT_SLEEP`] says why the attempt fails.
    let slept = || began.slept_until(received.now()) >= ATTEMPT_SLEEP;
    let failed_by_sleep = || anyhow::anyhow!("the machine slept during the attempt");
    let mut events = endpoint.path_event_receiver();
    let mut flights = JoinSet::new();
    if slept() {
        return Err(failed_by_sleep());
    }
    let heard = endpoint.handshake_datagrams();
    events.mark_unchanged();
    send_flight(endpoint, sni, &mut flights, remote)?;
    let started = Instant::now();
    let mut plan = Plan::new(started);
    progress().flights = 1;
    // One pinned timer reused across loop iterations so no `Sleep` future is allocated per turn.
    let wake_sleep = tokio::time::sleep_until(saturating_deadline(started, ATTEMPT_CLOCK_CHECK));
    tokio::pin!(wake_sleep);
    // Reuse a timestamp sampled without an intervening `.await` on the next loop entry.
    let mut next_now = Some(started);
    let ended = loop {
        if slept() {
            break Err(failed_by_sleep());
        }
        let now = next_now.take().unwrap_or_else(Instant::now);
        let (wake_at, wake_kind) = next_wake(
            saturating_deadline(now, ATTEMPT_CLOCK_CHECK),
            plan.event_flight_at(),
            plan.next_offset(),
        );
        if wake_sleep.deadline() != wake_at {
            wake_sleep.as_mut().reset(wake_at);
        }
        let on_event = tokio::select! {
            biased;
            joined = flights.join_next() => {
                let failed = match joined.context("no flight of the attempt is left")? {
                    Ok(Flight::Ready {
                        connecting,
                        answered,
                    }) => {
                        // The step is the furthest any flight of the attempt has reached, so once
                        // the server has answered one flight it stays, whichever flight fails last.
                        if answered {
                            progress().step = Step::Handshake;
                        }
                        flights.spawn(async move { Flight::Done(connecting.await) });
                        continue;
                    }
                    // A handshake that completed on datagrams held through such a sleep is one
                    // the server has most likely dropped. Its connection is closed with the
                    // other flights: dropping its only handle closes it.
                    Ok(Flight::Done(Ok(_))) if slept() => break Err(failed_by_sleep()),
                    Ok(Flight::Done(Ok(quic))) => break Ok(quic),
                    Ok(Flight::Done(Err(error))) => anyhow::Error::from(error),
                    Err(error) => anyhow::Error::from(error),
                };
                if flights.is_empty() {
                    break Err(failed);
                }
                continue;
            }
            changed = events.changed(), if plan.takes_events() => {
                // The sender lives as long as the endpoint, which outlives the attempt.
                if changed.is_ok() {
                    plan.event();
                }
                continue;
            }
            () = wake_sleep.as_mut() => match wake_kind {
                // Wakes the loop, whose top reads the clocks.
                WakeKind::Clock => continue,
                WakeKind::EventFlight => true,
                WakeKind::Offset => {
                    let silent = endpoint.handshake_datagrams() == heard;
                    if !plan.offset_passed(silent) {
                        continue;
                    }
                    false
                }
            },
        };
        send_flight(endpoint, sni, &mut flights, remote)?;
        let sent_at = Instant::now();
        plan.sent(sent_at, on_event);
        next_now = Some(sent_at);
        // The flight goes on the path as it is now, so an event before it needs no other.
        events.mark_unchanged();
        progress().flights = plan.sent;
    };
    flights.shutdown().await;
    ended
}

/// Sends a first flight to `remote` on `endpoint`, with `sni`: starts a QUIC connection attempt,
/// in a task of `flights` that ends when the server's answer has been read or the handshake has
/// failed.
fn send_flight(
    endpoint: &ClientEndpoint,
    sni: &str,
    flights: &mut JoinSet<Flight>,
    remote: SocketAddr,
) -> Result<()> {
    let mut connecting = endpoint.connect(remote, sni)?;
    flights.spawn(async move {
        // Ready once the server's answer has been read, or once the handshake has failed, whose
        // error the handshake's own result then gives. quinn returns the handshake data once the
        // session has it, after the answer, and the error otherwise. A transport error is this
        // end's refusal of what it read from the server, so the answer was read: the session has
        // no handshake data when the refusal comes in the same read as the answer, as a refused
        // certificate does when it arrives in one datagram with the ServerHello.
        let answered = matches!(
            connecting.handshake_data().await,
            Ok(_) | Err(quicapi::ConnectionError::TransportError(_))
        );
        Flight::Ready {
            connecting,
            answered,
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plan of an attempt's flights: one at each offset while the attempt has heard nothing,
    /// one for each of two path events at least the spacing after the flight before, and four in
    /// all.
    #[test]
    fn the_flights_of_an_attempt_follow_their_rules() {
        let start = Instant::now();
        let mut plan = Plan::with_offsets(start, SILENT_FLIGHTS_AT);
        assert_eq!(plan.next_offset(), Some(start + SILENT_FLIGHTS_AT[0]));
        // A datagram came back: the offset passes with no flight.
        assert!(!plan.offset_passed(false));
        assert_eq!(plan.next_offset(), Some(start + SILENT_FLIGHTS_AT[1]));

        // An event right after the first flight waits for the spacing.
        assert!(plan.takes_events());
        plan.event();
        assert!(
            !plan.takes_events(),
            "a second event joins the one that waits"
        );
        assert_eq!(plan.event_flight_at(), Some(start + EVENT_FLIGHT_SPACING));
        plan.sent(start + EVENT_FLIGHT_SPACING, true);
        assert_eq!(plan.event_flight_at(), None);

        // An event long after the last flight is sent at once.
        let later = start + Duration::from_secs(3);
        plan.event();
        assert!(plan.event_flight_at().is_some_and(|at| at <= later));
        plan.sent(later, true);
        assert!(!plan.takes_events(), "two flights on events at most");

        assert!(plan.offset_passed(true));
        plan.sent(start + SILENT_FLIGHTS_AT[1], false);
        assert_eq!(plan.sent, MAX_FLIGHTS);
        assert_eq!(plan.next_offset(), None);
    }

    /// With nothing heard and no event, the offsets send the second and third flights, and an event
    /// then sends the fourth and last.
    #[test]
    fn four_flights_at_most() {
        let start = Instant::now();
        let mut plan = Plan::with_offsets(start, SILENT_FLIGHTS_AT);
        for offset in SILENT_FLIGHTS_AT {
            assert_eq!(plan.next_offset(), Some(start + offset));
            assert!(plan.offset_passed(true));
            plan.sent(start + offset, false);
        }
        assert!(plan.takes_events());
        plan.event();
        plan.sent(start + Duration::from_secs(6), true);
        assert_eq!(plan.sent, MAX_FLIGHTS);
        assert!(!plan.takes_events());
    }

    /// `Plan::new` draws varying silent-flight offsets strictly inside `[1500..=2100 ms]` and
    /// `[4500..=6500 ms]`.
    #[test]
    fn silent_flight_offsets_are_jittered_within_bounds() {
        use std::collections::HashSet;

        let start = Instant::now();
        let mut first_seen = HashSet::new();
        let mut second_seen = HashSet::new();
        let lo0 = Duration::from_millis(1500);
        let hi0 = Duration::from_millis(2100);
        let lo1 = Duration::from_millis(4500);
        let hi1 = Duration::from_millis(6500);

        for _ in 0..64 {
            let plan = Plan::new(start);
            assert!(
                (lo0..=hi0).contains(&plan.offsets[0]),
                "first offset {:?} outside {lo0:?}..={hi0:?}",
                plan.offsets[0]
            );
            assert!(
                (lo1..=hi1).contains(&plan.offsets[1]),
                "second offset {:?} outside {lo1:?}..={hi1:?}",
                plan.offsets[1]
            );
            first_seen.insert(plan.offsets[0]);
            second_seen.insert(plan.offsets[1]);
        }
        assert!(first_seen.len() > 1, "first offset should vary");
        assert!(second_seen.len() > 1, "second offset should vary");
    }

    /// `next_wake` selects the earliest armed deadline and breaks ties in the biased priority
    /// order `Clock` > `EventFlight` > `Offset`.
    #[test]
    fn next_wake_picks_earliest_and_preserves_tie_priority() {
        let base = Instant::now();
        let t1 = base + Duration::from_millis(100);
        let t2 = base + Duration::from_millis(200);
        let t3 = base + Duration::from_millis(300);

        // No flight timers armed -> Clock.
        assert_eq!(next_wake(t2, None, None), (t2, WakeKind::Clock));
        // Earliest distinct deadline wins.
        assert_eq!(
            next_wake(t3, Some(t1), Some(t2)),
            (t1, WakeKind::EventFlight)
        );
        assert_eq!(next_wake(t3, Some(t2), Some(t1)), (t1, WakeKind::Offset));
        assert_eq!(next_wake(t1, Some(t2), Some(t3)), (t1, WakeKind::Clock));
        // Ties preserve Clock > EventFlight > Offset.
        assert_eq!(next_wake(t1, Some(t1), Some(t1)), (t1, WakeKind::Clock));
        assert_eq!(
            next_wake(t2, Some(t1), Some(t1)),
            (t1, WakeKind::EventFlight)
        );
    }

    /// `Plan` counters saturate at `usize::MAX` instead of wrapping back below `MAX_FLIGHTS` or
    /// `EVENT_FLIGHTS`, while preserving `started` and `last` flight timestamps.
    #[test]
    fn plan_counters_saturate_and_preserve_flight_timing() {
        let start = Instant::now();
        let mut plan = Plan::with_offsets(start, SILENT_FLIGHTS_AT);

        plan.passed = usize::MAX;
        assert!(plan.offset_passed(true));
        assert_eq!(plan.passed, usize::MAX);
        assert_eq!(plan.next_offset(), None);

        plan.sent = usize::MAX;
        plan.on_events = usize::MAX;
        plan.waiting = true;
        assert!(!plan.takes_events());
        assert!(!plan.offset_passed(true));
        assert_eq!(plan.next_offset(), None);

        let later = start + Duration::from_secs(2);
        plan.sent(later, true);
        assert_eq!(plan.sent, usize::MAX);
        assert_eq!(plan.on_events, usize::MAX);
        assert_eq!(plan.started, start);
        assert_eq!(plan.last, later);
        assert!(!plan.waiting);
        assert_eq!(plan.event_flight_at(), None);
        assert!(!plan.takes_events());
        assert_eq!(plan.next_offset(), None);

        plan.event();
        assert_eq!(plan.event_flight_at(), Some(later + EVENT_FLIGHT_SPACING));
    }

    /// `Plan::next_offset` saturates extreme offsets instead of disarming the timer with `None`.
    #[test]
    fn plan_deadlines_saturate_on_extreme_offsets() {
        let start = Instant::now();
        let plan = Plan::with_offsets(start, [Duration::MAX, Duration::MAX]);
        let expected = saturating_deadline(start, Duration::MAX);
        assert_eq!(plan.next_offset(), Some(expected));
    }
}
