//! The walk over a target's addresses: which address is dialled when, and which
//! attempt wins (D128).

use std::time::Duration;

use tracing::debug;

use super::{Unreachable, timed};

/// How long the walk waits after it starts an attempt before it starts the
/// next address beside it (D128).
///
/// RFC 8305 §5: "A simple implementation can have a fixed delay for how long
/// to wait before starting the next connection attempt. This delay is referred
/// to as the "Connection Attempt Delay". One recommended value for a default
/// delay is 250 milliseconds." The same section bounds the delay from below:
/// "a subsequent connection MUST NOT be started within 10 milliseconds of the
/// previous attempt. The recommended minimum value is 100 milliseconds". This
/// is the recommended default, and it is fixed: the walk keeps no round-trip
/// history to compute one from.
pub const CONNECT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// The most connect attempts one tunnel has in flight at once (D128).
///
/// Our own rule, not a protocol number. The walk this replaced gave each
/// attempt at least three seconds of the budget, so at the default
/// `connect_timeout` of ten seconds it reached at most four addresses. Four in
/// flight at once reach no fewer.
pub const MAX_ATTEMPTS_IN_FLIGHT: usize = 4;

/// [`first_reachable_then`] with no other family behind `addresses`, and a
/// spare slot for every attempt beside another.
#[cfg(test)]
pub(crate) async fn first_reachable<T, D, F>(
    addresses: &[std::net::SocketAddr],
    budget: Option<Duration>,
    dial: D,
    failed: &'static str,
) -> Result<T, Unreachable>
where
    D: Fn(std::net::SocketAddr) -> F,
    F: std::future::Future<Output = std::io::Result<T>>,
{
    first_reachable_then(
        addresses.to_vec(),
        None::<Later<std::future::Ready<Vec<std::net::SocketAddr>>>>,
        budget,
        dial,
        || Some(()),
        failed,
    )
    .await
    .result
}

/// The other family's addresses, for a walk to add to its list when they
/// arrive ([`first_reachable_then`] says when it waits for them).
pub(crate) struct Later<L> {
    /// Whether the lookup behind `addresses` is already running, so that
    /// waiting for it beside an attempt starts nothing.
    pub(crate) started: bool,
    /// The addresses that passed the destination policy. Empty when the
    /// lookup failed.
    pub(crate) addresses: L,
}

/// What [`first_reachable_then`] did.
pub(crate) struct Walk<T> {
    /// The first address that answered, or the last failure.
    pub(crate) result: Result<T, Unreachable>,
    /// How long the walk waited for the other family's addresses with no
    /// attempt in flight. This is lookup time, which a tunnel reports as
    /// `resolve_ms` rather than as `connect_ms`.
    pub(crate) waited: Duration,
    /// Every address the walk knew of by the end, in the order it tries them.
    pub(crate) addresses: Vec<std::net::SocketAddr>,
    /// How many addresses the walk started an attempt on. The TCP tunnel
    /// prints it as `attempts` on its established line.
    pub(crate) attempts: usize,
}

/// One address the walk has started and not yet heard from.
struct Attempt<F> {
    address: std::net::SocketAddr,
    /// When it started, for the line written if another attempt answers first.
    began: tokio::time::Instant,
    dial: std::pin::Pin<Box<F>>,
}

/// The first attempt of `in_flight` that has finished, taken in the order
/// they started, with its index and what it gave.
///
/// The order is what makes two attempts that answer at one instant go to the
/// one that started first, which is the one resolution put first.
fn answered<F, T>(
    in_flight: &mut [Attempt<F>],
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<(usize, std::io::Result<T>)>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    for (index, attempt) in in_flight.iter_mut().enumerate() {
        if let std::task::Poll::Ready(result) = attempt.dial.as_mut().poll(cx) {
            return std::task::Poll::Ready((index, result));
        }
    }
    std::task::Poll::Pending
}

/// Dials `first` in order, then the other family's addresses that `later`
/// gives, starting each address beside the attempts still in flight, and
/// returns the first that answers or the last failure, with the address it
/// happened on (D128).
///
/// Both tunnel types walk their resolved list this way, so the address an
/// RFC 9209 `next-hop` parameter names is chosen by one rule. `failed` is the
/// caller's debug line for an attempt that failed, or that was still in flight
/// when the budget ended.
///
/// **Order.** Addresses start in the order resolution gave: the preferred
/// family's in the resolver's order, then the other family's (D58). That is
/// our own rule. It is not the interleaving of the two families that RFC 8305
/// §4 describes.
///
/// **When an address starts.** The first starts at once. Each next one starts
/// at the earlier of two moments: [`CONNECT_ATTEMPT_DELAY`] after the most
/// recent start, or the failure of an attempt in flight. RFC 8305 §5:
/// "Starting a new connection attempt does not affect previous attempts, as
/// multiple connection attempts may occur in parallel." So an attempt is not
/// ended when a later one starts. It runs until it answers, fails, or the
/// budget ends. The section's lower bound on the delay is read as a bound
/// between attempts that are in flight together. An address that starts on a
/// failure is not beside the attempt that failed, so it starts at once. That
/// reading is ours.
///
/// **Which attempt wins.** The first to answer, and of two that answer at one
/// instant, the one that started first. Every other attempt is dropped at that
/// moment, which closes its socket. RFC 8305 §5: "Once one of the connection
/// attempts succeeds (generally when the TCP handshake completes), all other
/// connections attempts that have not yet succeeded SHOULD be canceled." The
/// walk only connects, so nothing is ever written on an attempt that did not
/// win.
///
/// **Bounds.** At most [`MAX_ATTEMPTS_IN_FLIGHT`] attempts are in flight, and
/// with that many the next address starts when one of them fails. Each attempt
/// in flight beyond the first holds one slot that `spare` grants. It is taken
/// without waiting, and given back as soon as the attempts in flight no longer
/// need it, so a tunnel's connect holds no more descriptors than tunnel slots
/// (the TCP caller draws on the connection's [`Quota`]). When `spare` grants
/// none, no attempt starts beside another: the next address starts when the
/// attempt in flight fails, and the walk asks again at each further delay.
/// The slots are values of the walk, so none outlives it on any ending,
/// including the walk's future being dropped.
///
/// **Budget.** `budget` bounds the whole walk rather than each address, so a
/// name with several unreachable addresses cannot multiply the wait by their
/// number. The deadline is taken once, before the first attempt, and no
/// address starts once it has passed. When it passes with attempts in flight,
/// the failure is a timeout that names the most recently started of them,
/// which is an address the client is still waiting on. `None` keeps every
/// other rule and has no deadline.
///
/// **The other family.** Beside an attempt in flight, its lookup is waited for
/// if it is already running, or once every known address has been started. A
/// lookup that never started, because the connection had no slot to spare,
/// starts then. Its addresses join the list when they arrive and start by the
/// rules above. Once every known address has failed and nothing is in flight,
/// the walk waits for the lookup alone, inside the same budget, and that wait
/// is [`Walk::waited`]. A lookup that fails or runs out of time adds no
/// address, and the walk reports its last connect failure.
///
/// [`Quota`]: super::Quota
pub(crate) async fn first_reachable_then<T, D, F, L, S, G>(
    first: Vec<std::net::SocketAddr>,
    later: Option<Later<L>>,
    budget: Option<Duration>,
    dial: D,
    spare: S,
    failed: &'static str,
) -> Walk<T>
where
    D: Fn(std::net::SocketAddr) -> F,
    F: std::future::Future<Output = std::io::Result<T>>,
    L: std::future::Future<Output = Vec<std::net::SocketAddr>>,
    S: Fn() -> Option<G>,
{
    use tokio::time::Instant;

    // Taken once, before the first attempt: every address draws on the same
    // budget.
    let deadline = budget.map(|budget| Instant::now() + budget);
    let mut addresses = first;
    let (mut started, mut lookup) = match later {
        Some(later) => (later.started, Some(Box::pin(later.addresses))),
        None => (false, None),
    };
    let mut waited = Duration::ZERO;
    let mut last = None;
    // The first address not started yet. Each address is started once, so
    // this is also the number of attempts.
    let mut next = 0;
    // In the order they started.
    let mut in_flight: Vec<Attempt<F>> = Vec::with_capacity(MAX_ATTEMPTS_IN_FLIGHT);
    // One slot per attempt in flight beyond the first, at every await below.
    let mut spares: Vec<G> = Vec::new();
    // When the next address is due to start beside the attempts in flight.
    let mut due = Instant::now();

    loop {
        let now = Instant::now();
        // Checked before anything starts, so no address is dialled on a budget
        // that is already spent, however far the clock moved past it at once.
        if deadline.is_some_and(|deadline| now >= deadline) {
            break;
        }

        if next < addresses.len()
            && in_flight.len() < MAX_ATTEMPTS_IN_FLIGHT
            && (in_flight.is_empty() || now >= due)
        {
            // An attempt alone needs no spare slot, because the tunnel's own
            // slot covers it. One beside others needs one, which may be the
            // slot of an attempt that has just failed.
            let room = in_flight.is_empty()
                || spares.len() >= in_flight.len()
                || spare().map(|slot| spares.push(slot)).is_some();
            due = now + CONNECT_ATTEMPT_DELAY;
            if room {
                let address = addresses[next];
                next += 1;
                in_flight.push(Attempt {
                    address,
                    began: now,
                    dial: Box::pin(dial(address)),
                });
                continue;
            }
        }
        // The slots the attempts in flight no longer need go back now.
        spares.truncate(in_flight.len().saturating_sub(1));

        if in_flight.is_empty() {
            // Every known address has failed. What is left is the other
            // family, and nothing else is in flight while the walk waits.
            let Some(mut pending) = lookup.take() else {
                break;
            };
            let (found, took) = timed(async {
                match deadline {
                    Some(deadline) => tokio::time::timeout_at(deadline, pending.as_mut())
                        .await
                        .unwrap_or_default(),
                    None => pending.as_mut().await,
                }
            })
            .await;
            waited += took;
            addresses.extend(found);
            continue;
        }

        let beside = lookup.is_some() && (started || next == addresses.len());
        let more = next < addresses.len() && in_flight.len() < MAX_ATTEMPTS_IN_FLIGHT;
        tokio::select! {
            biased;
            (index, result) = std::future::poll_fn(|cx| answered(&mut in_flight, cx)) => {
                let attempt = in_flight.remove(index);
                match result {
                    Ok(reached) => {
                        drop(attempt);
                        for other in in_flight.drain(..) {
                            debug!(
                                address = %other.address,
                                after_ms = other.began.elapsed().as_millis(),
                                "target address had not answered when another did"
                            );
                        }
                        return Walk {
                            result: Ok(reached),
                            waited,
                            addresses,
                            attempts: next,
                        };
                    }
                    Err(error) => {
                        debug!(address = %attempt.address, %error, "{failed}");
                        last = Some(Unreachable {
                            next_hop: Some(attempt.address),
                            error,
                        });
                        due = Instant::now();
                    }
                }
            }
            () = expiry(deadline) => {}
            found = async {
                match lookup.as_mut() {
                    Some(pending) => pending.as_mut().await,
                    None => std::future::pending().await,
                }
            }, if beside => {
                lookup = None;
                started = true;
                addresses.extend(found);
            }
            () = tokio::time::sleep_until(due), if more => {}
        }
    }

    // The deadline passed with these in flight. Each fails with a timeout, in
    // the order they started, so the failure kept is the most recent start's.
    for attempt in in_flight.drain(..) {
        let error = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the connect budget expired before the target answered",
        );
        debug!(address = %attempt.address, %error, "{failed}");
        last = Some(Unreachable {
            next_hop: Some(attempt.address),
            error,
        });
    }

    Walk {
        result: Err(last.unwrap_or_else(Unreachable::no_addresses)),
        waited,
        addresses,
        attempts: next,
    }
}

/// The source of spare slots for a walk that never starts an attempt beside
/// another: it never grants one.
///
/// CONNECT-UDP passes this. Its dial completes when it is first polled, so no
/// attempt of its walk is ever in flight beside another, and this makes that a
/// rule rather than a consequence.
pub(crate) fn no_spare_slot() -> Option<std::convert::Infallible> {
    None
}

/// Waits until `at`, or for ever when it is `None`.
async fn expiry(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The other family's addresses that pass the destination policy, for a
/// tunnel's walk to add to its first addresses.
///
/// The lookup was started at resolution, or is started when the walk first
/// waits for it if the connection had no slot to spare then. A lookup that
/// fails gives no address.
pub(crate) fn later_addresses<'a>(
    other: &'a mut crate::net::OtherFamily,
    resolver: &'a crate::net::ConnectionResolver,
    usable: impl Fn(&[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> + 'a,
) -> Later<impl std::future::Future<Output = Vec<std::net::SocketAddr>> + 'a> {
    Later {
        started: other.is_started(),
        addresses: async move {
            match other.addresses(resolver).await {
                Ok(addresses) => usable(&addresses),
                Err(_) => Vec::new(),
            }
        },
    }
}

/// The walk over a target's addresses (D128): when each address starts, which
/// attempt wins, what happens to the others, and what the spare slots cost.
///
/// The tests that go through `Lab::tcp` run the walk behind the tunnels' own
/// resolution and judgement, so they also assert which lookups ran and when
/// (D123).
///
/// On tokio's paused clock with the lab's dialler, so every time is asserted
/// exactly.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IpFamilyPreference;
    use crate::net::Family;
    use crate::tunnel::lab::{Answer, Dial, Lab, at, ms};
    use std::net::SocketAddr;

    fn new_lab() -> Lab {
        Lab::new(Answer::Never, Answer::Never, Answer::Never)
    }

    /// The address a walk reached, or a panic naming its failure.
    fn reached(walk: &Walk<SocketAddr>) -> SocketAddr {
        match &walk.result {
            Ok(address) => *address,
            Err(failure) => panic!("nothing was reached: {}", failure.error),
        }
    }

    /// The failure a walk ended with, or a panic naming what it reached.
    fn failure(walk: &Walk<SocketAddr>) -> &Unreachable {
        match &walk.result {
            Ok(address) => panic!("{address} was reached"),
            Err(failure) => failure,
        }
    }

    fn v4() -> Option<Family> {
        Some(Family::Ipv4)
    }

    fn v6() -> Option<Family> {
        Some(Family::Ipv6)
    }

    /// An address that has not answered after [`CONNECT_ATTEMPT_DELAY`]
    /// is joined by the next one, not given up on. The next one answers
    /// and wins, and the silent one is dropped at that moment.
    #[tokio::test(start_paused = true)]
    async fn a_silent_address_is_joined_by_the_next_after_the_delay() {
        let lab = new_lab();
        let walk = lab
            .walk(&["192.0.2.1", "192.0.2.2"], Some(ms(10_000)), |address| {
                if address == at("192.0.2.1") {
                    Dial::Silent
                } else {
                    Dial::Connects(ms(0))
                }
            })
            .await;

        assert_eq!(reached(&walk), at("192.0.2.2"));
        assert_eq!(walk.attempts, 2);
        assert_eq!(
            lab.dialled(),
            vec![(at("192.0.2.1"), ms(0)), (at("192.0.2.2"), ms(250))]
        );
        assert_eq!(
            lab.ended(),
            vec![(at("192.0.2.2"), ms(250)), (at("192.0.2.1"), ms(250))],
            "the silent attempt must be dropped when the other answers"
        );
        assert_eq!(lab.now(), ms(250));
    }

    /// A failure starts the next address at once, whether the attempt
    /// that failed was alone or beside another: the delay is the longest
    /// an address waits for its turn, not the shortest.
    #[tokio::test(start_paused = true)]
    async fn a_failure_starts_the_next_address_at_once() {
        // Alone: the first address refuses as it is dialled.
        let lab = new_lab();
        let walk = lab
            .walk(&["192.0.2.1", "192.0.2.2"], Some(ms(10_000)), |address| {
                if address == at("192.0.2.1") {
                    Dial::Refuses(ms(0))
                } else {
                    Dial::Connects(ms(0))
                }
            })
            .await;
        assert_eq!(reached(&walk), at("192.0.2.2"));
        assert_eq!(
            lab.dialled(),
            vec![(at("192.0.2.1"), ms(0)), (at("192.0.2.2"), ms(0))]
        );

        // Beside another: the second address refuses 50 ms after it
        // started, while the first is still silent.
        let lab = new_lab();
        let walk = lab
            .walk(
                &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
                Some(ms(10_000)),
                |address| match address.ip().to_string().as_str() {
                    "192.0.2.1" => Dial::Silent,
                    "192.0.2.2" => Dial::Refuses(ms(50)),
                    _ => Dial::Connects(ms(0)),
                },
            )
            .await;
        assert_eq!(reached(&walk), at("192.0.2.3"));
        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(250)),
                (at("192.0.2.3"), ms(300)),
            ]
        );
    }

    /// An address that answers inside the delay is the only one started,
    /// up to the last millisecond before the delay ends.
    #[tokio::test(start_paused = true)]
    async fn an_address_that_answers_inside_the_delay_is_the_only_one_started() {
        for after in [ms(100), CONNECT_ATTEMPT_DELAY - ms(1)] {
            let lab = new_lab();
            let walk = lab
                .walk(&["192.0.2.1", "192.0.2.2"], Some(ms(10_000)), |_| {
                    Dial::Connects(after)
                })
                .await;

            assert_eq!(reached(&walk), at("192.0.2.1"), "{after:?}");
            assert_eq!(walk.attempts, 1, "{after:?}");
            assert_eq!(lab.dialled(), vec![(at("192.0.2.1"), ms(0))], "{after:?}");
            assert_eq!(lab.now(), after);
        }
    }

    /// The first attempt to answer wins. A later attempt that would have
    /// answered 100 ms after it started is dropped when the first one
    /// answers, before it does.
    #[tokio::test(start_paused = true)]
    async fn the_first_attempt_to_answer_wins() {
        let lab = new_lab();
        let walk = lab
            .walk(&["192.0.2.1", "192.0.2.2"], Some(ms(10_000)), |address| {
                if address == at("192.0.2.1") {
                    Dial::Connects(ms(300))
                } else {
                    Dial::Connects(ms(100))
                }
            })
            .await;

        assert_eq!(reached(&walk), at("192.0.2.1"));
        assert_eq!(walk.attempts, 2);
        assert_eq!(
            lab.dialled(),
            vec![(at("192.0.2.1"), ms(0)), (at("192.0.2.2"), ms(250))]
        );
        assert_eq!(
            lab.ended(),
            vec![(at("192.0.2.1"), ms(300)), (at("192.0.2.2"), ms(300))]
        );
        assert_eq!(lab.now(), ms(300));
    }

    /// No more than [`MAX_ATTEMPTS_IN_FLIGHT`] attempts are in flight. A
    /// walk on which none answers ends on the deadline, with a timeout
    /// that names the most recent address started, which is the one the
    /// client has waited on for the shortest time, and every attempt in
    /// flight is dropped then.
    #[tokio::test(start_paused = true)]
    async fn at_most_four_attempts_are_in_flight() {
        let lab = new_lab();
        let walk = lab
            .walk(
                &[
                    "192.0.2.1",
                    "192.0.2.2",
                    "192.0.2.3",
                    "192.0.2.4",
                    "192.0.2.5",
                    "192.0.2.6",
                ],
                Some(ms(10_000)),
                |_| Dial::Silent,
            )
            .await;

        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(250)),
                (at("192.0.2.3"), ms(500)),
                (at("192.0.2.4"), ms(750)),
            ]
        );
        assert_eq!(walk.attempts, MAX_ATTEMPTS_IN_FLIGHT);
        let failure = failure(&walk);
        assert_eq!(failure.error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(failure.next_hop, Some(at("192.0.2.4")));
        assert_eq!(lab.now(), ms(10_000));
        assert!(
            lab.ended().iter().all(|(_, when)| *when == ms(10_000)),
            "{:?}",
            lab.ended()
        );
    }

    /// With four in flight, the next address starts when one of them
    /// fails, at that moment.
    #[tokio::test(start_paused = true)]
    async fn a_failure_among_four_in_flight_starts_the_fifth_at_once() {
        let lab = new_lab();
        let walk = lab
            .walk(
                &[
                    "192.0.2.1",
                    "192.0.2.2",
                    "192.0.2.3",
                    "192.0.2.4",
                    "192.0.2.5",
                    "192.0.2.6",
                ],
                Some(ms(10_000)),
                |address| {
                    if address == at("192.0.2.4") {
                        Dial::Refuses(ms(100))
                    } else {
                        Dial::Silent
                    }
                },
            )
            .await;

        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(250)),
                (at("192.0.2.3"), ms(500)),
                (at("192.0.2.4"), ms(750)),
                (at("192.0.2.5"), ms(850)),
            ]
        );
        assert_eq!(walk.attempts, 5);
        let failure = failure(&walk);
        assert_eq!(failure.error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(failure.next_hop, Some(at("192.0.2.5")));
    }

    /// Without a spare slot no attempt starts beside another. The next
    /// address starts when the attempt in flight fails, and the walk
    /// asks for a slot again at each further delay, so a slot that
    /// another tunnel gives back is used at the next delay after.
    #[tokio::test(start_paused = true)]
    async fn without_a_spare_slot_no_attempt_starts_beside_another() {
        let lab = new_lab();
        lab.spares.set_cap(0);

        let (walk, ()) = tokio::join!(
            lab.walk(
                &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
                Some(ms(10_000)),
                |address| match address.ip().to_string().as_str() {
                    "192.0.2.1" => Dial::Refuses(ms(1_000)),
                    "192.0.2.2" => Dial::Silent,
                    _ => Dial::Connects(ms(0)),
                },
            ),
            async {
                // After the ask at 1250 ms and before the one at 1500.
                tokio::time::sleep(ms(1_300)).await;
                lab.spares.set_cap(1);
            },
        );

        assert_eq!(reached(&walk), at("192.0.2.3"));
        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(1_000)),
                (at("192.0.2.3"), ms(1_500)),
            ]
        );
        assert_eq!(lab.spares.most(), 1);
        assert_eq!(lab.spares.held(), 0);
    }

    /// The slot of an attempt that has just failed serves the address
    /// that starts in its place, so that address starts at the failure
    /// even when the source has no other slot to grant.
    ///
    /// One slot in all. The second address takes it at 250 ms and refuses
    /// at 300 ms, with the first still silent. The third starts at
    /// 300 ms on the slot the walk already holds. Asking the source
    /// again would be refused, and the third would wait for the next
    /// delay, 550 ms.
    #[tokio::test(start_paused = true)]
    async fn a_failed_attempts_slot_serves_the_address_that_replaces_it() {
        let lab = new_lab();
        lab.spares.set_cap(1);

        let walk = lab
            .walk(
                &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
                Some(ms(10_000)),
                |address| match address.ip().to_string().as_str() {
                    "192.0.2.1" => Dial::Silent,
                    "192.0.2.2" => Dial::Refuses(ms(50)),
                    _ => Dial::Connects(ms(0)),
                },
            )
            .await;

        assert_eq!(reached(&walk), at("192.0.2.3"));
        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(250)),
                (at("192.0.2.3"), ms(300)),
            ]
        );
        assert_eq!(lab.spares.most(), 1);
        assert_eq!(lab.spares.held(), 0);
    }

    /// Every attempt beyond the first in flight holds one spare slot,
    /// and every slot is given back when the walk ends: on success, on
    /// failure, and when the walk's future is dropped half way.
    #[tokio::test(start_paused = true)]
    async fn every_spare_slot_is_given_back_when_the_walk_ends() {
        let three = ["192.0.2.1", "192.0.2.2", "192.0.2.3"];

        // Success: the third answers 100 ms after it started.
        let lab = new_lab();
        let walk = lab
            .walk(&three, Some(ms(10_000)), |address| {
                if address == at("192.0.2.3") {
                    Dial::Connects(ms(100))
                } else {
                    Dial::Silent
                }
            })
            .await;
        assert_eq!(reached(&walk), at("192.0.2.3"));
        assert_eq!((lab.spares.most(), lab.spares.held()), (2, 0), "success");

        // Failure: each refuses 600 ms after it started, so all three are
        // in flight from 500 to 600 ms.
        let lab = new_lab();
        let walk = lab
            .walk(&three, Some(ms(10_000)), |_| Dial::Refuses(ms(600)))
            .await;
        assert_eq!(
            failure(&walk).error.kind(),
            std::io::ErrorKind::ConnectionRefused
        );
        assert_eq!((lab.spares.most(), lab.spares.held()), (2, 0), "failure");

        // Dropped half way, with three in flight.
        let lab = new_lab();
        tokio::select! {
            _ = lab.walk(&three, Some(ms(10_000)), |_| Dial::Silent) => {
                panic!("nothing answers");
            }
            held = async {
                tokio::time::sleep(ms(600)).await;
                lab.spares.held()
            } => assert_eq!(held, 2, "three in flight hold two spare slots"),
        }
        assert_eq!(lab.spares.held(), 0, "dropped");
    }

    /// With no budget the stagger is the same, and nothing times out.
    #[tokio::test(start_paused = true)]
    async fn without_a_budget_the_stagger_applies_and_nothing_times_out() {
        let hour = ms(60 * 60 * 1_000);

        let lab = new_lab();
        let walk = tokio::time::timeout(
            hour,
            lab.walk(&["192.0.2.1", "192.0.2.2", "192.0.2.3"], None, |address| {
                if address == at("192.0.2.3") {
                    Dial::Connects(ms(0))
                } else {
                    Dial::Silent
                }
            }),
        )
        .await
        .expect("the third address answers");
        assert_eq!(reached(&walk), at("192.0.2.3"));
        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(250)),
                (at("192.0.2.3"), ms(500)),
            ]
        );

        let lab = new_lab();
        let silent = tokio::time::timeout(
            hour,
            lab.walk(
                &[
                    "192.0.2.1",
                    "192.0.2.2",
                    "192.0.2.3",
                    "192.0.2.4",
                    "192.0.2.5",
                ],
                None,
                |_| Dial::Silent,
            ),
        )
        .await;
        assert!(silent.is_err(), "a walk with no budget timed out");
        assert_eq!(
            lab.dialled()
                .iter()
                .map(|(_, when)| *when)
                .collect::<Vec<_>>(),
            vec![ms(0), ms(250), ms(500), ms(750)]
        );
    }

    /// Row 1: a name with both families whose preferred address connects
    /// waits for the preferred answer and not for the other one.
    #[tokio::test(start_paused = true)]
    async fn both_families_the_preferred_one_connects_without_the_other_answer() {
        let lab = Lab::new(
            Answer::Addresses(ms(10), vec!["192.0.2.1"]),
            Answer::Addresses(ms(500), vec!["2001:db8::1"]),
            Answer::Never,
        );

        let (walk, resolve) = lab
            .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |_| {
                Dial::Connects(ms(5))
            })
            .await;

        assert_eq!(reached(&walk), at("192.0.2.1"));
        assert_eq!(lab.asked(), vec![(v4(), ms(0)), (v6(), ms(0))]);
        assert_eq!(lab.dialled(), vec![(at("192.0.2.1"), ms(10))]);
        assert_eq!(resolve, ms(10));
        assert_eq!(lab.now(), ms(15), "the tunnel waited for the AAAA answer");
    }

    /// Row 2: a name with the preferred family only waits for that
    /// family's answer, however long the other takes to say it has none.
    #[tokio::test(start_paused = true)]
    async fn the_preferred_family_only_waits_for_the_preferred_answer() {
        let lab = Lab::new(
            Answer::NoData(ms(300)),
            Answer::Addresses(ms(10), vec!["2001:db8::1"]),
            Answer::Never,
        );

        let (walk, resolve) = lab
            .tcp(IpFamilyPreference::Ipv6, Some(ms(10_000)), |_| {
                Dial::Connects(ms(0))
            })
            .await;

        assert_eq!(reached(&walk), at("2001:db8::1"));
        assert_eq!(lab.asked(), vec![(v6(), ms(0)), (v4(), ms(0))]);
        assert_eq!(lab.dialled(), vec![(at("2001:db8::1"), ms(10))]);
        assert_eq!(resolve, ms(10));
    }

    /// Row 3: a name with the other family only is dialled on that
    /// family once it answers. Both lookups ran at once, so the wait is
    /// the longer of the two and not their sum.
    #[tokio::test(start_paused = true)]
    async fn the_other_family_only_is_dialled_once_it_answers() {
        let lab = Lab::new(
            Answer::NoData(ms(20)),
            Answer::Addresses(ms(50), vec!["2001:db8::1"]),
            Answer::Never,
        );

        let (walk, resolve) = lab
            .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |_| {
                Dial::Connects(ms(0))
            })
            .await;

        assert_eq!(reached(&walk), at("2001:db8::1"));
        assert_eq!(lab.asked(), vec![(v4(), ms(0)), (v6(), ms(0))]);
        assert_eq!(lab.dialled(), vec![(at("2001:db8::1"), ms(50))]);
        assert_eq!(resolve, ms(50));
    }

    /// Added row: with the shared allowance used up the other family's
    /// lookup is not started beside the preferred one, and a name with
    /// only the other family still resolves, one lookup later.
    #[tokio::test(start_paused = true)]
    async fn without_a_spare_slot_a_name_with_only_the_other_family_still_resolves() {
        let lab = Lab::new(
            Answer::NoData(ms(20)),
            Answer::Addresses(ms(30), vec!["2001:db8::1"]),
            Answer::Never,
        );
        let _held = lab.budget.hold_shared();

        let (walk, resolve) = lab
            .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |_| {
                Dial::Connects(ms(0))
            })
            .await;

        assert_eq!(reached(&walk), at("2001:db8::1"));
        assert_eq!(lab.asked(), vec![(v4(), ms(0)), (v6(), ms(20))]);
        assert_eq!(lab.dialled(), vec![(at("2001:db8::1"), ms(50))]);
        assert_eq!(resolve, ms(50));
    }

    /// Row 4: a lookup already running is waited for beside the first
    /// attempt, and when it answers while the first of two preferred
    /// addresses is in flight, its addresses join the list and start as
    /// if both families had been one list from the start (D128).
    ///
    /// The reference is [`first_reachable`] over the four addresses known
    /// from the start, on the same paused clock.
    #[tokio::test(start_paused = true)]
    async fn a_running_lookup_that_answers_beside_an_attempt_joins_one_list() {
        let budget = Some(ms(12_000));
        let reference = Lab::new(Answer::Never, Answer::Never, Answer::Never);
        let failure = first_reachable(
            &[
                at("192.0.2.1"),
                at("192.0.2.2"),
                at("2001:db8::1"),
                at("2001:db8::2"),
            ],
            budget,
            reference.dialler(|_| Dial::Silent),
            "test",
        )
        .await
        .expect_err("nothing answers");
        assert_eq!(failure.next_hop, Some(at("2001:db8::2")));

        let lab = Lab::new(
            Answer::Addresses(ms(0), vec!["192.0.2.1", "192.0.2.2"]),
            Answer::Addresses(ms(100), vec!["2001:db8::1", "2001:db8::2"]),
            Answer::Never,
        );
        let (walk, resolve) = lab
            .tcp(IpFamilyPreference::Ipv4, budget, |_| Dial::Silent)
            .await;

        assert_eq!(lab.dialled(), reference.dialled());
        assert_eq!(
            lab.dialled()
                .iter()
                .map(|(_, when)| *when)
                .collect::<Vec<_>>(),
            vec![ms(0), ms(250), ms(500), ms(750)]
        );
        let failure = walk.result.expect_err("nothing answers");
        assert_eq!(failure.error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(failure.next_hop, Some(at("2001:db8::2")));
        assert_eq!(lab.now(), ms(12_000));
        assert_eq!((resolve, walk.waited), (ms(0), ms(0)));
    }

    /// Row 4 without a spare lookup slot: the other family's lookup is
    /// started, on a slot taken the normal way, once every preferred
    /// address has been started, and not before. Its addresses start
    /// when it answers, the delay since the last start having passed.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_never_started_is_asked_once_every_preferred_address_has_started() {
        let lab = Lab::new(
            Answer::Addresses(ms(0), vec!["192.0.2.1", "192.0.2.2"]),
            Answer::Addresses(ms(1_000), vec!["2001:db8::1", "2001:db8::2"]),
            Answer::Never,
        );
        let _held = lab.budget.hold_shared();

        let (walk, _) = lab
            .tcp(IpFamilyPreference::Ipv4, Some(ms(12_000)), |_| Dial::Silent)
            .await;

        assert_eq!(lab.asked(), vec![(v4(), ms(0)), (v6(), ms(250))]);
        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(250)),
                (at("2001:db8::1"), ms(1_250)),
                (at("2001:db8::2"), ms(1_500)),
            ]
        );
        let failure = walk.result.expect_err("nothing answers");
        assert_eq!(failure.error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(failure.next_hop, Some(at("2001:db8::2")));
        assert_eq!(lab.now(), ms(12_000));
        assert_eq!(walk.waited, ms(0));
    }

    /// A lookup that was never started, behind a single preferred
    /// address that never answers, is started beside that address at
    /// once. Its address starts at the later of the delay after the
    /// first start and the moment the lookup answers.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_never_started_is_asked_beside_the_only_address() {
        for (answers, starts) in [(ms(100), ms(250)), (ms(1_000), ms(1_000))] {
            let lab = Lab::new(
                Answer::Addresses(ms(0), vec!["192.0.2.1"]),
                Answer::Addresses(answers, vec!["2001:db8::1"]),
                Answer::Never,
            );
            let _held = lab.budget.hold_shared();

            let (walk, _) = lab
                .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |address| {
                    if address.is_ipv4() {
                        Dial::Silent
                    } else {
                        Dial::Connects(ms(0))
                    }
                })
                .await;

            assert_eq!(reached(&walk), at("2001:db8::1"), "{answers:?}");
            assert_eq!(lab.asked(), vec![(v4(), ms(0)), (v6(), ms(0))]);
            assert_eq!(
                lab.dialled(),
                vec![(at("192.0.2.1"), ms(0)), (at("2001:db8::1"), starts)],
                "a lookup that answers at {answers:?}"
            );
        }
    }

    /// The other family's answer starts nothing while
    /// [`MAX_ATTEMPTS_IN_FLIGHT`] attempts are in flight, although the
    /// delay since the last start has long passed.
    ///
    /// Four preferred addresses that never answer are in flight from
    /// 750 ms. The other family's lookup, running since resolution,
    /// answers at 2 s. Its address joins the list and is not started:
    /// the bound holds at every moment the walk looks, not only when the
    /// delay ends.
    #[tokio::test(start_paused = true)]
    async fn the_other_familys_answer_starts_nothing_beside_four_in_flight() {
        let lab = Lab::new(
            Answer::Addresses(
                ms(0),
                vec!["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"],
            ),
            Answer::Addresses(ms(2_000), vec!["2001:db8::1"]),
            Answer::Never,
        );

        let (walk, _) = lab
            .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |_| Dial::Silent)
            .await;

        assert_eq!(
            lab.dialled(),
            vec![
                (at("192.0.2.1"), ms(0)),
                (at("192.0.2.2"), ms(250)),
                (at("192.0.2.3"), ms(500)),
                (at("192.0.2.4"), ms(750)),
            ]
        );
        assert_eq!(walk.attempts, MAX_ATTEMPTS_IN_FLIGHT);
        assert_eq!(walk.addresses.len(), 5, "the answer joined the list");
        let failure = walk.result.expect_err("nothing answers");
        assert_eq!(failure.error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(failure.next_hop, Some(at("192.0.2.4")));
    }

    /// `waited` is the time the walk spent on the other family's lookup
    /// with no attempt in flight, and no other time. The lookup runs
    /// beside both preferred attempts, from 0 to 400 ms, and that is not
    /// counted; it fails at 2 s, 1.6 s after the last attempt failed.
    #[tokio::test(start_paused = true)]
    async fn waited_counts_only_the_lookup_with_nothing_in_flight() {
        let lab = Lab::new(
            Answer::Addresses(ms(0), vec!["192.0.2.1", "192.0.2.2"]),
            Answer::Fails(ms(2_000), "Name does not resolve"),
            Answer::Never,
        );

        let (walk, _) = lab
            .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |address| {
                if address == at("192.0.2.1") {
                    Dial::Refuses(ms(400))
                } else {
                    Dial::Refuses(ms(100))
                }
            })
            .await;

        assert_eq!(
            lab.dialled(),
            vec![(at("192.0.2.1"), ms(0)), (at("192.0.2.2"), ms(250))]
        );
        assert_eq!(walk.waited, ms(1_600));
        assert_eq!(lab.now(), ms(2_000));
        let failure = walk.result.expect_err("both addresses refuse");
        assert_eq!(failure.error.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(
            failure.next_hop,
            Some(at("192.0.2.1")),
            "the last failure recorded is the first address's, at 400 ms"
        );
    }

    /// Row 4 when the other family gives nothing: a lookup that fails,
    /// or one that runs out of the budget, adds no address, and the
    /// tunnel reports its last connect failure. The time spent waiting
    /// for that lookup alone is lookup time.
    #[tokio::test(start_paused = true)]
    async fn a_second_lookup_that_gives_nothing_leaves_the_last_connect_failure() {
        for (v6_answer, waited) in [
            (Answer::Fails(ms(2_000), "Name does not resolve"), ms(1_900)),
            (Answer::Never, ms(9_900)),
        ] {
            let lab = Lab::new(
                Answer::Addresses(ms(0), vec!["192.0.2.1"]),
                v6_answer.clone(),
                Answer::Never,
            );

            let (walk, _) = lab
                .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |_| {
                    Dial::Refuses(ms(100))
                })
                .await;

            let failure = walk.result.expect_err("the only address refuses");
            assert_eq!(
                failure.error.kind(),
                std::io::ErrorKind::ConnectionRefused,
                "{v6_answer:?}"
            );
            assert_eq!(failure.next_hop, Some(at("192.0.2.1")), "{v6_answer:?}");
            assert_eq!(walk.waited, waited, "{v6_answer:?}");
            assert_eq!(lab.dialled(), vec![(at("192.0.2.1"), ms(0))]);
        }
    }
}
