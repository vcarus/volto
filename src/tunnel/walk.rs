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
mod tests;
