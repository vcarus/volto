//! The walk over a target's addresses: which address is dialled when, and which attempt wins
//! (D128), with the addresses that recently did not answer tried after the others (D134).

use std::time::Duration;

use tracing::debug;

use super::Unreachable;

/// How long the walk waits after it starts an attempt before it starts the next address beside it
/// (D128).
///
/// RFC 8305 §5: "A simple implementation can have a fixed delay for how long to wait before
/// starting the next connection attempt. This delay is referred to as the "Connection Attempt
/// Delay". One recommended value for a default delay is 250 milliseconds." The same section bounds
/// the delay from below: "a subsequent connection MUST NOT be started within 10 milliseconds of the
/// previous attempt. The recommended minimum value is 100 milliseconds". This is the recommended
/// default, and it is fixed: the walk keeps no round-trip history to compute one from.
pub const CONNECT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// How long the walk waits after it starts an attempt on an address that recently did not answer
/// before it starts the next address beside it (D134).
///
/// An attempt that is expected not to answer is no reason to hold the next address back for the
/// whole [`CONNECT_ATTEMPT_DELAY`]. RFC 8305 §5 allows history to shape the delay: "If the client
/// has historical RTT data gathered from other connections to the same host or prefix, it can use
/// this information to influence its delay." What is remembered here is that an address did not
/// answer, not a round-trip time, so the use of it is our own rule. The value is the section's own
/// floor for any such delay: "The recommended minimum value is 100 milliseconds, which is referred
/// to as the "Minimum Connection Attempt Delay"."
pub const REMEMBERED_ATTEMPT_DELAY: Duration = Duration::from_millis(100);

/// How long the walk waits after starting the sole attempt on a single non-remembered address
/// before starting one parallel retry to the same address to hedge against initial TCP SYN loss
/// (D171).
///
/// RFC 8305 §5 defines multi-address staggering with a 10 ms hard floor and a 100 ms recommended
/// minimum ("a subsequent connection MUST NOT be started within 10 milliseconds of the previous
/// attempt. The recommended minimum value is 100 milliseconds"). Hedging a lone confirmed address
/// after 350 ms to avoid waiting on Linux's 1,000 ms initial TCP SYN RTO is our own rule (D128,
/// D134, D171).
pub const SINGLE_ADDRESS_RETRY_DELAY: Duration = Duration::from_millis(350);

/// The most connect attempts one tunnel has in flight at once (D128).
///
/// Our own rule, not a protocol number. The walk this replaced gave each attempt at least three
/// seconds of the budget, so at the `connect_timeout` of ten seconds that was then the default it
/// reached at most four addresses. Four in flight at once reach no fewer.
pub const MAX_ATTEMPTS_IN_FLIGHT: usize = 4;

/// [`first_reachable_then`] with no other family behind `addresses`, and a spare slot for every
/// attempt beside another.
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
        nothing_remembered,
        failed,
    )
    .await
    .result
}

/// The other family's addresses, for a walk to add to its list when they arrive
/// ([`first_reachable_then`] says when it waits for them).
pub(crate) struct Later<L> {
    /// Whether the lookup behind `addresses` is already running, so that waiting for it beside an
    /// attempt starts nothing.
    pub(crate) started: bool,
    /// The addresses that passed the destination policy. Empty when the lookup failed.
    pub(crate) addresses: L,
}

/// What [`first_reachable_then`] did.
pub(crate) struct Walk<T> {
    /// The first address that answered, or the last failure.
    pub(crate) result: Result<T, Unreachable>,
    /// How long the walk waited for the other family's addresses with no attempt in flight. This is
    /// lookup time, which a tunnel reports as `resolve_ms` rather than as `connect_ms`.
    pub(crate) waited: Duration,
    /// Every address the walk knew of by the end, in the order it tries them.
    pub(crate) addresses: Vec<std::net::SocketAddr>,
    /// How many connect attempts the walk started (including any single-address SYN-loss hedge).
    /// The TCP tunnel prints it as `attempts` on its established line.
    pub(crate) attempts: usize,
    /// The address of the attempt that answered, when one did.
    pub(crate) reached: Option<std::net::SocketAddr>,
    /// The addresses whose attempt did not answer, for the TCP tunnel to remember (D134): each was
    /// in flight for at least [`CONNECT_ATTEMPT_DELAY`] when another attempt answered or when the
    /// budget ended. An attempt the walk saw fail is not here, and neither is one that had been in
    /// flight for less than the delay, which had not had the time to answer. The walk stops polling
    /// at the first answer, so an attempt whose own answer or failure was ready at that same
    /// instant counts as one that had not answered.
    pub(crate) silent: Vec<std::net::SocketAddr>,
}

/// One overflow address the walk has started beside another and not yet heard from.
struct Attempt<F> {
    address: std::net::SocketAddr,
    /// When it started, for the line written if another attempt answers first.
    began: tokio::time::Instant,
    dial: std::pin::Pin<Box<F>>,
}

/// Which in-flight slot finished first.
enum Finished {
    /// The stack-pinned primary attempt (strictly older than every entry in `overflow`).
    Primary,
    /// An overflow attempt at this index in `overflow`.
    Overflow(usize),
}

/// One event from the walk's wait step.
enum Step<T> {
    Answered(Finished, std::io::Result<T>),
    Timer,
    Later(Vec<std::net::SocketAddr>),
}

/// The first in-flight attempt that has finished, taken in the order they started, with its slot
/// and result.
///
/// `primary` is only populated when `overflow` is empty, so whenever `primary` is `Some` it
/// started strictly before every entry in `overflow`. Polling `primary` before `overflow`
/// therefore preserves exact start-order tie-breaking when two attempts finish at one instant.
fn answered<F, T>(
    primary: std::pin::Pin<&mut Option<F>>,
    overflow: &mut [Attempt<F>],
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<(Finished, std::io::Result<T>)>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    if let Some(dial) = primary.as_pin_mut()
        && let std::task::Poll::Ready(result) = dial.poll(cx)
    {
        return std::task::Poll::Ready((Finished::Primary, result));
    }
    for (index, attempt) in overflow.iter_mut().enumerate() {
        if let std::task::Poll::Ready(result) = attempt.dial.as_mut().poll(cx) {
            return std::task::Poll::Ready((Finished::Overflow(index), result));
        }
    }
    std::task::Poll::Pending
}

/// Adds `delta` to `now`, halving `delta` on overflow so an extreme budget or delay clamps to a
/// far-future instant instead of becoming uncapped or panicking under `overflow-checks = true`.
fn saturating_deadline(now: tokio::time::Instant, mut delta: Duration) -> tokio::time::Instant {
    if let Some(target) = now.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = now.checked_add(delta) {
            return target;
        }
    }
    now
}

/// Compact 1-byte state replacing `later_started: Option<bool>` while also tracking whether the
/// next loop pass can reuse `due` as `now` and whether the single-address SYN-loss hedge has
/// already started, keeping `first_reachable_then`'s future frame compact.
#[derive(Clone, Copy)]
struct WalkFlags(u8);

impl WalkFlags {
    const LATER_PRESENT: u8 = 1 << 0;
    const LATER_STARTED: u8 = 1 << 1;
    const REUSE_DUE: u8 = 1 << 2;
    const HEDGED: u8 = 1 << 3;

    fn new(later_started: Option<bool>) -> Self {
        let mut bits = Self::REUSE_DUE;
        if let Some(started) = later_started {
            bits |= Self::LATER_PRESENT;
            if started {
                bits |= Self::LATER_STARTED;
            }
        }
        Self(bits)
    }

    fn take_reuse_due(&mut self) -> bool {
        let reuse = self.0 & Self::REUSE_DUE != 0;
        self.0 &= !Self::REUSE_DUE;
        reuse
    }

    fn mark_reuse_due(&mut self) {
        self.0 |= Self::REUSE_DUE;
    }

    fn has_later(self) -> bool {
        self.0 & Self::LATER_PRESENT != 0
    }

    fn take_later(&mut self) -> bool {
        let present = self.has_later();
        self.clear_later();
        present
    }

    fn clear_later(&mut self) {
        self.0 &= !(Self::LATER_PRESENT | Self::LATER_STARTED);
    }

    fn hedged(self) -> bool {
        self.0 & Self::HEDGED != 0
    }

    fn mark_hedged(&mut self) {
        self.0 |= Self::HEDGED;
    }

    fn poll_later_beside(self, all_started: bool) -> bool {
        self.has_later() && ((self.0 & Self::LATER_STARTED != 0) || all_started)
    }
}

/// Initializes or resets the walk's single reused timer to `at`.
fn reset_timer(
    mut timer: std::pin::Pin<&mut Option<tokio::time::Sleep>>,
    at: tokio::time::Instant,
) {
    if let Some(sleep) = timer.as_mut().as_pin_mut() {
        sleep.reset(at);
    } else {
        timer.set(Some(tokio::time::sleep_until(at)));
    }
}

/// Dials `first` in order, then the other family's addresses that `later` gives, starting each
/// address beside the attempts still in flight, and returns the first that answers or the last
/// failure, with the address it happened on (D128).
///
/// Both tunnel types walk their resolved list this way, so the address an RFC 9209 `next-hop`
/// parameter names is chosen by one rule. `failed` is the caller's debug line for an attempt that
/// failed, or that was still in flight when the budget ended. `remembered` says how long ago an
/// address last did not answer, or `None` when it is not remembered (D134).
///
/// **Order.** Addresses start in the order resolution gave: the preferred family's in the
/// resolver's order, then the other family's (D58). That is our own rule. It is not the
/// interleaving of the two families that RFC 8305 §4 describes.
///
/// **Addresses that did not answer.** Before the walk starts, the addresses that `remembered` names
/// move behind the others, and each group keeps the order resolution gave it (D134). No address is
/// skipped. With one address, or with every address remembered, nothing moves. When the other
/// family's addresses join the list, the same rule orders every address not started yet, those
/// already in the list and those that joined, so the addresses not started are in the order that
/// one list of both families would have had from the start. An address already started does not
/// move. Each address moved behind one it was ahead of writes one debug line per walk, with how
/// long ago it did not answer. RFC 8305 §4 says: "If the client is stateful and has a history of
/// expected round-trip times (RTTs) for the routes to access each address, it SHOULD add a
/// Destination Address Selection rule between rules 8 and 9 that prefers addresses with lower
/// RTTs." The walk keeps no round-trip times. Remembering an address that did not answer, and
/// trying it last, is our own rule, not that sentence's. It changes one more thing below: the wait
/// behind an attempt on a remembered address.
///
/// **When an address starts.** The first starts at once. Each next one starts at the earlier of two
/// moments: [`CONNECT_ATTEMPT_DELAY`] after the most recent start, or the failure of an attempt in
/// flight. When the most recent start was on an address that `remembered` names, the wait is
/// [`REMEMBERED_ATTEMPT_DELAY`]. That covers the remembered address that could not be moved: one
/// that was the only address known when the walk started, with the other family's addresses still
/// to come. When the walk has only one usable address, no other-family lookup is still pending,
/// that address is not remembered, and its initial attempt is still in flight after
/// [`SINGLE_ADDRESS_RETRY_DELAY`], the walk starts at most one parallel retry to that same address
/// using a spare slot to hedge against initial TCP SYN loss (D171). RFC 8305 §5: "Starting a new
/// connection attempt does not affect previous attempts, as multiple connection attempts may occur
/// in parallel." So an attempt is not ended when a later one starts. It runs until it answers,
/// fails, or the budget ends. The section's lower bound on the delay is read as a bound between
/// attempts that are in flight together. An address that starts on a failure is not beside the
/// attempt that failed, so it starts at once. That reading is ours.
///
/// **Which attempt wins.** The first to answer, and of two that answer at one instant, the one that
/// started first. Every other attempt is dropped at that moment, which closes its socket. RFC 8305
/// §5: "Once one of the connection attempts succeeds (generally when the TCP handshake completes),
/// all other connections attempts that have not yet succeeded SHOULD be canceled." The walk only
/// connects, so nothing is ever written on an attempt that did not win.
///
/// **Bounds.** At most [`MAX_ATTEMPTS_IN_FLIGHT`] attempts are in flight, and with that many the
/// next address starts when one of them fails. Each attempt in flight beyond the first holds one
/// slot that `spare` grants. It is taken without waiting, and given back as soon as the attempts in
/// flight no longer need it, so a tunnel's connect holds no more descriptors than tunnel slots (the
/// TCP caller draws on the connection's [`Quota`]). When `spare` grants none, no attempt starts
/// beside another: the next address starts when the attempt in flight fails, and the walk asks
/// again at each further delay. The slots are values of the walk, so none outlives it on any
/// ending, including the walk's future being dropped.
///
/// **Budget.** `budget` bounds the whole walk rather than each address, so a name with several
/// unreachable addresses cannot multiply the wait by their number. The deadline is taken once,
/// before the first attempt, and no address starts once it has passed. When it passes with attempts
/// in flight, the failure is a timeout that names the most recently started of them, which is an
/// address the client is still waiting on. `None` keeps every other rule and has no deadline.
///
/// **The other family.** Beside an attempt in flight, its lookup is waited for if it is already
/// running, or once every known address has been started. A lookup that never started, because the
/// connection had no slot to spare, starts then. Its addresses join the list when they arrive and
/// start by the rules above. Once every known address has failed and nothing is in flight, the walk
/// waits for the lookup alone, inside the same budget, and that wait is [`Walk::waited`]. A lookup
/// that fails or runs out of time adds no address, and the walk reports its last connect failure.
///
/// [`Quota`]: super::Quota
pub(crate) async fn first_reachable_then<T, D, F, L, S, G, R>(
    mut addresses: Vec<std::net::SocketAddr>,
    later: Option<Later<L>>,
    budget: Option<Duration>,
    dial: D,
    spare: S,
    remembered: R,
    failed: &'static str,
) -> Walk<T>
where
    D: Fn(std::net::SocketAddr) -> F,
    F: std::future::Future<Output = std::io::Result<T>>,
    L: std::future::Future<Output = Vec<std::net::SocketAddr>>,
    S: Fn() -> Option<G>,
    R: Fn(std::net::SocketAddr) -> Option<Duration>,
{
    use tokio::time::Instant;

    // Taken once on entry so every address draws on the same budget and the entry pass reuses
    // `due` before any `.await`, avoiding redundant `clock_gettime` syscalls without keeping
    // `start` live in the async future frame.
    let (deadline, mut due) = {
        let start = Instant::now();
        (
            budget.map(|budget| saturating_deadline(start, budget)),
            start,
        )
    };
    // The remembered addresses this walk has moved and reported.
    let mut moved = Vec::new();
    hold_back(&mut addresses, &remembered, &mut moved);
    // Stack-pin `later`'s future directly instead of `Box::pin(later.addresses)` so hostname
    // tunnels avoid a per-tunnel heap allocation.
    let mut flags = WalkFlags::new(later.as_ref().map(|later| later.started));
    let later_addresses = later.map(|later| later.addresses);
    tokio::pin!(later_addresses);
    let mut waited = Duration::ZERO;
    let mut last = None;
    // The first address not started yet (`0..=addresses.len()`).
    let mut next = 0;
    // Total `dial(...)` calls started, including any single-address SYN-loss hedge (D171).
    let mut attempts = 0;
    // Slot 0 is stack-pinned to eliminate `Box::pin` and `Vec` allocations on the common
    // single-attempt path. `primary` is populated only while `overflow` is empty, preserving exact
    // start-order priority across `[primary, overflow...]`. Storing the index into `addresses`
    // (immutable once `< next`) instead of a 32-byte `SocketAddr` keeps the future frame compact.
    let mut primary_meta: Option<(usize, Instant)> = None;
    let primary_dial: Option<F> = None;
    tokio::pin!(primary_dial);
    let mut overflow: Vec<Attempt<F>> = Vec::new();
    // One slot per attempt in flight beyond the first, at every await below.
    let mut spares: Vec<G> = Vec::new();
    // Single lazily initialized timer reused for both deadline and stagger waits.
    let wake_timer: Option<tokio::time::Sleep> = None;
    tokio::pin!(wake_timer);
    loop {
        let now = if flags.take_reuse_due() {
            due
        } else {
            Instant::now()
        };
        // Checked before anything starts, so no address is dialled on a budget that is already
        // spent, however far the clock moved past it at once.
        if deadline.is_some_and(|deadline| now >= deadline) {
            break;
        }

        let mut total_in_flight = usize::from(primary_meta.is_some()) + overflow.len();
        while next < addresses.len()
            && total_in_flight < MAX_ATTEMPTS_IN_FLIGHT
            && (total_in_flight == 0 || now >= due)
        {
            // An attempt alone needs no spare slot, because the tunnel's own slot covers it. One
            // beside others needs one, which may be the slot of an attempt that has just failed.
            let room = total_in_flight == 0
                || spares.len() >= total_in_flight
                || spare().map(|slot| spares.push(slot)).is_some();
            due = saturating_deadline(now, CONNECT_ATTEMPT_DELAY);
            if !room {
                break;
            }
            let addr_index = next;
            let address = addresses[addr_index];
            next += 1;
            attempts += 1;
            // An attempt on an address that recently did not answer holds the next address back
            // for the shorter delay only (D134).
            if remembered(address).is_some() {
                due = saturating_deadline(now, REMEMBERED_ATTEMPT_DELAY);
            }
            if primary_meta.is_none() && overflow.is_empty() {
                primary_meta = Some((addr_index, now));
                primary_dial.set(Some(dial(address)));
            } else {
                overflow.push(Attempt {
                    address,
                    began: now,
                    dial: Box::pin(dial(address)),
                });
            }
            total_in_flight += 1;
        }

        // Single-address SYN-loss hedge (D171): when a lone non-remembered address is still
        // pending after `SINGLE_ADDRESS_RETRY_DELAY` and no other-family lookup remains, start at
        // most one parallel retry on a spare slot to avoid waiting on Linux's 1,000 ms SYN RTO.
        let mut hedge_due = None;
        if addresses.len() == 1
            && next == 1
            && !flags.has_later()
            && !flags.hedged()
            && total_in_flight == 1
            && let Some((addr_index, began)) = primary_meta
        {
            let address = addresses[addr_index];
            if remembered(address).is_none() {
                // `due` starts at `began + CONNECT_ATTEMPT_DELAY` (< `SINGLE_ADDRESS_RETRY_DELAY`)
                // and advances by `SINGLE_ADDRESS_RETRY_DELAY` if `spare()` refuses, so taking the
                // max covers both the initial 350 ms wait and subsequent spare-slot retries without
                // adding a second timer field to the future frame.
                let target = due.max(saturating_deadline(began, SINGLE_ADDRESS_RETRY_DELAY));
                if now >= target {
                    let room = spares.len() >= total_in_flight
                        || spare().map(|slot| spares.push(slot)).is_some();
                    if room {
                        overflow.push(Attempt {
                            address,
                            began: now,
                            dial: Box::pin(dial(address)),
                        });
                        attempts += 1;
                        total_in_flight += 1;
                        flags.mark_hedged();
                    } else {
                        due = saturating_deadline(now, SINGLE_ADDRESS_RETRY_DELAY);
                        hedge_due = Some(due);
                    }
                } else {
                    hedge_due = Some(target);
                }
            }
        }
        // The slots the attempts in flight no longer need go back now.
        spares.truncate(total_in_flight.saturating_sub(1));

        if total_in_flight == 0 {
            // Every known address has failed. What is left is the other family, and nothing else is
            // in flight while the walk waits.
            if !flags.take_later() {
                break;
            }
            let wait_started = now;
            if let Some(at) = deadline {
                reset_timer(wake_timer.as_mut(), at);
            }
            let found = std::future::poll_fn(|cx| {
                if let Some(pending) = later_addresses.as_mut().as_pin_mut()
                    && let std::task::Poll::Ready(found) = pending.poll(cx)
                {
                    return std::task::Poll::Ready(found);
                }
                if deadline.is_some()
                    && let Some(sleep) = wake_timer.as_mut().as_pin_mut()
                    && sleep.poll(cx).is_ready()
                {
                    return std::task::Poll::Ready(Vec::new());
                }
                std::task::Poll::Pending
            })
            .await;
            later_addresses.set(None);
            waited = waited.saturating_add(wait_started.elapsed());
            addresses.extend(found);
            hold_back(&mut addresses[next..], &remembered, &mut moved);
            continue;
        }

        let beside = flags.poll_later_beside(next == addresses.len());
        let more = next < addresses.len() && total_in_flight < MAX_ATTEMPTS_IN_FLIGHT;
        let stagger = more.then_some(due).or(hedge_due);
        let next_wake = match (deadline, stagger) {
            (Some(d), Some(s)) => Some(d.min(s)),
            (Some(d), None) => Some(d),
            (None, Some(s)) => Some(s),
            (None, None) => None,
        };
        if let Some(at) = next_wake {
            reset_timer(wake_timer.as_mut(), at);
        }
        let wake_is_deadline = deadline.is_some_and(|d| next_wake == Some(d));

        let step = std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready((which, result)) =
                answered(primary_dial.as_mut(), &mut overflow, cx)
            {
                return std::task::Poll::Ready(Step::Answered(which, result));
            }
            if wake_is_deadline
                && let Some(sleep) = wake_timer.as_mut().as_pin_mut()
                && sleep.poll(cx).is_ready()
            {
                return std::task::Poll::Ready(Step::Timer);
            }
            if beside
                && let Some(pending) = later_addresses.as_mut().as_pin_mut()
                && let std::task::Poll::Ready(found) = pending.poll(cx)
            {
                return std::task::Poll::Ready(Step::Later(found));
            }
            if next_wake.is_some()
                && !wake_is_deadline
                && let Some(sleep) = wake_timer.as_mut().as_pin_mut()
                && sleep.poll(cx).is_ready()
            {
                return std::task::Poll::Ready(Step::Timer);
            }
            std::task::Poll::Pending
        })
        .await;

        match step {
            Step::Answered(which, result) => {
                let address = match which {
                    Finished::Primary => {
                        primary_dial.set(None);
                        let (addr_index, _) = primary_meta
                            .take()
                            .expect("primary_meta is Some whenever primary_dial is Some");
                        addresses[addr_index]
                    }
                    Finished::Overflow(index) => overflow.remove(index).address,
                };
                match result {
                    Ok(reached) => {
                        let mut silent = Vec::new();
                        if let Some((other_index, other_began)) = primary_meta.take() {
                            primary_dial.set(None);
                            let other_addr = addresses[other_index];
                            // A same-address hedge overtake means `address` itself just answered,
                            // so never record it as silent (D171).
                            if other_addr != address {
                                let after = other_began.elapsed();
                                debug!(
                                    address = %other_addr,
                                    after_ms = after.as_millis(),
                                    "target address had not answered when another did"
                                );
                                if after >= CONNECT_ATTEMPT_DELAY {
                                    silent.push(other_addr);
                                }
                            }
                        }
                        for other in overflow.drain(..) {
                            if other.address != address {
                                let after = other.began.elapsed();
                                debug!(
                                    address = %other.address,
                                    after_ms = after.as_millis(),
                                    "target address had not answered when another did"
                                );
                                if after >= CONNECT_ATTEMPT_DELAY {
                                    silent.push(other.address);
                                }
                            }
                        }
                        return Walk {
                            result: Ok(reached),
                            waited,
                            addresses,
                            attempts,
                            reached: Some(address),
                            silent,
                        };
                    }
                    Err(error) => {
                        debug!(%address, %error, "{failed}");
                        last = Some(Unreachable {
                            next_hop: Some(address),
                            error,
                        });
                        due = Instant::now();
                        flags.mark_reuse_due();
                    }
                }
            }
            Step::Timer => {}
            Step::Later(found) => {
                flags.clear_later();
                later_addresses.set(None);
                addresses.extend(found);
                hold_back(&mut addresses[next..], &remembered, &mut moved);
            }
        }
    }

    // The deadline passed with these in flight. Each fails with a timeout, in the order they
    // started, so the failure kept is the most recent start's. One started less than the delay
    // before the deadline had no more time to answer than one overtaken that soon, so it is not
    // remembered either.
    let mut silent = Vec::new();
    if let Some((addr_index, began)) = primary_meta.take() {
        primary_dial.set(None);
        let address = addresses[addr_index];
        if began.elapsed() >= CONNECT_ATTEMPT_DELAY {
            silent.push(address);
        }
        let error = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the connect budget expired before the target answered",
        );
        debug!(%address, %error, "{failed}");
        last = Some(Unreachable {
            next_hop: Some(address),
            error,
        });
    }
    for attempt in overflow.drain(..) {
        if attempt.began.elapsed() >= CONNECT_ATTEMPT_DELAY && !silent.contains(&attempt.address) {
            silent.push(attempt.address);
        }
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
        attempts,
        reached: None,
        silent,
    }
}

/// Moves the addresses of `tail` that `remembered` names behind the others, each group in the order
/// it had, and writes a debug line for each one moved behind an address it was ahead of that is not
/// in `moved` yet (D134).
///
/// `moved` is the walk's record of the addresses it has reported, so an address is reported once
/// per walk although the list is ordered again when the other family's addresses join it.
fn hold_back<R>(
    tail: &mut [std::net::SocketAddr],
    remembered: &R,
    moved: &mut Vec<std::net::SocketAddr>,
) where
    R: Fn(std::net::SocketAddr) -> Option<Duration>,
{
    // A single address cannot move: skip both `remembered` lookups and any allocation.
    if tail.len() <= 1 {
        return;
    }
    // Single pass: compact non-remembered addresses in place at `tail[..write]` and collect
    // remembered addresses into `behind` (which stays unallocated when nothing is remembered).
    let mut write = 0;
    let mut last_other = None;
    let mut behind: Vec<(std::net::SocketAddr, Duration, usize)> = Vec::new();
    for index in 0..tail.len() {
        let address = tail[index];
        if let Some(ago) = remembered(address) {
            behind.push((address, ago, index));
        } else {
            last_other = Some(index);
            if write != index {
                tail[write] = address;
            }
            write += 1;
        }
    }
    // Nothing remembered (common case and every CONNECT-UDP walk) or every address remembered
    // (`write == 0`, so `tail` was never overwritten): nothing moves.
    let Some(last_other) = last_other else {
        return;
    };
    if behind.is_empty() {
        return;
    }
    for (offset, (address, ago, index)) in behind.into_iter().enumerate() {
        tail[write + offset] = address;
        if index < last_other && !moved.contains(&address) {
            moved.push(address);
            debug!(
                %address,
                ago_ms = ago.as_millis(),
                "target address that did not answer recently is tried after the others"
            );
        }
    }
}

/// The source of spare slots for a walk that never starts an attempt beside another: it never
/// grants one.
///
/// CONNECT-UDP passes this. Its dial completes when it is first polled, so no attempt of its walk
/// is ever in flight beside another, and this makes that a rule rather than a consequence.
pub(crate) fn no_spare_slot() -> Option<std::convert::Infallible> {
    None
}

/// The memory of a walk that remembers no address (D134).
///
/// CONNECT-UDP passes this. Its dial completes when it is first polled, so no attempt of its walk
/// is ever overtaken or left in flight, and it has nothing to remember. What a TCP tunnel remembers
/// about an address says nothing about UDP to it, so a session keeps resolution order.
pub(crate) fn nothing_remembered(_: std::net::SocketAddr) -> Option<Duration> {
    None
}

/// The other family's addresses that pass the destination policy, for a tunnel's walk to add to its
/// first addresses.
///
/// The lookup was started at resolution, or is started when the walk first waits for it if the
/// connection had no slot to spare then. When `deadline` is `Some`, an unstarted lookup is never
/// started once `Instant::now() >= deadline` and any wait is bounded by `deadline`. A lookup that
/// fails or times out gives no address.
pub(crate) fn later_addresses<'a>(
    other: crate::net::OtherFamily,
    resolver: &'a crate::net::ConnectionResolver,
    deadline: Option<tokio::time::Instant>,
    usable: impl Fn(&[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> + 'a,
) -> Later<impl std::future::Future<Output = Vec<std::net::SocketAddr>> + 'a> {
    Later {
        started: other.is_started(),
        addresses: async move {
            let found = match deadline {
                Some(deadline) => {
                    if !other.is_started() && tokio::time::Instant::now() >= deadline {
                        return Vec::new();
                    }
                    match tokio::time::timeout_at(deadline, other.addresses(resolver)).await {
                        Ok(Ok(addresses)) => addresses,
                        Ok(Err(_)) | Err(_) => return Vec::new(),
                    }
                }
                None => match other.addresses(resolver).await {
                    Ok(addresses) => addresses,
                    Err(_) => return Vec::new(),
                },
            };
            usable(&found)
        },
    }
}

/// The walk over a target's addresses (D128): when each address starts, which attempt wins, what
/// happens to the others, and what the spare slots cost.
///
/// The tests that go through `Lab::tcp` run the walk behind the tunnels' own resolution and
/// judgement, so they also assert which lookups ran and when (D123).
///
/// On tokio's paused clock with the lab's dialler, so every time is asserted exactly.
#[cfg(test)]
mod tests;

#[cfg(kani)]
mod kani_proofs {
    use super::WalkFlags;

    /// Proves over all symbolic initial `later_started: Option<bool>` values and 4 symbolic
    /// transitions that `WalkFlags` keeps `REUSE_DUE`, `HEDGED`, `LATER_PRESENT`, and
    /// `LATER_STARTED` strictly isolated, that `clear_later` and `take_later` clear both later bits
    /// with no stale bit bleed, and that `has_later`, `hedged`, and `poll_later_beside` match their
    /// boolean specifications at every step (D128, D169, D171).
    #[kani::proof]
    fn proof_walk_flags_bitfield_isolation_and_transitions() {
        let init_present: bool = kani::any();
        let init_started: bool = kani::any();
        let initial = if init_present {
            Some(init_started)
        } else {
            None
        };

        let mut flags = WalkFlags::new(initial);
        let mut reuse_due = true;
        let mut later_present = init_present;
        let mut later_is_started = init_present && init_started;
        let mut hedged = false;

        assert!(flags.has_later() == later_present);
        assert!(flags.hedged() == hedged);
        assert!(flags.poll_later_beside(false) == (later_present && later_is_started));
        assert!(flags.poll_later_beside(true) == later_present);
        assert!((flags.0 & WalkFlags::REUSE_DUE != 0) == reuse_due);

        let mut step = || {
            let op: u8 = kani::any();
            kani::assume(op < 6);
            match op {
                0 => {
                    let got = flags.take_reuse_due();
                    assert!(got == reuse_due);
                    reuse_due = false;
                    // `REUSE_DUE` mutations never alter `LATER_PRESENT`, `LATER_STARTED`, or
                    // `HEDGED`.
                    assert!((flags.0 & WalkFlags::LATER_PRESENT != 0) == later_present);
                    assert!((flags.0 & WalkFlags::LATER_STARTED != 0) == later_is_started);
                    assert!(flags.hedged() == hedged);
                }
                1 => {
                    flags.mark_reuse_due();
                    reuse_due = true;
                    // `REUSE_DUE` mutations never alter `LATER_PRESENT`, `LATER_STARTED`, or
                    // `HEDGED`.
                    assert!((flags.0 & WalkFlags::LATER_PRESENT != 0) == later_present);
                    assert!((flags.0 & WalkFlags::LATER_STARTED != 0) == later_is_started);
                    assert!(flags.hedged() == hedged);
                }
                2 => {
                    let got = flags.take_later();
                    assert!(got == later_present);
                    later_present = false;
                    later_is_started = false;
                    // `take_later` clears both later bits and never alters `REUSE_DUE` or `HEDGED`.
                    assert!((flags.0 & WalkFlags::REUSE_DUE != 0) == reuse_due);
                    assert!(flags.hedged() == hedged);
                    assert!(flags.0 & (WalkFlags::LATER_PRESENT | WalkFlags::LATER_STARTED) == 0);
                    assert!(!flags.has_later());
                    assert!(!flags.poll_later_beside(false));
                    assert!(!flags.poll_later_beside(true));
                }
                3 => {
                    flags.clear_later();
                    later_present = false;
                    later_is_started = false;
                    // `clear_later` clears both later bits without altering `REUSE_DUE` or
                    // `HEDGED`.
                    assert!((flags.0 & WalkFlags::REUSE_DUE != 0) == reuse_due);
                    assert!(flags.hedged() == hedged);
                    assert!(flags.0 & (WalkFlags::LATER_PRESENT | WalkFlags::LATER_STARTED) == 0);
                    assert!(!flags.has_later());
                    assert!(!flags.poll_later_beside(false));
                    assert!(!flags.poll_later_beside(true));
                }
                4 => {
                    flags.mark_hedged();
                    hedged = true;
                    // `mark_hedged` never alters `REUSE_DUE`, `LATER_PRESENT`, or `LATER_STARTED`.
                    assert!((flags.0 & WalkFlags::REUSE_DUE != 0) == reuse_due);
                    assert!((flags.0 & WalkFlags::LATER_PRESENT != 0) == later_present);
                    assert!((flags.0 & WalkFlags::LATER_STARTED != 0) == later_is_started);
                    assert!(flags.hedged());
                }
                _ => {
                    let all_started: bool = kani::any();
                    let got = flags.poll_later_beside(all_started);
                    assert!(got == (later_present && (later_is_started || all_started)));
                }
            }
            let check_all: bool = kani::any();
            assert!(flags.has_later() == later_present);
            assert!(flags.hedged() == hedged);
            assert!(
                flags.poll_later_beside(check_all)
                    == (later_present && (later_is_started || check_all))
            );
        };

        step();
        step();
        step();
        step();
    }
}
