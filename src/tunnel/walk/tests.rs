use super::*;
use crate::config::IpFamilyPreference;
use crate::net::Family;
use crate::tunnel::lab::{Answer, Dial, Lab, at, ms, new_lab, reached};
use crate::tunnel::poll_once;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;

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

// -----------------------------------------------------------------------
// The stagger and the budget
// -----------------------------------------------------------------------
//
// When each address of one list starts, which attempt wins, how many are in flight, the spare slots
// they hold, and the one budget the whole walk draws on.

/// An address that has not answered after [`CONNECT_ATTEMPT_DELAY`] is joined by the next one, not
/// given up on. The next one answers and wins, and the silent one is dropped at that moment.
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

/// A failure starts the next address at once, whether the attempt that failed was alone or beside
/// another: the delay is the longest an address waits for its turn, not the shortest.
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

    // Beside another: the second address refuses 50 ms after it started, while the first is still
    // silent.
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

/// An address that answers inside the delay is the only one started, up to the last millisecond
/// before the delay ends.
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

/// The first attempt to answer wins. A later attempt that would have answered 100 ms after it
/// started is dropped when the first one answers, before it does.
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

/// No more than [`MAX_ATTEMPTS_IN_FLIGHT`] attempts are in flight. A walk on which none answers
/// ends on the deadline, with a timeout that names the most recent address started, which is the
/// one the client has waited on for the shortest time, and every attempt in flight is dropped then.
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

/// With four in flight, the next address starts when one of them fails, at that moment.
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

/// Without a spare slot no attempt starts beside another. The next address starts when the attempt
/// in flight fails, and the walk asks for a slot again at each further delay, so a slot that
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

/// The slot of an attempt that has just failed serves the address that starts in its place, so that
/// address starts at the failure even when the source has no other slot to grant.
///
/// One slot in all. The second address takes it at 250 ms and refuses at 300 ms, with the first
/// still silent. The third starts at 300 ms on the slot the walk already holds. Asking the source
/// again would be refused, and the third would wait for the next delay, 550 ms.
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

/// Every attempt beyond the first in flight holds one spare slot, and every slot is given back when
/// the walk ends: on success, on failure, and when the walk's future is dropped half way.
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

    // Failure: each refuses 600 ms after it started, so all three are in flight from 500 to 600 ms.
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

fn address(literal: &str) -> SocketAddr {
    literal.parse().expect("socket address")
}

/// The walk `tcp::establish` makes, with the connect step supplied by the test so the budget can be
/// held against one that never completes.
async fn connect_any_with<C, F>(
    addresses: &[SocketAddr],
    budget: Option<Duration>,
    connect: C,
) -> Result<TcpStream, crate::tunnel::Unreachable>
where
    C: Fn(SocketAddr) -> F,
    F: std::future::Future<Output = io::Result<TcpStream>>,
{
    crate::tunnel::first_reachable(addresses, budget, connect, "test").await
}

/// A target that black-holes SYNs is the case the budget exists for: the operating system would
/// keep retrying for around two minutes, and the tunnel slot and file descriptor are held for all
/// of it.
///
/// On a paused clock, so the deadline is asserted rather than approximated: the budget is the
/// shipped default, the whole of it is spent without a real second passing, and both sides of it
/// are pinned: nothing one millisecond short, the timeout on the millisecond itself.
#[tokio::test(start_paused = true)]
async fn the_connect_budget_bounds_a_target_that_never_answers() {
    let addresses = [address("192.0.2.1:443")];
    let budget = Duration::from_secs(crate::config::DEFAULT_CONNECT_TIMEOUT);

    let mut attempt = Box::pin(connect_any_with(&addresses, Some(budget), |_| {
        std::future::pending::<io::Result<TcpStream>>()
    }));
    // The deadline is taken at the first poll.
    assert!(poll_once(attempt.as_mut()).is_none());

    // A millisecond short of the budget the target is still being waited for.
    tokio::time::advance(budget - Duration::from_millis(1)).await;
    assert!(
        poll_once(attempt.as_mut()).is_none(),
        "the budget expired early"
    );

    tokio::time::advance(Duration::from_millis(1)).await;
    let failure = attempt
        .await
        .expect_err("a connect that never answers must not succeed");

    assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
    // The hop named is the one still in flight, which is the one the client is waiting on.
    assert_eq!(failure.next_hop, Some(addresses[0]));
}

/// One budget for the whole list, not one per address: several unreachable addresses must not
/// multiply the wait by their number.
///
/// The first address fails after a quarter of the budget, and the second, started beside it after
/// the delay, never answers. The walk ends at the budget; one budget each would end at 1.25 times
/// it. On a paused clock that is not a margin to leave room for but an exact edge: nothing at one
/// millisecond short, the answer already there at the budget.
#[tokio::test(start_paused = true)]
async fn every_address_draws_on_the_same_budget() {
    let addresses = [address("192.0.2.1:443"), address("192.0.2.2:443")];
    let budget = Duration::from_secs(400);

    let mut attempt = Box::pin(connect_any_with(
        &addresses,
        Some(budget),
        |address| async move {
            if address == addresses[0] {
                tokio::time::sleep(Duration::from_secs(100)).await;
                return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
            }
            std::future::pending().await
        },
    ));
    // The deadline is taken at the first poll.
    assert!(poll_once(attempt.as_mut()).is_none());

    tokio::time::advance(budget - Duration::from_millis(1)).await;
    assert!(
        poll_once(attempt.as_mut()).is_none(),
        "the shared budget expired early"
    );

    tokio::time::advance(Duration::from_millis(1)).await;
    let failure = attempt.await.expect_err("the budget must expire");

    assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        failure.next_hop,
        Some(addresses[1]),
        "the second address got a budget of its own"
    );
}

/// Attempts in flight beside each other never stretch the walk past the budget: a budget shorter
/// than the stagger means fewer addresses are started, and the walk still ends on the budget.
///
/// Eight addresses that never answer. At 500 ms the deadline comes at the moment the third would
/// start, and the deadline is checked first, so two are started. At two seconds, at the shipped
/// default and at ten seconds four are started, at 0, 250, 500 and 750 ms, and no more, because
/// [`crate::tunnel::MAX_ATTEMPTS_IN_FLIGHT`] are then in flight. The paused clock moves only to the
/// next timer, so the time the walk took is exact: the budget, to the nanosecond.
#[tokio::test(start_paused = true)]
async fn attempts_in_flight_together_never_extend_the_budget() {
    let addresses: Vec<SocketAddr> = (1..=8)
        .map(|host| address(&format!("192.0.2.{host}:443")))
        .collect();

    let default = crate::config::DEFAULT_CONNECT_TIMEOUT * 1_000;
    for (millis, tried) in [(500, 2), (2_000, 4), (default, 4), (10_000, 4)] {
        let budget = Duration::from_millis(millis);
        let seconds = budget.as_secs_f64();
        let attempted = std::cell::RefCell::new(Vec::new());
        let start = tokio::time::Instant::now();

        let failure = connect_any_with(&addresses, Some(budget), |address| {
            attempted.borrow_mut().push(address);
            std::future::pending::<io::Result<TcpStream>>()
        })
        .await
        .expect_err("no address answers");

        assert_eq!(start.elapsed(), budget, "a {seconds} s walk overran");
        assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(failure.next_hop, Some(addresses[tried - 1]));
        assert_eq!(
            attempted.into_inner(),
            addresses[..tried],
            "a {seconds} s budget tried the wrong number of addresses"
        );
    }
}

/// The budget is a deadline, so a clock that jumps clean past it lands on the same answer as a
/// clock that walked there.
///
/// This is the shape a paused VM resumes in, and it is the shape production meets on a live
/// migration: `Instant::now()` is hours ahead of where the deadline was armed, and every timer in
/// the process fires in the same instant. What the connect loop must not do is read one jump as
/// several expiries, one per address left in the list, and either name a hop that was never dialled
/// or walk the rest of the list on a budget long gone.
#[tokio::test(start_paused = true)]
async fn a_clock_that_jumps_hours_expires_the_budget_exactly_once() {
    let addresses = [
        address("192.0.2.1:443"),
        address("192.0.2.2:443"),
        address("192.0.2.3:443"),
    ];
    let attempted = std::cell::RefCell::new(Vec::new());

    let mut attempt = Box::pin(connect_any_with(
        &addresses,
        Some(Duration::from_secs(10)),
        |address| {
            attempted.borrow_mut().push(address);
            std::future::pending::<io::Result<TcpStream>>()
        },
    ));
    assert!(
        poll_once(attempt.as_mut()).is_none(),
        "the first address must be in flight before the clock moves"
    );

    // Three hours in one step, the way a resumed VM sees it.
    tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;
    let failure = attempt.await.expect_err("the budget is long gone");

    assert_eq!(failure.error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        failure.next_hop,
        Some(addresses[0]),
        "the hop named must be the one that was in flight, not one never dialled"
    );
    assert_eq!(
        attempted.into_inner(),
        vec![addresses[0]],
        "an expired budget must not dial the rest of the list"
    );
}

/// With the budget disabled every address is tried, and the last failure is what travels out.
#[tokio::test]
async fn a_disabled_budget_tries_every_address() {
    let addresses = [address("192.0.2.1:443"), address("192.0.2.2:443")];
    let attempted = std::cell::RefCell::new(Vec::new());

    let failure = connect_any_with(&addresses, None, |address| {
        attempted.borrow_mut().push(address);
        async move { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) }
    })
    .await
    .expect_err("every address refuses");

    assert_eq!(attempted.into_inner(), addresses);
    assert_eq!(failure.error.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(failure.next_hop, Some(addresses[1]));
}

/// An empty list has no hop to name, and must not be reported as a timeout.
#[tokio::test]
async fn an_empty_address_list_names_no_hop() {
    let failure = tokio::time::timeout(
        Duration::from_secs(5),
        connect_any_with(&[], Some(Duration::from_secs(10)), |_| {
            std::future::pending::<io::Result<TcpStream>>()
        }),
    )
    .await
    .expect("an empty list needs no waiting at all")
    .expect_err("there is nothing to connect to");

    assert_eq!(failure.error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(failure.next_hop, None);
}

/// The attempt that did not win is dropped, and dropping it closes its socket, with nothing written
/// on it.
///
/// Two real loopback listeners on the real clock. A wrapper around `TcpStream::connect` holds the
/// dial to the first: its handshake is done in the kernel, and the walk is not told, so to the walk
/// it is an attempt that has not answered. The walk starts the second address after the delay and
/// connects to it. The first listener then accepts the connection the kernel completed and reads
/// end of stream from it.
#[tokio::test]
async fn the_attempt_that_did_not_win_is_closed() {
    use tokio::io::AsyncReadExt;

    let wait = Duration::from_secs(5);
    let first = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let second = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addresses = [
        first.local_addr().expect("address"),
        second.local_addr().expect("address"),
    ];
    let held = addresses[0];

    let walk = tokio::time::timeout(
        wait,
        connect_any_with(
            &addresses,
            Some(Duration::from_secs(10)),
            |address| async move {
                let tcp = TcpStream::connect(address).await;
                if address == held {
                    std::future::pending::<()>().await;
                }
                tcp
            },
        ),
    )
    .await
    .expect("the second address is started after the delay");
    let Ok(tcp) = walk else {
        panic!("the second address answers");
    };
    assert_eq!(tcp.peer_addr().ok(), Some(addresses[1]));

    let (mut dropped, _) = tokio::time::timeout(wait, first.accept())
        .await
        .expect("the first handshake was completed by the kernel")
        .expect("accept");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(wait, dropped.read(&mut byte))
        .await
        .expect("the dropped attempt's socket is still open")
        .expect("a closed socket reads as end of stream");
    assert_eq!(read, 0, "something was written on the attempt that lost");
}

// -----------------------------------------------------------------------
// The other family
// -----------------------------------------------------------------------
//
// The other family's lookup behind the first addresses, through `Lab::tcp`, which runs the tunnels'
// own resolution before the walk: when it is waited for, when its addresses join the list, and what
// a lookup that gives nothing leaves.

/// Row 1: a name with both families whose preferred address connects waits for the preferred answer
/// and not for the other one.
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

/// Row 2: a name with the preferred family only waits for that family's answer, however long the
/// other takes to say it has none.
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

/// Row 3: a name with the other family only is dialled on that family once it answers. Both lookups
/// ran at once, so the wait is the longer of the two and not their sum.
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

/// Added row: with the shared allowance used up the other family's lookup is not started beside the
/// preferred one, and a name with only the other family still resolves, one lookup later.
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

/// Row 4: a lookup already running is waited for beside the first attempt, and when it answers
/// while the first of two preferred addresses is in flight, its addresses join the list and start
/// as if both families had been one list from the start (D128).
///
/// The reference is [`first_reachable`] over the four addresses known from the start, on the same
/// paused clock.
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

/// Row 4 without a spare lookup slot: the other family's lookup is started, on a slot taken the
/// normal way, once every preferred address has been started, and not before. Its addresses start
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

/// A lookup that was never started, behind a single preferred address that never answers, is
/// started beside that address at once. Its address starts at the later of the delay after the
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

/// The other family's answer starts nothing while [`MAX_ATTEMPTS_IN_FLIGHT`] attempts are in
/// flight, although the delay since the last start has long passed.
///
/// Four preferred addresses that never answer are in flight from 750 ms. The other family's lookup,
/// running since resolution, answers at 2 s. Its address joins the list and is not started: the
/// bound holds at every moment the walk looks, not only when the delay ends.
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

/// `waited` is the time the walk spent on the other family's lookup with no attempt in flight, and
/// no other time. The lookup runs beside both preferred attempts, from 0 to 400 ms, and that is not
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

/// Row 4 when the other family gives nothing: a lookup that fails, or one that runs out of the
/// budget, adds no address, and the tunnel reports its last connect failure. The time spent waiting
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

// -----------------------------------------------------------------------
// The addresses that did not answer (D134)
// -----------------------------------------------------------------------
//
// Which attempts the walk reports as silent, how the addresses the table remembers are ordered and
// how long the next address waits behind one. The table's own rules are tested in `slow.rs`.

/// An address that was overtaken after [`CONNECT_ATTEMPT_DELAY`] is remembered, and the next walk
/// over the same target tries it after the target's other address. That walk connects at once,
/// without waiting the delay on the address that did not answer (D134).
#[tokio::test(start_paused = true)]
async fn an_address_overtaken_after_the_delay_is_tried_last_by_the_next_walk() {
    let lab = new_lab();
    let plan = |address| {
        if address == at("192.0.2.1") {
            Dial::Silent
        } else {
            Dial::Connects(ms(0))
        }
    };

    let first = lab
        .walk(&["192.0.2.1", "192.0.2.2"], Some(ms(10_000)), plan)
        .await;
    assert_eq!(reached(&first), at("192.0.2.2"));
    assert_eq!(first.silent, vec![at("192.0.2.1")]);
    assert_eq!(first.reached, Some(at("192.0.2.2")));

    let second = lab
        .walk(&["192.0.2.1", "192.0.2.2"], Some(ms(10_000)), plan)
        .await;
    assert_eq!(reached(&second), at("192.0.2.2"));
    assert_eq!(second.attempts, 1);
    assert_eq!(second.addresses, vec![at("192.0.2.2"), at("192.0.2.1")]);
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("192.0.2.2"), ms(250)),
            (at("192.0.2.2"), ms(250)),
        ]
    );
    assert_eq!(lab.now(), ms(250), "the second walk waited for nothing");
}

/// An attempt that failed costs no wait, and one overtaken less than [`CONNECT_ATTEMPT_DELAY`]
/// after it started had not had the time to answer, so neither is remembered (D134).
///
/// The first address refuses at 100 ms, so the second starts then and answers at 400 ms. The third
/// starts at 350 ms and is overtaken 50 ms later.
#[tokio::test(start_paused = true)]
async fn an_address_that_failed_or_was_overtaken_inside_the_delay_is_not_remembered() {
    let lab = new_lab();
    let walk = lab
        .walk(
            &["192.0.2.1", "192.0.2.2", "192.0.2.3"],
            Some(ms(10_000)),
            |address| match address.ip().to_string().as_str() {
                "192.0.2.1" => Dial::Refuses(ms(100)),
                "192.0.2.2" => Dial::Connects(ms(300)),
                _ => Dial::Silent,
            },
        )
        .await;

    assert_eq!(reached(&walk), at("192.0.2.2"));
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("192.0.2.2"), ms(100)),
            (at("192.0.2.3"), ms(350)),
        ]
    );
    assert_eq!(walk.silent, Vec::<SocketAddr>::new());
    assert_eq!(lab.slow.len(), 0);
}

/// An address in flight for at least [`CONNECT_ATTEMPT_DELAY`] when the budget ends is remembered,
/// and the next walk tries it last. One started less than the delay before the budget ended is not
/// (D134).
#[tokio::test(start_paused = true)]
async fn an_address_in_flight_when_the_budget_ends_is_remembered() {
    // The second address starts at 250 ms and is in flight for exactly the delay when the budget
    // ends at 500 ms.
    let lab = new_lab();
    let exact = lab
        .walk(&["192.0.2.1", "192.0.2.2"], Some(ms(500)), |_| Dial::Silent)
        .await;
    assert_eq!(failure(&exact).error.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(exact.silent, vec![at("192.0.2.1"), at("192.0.2.2")]);

    // The third starts at 500 ms and is in flight for 150 ms when the budget ends at 650 ms.
    let lab = new_lab();
    let three = ["192.0.2.1", "192.0.2.2", "192.0.2.3"];
    let first = lab.walk(&three, Some(ms(650)), |_| Dial::Silent).await;
    assert_eq!(first.attempts, 3);
    assert_eq!(first.silent, vec![at("192.0.2.1"), at("192.0.2.2")]);
    assert_eq!(lab.slow.since(at("192.0.2.3")), None);

    let second = lab
        .walk(&three, Some(ms(650)), |_| Dial::Connects(ms(0)))
        .await;
    assert_eq!(reached(&second), at("192.0.2.3"));
    assert_eq!(
        second.addresses,
        vec![at("192.0.2.3"), at("192.0.2.1"), at("192.0.2.2")],
        "the addresses that did not answer went last"
    );
    assert_eq!(lab.dialled()[3..], [(at("192.0.2.3"), ms(650))]);
}

/// A target whose only address is remembered is dialled at once, as if nothing were remembered: the
/// memory only orders, and skips nothing (D134). On the first silent walk before it is remembered,
/// the lone address is hedged once at [`SINGLE_ADDRESS_RETRY_DELAY`] and recorded once in `silent`;
/// on a subsequent walk while it is remembered, it is dialled once with no hedge (D171).
#[tokio::test(start_paused = true)]
async fn a_target_whose_only_address_is_remembered_is_dialled_at_once() {
    let lab = new_lab();
    let first = lab
        .walk(&["192.0.2.1"], Some(ms(1_000)), |_| Dial::Silent)
        .await;
    assert_eq!(first.attempts, 2);
    assert_eq!(first.silent, vec![at("192.0.2.1")]);
    assert_eq!(lab.slow.since(at("192.0.2.1")), Some(ms(0)));

    // While remembered as slow, a silent walk dials it once at once and does not hedge.
    let second = lab
        .walk(&["192.0.2.1"], Some(ms(1_000)), |_| Dial::Silent)
        .await;
    assert_eq!(second.attempts, 1);
    assert_eq!(second.silent, vec![at("192.0.2.1")]);

    let walk = lab
        .walk(&["192.0.2.1"], Some(ms(1_000)), |_| Dial::Connects(ms(0)))
        .await;
    assert_eq!(reached(&walk), at("192.0.2.1"));
    assert_eq!(walk.attempts, 1);
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("192.0.2.1"), SINGLE_ADDRESS_RETRY_DELAY),
            (at("192.0.2.1"), ms(1_000)),
            (at("192.0.2.1"), ms(2_000)),
        ]
    );
    assert_eq!(lab.now(), ms(2_000));
}

/// With every address remembered, the walk keeps resolution order, and each attempt on a remembered
/// address makes the next address wait [`REMEMBERED_ATTEMPT_DELAY`] and not the full delay (D134).
#[tokio::test(start_paused = true)]
async fn every_address_remembered_keeps_resolution_order() {
    let lab = new_lab();
    let three = ["192.0.2.1", "192.0.2.2", "192.0.2.3"];
    let first = lab.walk(&three, Some(ms(1_000)), |_| Dial::Silent).await;
    assert_eq!(
        first.silent,
        vec![at("192.0.2.1"), at("192.0.2.2"), at("192.0.2.3")]
    );

    let walk = lab
        .walk(&three, Some(ms(10_000)), |address| {
            if address == at("192.0.2.3") {
                Dial::Connects(ms(0))
            } else {
                Dial::Silent
            }
        })
        .await;
    assert_eq!(reached(&walk), at("192.0.2.3"));
    assert_eq!(
        lab.dialled()[3..],
        [
            (at("192.0.2.1"), ms(1_000)),
            (at("192.0.2.2"), ms(1_100)),
            (at("192.0.2.3"), ms(1_200)),
        ]
    );
}

/// A target whose one preferred address is remembered, with a working address in the other family:
/// the remembered address still starts first, because it is the only one known then, and the other
/// family's address starts [`REMEMBERED_ATTEMPT_DELAY`] after it and not [`CONNECT_ATTEMPT_DELAY`]
/// after it (D134).
///
/// The other family answers at 20 ms, inside the shorter delay, so the delay and not the lookup
/// decides when its address starts. The remembered address was in flight for 130 ms when the other
/// answered, which is under the full delay, so its entry keeps its time.
#[tokio::test(start_paused = true)]
async fn the_address_after_a_remembered_one_waits_the_shorter_delay() {
    let lab = Lab::new(
        Answer::Addresses(ms(0), vec!["192.0.2.1"]),
        Answer::Addresses(ms(20), vec!["2001:db8::1"]),
        Answer::Never,
    );
    lab.slow.record(at("192.0.2.1"));

    let (walk, _) = lab
        .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |address| {
            if address == at("2001:db8::1") {
                Dial::Connects(ms(30))
            } else {
                Dial::Silent
            }
        })
        .await;

    assert_eq!(reached(&walk), at("2001:db8::1"));
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("2001:db8::1"), REMEMBERED_ATTEMPT_DELAY),
        ]
    );
    assert_eq!(lab.now(), REMEMBERED_ATTEMPT_DELAY + ms(30));
    assert!(walk.silent.is_empty());
    assert_eq!(
        lab.slow.since(at("192.0.2.1")),
        Some(REMEMBERED_ATTEMPT_DELAY + ms(30))
    );
}

/// An address that is not remembered keeps the full delay behind it, whatever the address that
/// follows it is (D134).
#[tokio::test(start_paused = true)]
async fn the_address_after_one_not_remembered_waits_the_full_delay() {
    let lab = new_lab();
    lab.slow.record(at("192.0.2.2"));

    let walk = lab
        .walk(&["192.0.2.2", "192.0.2.1"], Some(ms(10_000)), |address| {
            if address == at("192.0.2.2") {
                Dial::Connects(ms(0))
            } else {
                Dial::Silent
            }
        })
        .await;

    assert_eq!(reached(&walk), at("192.0.2.2"));
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("192.0.2.2"), CONNECT_ATTEMPT_DELAY),
        ]
    );
}

/// The other family's addresses join by the same rule: every address not started yet is ordered
/// again, so a remembered address of the preferred family waits behind the other family's addresses
/// that are not remembered. An address already started does not move (D134).
///
/// `192.0.2.2` and `2001:db8::1` are remembered. The first preferred address starts at once. The
/// other family answers at 100 ms, beside it, and the three not started are ordered `2001:db8::2`,
/// `192.0.2.2`, `2001:db8::1`. The last starts 100 ms after the remembered address before it, and
/// the others a full delay apart.
#[tokio::test(start_paused = true)]
async fn the_later_familys_addresses_are_ordered_by_the_same_rule() {
    let lab = Lab::new(
        Answer::Addresses(ms(0), vec!["192.0.2.1", "192.0.2.2"]),
        Answer::Addresses(ms(100), vec!["2001:db8::1", "2001:db8::2"]),
        Answer::Never,
    );
    lab.slow.record(at("192.0.2.2"));
    lab.slow.record(at("2001:db8::1"));

    let (walk, _) = lab
        .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |_| Dial::Silent)
        .await;

    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("2001:db8::2"), ms(250)),
            (at("192.0.2.2"), ms(500)),
            (at("2001:db8::1"), ms(600)),
        ]
    );
    assert_eq!(
        walk.addresses,
        vec![
            at("192.0.2.1"),
            at("2001:db8::2"),
            at("192.0.2.2"),
            at("2001:db8::1"),
        ]
    );
}

/// An address moved behind another is reported once per walk, although the list is ordered again
/// when the other family joins. One already behind every address that is not remembered is not
/// moved, and is reported only when an address that joins comes ahead of it (D134).
#[test]
fn each_moved_address_is_reported_once_per_walk() {
    let remembered = |address: SocketAddr| {
        [at("192.0.2.1"), at("192.0.2.3")]
            .contains(&address)
            .then_some(ms(5))
    };
    let mut moved = Vec::new();

    let mut list = vec![at("192.0.2.1"), at("192.0.2.2"), at("192.0.2.3")];
    hold_back(&mut list, &remembered, &mut moved);
    assert_eq!(
        list,
        vec![at("192.0.2.2"), at("192.0.2.1"), at("192.0.2.3")]
    );
    assert_eq!(moved, vec![at("192.0.2.1")]);

    // The first address has started, and another family joins.
    list.push(at("2001:db8::1"));
    hold_back(&mut list[1..], &remembered, &mut moved);
    assert_eq!(
        list,
        vec![
            at("192.0.2.2"),
            at("2001:db8::1"),
            at("192.0.2.1"),
            at("192.0.2.3"),
        ]
    );
    assert_eq!(moved, vec![at("192.0.2.1"), at("192.0.2.3")]);

    // Every address remembered: nothing moves, nothing is reported.
    let mut all = vec![at("192.0.2.3"), at("192.0.2.1")];
    let mut none = Vec::new();
    hold_back(&mut all, &remembered, &mut none);
    assert_eq!(all, vec![at("192.0.2.3"), at("192.0.2.1")]);
    assert!(none.is_empty());
}

/// `hold_back` evaluates `remembered` in a single pass: zero calls for `len <= 1` and at most one
/// call per address otherwise, regardless of whether none, some, or all addresses are remembered.
#[test]
fn hold_back_queries_remembered_at_most_once_per_address() {
    use std::cell::Cell;

    let count = Cell::new(0usize);
    let mut moved = Vec::new();

    // Single address: zero queries.
    let mut single = vec![at("192.0.2.1")];
    hold_back(
        &mut single,
        &|_| {
            count.set(count.get() + 1);
            Some(ms(1))
        },
        &mut moved,
    );
    assert_eq!(count.get(), 0);

    // None remembered: one query per address.
    let mut none_list = vec![at("192.0.2.1"), at("192.0.2.2"), at("192.0.2.3")];
    hold_back(
        &mut none_list,
        &|_| {
            count.set(count.get() + 1);
            None
        },
        &mut moved,
    );
    assert_eq!(count.get(), 3);
    assert_eq!(
        none_list,
        vec![at("192.0.2.1"), at("192.0.2.2"), at("192.0.2.3")]
    );

    // Some remembered: still one query per address, with remembered addresses moved behind.
    count.set(0);
    let mut mixed = vec![at("192.0.2.1"), at("192.0.2.2"), at("192.0.2.3")];
    hold_back(
        &mut mixed,
        &|addr| {
            count.set(count.get() + 1);
            (addr == at("192.0.2.1")).then_some(ms(10))
        },
        &mut moved,
    );
    assert_eq!(count.get(), 3);
    assert_eq!(
        mixed,
        vec![at("192.0.2.2"), at("192.0.2.3"), at("192.0.2.1")]
    );

    // All remembered: one query per address, order preserved.
    count.set(0);
    let mut all = vec![at("192.0.2.1"), at("192.0.2.2"), at("192.0.2.3")];
    hold_back(
        &mut all,
        &|_| {
            count.set(count.get() + 1);
            Some(ms(10))
        },
        &mut moved,
    );
    assert_eq!(count.get(), 3);
    assert_eq!(all, vec![at("192.0.2.1"), at("192.0.2.2"), at("192.0.2.3")]);
}

/// `first_reachable_then` sits inside `establish` inside `Box::pin(serve(...))`, so its future
/// frame must stay compact even with stack-pinned primary attempt, `later`, and reused timer.
#[test]
fn first_reachable_then_future_stays_compact() {
    let fut = first_reachable_then(
        vec![at("192.0.2.1")],
        Some(Later {
            started: true,
            addresses: std::future::ready(Vec::new()),
        }),
        Some(Duration::from_secs(10)),
        |_addr| std::future::ready(Ok::<(), std::io::Error>(())),
        || Some(()),
        nothing_remembered,
        "connect failed",
    );
    let size = std::mem::size_of_val(&fut);
    assert!(
        size <= 640,
        "first_reachable_then future grew to {size} bytes (limit 640)"
    );
}

// -----------------------------------------------------------------------
// Single-address SYN-loss hedge (D171)
// -----------------------------------------------------------------------

/// A lone non-remembered address whose first dial is silent gets one parallel retry after
/// [`SINGLE_ADDRESS_RETRY_DELAY`]. When that retry connects, the walk finishes with `attempts == 2`
/// and `silent` empty (the address itself just answered), returns the spare slot, and drops the
/// original silent dial immediately.
#[tokio::test(start_paused = true)]
async fn a_silent_single_address_is_hedged_once_after_the_retry_delay() {
    use std::cell::Cell;

    let lab = new_lab();
    let calls = Cell::new(0usize);
    let walk = lab
        .walk(&["192.0.2.1"], Some(ms(10_000)), |_| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                Dial::Silent
            } else {
                Dial::Connects(ms(40))
            }
        })
        .await;

    assert_eq!(reached(&walk), at("192.0.2.1"));
    assert_eq!(walk.attempts, 2);
    assert_eq!(walk.reached, Some(at("192.0.2.1")));
    assert!(walk.silent.is_empty());
    assert_eq!(lab.slow.len(), 0);
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("192.0.2.1"), SINGLE_ADDRESS_RETRY_DELAY),
        ]
    );
    assert_eq!(
        lab.ended(),
        vec![(at("192.0.2.1"), ms(390)), (at("192.0.2.1"), ms(390))],
        "the original silent dial must be dropped when the hedge answers"
    );
    assert_eq!(lab.now(), ms(390));
    assert_eq!((lab.spares.most(), lab.spares.held()), (1, 0));
}

/// A lone address that answers one millisecond before [`SINGLE_ADDRESS_RETRY_DELAY`] starts only
/// one attempt and asks for no spare slot.
#[tokio::test(start_paused = true)]
async fn a_single_address_answering_before_the_retry_delay_is_not_hedged() {
    let lab = new_lab();
    let after = SINGLE_ADDRESS_RETRY_DELAY - ms(1);
    let walk = lab
        .walk(&["192.0.2.1"], Some(ms(10_000)), |_| Dial::Connects(after))
        .await;

    assert_eq!(reached(&walk), at("192.0.2.1"));
    assert_eq!(walk.attempts, 1);
    assert_eq!(lab.dialled(), vec![(at("192.0.2.1"), ms(0))]);
    assert_eq!(lab.now(), after);
    assert_eq!((lab.spares.most(), lab.spares.held()), (0, 0));
}

/// A lone address that fails fast before [`SINGLE_ADDRESS_RETRY_DELAY`] returns that failure
/// immediately with one attempt and never hedges.
#[tokio::test(start_paused = true)]
async fn a_single_address_failing_fast_is_not_hedged() {
    let lab = new_lab();
    let walk = lab
        .walk(&["192.0.2.1"], Some(ms(10_000)), |_| Dial::Refuses(ms(20)))
        .await;

    let err = failure(&walk);
    assert_eq!(err.error.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(err.next_hop, Some(at("192.0.2.1")));
    assert_eq!(walk.attempts, 1);
    assert_eq!(lab.dialled(), vec![(at("192.0.2.1"), ms(0))]);
    assert_eq!(lab.now(), ms(20));
    assert_eq!((lab.spares.most(), lab.spares.held()), (0, 0));
}

/// When the primary family yields one address and the other family lookup is still running:
/// - if the other family returns empty at 20 ms, the lone address is hedged at 350 ms;
/// - if the other family returns empty late at 400 ms while the first attempt is still silent, the
///   lone address is hedged immediately at 400 ms (not before `later` finishes, and not waiting a
///   fresh 350 ms past 400 ms);
/// - if the other family returns an address at 20 ms, standard multi-address 250 ms staggering
///   dials the other family's address at 250 ms and no same-address hedge fires.
#[tokio::test(start_paused = true)]
async fn single_address_hedge_coordinates_with_the_other_family_lookup() {
    use std::cell::Cell;

    // Empty other family at 20 ms -> hedge at 350 ms.
    let lab = Lab::new(
        Answer::Addresses(ms(0), vec!["192.0.2.1"]),
        Answer::NoData(ms(20)),
        Answer::Never,
    );
    let calls = Cell::new(0usize);
    let (walk, _) = lab
        .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |_| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                Dial::Silent
            } else {
                Dial::Connects(ms(10))
            }
        })
        .await;
    assert_eq!(reached(&walk), at("192.0.2.1"));
    assert_eq!(walk.attempts, 2);
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("192.0.2.1"), SINGLE_ADDRESS_RETRY_DELAY),
        ]
    );
    assert_eq!(lab.now(), ms(360));

    // Empty other family late at 400 ms -> hedge immediately at 400 ms.
    let lab = Lab::new(
        Answer::Addresses(ms(0), vec!["192.0.2.1"]),
        Answer::NoData(ms(400)),
        Answer::Never,
    );
    let calls = Cell::new(0usize);
    let (walk, _) = lab
        .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |_| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                Dial::Silent
            } else {
                Dial::Connects(ms(10))
            }
        })
        .await;
    assert_eq!(reached(&walk), at("192.0.2.1"));
    assert_eq!(walk.attempts, 2);
    assert_eq!(
        lab.dialled(),
        vec![(at("192.0.2.1"), ms(0)), (at("192.0.2.1"), ms(400))]
    );
    assert_eq!(lab.now(), ms(410));

    // Non-empty other family at 20 ms -> normal 250 ms stagger, no same-address hedge.
    let lab = Lab::new(
        Answer::Addresses(ms(0), vec!["192.0.2.1"]),
        Answer::Addresses(ms(20), vec!["2001:db8::1"]),
        Answer::Never,
    );
    let (walk, _) = lab
        .tcp(IpFamilyPreference::Ipv4, Some(ms(10_000)), |address| {
            if address == at("2001:db8::1") {
                Dial::Connects(ms(150))
            } else {
                Dial::Silent
            }
        })
        .await;
    assert_eq!(reached(&walk), at("2001:db8::1"));
    assert_eq!(walk.attempts, 2);
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("2001:db8::1"), CONNECT_ATTEMPT_DELAY),
        ]
    );
    assert_eq!(lab.now(), ms(400));
}

/// Without a spare slot no single-address hedge starts, and the walk asks again after another
/// [`SINGLE_ADDRESS_RETRY_DELAY`] so a slot freed in the meantime is used on the next wake.
#[tokio::test(start_paused = true)]
async fn single_address_hedge_respects_spare_slot_availability() {
    use std::cell::Cell;

    // `no_spare_slot` never grants a slot, so a silent lone address is dialled only once.
    let lab = new_lab();
    let walk = first_reachable_then(
        vec![at("192.0.2.1")],
        None::<Later<std::future::Ready<Vec<SocketAddr>>>>,
        Some(ms(1_000)),
        lab.dialler(|_| Dial::Silent),
        no_spare_slot,
        nothing_remembered,
        "test",
    )
    .await;
    assert_eq!(failure(&walk).error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(walk.attempts, 1);
    assert_eq!(lab.dialled(), vec![(at("192.0.2.1"), ms(0))]);

    // Exhausted spares at 350 ms, then one slot becomes free at 500 ms -> retries at 700 ms.
    let lab = new_lab();
    lab.spares.set_cap(0);
    let calls = Cell::new(0usize);
    let (walk, ()) = tokio::join!(
        lab.walk(&["192.0.2.1"], Some(ms(10_000)), |_| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                Dial::Silent
            } else {
                Dial::Connects(ms(20))
            }
        }),
        async {
            tokio::time::sleep(ms(500)).await;
            lab.spares.set_cap(1);
        },
    );

    assert_eq!(reached(&walk), at("192.0.2.1"));
    assert_eq!(walk.attempts, 2);
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("192.0.2.1"), SINGLE_ADDRESS_RETRY_DELAY * 2),
        ]
    );
    assert_eq!(lab.now(), ms(720));
    assert_eq!((lab.spares.most(), lab.spares.held()), (1, 0));
}

/// When one of the two in-flight attempts on a hedged single address fails, the spare slot is
/// released immediately, no second hedge starts, and the surviving attempt continues until it
/// answers (and if the original attempt wins after the hedge starts, `silent` remains empty).
#[tokio::test(start_paused = true)]
async fn single_address_hedge_fires_at_most_once_and_releases_spare_on_failure() {
    use std::cell::Cell;

    // Hedge fails at 400 ms (50 ms after starting); original attempt answers at 1,000 ms.
    let lab = new_lab();
    let calls = Cell::new(0usize);
    let (walk, held_after_fail) = tokio::join!(
        lab.walk(&["192.0.2.1"], Some(ms(10_000)), |_| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                Dial::Connects(ms(1_000))
            } else {
                Dial::Refuses(ms(50))
            }
        }),
        async {
            tokio::time::sleep(ms(450)).await;
            lab.spares.held()
        },
    );
    assert_eq!(held_after_fail, 0, "spare slot must be returned on failure");
    assert_eq!(reached(&walk), at("192.0.2.1"));
    assert_eq!(walk.attempts, 2, "must not spawn a second hedge");
    assert!(walk.silent.is_empty());
    assert_eq!(
        lab.dialled(),
        vec![
            (at("192.0.2.1"), ms(0)),
            (at("192.0.2.1"), SINGLE_ADDRESS_RETRY_DELAY),
        ]
    );
    assert_eq!(lab.now(), ms(1_000));
    assert_eq!((lab.spares.most(), lab.spares.held()), (1, 0));

    // Original attempt answers at 400 ms while the hedge is still in flight -> hedge is dropped
    // and `silent` stays empty.
    let lab = new_lab();
    let calls = Cell::new(0usize);
    let walk = lab
        .walk(&["192.0.2.1"], Some(ms(10_000)), |_| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                Dial::Connects(ms(400))
            } else {
                Dial::Silent
            }
        })
        .await;
    assert_eq!(reached(&walk), at("192.0.2.1"));
    assert_eq!(walk.attempts, 2);
    assert!(walk.silent.is_empty());
    assert_eq!(
        lab.ended(),
        vec![(at("192.0.2.1"), ms(400)), (at("192.0.2.1"), ms(400))]
    );
    assert_eq!((lab.spares.most(), lab.spares.held()), (1, 0));
}
