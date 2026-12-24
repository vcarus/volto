use super::*;

/// The resolver budget, tested as the thing it is: an accounting rule.
///
/// Nothing here resolves a name. What the rule has to survive is a connection that never gives its
/// slots back, and that is a resolver no test can conjure on demand: a real one always answers
/// eventually. So the permits are held directly and the questions asked of them are the two the
/// design makes: can one connection take everything, and is a connection that arrives after it has
/// tried still able to resolve anything at all. The end-to-end version, with an injected resolver
/// that really does hang, is `tests/it_resolver_pool.rs` (D90).
mod resolver_budget {
    use super::*;

    /// The value `future` has *without waiting*, or `None` if it would wait. Dropping the future on
    /// `None` releases whatever it took on the way, which is what makes a would-wait probe safe to
    /// repeat.
    fn ready<F: Future>(future: F) -> Option<F::Output> {
        crate::tunnel::poll_once(std::pin::pin!(future))
    }

    /// Holds `count` lookup slots on `resolver`, asserting it could.
    fn hold(resolver: &ConnectionResolver, count: usize) -> Vec<LookupSlot> {
        (0..count)
            .map(|held| {
                ready(resolver.acquire())
                    .unwrap_or_else(|| panic!("slot {held} of {count} was refused"))
            })
            .collect()
    }

    #[test]
    fn a_connection_may_hold_its_reserved_slot_plus_a_burst() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let resolver = budget.per_connection();

        let held = hold(&resolver, BURST_LOOKUPS + 1);

        assert!(
            ready(resolver.acquire()).is_none(),
            "a connection took more than its reserved slot and {BURST_LOOKUPS} burst"
        );
        drop(held);
    }

    /// The guarantee: no number of hostile connections can starve a new one.
    ///
    /// The shared allowance is drained by connections that never let go, which is what a client
    /// aiming at black-holed names does to the blocking pool. A connection arriving after that
    /// still resolves, serially, on the slot that was never theirs to take.
    #[test]
    fn a_new_connection_still_has_a_slot_when_the_shared_allowance_is_gone() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);

        let _held = drain_shared(&budget);

        let victim = budget.per_connection();
        let slot = ready(victim.acquire());
        assert!(slot.is_some(), "a fresh connection was left with no slot");

        // And exactly one: the guarantee is progress, not parallelism.
        assert!(
            ready(victim.acquire()).is_none(),
            "the reserved slot was not the only thing left"
        );
    }

    /// A lookup parked on the shared queue takes the reserved slot when it frees.
    ///
    /// The case an entry-time check alone cannot cover: during an attack the shared allowance never
    /// comes back, and a connection's second concurrent lookup parks while its first, on the
    /// reserved slot, finishes in milliseconds. "Serial at worst" means the parked lookup runs
    /// then, on the slot its own connection just freed, not that it waits out `connect_timeout`
    /// beside an idle slot.
    #[test]
    fn a_parked_lookup_takes_the_reserved_slot_when_it_frees() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let _held = drain_shared(&budget);
        assert_eq!(
            budget.shared.available_permits(),
            0,
            "the shared allowance was not actually exhausted"
        );

        let victim = budget.per_connection();
        let first = ready(victim.acquire()).expect("the reserved slot starts free");

        let mut second = std::pin::pin!(victim.acquire());
        assert!(
            crate::tunnel::poll_once(second.as_mut()).is_none(),
            "a second lookup had a slot with the allowance gone and the reserved slot held"
        );

        drop(first);
        assert!(
            crate::tunnel::poll_once(second.as_mut()).is_some(),
            "a parked lookup did not take the reserved slot its own connection freed"
        );
    }

    #[test]
    fn a_finished_lookup_gives_its_slot_back() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let resolver = budget.per_connection();

        let held = hold(&resolver, BURST_LOOKUPS + 1);
        let shared_before = budget.shared.available_permits();
        drop(held);

        assert_eq!(
            budget.shared.available_permits(),
            shared_before + BURST_LOOKUPS,
            "the shared allowance did not come back"
        );
        assert!(
            ready(resolver.acquire()).is_some(),
            "the connection could not resolve again after its lookups finished"
        );
    }

    /// An IP literal costs nothing, because it blocks nothing.
    ///
    /// Asserted without a runtime at all: [`System::spawn`] would reach the blocking pool, and
    /// reaching it from here panics. So a literal answered by a single poll is a literal that never
    /// went near a thread, with every slot this connection has already held.
    #[test]
    fn an_ip_literal_needs_no_slot() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let resolver = budget.per_connection();
        let _held = hold(&resolver, BURST_LOOKUPS + 1);

        let resolved = ready(resolver.lookup("192.0.2.1", 443))
            .expect("a literal must not wait for a slot")
            .expect("a literal resolves");

        assert_eq!(resolved, vec!["192.0.2.1:443".parse().unwrap()]);
    }

    /// A whole connection's worth of lookups giving up at once leaves the budget exactly as it
    /// found it.
    ///
    /// This is the shape a resumed VM produces, and the reason it is worth a test of its own: on a
    /// live migration every `connect_timeout` in the process expires in the same instant, so every
    /// parked [`ConnectionResolver::acquire`] is dropped together rather than one at a time. A
    /// parked one is not empty-handed: it holds a burst permit while it queues on the shared
    /// allowance, and it is simultaneously queued on the reserved slot. So a drop that gave back
    /// only part of that would erode the budget one mass expiry at a time until no connection could
    /// resolve anything.
    ///
    /// A lookup that has already reached the blocking pool keeps its slot on purpose
    /// ([`System::spawn`]). What is proved here is the other half: a lookup that never got a slot
    /// keeps no claim on one.
    #[test]
    fn lookups_that_all_give_up_at_once_give_back_everything_they_held() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);

        // The shared allowance gone, the way an attack leaves it.
        let _held = drain_shared(&budget);

        let victim = budget.per_connection();
        // The reserved slot is taken, so everything below has to queue.
        let reserved = ready(victim.acquire()).expect("the reserved slot starts free");
        assert_eq!(victim.burst.available_permits(), BURST_LOOKUPS);

        let mut parked: Vec<_> = (0..BURST_LOOKUPS)
            .map(|_| Box::pin(victim.acquire()))
            .collect();
        for (nth, lookup) in parked.iter_mut().enumerate() {
            assert!(
                crate::tunnel::poll_once(lookup.as_mut()).is_none(),
                "lookup {nth} had a slot with the allowance gone and the reserved slot held"
            );
        }
        assert_eq!(
            victim.burst.available_permits(),
            0,
            "a parked lookup is meant to be holding its burst permit while it queues"
        );

        // Every one of them gives up in the same instant.
        drop(parked);

        assert_eq!(
            victim.burst.available_permits(),
            BURST_LOOKUPS,
            "burst permits were left behind by lookups that gave up"
        );
        assert_eq!(
            budget.shared.available_permits(),
            0,
            "a lookup that never reached the shared allowance disturbed it"
        );

        // And the reserved slot is still this connection's own, taken by the next lookup the moment
        // the one holding it finishes.
        drop(reserved);
        assert!(
            ready(victim.acquire()).is_some(),
            "the reserved slot did not come back after a mass expiry"
        );
    }

    /// A lookup keeps counting after its connection is gone.
    ///
    /// A slot travels into the blocking thread and outlives the connection that took it whenever
    /// `getaddrinfo` takes longer than the connection lasts. So a peer that opens connections one
    /// after another, takes every slot each one offers and closes it, must still find the server's
    /// total bounded by the pool, however many connections it goes through.
    #[test]
    fn slots_held_past_their_connection_never_exceed_the_pool() {
        const MAX_CONNECTIONS: u32 = 4;
        let budget = ResolverBudget::new(MAX_CONNECTIONS);

        let mut held = Vec::new();
        for _ in 0..2 * (reserved_lookups(MAX_CONNECTIONS) + SHARED_LOOKUPS) {
            let connection = budget.per_connection();
            while let Some(slot) = ready(connection.acquire()) {
                held.push(slot);
            }
            drop(connection);
        }

        let issuable = blocking_pool_size(MAX_CONNECTIONS) - LOOKUP_FREE_THREADS;
        assert!(
            held.len() <= issuable,
            "closed connections hold {} lookup slots against a pool sized for {issuable}",
            held.len()
        );

        // Once those threads return, a new connection resolves again.
        drop(held);
        assert!(
            ready(budget.per_connection().acquire()).is_some(),
            "the allowance did not come back when the lookups finished"
        );
    }

    /// The pool has a thread for every slot the budget can hand out.
    #[test]
    fn the_pool_covers_every_slot_the_budget_can_hand_out() {
        for max_connections in [1, 16, crate::config::DEFAULT_MAX_CONNECTIONS, 4096] {
            let reserved = usize::try_from(max_connections)
                .expect("a u32 fits a usize")
                .min(RESERVED_LOOKUP_CEILING);

            assert!(
                blocking_pool_size(max_connections) >= reserved + SHARED_LOOKUPS,
                "max_connections = {max_connections}"
            );
            assert_eq!(
                blocking_pool_size(max_connections) - reserved - SHARED_LOOKUPS,
                LOOKUP_FREE_THREADS,
                "max_connections = {max_connections}"
            );

            // And the budget built from the same number hands out exactly those slots, whatever
            // connections they belong to.
            let budget = ResolverBudget::new(max_connections);
            assert_eq!(
                budget.reserved.available_permits() + budget.shared.available_permits(),
                reserved + SHARED_LOOKUPS,
                "max_connections = {max_connections}"
            );
        }

        // `max_connections = 0` is "no cap", so there is nothing to size against and the ceiling is
        // the answer.
        assert_eq!(
            blocking_pool_size(0),
            blocking_pool_size(u32::MAX),
            "an uncapped server is sized like one at the ceiling"
        );
        assert_eq!(
            ResolverBudget::new(0).reserved.available_permits(),
            RESERVED_LOOKUP_CEILING,
            "an uncapped server reserves like one at the ceiling"
        );
    }

    /// The shared allowance, all of it held, the way hostile connections that never let go leave
    /// it. Taken in one call rather than through [`hold`], because inside a runtime tokio's
    /// cooperative budget makes the hundred and twenty-ninth acquire wait.
    fn drain_shared(budget: &ResolverBudget) -> OwnedSemaphorePermit {
        let held = budget
            .shared
            .clone()
            .try_acquire_many_owned(u32::try_from(SHARED_LOOKUPS).unwrap())
            .expect("the shared allowance starts whole");
        assert_eq!(budget.shared.available_permits(), 0);
        held
    }

    /// An idle connection has a slot to spare for the other family, and it comes from the shared
    /// allowance, never from the reserved slot.
    #[test]
    fn an_idle_connection_has_a_shared_slot_to_spare() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let resolver = budget.per_connection();

        let spare = resolver
            .spare()
            .expect("an idle connection has a slot to spare");

        assert!(matches!(spare, LookupSlot::Shared { .. }), "{spare:?}");
        assert_eq!(
            resolver.reserved.available_permits(),
            1,
            "a spare slot took the reserved slot"
        );
        assert_eq!(budget.shared.available_permits(), SHARED_LOOKUPS - 1);
    }

    /// The second lookup starts at once only while fewer than half of the connection's burst
    /// permits are in use.
    #[test]
    fn no_slot_is_spare_once_half_the_burst_is_in_use() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let resolver = budget.per_connection();

        // The reserved slot, then one burst permit short of the line.
        let mut held = hold(&resolver, 1 + SPARE_BURST_IN_USE - 1);
        let spare = resolver.spare();
        assert!(
            spare.is_some(),
            "{} burst permits in use left nothing to spare",
            SPARE_BURST_IN_USE - 1
        );
        drop(spare);

        held.extend(hold(&resolver, 1));
        assert!(
            resolver.spare().is_none(),
            "{SPARE_BURST_IN_USE} burst permits in use still gave a spare slot"
        );

        // A lookup that is needed takes its slot exactly as before.
        assert!(ready(resolver.acquire()).is_some());
        drop(held);
    }

    /// With the shared allowance gone nothing is spare, and asking gives back the burst permit it
    /// tried and leaves the reserved slot free.
    #[test]
    fn no_slot_is_spare_when_the_shared_allowance_is_gone() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let _held = drain_shared(&budget);

        let victim = budget.per_connection();
        assert!(victim.spare().is_none(), "a spare slot came from nowhere");
        assert_eq!(
            victim.burst.available_permits(),
            BURST_LOOKUPS,
            "asking for a spare slot kept a burst permit"
        );
        assert!(
            ready(victim.acquire()).is_some(),
            "asking for a spare slot took the reserved slot"
        );
    }

    /// The lookups a stand-in resolver was asked for, in order.
    type Asked = Arc<std::sync::Mutex<Vec<Option<Family>>>>;

    /// A stand-in that records every lookup and answers each family with `answer`, which never
    /// returns for an address of `None`.
    fn stand_in(
        asked: &Asked,
        answer: fn(Option<Family>) -> Option<io::Result<Vec<std::net::IpAddr>>>,
    ) -> StandIn {
        let asked = asked.clone();
        Arc::new(move |_host, family| {
            asked.lock().unwrap().push(family);
            let answer = answer(family);
            Box::pin(async move {
                match answer {
                    Some(answer) => answer,
                    None => std::future::pending().await,
                }
            })
        })
    }

    fn v4_answers_v6_never(family: Option<Family>) -> Option<io::Result<Vec<std::net::IpAddr>>> {
        match family {
            Some(Family::Ipv4) => Some(Ok(vec!["192.0.2.1".parse().unwrap()])),
            _ => None,
        }
    }

    fn both_answer(family: Option<Family>) -> Option<io::Result<Vec<std::net::IpAddr>>> {
        Some(Ok(match family {
            Some(Family::Ipv4) => vec!["192.0.2.1".parse().unwrap()],
            Some(Family::Ipv6) => vec!["2001:db8::1".parse().unwrap()],
            None => vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
        }))
    }

    /// The preferred family is asked alone and answered without waiting for the other, whose lookup
    /// was started beside it.
    #[tokio::test]
    async fn a_family_lookup_asks_one_family_and_starts_the_other_beside_it() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let asked = Asked::default();
        let resolver = budget.per_connection_with(stand_in(&asked, v4_answers_v6_never));
        let mut other = OtherFamily::new("example.test", 443, Family::Ipv6);

        let addresses = resolver
            .lookup_family("example.test", 443, Family::Ipv4, &mut other)
            .await
            .expect("the preferred family answers");

        assert_eq!(addresses, vec!["192.0.2.1:443".parse().unwrap()]);
        assert_eq!(
            *asked.lock().unwrap(),
            vec![Some(Family::Ipv4), Some(Family::Ipv6)]
        );
        assert!(other.is_started());
    }

    /// Without a spare slot the other family is not asked until a tunnel awaits it, and then it
    /// takes a slot the normal way, here the connection's reserved slot.
    #[tokio::test]
    async fn without_a_spare_slot_the_other_family_waits_until_it_is_asked_for() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let _held = drain_shared(&budget);
        let asked = Asked::default();
        let victim = budget.per_connection_with(stand_in(&asked, both_answer));
        let mut other = OtherFamily::new("example.test", 443, Family::Ipv6);

        victim
            .lookup_family("example.test", 443, Family::Ipv4, &mut other)
            .await
            .expect("the preferred family answers on the reserved slot");
        assert_eq!(*asked.lock().unwrap(), vec![Some(Family::Ipv4)]);
        assert!(
            !other.is_started(),
            "a lookup started with no slot to spare"
        );

        let later = other
            .addresses(&victim)
            .await
            .expect("the other family answers once it is asked for");
        assert_eq!(later, vec!["[2001:db8::1]:443".parse().unwrap()]);
        assert_eq!(
            *asked.lock().unwrap(),
            vec![Some(Family::Ipv4), Some(Family::Ipv6)]
        );
    }

    /// A second lookup nobody waits for still holds its slot until the resolver returns, as D90
    /// requires of every lookup.
    #[tokio::test]
    async fn a_second_lookup_holds_its_slot_until_the_resolver_returns() {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let released = std::sync::Mutex::new(Some(released));
        let stand_in: StandIn = Arc::new(move |_host, family| {
            let gate = match family {
                Some(Family::Ipv6) => released.lock().unwrap().take(),
                _ => None,
            };
            Box::pin(async move {
                if let Some(gate) = gate {
                    let _ = gate.await;
                }
                Ok(vec!["192.0.2.1".parse().unwrap()])
            })
        });
        let resolver = budget.per_connection_with(stand_in);
        let mut other = OtherFamily::new("example.test", 443, Family::Ipv6);

        resolver
            .lookup_family("example.test", 443, Family::Ipv4, &mut other)
            .await
            .expect("the preferred family answers");
        drop(other);

        assert_eq!(
            budget.shared.available_permits(),
            SHARED_LOOKUPS - 1,
            "a running lookup gave its slot back when nobody was waiting for it"
        );

        release.send(()).expect("the lookup is still running");
        for _ in 0..100 {
            if budget.shared.available_permits() == SHARED_LOOKUPS {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("the slot did not come back when the lookup returned");
    }
}

/// One family's answer keeps the resolver's order, each address once, of that family alone, with
/// the port set, and skips what it cannot read.
#[test]
fn a_family_list_has_each_address_once_with_its_port() {
    let answers = vec![
        Ok("127.0.0.1:0".parse().unwrap()),
        Ok("[::1]:0".parse().unwrap()),
        Err(io::Error::other("an address of an unknown family")),
        Ok("192.0.2.7:0".parse().unwrap()),
        // glibc's second copy of `localhost` under an IPv4 hint.
        Ok("127.0.0.1:0".parse().unwrap()),
    ];

    assert_eq!(
        kept(answers.into_iter(), 443, Some(Family::Ipv4)),
        vec![
            "127.0.0.1:443".parse::<SocketAddr>().unwrap(),
            "192.0.2.7:443".parse().unwrap(),
        ]
    );
}

/// An answer keeps the first [`MAX_ADDRESSES_PER_FAMILY`] addresses of each family, in order,
/// however many the resolver gave.
#[test]
fn an_answer_keeps_a_bounded_number_of_each_family() {
    let v4 = |index: u32| {
        SocketAddr::new(
            std::net::Ipv4Addr::from_bits(0x0a00_0000 + index).into(),
            443,
        )
    };
    let v6 = |index: u32| {
        SocketAddr::new(
            std::net::Ipv6Addr::from_bits(0x2001_0db8 << 96 | u128::from(index)).into(),
            443,
        )
    };
    let answer = || (0..1000).flat_map(|index| [Ok(v4(index)), Ok(v6(index))]);
    let first = |count: usize, form: fn(u32) -> SocketAddr| -> Vec<SocketAddr> {
        (0..).take(count).map(form).collect()
    };
    let bound = MAX_ADDRESSES_PER_FAMILY;

    let both = kept(answer(), 443, None);
    let (v4s, v6s): (Vec<SocketAddr>, Vec<SocketAddr>) =
        both.into_iter().partition(SocketAddr::is_ipv4);
    assert_eq!(v4s, first(bound, v4));
    assert_eq!(v6s, first(bound, v6));

    assert_eq!(kept(answer(), 443, Some(Family::Ipv6)), first(bound, v6));
}

/// `EAI_NODATA` is "no address in this family" and keeps the resolver's text. Nothing else is, an
/// `ENOENT` from `EAI_SYSTEM` included.
#[test]
fn only_no_data_is_read_as_no_address_in_the_family() {
    let no_data = dns_lookup::LookupError::new(libc::EAI_NODATA);
    let text = no_data.to_string();
    let error = lookup_error(no_data);
    assert!(is_no_data(&error), "{error}");
    assert_eq!(error.to_string(), text);

    for code in [libc::EAI_NONAME, libc::EAI_AGAIN, libc::EAI_FAIL] {
        let error = lookup_error(dns_lookup::LookupError::new(code));
        assert!(!is_no_data(&error), "{code}: {error}");
    }
    assert!(!is_no_data(&io::Error::from_raw_os_error(libc::ENOENT)));
}

/// The real `getaddrinfo`, asked one family of `localhost`: every address is of that family, once,
/// and carries the port. No query leaves the host, because `localhost` comes from `/etc/hosts`. A
/// host whose `/etc/hosts` has no IPv6 line may answer IPv6 with no data.
#[test]
fn localhost_is_asked_one_family_at_a_time() {
    for family in [Family::Ipv4, Family::Ipv6] {
        let addresses = match one_family("localhost", 8080, family) {
            Ok(addresses) => addresses,
            Err(error) if family == Family::Ipv6 && is_no_data(&error) => continue,
            Err(error) => panic!("{family:?}: {error}"),
        };

        assert!(!addresses.is_empty(), "{family:?}");
        for address in &addresses {
            assert!(family.holds(address), "{family:?}: {addresses:?}");
            assert!(address.ip().is_loopback(), "{family:?}: {addresses:?}");
            assert_eq!(address.port(), 8080, "{family:?}: {addresses:?}");
        }
        assert!(each_once(&addresses), "{family:?}: {addresses:?}");
    }
}

/// Whether no address appears twice in `addresses`, wherever the two are.
fn each_once(addresses: &[SocketAddr]) -> bool {
    let unique: std::collections::HashSet<_> = addresses.iter().collect();
    unique.len() == addresses.len()
}

/// The check above sees a repeat wherever it is, not only next to its first copy.
#[test]
fn a_repeat_anywhere_in_the_list_is_seen() {
    let first: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let other: SocketAddr = "127.0.0.2:8080".parse().unwrap();
    assert!(each_once(&[first, other]));
    assert!(!each_once(&[first, first]));
    assert!(!each_once(&[first, other, first]));
}

/// The budgeted lookup with the real `getaddrinfo` behind it.
fn real_resolver() -> ConnectionResolver {
    ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS).per_connection()
}

#[tokio::test]
async fn resolves_ipv4_literals_without_a_resolver() {
    let addresses = real_resolver()
        .lookup("192.0.2.1", 443)
        .await
        .expect("literal resolves");
    assert_eq!(addresses, vec!["192.0.2.1:443".parse().unwrap()]);
}

/// Bare, which is the only form that reaches here: `tunnel::tcp` takes the brackets off an RFC 3986
/// authority and RFC 9298's template never has them. A bracketed literal is a host name with
/// characters no host name may contain, and is left to fail as one.
#[tokio::test]
async fn resolves_bare_ipv6_literals() {
    let bare = real_resolver()
        .lookup("2001:db8::1", 53)
        .await
        .expect("bare literal");
    assert_eq!(bare, vec!["[2001:db8::1]:53".parse().unwrap()]);
}

/// `localhost` through the system resolver, and the slot it held is back once the answer is: the
/// blocking thread drops it before it returns.
#[tokio::test]
async fn resolves_localhost() {
    let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
    let resolver = budget.per_connection();
    let addresses = resolver
        .lookup("localhost", 80)
        .await
        .expect("localhost resolves");
    assert!(
        addresses.iter().all(|address| address.ip().is_loopback()),
        "{addresses:?}"
    );
    assert_eq!(
        resolver.reserved.available_permits(),
        1,
        "the lookup kept its slot after it answered"
    );
    assert_eq!(
        budget.reserved.available_permits(),
        reserved_lookups(crate::config::DEFAULT_MAX_CONNECTIONS),
        "the lookup kept its server-wide permit after it answered"
    );
}

/// A name that cannot resolve *anywhere*, so the assertion is about this code rather than about the
/// local resolver.
///
/// A plain nonexistent name is unusable as a test: resolvers that hijack NXDOMAIN, Surge among them
/// with its fake-IP range, make it succeed. A name with a label longer than the 63 octets DNS
/// allows is refused by the C library before any query goes out, on macOS, glibc and musl. The
/// name is the one the integration tests' `unresolvable_host` gives, short enough for
/// `tunnel::parse_host`, so a request that names it reaches this lookup.
#[tokio::test]
async fn a_name_too_long_for_dns_fails_to_resolve() {
    let host = "a".repeat(64) + ".invalid";
    assert!(
        host.len() <= crate::tunnel::MAX_HOST_LEN,
        "{} octets",
        host.len()
    );
    assert!(crate::tunnel::parse_host(&host).is_ok());

    let error = real_resolver()
        .lookup(&host, 443)
        .await
        .expect_err("must not resolve");
    // Whatever the platform calls it, it must be an error rather than an empty success.
    assert!(!error.to_string().is_empty());
}

/// A name the resolver answers with never-allowed addresses only is refused by the destination
/// policy, with private space open, and is not taken for a blackhole.
///
/// The stand-in answers multicast in both families. What is asserted are the two questions
/// admission (`tunnel::admit::judge`) asks of the addresses a lookup returns: the policy leaves
/// none of them to dial, and they are not the unspecified address of D49, so the request is refused
/// with 403.
#[tokio::test]
async fn a_name_resolving_to_a_never_allowed_address_is_refused_by_the_policy() {
    let stand_in: StandIn = Arc::new(|_host, family| {
        let v4: std::net::IpAddr = "224.0.0.1".parse().unwrap();
        let v6: std::net::IpAddr = "ff02::1".parse().unwrap();
        let answer = match family {
            Some(Family::Ipv4) => vec![v4],
            Some(Family::Ipv6) => vec![v6],
            None => vec![v4, v6],
        };
        Box::pin(async move { Ok(answer) })
    });
    let resolver =
        ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS).per_connection_with(stand_in);
    let addresses = resolver
        .lookup("multicast.example", 443)
        .await
        .expect("the stand-in answers");
    assert_eq!(
        addresses,
        vec![
            "224.0.0.1:443".parse::<SocketAddr>().unwrap(),
            "[ff02::1]:443".parse().unwrap(),
        ]
    );

    let security: crate::config::Security =
        toml::from_str("allow_private_networks = true\n").expect("the security table parses");
    let policy = crate::policy::Policy::new(&security);
    assert_eq!(
        policy.allowed_addresses(&addresses),
        Vec::<SocketAddr>::new(),
        "no setting opens a never-allowed address"
    );
    assert!(
        !crate::policy::is_dns_blackhole(&addresses),
        "a never-allowed address that is not the unspecified one is refused, not blackholed"
    );
}
