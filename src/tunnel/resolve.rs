//! A target's name resolution, under the connect budget and in the order the address-family
//! preference gives.

use std::time::Duration;

use crate::config::IpFamilyPreference;

use super::ResolveFailure;

/// What [`resolve_within_from`] found.
#[derive(Debug)]
pub(crate) struct Resolved {
    /// The preferred family's addresses, or the other family's when the preferred one gave none.
    /// Never empty.
    pub(crate) addresses: Vec<std::net::SocketAddr>,
    /// The other family's lookup, when `addresses` are the preferred family's.
    pub(crate) other: Option<crate::net::OtherFamily>,
    /// When the budget runs out, or `None` when there is none.
    pub(crate) deadline: Option<tokio::time::Instant>,
    /// Whether `host` was parsed directly as an IP literal without consulting the resolver.
    pub(crate) literal: bool,
}

/// Resolves `host`/`port`, giving the resolver at most `budget` and asking for the families in the
/// order `family` gives.
///
/// Bounded because the tunnel slot and the file descriptor it stands for are already held by the
/// time this runs: a stub resolver whose nameserver has gone away takes tens of seconds to give up,
/// and every one of them is a slot the client cannot use for anything else. `None` leaves the wait
/// to the resolver, which is what `connect_timeout = 0` asks for.
///
/// The address-family preference is applied here, once, rather than in each tunnel (decision D58):
/// this is the single point where a name becomes a list of addresses, and it sits before the
/// destination policy filters that list and before either tunnel starts dialling it, so both kinds
/// agree on which family is tried first without either having to remember to ask.
///
/// With `ipv4` or `ipv6` the preferred family is asked alone, and the answer is returned as soon as
/// it has an address. The other family's lookup is started beside it when the connection has a
/// lookup slot to spare, and otherwise only when a tunnel needs it (D123). RFC 8305 §3:
/// "Implementations SHOULD NOT wait for both families of answers to return before attempting
/// connection establishment." The slot rule and the lookup made only on demand are this server's
/// own. When the preferred family gives no address, for any reason, the other family is asked
/// before the name is refused, inside the same budget. When both fail, the failure reported is the
/// first of the two that is not "no address in this family", the preferred family's first.
///
/// With `system` this is one lookup of both families, in the resolver's order.
pub(crate) async fn resolve_within_from(
    host: &str,
    port: u16,
    resolver: &crate::net::ConnectionResolver,
    started: tokio::time::Instant,
    budget: Option<Duration>,
    family: IpFamilyPreference,
) -> Result<Resolved, ResolveFailure> {
    // Check IP literals before computing any deadline so literal targets incur zero clock reads
    // and never touch the resolver under any address-family preference.
    if let Some(address) = crate::net::literal(host, port) {
        return Ok(Resolved {
            addresses: vec![address],
            other: None,
            deadline: None,
            literal: true,
        });
    }

    let limit = budget.map(|budget| (saturating_deadline(started, budget), budget));
    let deadline = limit.map(|(deadline, _)| deadline);

    let Some(preferred) = crate::net::Family::preferred(family) else {
        let addresses = until_deadline(resolver.lookup(host, port), limit).await?;
        return Ok(Resolved {
            addresses,
            other: None,
            deadline,
            literal: false,
        });
    };

    let mut other = crate::net::OtherFamily::new(host, port, preferred.other());
    let first = until_deadline(
        resolver.lookup_family(host, port, preferred, &mut other),
        limit,
    )
    .await;
    let first_failure = match first {
        Ok(addresses) => {
            return Ok(Resolved {
                addresses,
                other: Some(other),
                deadline,
                literal: false,
            });
        }
        Err(failure) => failure,
    };

    match ask_other(other, resolver, limit).await {
        Ok(addresses) => Ok(Resolved {
            addresses,
            other: None,
            deadline,
            literal: false,
        }),
        Err(second_failure) => Err(reported(first_failure, second_failure)),
    }
}

/// Test convenience wrapper around [`resolve_within_from`] anchoring the budget on `Instant::now`.
#[cfg(test)]
pub(crate) async fn resolve_within(
    host: &str,
    port: u16,
    resolver: &crate::net::ConnectionResolver,
    budget: Option<Duration>,
    family: IpFamilyPreference,
) -> Result<Resolved, ResolveFailure> {
    resolve_within_from(
        host,
        port,
        resolver,
        tokio::time::Instant::now(),
        budget,
        family,
    )
    .await
}

/// The failure reported when both families failed: the first of the two that is not "no address in
/// this family", the preferred family's first.
fn reported(first: ResolveFailure, second: ResolveFailure) -> ResolveFailure {
    if first.is_no_data() && !second.is_no_data() {
        second
    } else {
        first
    }
}

/// The other family's answer, waited for until the deadline of `limit`.
///
/// A lookup that was never started is not started once the deadline has passed, because nothing
/// would wait for its answer.
pub(super) async fn ask_other(
    other: crate::net::OtherFamily,
    resolver: &crate::net::ConnectionResolver,
    limit: Option<(tokio::time::Instant, Duration)>,
) -> Result<Vec<std::net::SocketAddr>, ResolveFailure> {
    if let Some((deadline, budget)) = limit
        && !other.is_started()
        && tokio::time::Instant::now() >= deadline
    {
        return Err(ResolveFailure::TimedOut(budget));
    }
    until_deadline(other.addresses(resolver), limit).await
}

/// Waits for `lookup` until the deadline of `limit`, which also holds the budget a timeout reports.
/// `None` waits for as long as the lookup takes.
///
/// A deadline rather than a budget, so that two lookups can share one. Apart from
/// [`resolve_within_from`] so the budget can be tested against a lookup that never answers, which
/// no real resolver can be made to do on demand.
async fn until_deadline<F>(
    lookup: F,
    limit: Option<(tokio::time::Instant, Duration)>,
) -> Result<Vec<std::net::SocketAddr>, ResolveFailure>
where
    F: std::future::Future<Output = std::io::Result<Vec<std::net::SocketAddr>>>,
{
    let resolved = match limit {
        Some((deadline, budget)) => match tokio::time::timeout_at(deadline, lookup).await {
            Ok(resolved) => resolved,
            Err(_) => return Err(ResolveFailure::TimedOut(budget)),
        },
        None => lookup.await,
    };

    resolved.map_err(ResolveFailure::Failed)
}

/// Adds `budget` to `now`, halving `budget` on `Instant` overflow so extreme durations clamp to a
/// far-future deadline rather than panicking.
fn saturating_deadline(now: tokio::time::Instant, mut budget: Duration) -> tokio::time::Instant {
    if let Some(target) = now.checked_add(budget) {
        return target;
    }
    while !budget.is_zero() {
        budget /= 2;
        if let Some(target) = now.checked_add(budget) {
            return target;
        }
    }
    now
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3api::Status;
    use crate::tunnel::ProxyError;
    use crate::tunnel::lab::{Answer, Lab, at, ms};
    use crate::tunnel::poll_once;
    use std::assert_matches;

    /// The deadline `budget` from now, with the budget a timeout reports.
    fn limit(budget: Duration) -> Option<(tokio::time::Instant, Duration)> {
        Some((tokio::time::Instant::now() + budget, budget))
    }

    /// A resolver that never answers costs the request its budget and no more, and is reported as
    /// the timeout it is rather than as an ordinary lookup failure: the two carry different
    /// statuses.
    ///
    /// On a paused clock, so the budget is the shipped default and both sides of the deadline are
    /// pinned exactly: nothing a millisecond short of it, the timeout on the millisecond itself.
    #[tokio::test(start_paused = true)]
    async fn a_resolver_that_never_answers_costs_only_the_budget() {
        let budget = Duration::from_secs(crate::config::DEFAULT_CONNECT_TIMEOUT);

        let mut waiting = Box::pin(until_deadline(std::future::pending(), limit(budget)));

        tokio::time::advance(budget - Duration::from_millis(1)).await;
        assert!(
            poll_once(waiting.as_mut()).is_none(),
            "the budget expired early"
        );

        tokio::time::advance(Duration::from_millis(1)).await;
        let failure = waiting
            .await
            .expect_err("a lookup that never answers must not succeed");

        assert_matches!(failure, ResolveFailure::TimedOut(_), "{failure}");
        assert_eq!(failure.proxy_error(), ProxyError::DnsTimeout);
        assert_eq!(
            failure.proxy_error().recommended_status(),
            Status::GATEWAY_TIMEOUT
        );
    }

    /// A clock that jumps clean past the budget reports the timeout, not the resolver's own
    /// failure.
    ///
    /// The resumed-VM shape: `Instant::now()` is hours past where the deadline was armed and every
    /// timer in the process fires in one instant. The budget must still resolve to `TimedOut`, the
    /// 504 with `error=dns_timeout`, rather than wrap, panic, or leave the request parked on a
    /// deadline the clock has already gone by. `TimedOut` carries the *budget*, not the time
    /// actually waited, so the answer the client gets says the same thing either way.
    #[tokio::test(start_paused = true)]
    async fn a_clock_that_jumps_hours_still_reports_the_budget() {
        let budget = Duration::from_secs(10);
        let mut waiting = Box::pin(until_deadline(std::future::pending(), limit(budget)));
        assert!(poll_once(waiting.as_mut()).is_none());

        tokio::time::advance(Duration::from_secs(3 * 60 * 60)).await;

        let failure = waiting.await.expect_err("the budget is long gone");
        assert_matches!(failure, ResolveFailure::TimedOut(reported) if reported == budget,
            "{failure}");
        assert_eq!(failure.proxy_error(), ProxyError::DnsTimeout);
    }

    /// A lookup that answers is passed straight through, budget or no budget.
    #[tokio::test]
    async fn a_lookup_that_answers_is_passed_through() {
        let addresses = vec!["192.0.2.1:443".parse().expect("address")];

        for budget in [None, Some(Duration::from_secs(10))] {
            let resolved = until_deadline(
                std::future::ready(Ok(addresses.clone())),
                budget.and_then(limit),
            )
            .await
            .expect("a lookup that answers must succeed");
            assert_eq!(resolved, addresses);
        }

        // And a resolver that says no keeps saying no, as `dns_error`.
        let failure = until_deadline(
            std::future::ready(Err(std::io::Error::from(std::io::ErrorKind::NotFound))),
            limit(Duration::from_secs(10)),
        )
        .await
        .expect_err("a lookup that fails must fail");
        assert_eq!(failure.proxy_error(), ProxyError::DnsError);
    }

    /// Row 6: an IP literal of either family asks no resolver under any preference, and has no
    /// other family behind it.
    #[tokio::test(start_paused = true)]
    async fn an_ip_literal_asks_no_resolver_whatever_its_family() {
        let lab = Lab::new(Answer::Never, Answer::Never, Answer::Never);
        for preference in [
            IpFamilyPreference::Ipv4,
            IpFamilyPreference::Ipv6,
            IpFamilyPreference::System,
        ] {
            for literal in ["192.0.2.1", "2001:db8::1"] {
                let resolved =
                    resolve_within(literal, 443, &lab.resolver, Some(ms(10)), preference)
                        .await
                        .expect("a literal resolves");
                assert_eq!(resolved.addresses, vec![at(literal)], "{preference:?}");
                assert!(resolved.other.is_none(), "{preference:?} {literal}");
            }
        }
        assert!(lab.asked().is_empty(), "{:?}", lab.asked());
    }

    /// `system` is one lookup of both families, in the resolver's order.
    #[tokio::test(start_paused = true)]
    async fn the_system_preference_is_one_lookup_of_both_families() {
        let lab = Lab::new(
            Answer::Never,
            Answer::Never,
            Answer::Addresses(ms(10), vec!["2001:db8::1", "192.0.2.1"]),
        );

        let resolved = resolve_within(
            "example.test",
            443,
            &lab.resolver,
            Some(ms(10_000)),
            IpFamilyPreference::System,
        )
        .await
        .expect("the name resolves");

        assert_eq!(resolved.addresses, vec![at("2001:db8::1"), at("192.0.2.1")]);
        assert!(resolved.other.is_none());
        assert_eq!(lab.asked(), vec![(None, ms(0))]);
    }

    /// When both families fail, the failure reported is the first of the two that is not "no data",
    /// the preferred family's first, so the status is the one a single lookup of both families
    /// gives.
    #[tokio::test(start_paused = true)]
    async fn when_both_families_fail_the_first_failure_that_is_not_no_data_is_reported() {
        let budget = ms(5_000);
        for (v4_answer, v6_answer, expected) in [
            (
                Answer::NoData(ms(10)),
                Answer::Fails(ms(20), "the AAAA failure"),
                Some("the AAAA failure"),
            ),
            (
                Answer::Fails(ms(10), "the A failure"),
                Answer::NoData(ms(20)),
                Some("the A failure"),
            ),
            (
                Answer::Fails(ms(10), "the A failure"),
                Answer::Fails(ms(20), "the AAAA failure"),
                Some("the A failure"),
            ),
            (Answer::NoData(ms(10)), Answer::NoData(ms(20)), Some("")),
            (Answer::Never, Answer::NoData(ms(20)), None),
            (Answer::NoData(ms(10)), Answer::Never, None),
        ] {
            let lab = Lab::new(v4_answer.clone(), v6_answer.clone(), Answer::Never);
            let failure = resolve_within(
                "example.test",
                443,
                &lab.resolver,
                Some(budget),
                IpFamilyPreference::Ipv4,
            )
            .await
            .expect_err("neither family has an address");

            let case = format!("{v4_answer:?} then {v6_answer:?}: {failure}");
            match expected {
                None => assert_matches!(failure, ResolveFailure::TimedOut(_), "{case}"),
                // Both "no data": the preferred family's, which names the name and says it resolved
                // to nothing.
                Some("") => {
                    assert!(failure.is_no_data(), "{case}");
                    assert_eq!(failure.proxy_error(), ProxyError::DnsError, "{case}");
                }
                Some(text) => assert_eq!(failure.to_string(), text, "{case}"),
            }
        }
    }

    /// A preferred lookup that never answers within the budget does not refuse a name whose other
    /// family did answer.
    #[tokio::test(start_paused = true)]
    async fn a_preferred_lookup_that_times_out_is_served_by_the_other_family() {
        let lab = Lab::new(
            Answer::Never,
            Answer::Addresses(ms(10), vec!["2001:db8::1"]),
            Answer::Never,
        );

        let resolved = resolve_within(
            "example.test",
            443,
            &lab.resolver,
            Some(ms(5_000)),
            IpFamilyPreference::Ipv4,
        )
        .await
        .expect("the other family answered");

        assert_eq!(resolved.addresses, vec![at("2001:db8::1")]);
        assert_eq!(lab.now(), ms(5_000));
    }

    /// Hostname lookup deadlines anchor on the caller's `started` timestamp, and IP literals mark
    /// `literal: true` with no deadline under every family preference.
    #[tokio::test(start_paused = true)]
    async fn resolve_within_from_anchors_deadline_on_started_and_marks_literals() {
        let lab = Lab::new(Answer::Never, Answer::Never, Answer::Never);
        let started = tokio::time::Instant::now();
        tokio::time::advance(ms(40)).await;

        for preference in [
            IpFamilyPreference::Ipv4,
            IpFamilyPreference::Ipv6,
            IpFamilyPreference::System,
        ] {
            let resolved = resolve_within_from(
                "192.0.2.1",
                443,
                &lab.resolver,
                started,
                Some(ms(100)),
                preference,
            )
            .await
            .expect("literal resolves");
            assert!(resolved.literal, "{preference:?}");
            assert!(resolved.deadline.is_none(), "{preference:?}");
        }

        // With 40 ms already elapsed since `started`, a 100 ms budget expires at t = 100 ms.
        let failure = resolve_within_from(
            "example.test",
            443,
            &lab.resolver,
            started,
            Some(ms(100)),
            IpFamilyPreference::Ipv4,
        )
        .await
        .expect_err("unresolved name times out at started + budget");
        assert_matches!(failure, ResolveFailure::TimedOut(budget) if budget == ms(100));
        assert_eq!(lab.now(), ms(100));
    }
}
