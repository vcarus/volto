use std::net::Ipv4Addr;
use std::time::Duration;

use super::super::permits::{Owner, Permits};
use super::*;
use crate::client::socks5::Host;

/// The target at 192.0.2.1 and `port`.
fn target(port: u16) -> Arc<Address> {
    Arc::new(Address {
        host: Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
        port,
    })
}

/// Borrowed form of [`target`].
fn target_ref(port: u16) -> AddressRef<'static> {
    AddressRef {
        host: HostRef::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
        port,
    }
}

/// The sending end of a channel of evictions that nothing reads.
fn owner() -> Owner {
    mpsc::unbounded_channel().0
}

/// Opens a flow to `port` at `now`, with a permit of its own, and returns its id and queue.
fn open(table: &mut Table, port: u16, now: Instant) -> (u64, mpsc::Receiver<UdpPayloadBuf>) {
    open_with(table, &Arc::new(Permits::new(1)), &owner(), port, now)
}

/// Opens a flow of `owner` to `port` at `now`, with a permit from `link`, and returns its id and
/// queue.
fn open_with(
    table: &mut Table,
    link: &Arc<Permits>,
    owner: &Owner,
    port: u16,
    now: Instant,
) -> (u64, mpsc::Receiver<UdpPayloadBuf>) {
    let permit = link.free(owner, now).expect("a free permit");
    let (queue, flow) = mpsc::channel(1);
    (table.open(target(port), queue, permit, now), flow)
}

/// The oldest open flow ends and hands over its permit. A refused target holds no permit and is
/// passed over.
#[tokio::test]
async fn the_oldest_open_flow_gives_up_its_permit() {
    let start = Instant::now();
    let link = Arc::new(Permits::new(3));
    let owner = owner();
    let mut table = Table::default();
    let (refused, _) = open_with(&mut table, &link, &owner, 1, start);
    let (_, mut oldest) = open_with(&mut table, &link, &owner, 2, start + Duration::from_secs(1));
    let (_, mut newest) = open_with(&mut table, &link, &owner, 3, start + Duration::from_secs(2));
    table.ended(&target(1), refused, Outcome::Refused, start);
    assert_eq!(link.available(), 1, "the refusal gave its permit back");

    let permit = table.end_oldest_flow(start).expect("an open flow");
    assert!(oldest.recv().await.is_none(), "port 2 was used longest ago");
    assert!(
        newest
            .try_recv()
            .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
    );
    assert_eq!(link.available(), 1, "the permit was handed over");
    drop(permit);
    assert_eq!(link.available(), 2);

    assert!(table.end_oldest_flow(start).is_some());
    assert!(
        table.end_oldest_flow(start).is_none(),
        "no open flow is left"
    );
    assert_eq!(table.deliver(target_ref(1), b"", start), Delivery::Refused);
}

/// Every way an entry leaves the table gives its permit back.
#[tokio::test]
async fn an_entry_that_leaves_gives_its_permit_back() {
    let start = Instant::now();
    let link = Arc::new(Permits::new(3));
    let owner = owner();
    let mut table = Table::default();
    let (ended, _) = open_with(&mut table, &link, &owner, 1, start);
    let (_, closed) = open_with(&mut table, &link, &owner, 2, start);
    let (_, _idle) = open_with(&mut table, &link, &owner, 3, start);
    assert_eq!(link.available(), 0);

    table.ended(&target(1), ended, Outcome::Ended, start);
    assert_eq!(link.available(), 1);
    drop(closed);
    assert_eq!(table.deliver(target_ref(2), b"", start), Delivery::Closed);
    table.remove_closed(target_ref(2));
    assert_eq!(link.available(), 2);
    table.expire(start + FLOW_TIMEOUT);
    assert_eq!(link.available(), 3);
}

/// Reusing a permit from `end_oldest_flow` refreshes its timestamp under the permits lock so
/// another association calling `take_oldest` steals the next-oldest flow instead of the reused one.
#[tokio::test]
async fn a_reused_permit_refreshes_its_timestamp_under_the_lock() {
    let start = Instant::now();
    let link = Arc::new(Permits::new(2));
    let (mine, mut evictions) = mpsc::unbounded_channel();
    let other = owner();
    let mut table = Table::default();
    let (_, _first) = open_with(&mut table, &link, &mine, 1, start);
    let (_, mut second) = open_with(&mut table, &link, &mine, 2, start + Duration::from_secs(1));

    let later = start + Duration::from_secs(10);
    let permit = table.end_oldest_flow(later).expect("reused permit");
    let _stolen = link.take_oldest(&other, later).expect("other takes oldest");
    let (queue, mut third) = mpsc::channel(1);
    table.open(target(3), queue, permit, later);
    while let Ok(key) = evictions.try_recv() {
        table.evicted(key);
    }

    assert!(
        third
            .try_recv()
            .is_err_and(|error| error == mpsc::error::TryRecvError::Empty),
        "new flow keeps its reused permit"
    );
    assert!(second.recv().await.is_none(), "port 2 was evicted instead");
}

/// Domain-addressed targets can be looked up by borrowed `AddressRef` without allocating.
#[tokio::test]
async fn domain_target_delivers_via_borrowed_ref() {
    let now = Instant::now();
    let mut table = Table::default();
    let domain = Arc::new(Address {
        host: Host::Name("dns.example.test".into()),
        port: 53,
    });
    let permit = Arc::new(Permits::new(1))
        .free(&owner(), now)
        .expect("a permit");
    let (queue, mut rx) = mpsc::channel(1);
    table.open(domain, queue, permit, now);

    let key = AddressRef {
        host: HostRef::Name("dns.example.test"),
        port: 53,
    };
    assert_eq!(table.deliver(key, b"query", now), Delivery::Queued);
    assert_eq!(rx.try_recv().unwrap().payload(), b"query");
}

/// A flow whose permit another association took ends when the association reads its key, and the
/// oldest flow of the table is then passed over for the next one that still holds its permit.
#[tokio::test]
async fn a_flow_whose_permit_was_taken_ends_and_hands_over_nothing() {
    let start = Instant::now();
    let link = Arc::new(Permits::new(2));
    let (mine, mut evictions) = mpsc::unbounded_channel();
    let other = owner();
    let mut table = Table::default();
    let (_, mut oldest) = open_with(&mut table, &link, &mine, 1, start);
    let (_, mut newest) = open_with(&mut table, &link, &mine, 2, start + Duration::from_secs(1));

    let taken = link.take_oldest(&other, start + Duration::from_secs(2));
    let key = evictions
        .try_recv()
        .expect("the key of the flow whose permit was taken");
    table.evicted(key);
    assert!(oldest.recv().await.is_none(), "port 1 was used longest ago");
    assert!(
        newest
            .try_recv()
            .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
    );

    let _again = link.take_oldest(&other, start + Duration::from_secs(3));
    assert!(
        table
            .end_oldest_flow(start + Duration::from_secs(3))
            .is_none(),
        "port 2's permit was taken too"
    );
    assert!(
        newest.recv().await.is_none(),
        "port 2's flow ended on the way"
    );
    drop(taken);
    assert_eq!(link.available(), 1);
}

#[tokio::test]
async fn a_payload_reaches_its_targets_flow_and_no_other() {
    let now = Instant::now();
    let mut table = Table::default();
    let (_, mut first) = open(&mut table, 1, now);
    let (_, mut second) = open(&mut table, 2, now);

    assert_eq!(table.deliver(target_ref(2), b"two", now), Delivery::Queued);
    assert_eq!(
        second
            .try_recv()
            .ok()
            .map(|payload| payload.payload().to_vec()),
        Some(b"two".to_vec())
    );
    assert!(first.try_recv().is_err());
    assert_eq!(
        table.deliver(target_ref(3), b"three", now),
        Delivery::NoFlow
    );
}

#[tokio::test]
async fn a_full_queue_drops_and_a_closed_one_waits_for_outcome() {
    let now = Instant::now();
    let mut table = Table::default();
    let (id, flow) = open(&mut table, 1, now);

    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::Queued);
    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::Full);
    drop(flow);
    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::Closed);
    assert!(table.is_open(target_ref(1)));
    table.ended(&target(1), id, Outcome::Refused, now);
    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::Refused);
}

#[tokio::test]
async fn a_4xx_refusal_stays_until_the_timeout() {
    let start = Instant::now();
    let mut table = Table::default();
    let (id, _flow) = open(&mut table, 1, start);

    let refused_at = start + Duration::from_secs(5);
    table.ended(&target(1), id, Outcome::Refused, refused_at);
    assert_eq!(
        table.deliver(target_ref(1), b"", refused_at + FLOW_TIMEOUT / 2),
        Delivery::Refused
    );
    assert_eq!(table.next_expiry(), Some(refused_at + FLOW_TIMEOUT));

    table.expire(refused_at + FLOW_TIMEOUT);
    assert_eq!(
        table.deliver(target_ref(1), b"", refused_at + FLOW_TIMEOUT),
        Delivery::NoFlow
    );
}

#[tokio::test]
async fn a_failure_that_may_pass_is_held_for_a_short_time() {
    let start = Instant::now();
    let mut table = Table::default();
    let (id, _flow) = open(&mut table, 1, start);

    let failed_at = start + Duration::from_secs(5);
    table.ended(&target(1), id, Outcome::Failed, failed_at);
    assert_eq!(
        table.deliver(target_ref(1), b"", failed_at + RETRY_AFTER / 2),
        Delivery::Refused
    );
    assert_eq!(table.next_expiry(), Some(failed_at + RETRY_AFTER));

    table.expire(failed_at + RETRY_AFTER);
    assert_eq!(
        table.deliver(target_ref(1), b"", failed_at + RETRY_AFTER),
        Delivery::NoFlow
    );
}

#[tokio::test]
async fn a_flow_that_ended_after_its_tunnel_leaves_at_once() {
    let now = Instant::now();
    let mut table = Table::default();
    let (id, _flow) = open(&mut table, 1, now);

    table.ended(&target(1), id, Outcome::Ended, now);
    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::NoFlow);
    assert_eq!(table.next_expiry(), None);
}

#[tokio::test]
async fn the_end_of_an_earlier_flow_leaves_the_next_one_alone() {
    let now = Instant::now();
    let mut table = Table::default();
    let (first, first_flow) = open(&mut table, 1, now);
    drop(first_flow);
    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::Closed);
    let (_, mut second) = open(&mut table, 1, now);

    table.ended(&target(1), first, Outcome::Ended, now);
    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::Queued);
    assert!(second.try_recv().is_ok());
}

#[tokio::test]
async fn a_flow_unused_for_the_timeout_ends() {
    let start = Instant::now();
    let mut table = Table::default();
    let (_, mut idle) = open(&mut table, 1, start);
    let (_, mut busy) = open(&mut table, 2, start);
    let later = start + FLOW_TIMEOUT / 2;
    table.used(&target(2), later);

    table.expire(start + FLOW_TIMEOUT);
    assert!(idle.recv().await.is_none(), "the idle flow's queue closed");
    assert!(
        busy.try_recv()
            .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
    );
    assert_eq!(table.next_expiry(), Some(later + FLOW_TIMEOUT));
}

#[tokio::test]
async fn at_the_bound_the_flow_used_longest_ago_ends() {
    let start = Instant::now();
    let mut table = Table::default();
    let mut flows: Vec<_> = (0..MAX_ENTRIES)
        .map(|nth| {
            let port = u16::try_from(nth + 1).expect("a port");
            let at = start + Duration::from_secs(u64::from(port));
            open(&mut table, port, at).1
        })
        .collect();
    table.used(&target(1), start + Duration::from_secs(1000));

    let (_, _newest) = open(&mut table, 9999, start + Duration::from_secs(1001));
    assert!(
        flows[1].recv().await.is_none(),
        "port 2 was used longest ago"
    );
    assert!(
        flows[0]
            .try_recv()
            .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
    );
    assert_eq!(table.entries.len(), MAX_ENTRIES);
}

/// Serves the table's timer as an association does, until `until`.
async fn serve_until(table: &mut Table, until: Instant) {
    let stop = tokio::time::sleep_until(until);
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => return,
            () = table.due() => table.expire(Instant::now()),
        }
    }
}

/// The timer does not follow each use. A flow used past the time the timer was first set for is
/// kept, and it ends one timeout after its last use.
#[tokio::test(start_paused = true)]
async fn a_flow_in_use_outlives_the_first_timer_and_ends_a_timeout_after_its_last_use() {
    let start = Instant::now();
    let mut table = Table::default();
    let (_, mut flow) = open(&mut table, 1, start);

    let mut last = start;
    for _ in 0..8 {
        last += FLOW_TIMEOUT / 4;
        serve_until(&mut table, last).await;
        table.used(&target(1), last);
    }
    let is_open = |flow: &mut mpsc::Receiver<UdpPayloadBuf>| {
        flow.try_recv()
            .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
    };
    assert!(is_open(&mut flow), "a flow in use ended");

    serve_until(&mut table, last + FLOW_TIMEOUT - Duration::from_millis(1)).await;
    assert!(is_open(&mut flow), "the flow ended before its timeout");
    serve_until(&mut table, last + FLOW_TIMEOUT + Duration::from_millis(1)).await;
    assert!(!is_open(&mut flow), "the idle flow did not end");
}

/// A failure is held for [`RETRY_AFTER`], though the timer was set for a later expiry when it was
/// recorded.
#[tokio::test(start_paused = true)]
async fn a_failure_recorded_under_a_later_timer_is_forgotten_after_retry_after() {
    let start = Instant::now();
    let mut table = Table::default();
    let (id, _failed) = open(&mut table, 1, start);
    let (_, mut other) = open(&mut table, 2, start);

    let failed_at = start + Duration::from_secs(1);
    serve_until(&mut table, failed_at).await;
    table.ended(&target(1), id, Outcome::Failed, failed_at);

    serve_until(
        &mut table,
        failed_at + RETRY_AFTER - Duration::from_millis(1),
    )
    .await;
    assert_eq!(
        table.deliver(target_ref(1), b"", Instant::now()),
        Delivery::Refused
    );
    serve_until(
        &mut table,
        failed_at + RETRY_AFTER + Duration::from_millis(1),
    )
    .await;
    assert_eq!(
        table.deliver(target_ref(1), b"", Instant::now()),
        Delivery::NoFlow
    );
    assert!(
        other
            .try_recv()
            .is_err_and(|error| error == mpsc::error::TryRecvError::Empty),
        "the other flow ended"
    );
}

/// An empty table's timer does not fire, before its first entry or after its last one has left.
#[tokio::test(start_paused = true)]
async fn an_empty_tables_timer_does_not_fire() {
    let mut table = Table::default();
    let wait = FLOW_TIMEOUT * 10;
    assert!(tokio::time::timeout(wait, table.due()).await.is_err());

    let (_, _flow) = open(&mut table, 1, Instant::now());
    tokio::time::timeout(FLOW_TIMEOUT, table.due())
        .await
        .expect("the timer fires at the flow's expiry");
    table.expire(Instant::now());
    assert_eq!(table.next_expiry(), None);
    assert!(tokio::time::timeout(wait, table.due()).await.is_err());
}

/// Flow ids are opaque generation keys starting at `0`, so reaching `u64::MAX` wraps back to `0`
/// without panicking under `overflow-checks = true`.
#[tokio::test]
async fn next_id_wraps_cleanly_at_u64_max() {
    let now = Instant::now();
    let mut table = Table {
        next_id: u64::MAX,
        ..Table::default()
    };

    let (first, _first_flow) = open(&mut table, 1, now);
    let (second, _second_flow) = open(&mut table, 2, now);
    assert_eq!(first, u64::MAX);
    assert_eq!(second, 0);
    assert_eq!(table.next_id, 1);

    table.ended(&target(1), first, Outcome::Ended, now);
    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::NoFlow);
    assert_eq!(table.deliver(target_ref(2), b"", now), Delivery::Queued);
}

/// Extreme hold durations clamp to the farthest representable `Instant` instead of panicking.
#[tokio::test]
async fn saturating_deadline_clamps_extreme_refusal_hold() {
    let now = Instant::now();
    assert_eq!(saturating_deadline(now, FLOW_TIMEOUT), now + FLOW_TIMEOUT);
    let far = saturating_deadline(now, Duration::MAX);
    assert!(far > now);

    let mut table = Table::default();
    let (id, _flow) = open(&mut table, 1, now);
    let entry = table
        .entries
        .get_mut(as_key(&target_ref(1)))
        .expect("opened entry");
    assert_eq!(entry.id, id);
    entry.state = State::Refused(far);
    assert_eq!(entry.expiry(), far);

    table.expire(now);
    assert_eq!(table.deliver(target_ref(1), b"", now), Delivery::Refused);
    assert_eq!(table.next_expiry(), Some(far));
}
