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

    let permit = table.end_oldest_flow().expect("an open flow");
    assert!(oldest.recv().await.is_none(), "port 2 was used longest ago");
    assert!(
        newest
            .try_recv()
            .is_err_and(|error| error == mpsc::error::TryRecvError::Empty)
    );
    assert_eq!(link.available(), 1, "the permit was handed over");
    drop(permit);
    assert_eq!(link.available(), 2);

    assert!(table.end_oldest_flow().is_some());
    assert!(table.end_oldest_flow().is_none(), "no open flow is left");
    assert!(matches!(
        table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), start),
        Delivery::Refused
    ));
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
    let _ = table.deliver(&target(2), UdpPayloadBuf::copy_from(b""), start);
    assert_eq!(link.available(), 2);
    table.expire(start + FLOW_TIMEOUT);
    assert_eq!(link.available(), 3);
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
        table.end_oldest_flow().is_none(),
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

    assert!(matches!(
        table.deliver(&target(2), UdpPayloadBuf::copy_from(b"two"), now),
        Delivery::Queued
    ));
    assert_eq!(
        second
            .try_recv()
            .ok()
            .map(|payload| payload.payload().to_vec()),
        Some(b"two".to_vec())
    );
    assert!(first.try_recv().is_err());
    assert!(matches!(
        table.deliver(&target(3), UdpPayloadBuf::copy_from(b"three"), now),
        Delivery::NoFlow(payload) if payload.payload() == b"three"
    ));
}

#[tokio::test]
async fn a_full_queue_drops_and_a_closed_one_opens_the_next_flow() {
    let now = Instant::now();
    let mut table = Table::default();
    let (_, flow) = open(&mut table, 1, now);

    assert!(matches!(
        table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), now),
        Delivery::Queued
    ));
    assert!(matches!(
        table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), now),
        Delivery::Full
    ));
    drop(flow);
    assert!(matches!(
        table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), now),
        Delivery::NoFlow(_)
    ));
    assert_eq!(table.next_expiry(), None, "the ended flow left the table");
}

#[tokio::test]
async fn a_4xx_refusal_stays_until_the_timeout() {
    let start = Instant::now();
    let mut table = Table::default();
    let (id, _flow) = open(&mut table, 1, start);

    let refused_at = start + Duration::from_secs(5);
    table.ended(&target(1), id, Outcome::Refused, refused_at);
    assert!(matches!(
        table.deliver(
            &target(1),
            UdpPayloadBuf::copy_from(b""),
            refused_at + FLOW_TIMEOUT / 2
        ),
        Delivery::Refused
    ));
    assert_eq!(table.next_expiry(), Some(refused_at + FLOW_TIMEOUT));

    table.expire(refused_at + FLOW_TIMEOUT);
    assert!(matches!(
        table.deliver(
            &target(1),
            UdpPayloadBuf::copy_from(b""),
            refused_at + FLOW_TIMEOUT
        ),
        Delivery::NoFlow(_)
    ));
}

#[tokio::test]
async fn a_failure_that_may_pass_is_held_for_a_short_time() {
    let start = Instant::now();
    let mut table = Table::default();
    let (id, _flow) = open(&mut table, 1, start);

    let failed_at = start + Duration::from_secs(5);
    table.ended(&target(1), id, Outcome::Failed, failed_at);
    assert!(matches!(
        table.deliver(
            &target(1),
            UdpPayloadBuf::copy_from(b""),
            failed_at + RETRY_AFTER / 2
        ),
        Delivery::Refused
    ));
    assert_eq!(table.next_expiry(), Some(failed_at + RETRY_AFTER));

    table.expire(failed_at + RETRY_AFTER);
    assert!(matches!(
        table.deliver(
            &target(1),
            UdpPayloadBuf::copy_from(b""),
            failed_at + RETRY_AFTER
        ),
        Delivery::NoFlow(_)
    ));
}

#[tokio::test]
async fn a_flow_that_ended_after_its_tunnel_leaves_at_once() {
    let now = Instant::now();
    let mut table = Table::default();
    let (id, _flow) = open(&mut table, 1, now);

    table.ended(&target(1), id, Outcome::Ended, now);
    assert!(matches!(
        table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), now),
        Delivery::NoFlow(_)
    ));
    assert_eq!(table.next_expiry(), None);
}

#[tokio::test]
async fn the_end_of_an_earlier_flow_leaves_the_next_one_alone() {
    let now = Instant::now();
    let mut table = Table::default();
    let (first, first_flow) = open(&mut table, 1, now);
    drop(first_flow);
    let _ = table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), now);
    let (_, mut second) = open(&mut table, 1, now);

    table.ended(&target(1), first, Outcome::Ended, now);
    assert!(matches!(
        table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), now),
        Delivery::Queued
    ));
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
    assert!(matches!(
        table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), Instant::now()),
        Delivery::Refused
    ));
    serve_until(
        &mut table,
        failed_at + RETRY_AFTER + Duration::from_millis(1),
    )
    .await;
    assert!(matches!(
        table.deliver(&target(1), UdpPayloadBuf::copy_from(b""), Instant::now()),
        Delivery::NoFlow(_)
    ));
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
