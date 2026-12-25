use std::time::Duration;

use super::*;
use crate::congestion::fault::Fault;
use crate::congestion::silence::{Ended, run};
use crate::congestion::test_support::{MIN_RTT, SRTT, build, estimated, ms};

/// A guarded controller whose [`Bbr`] panics at `fault`.
fn faulty(fault: Fault) -> Guarded {
    let mut bbr = build(1200);
    bbr.fault = fault;
    Guarded::new(bbr)
}

/// Ends an ACK batch at `at` with 100 kB in flight.
fn end_acks(c: &mut Guarded, at: Instant) {
    c.on_end_acks(at, 100_000, false, None);
}

/// Without a panic the boundary changes nothing: the guarded controller answers as the bare one
/// after the same events.
#[test]
fn without_a_panic_the_guarded_controller_answers_as_the_bare_one() {
    let t0 = Instant::now();
    let mut bare = estimated(t0);
    let mut guarded = Guarded::new(bare.clone());
    for step in 1..50_u64 {
        let now = t0 + ms(step * 10);
        let sent = now - MIN_RTT;
        bare.record_ack(now, sent, 12_000, false, SRTT);
        guarded.event(|bbr| bbr.record_ack(now, sent, 12_000, false, SRTT));
        if step % 7 == 0 {
            bare.on_congestion_event(now, sent, false, 1200);
            guarded.on_congestion_event(now, sent, false, 1200);
        }
        bare.on_end_acks(now, 200_000, false, None);
        guarded.on_end_acks(now, 200_000, false, None);
        bare.on_sent(now, 1200, step);
        guarded.on_sent(now, 1200, step);
        assert_eq!(guarded.window(), bare.window(), "after step {step}");
    }
    guarded.on_mtu_update(1452);
    bare.on_mtu_update(1452);
    assert_eq!(guarded.window(), bare.window());
    assert!(!guarded.failed());
    assert_eq!(guarded.record(), Some(bare.record()));
}

/// A panic in an event fails the controller: the window is the fixed one from then on, the event
/// methods no longer run the state, the record is withheld and the connection's task is told.
#[test]
fn a_panic_in_an_event_fails_the_controller_for_good() {
    let mut c = faulty(Fault::OnEndAcks);
    let watch = c.watch();
    assert_eq!(c.window(), INITIAL_WINDOW);
    end_acks(&mut c, Instant::now());
    assert!(c.failed());
    assert!(watch.failed(), "the task's flag is raised");
    assert_eq!(c.window(), FAILED_WINDOW);
    assert_eq!(c.record(), None);

    // The fault would panic again at every batch; the failed controller never runs it.
    for _ in 0..3 {
        end_acks(&mut c, Instant::now());
        c.on_sent(Instant::now(), 1200, 1);
        c.on_mtu_update(1500);
    }
    assert_eq!(c.window(), FAILED_WINDOW);
}

/// A panic in `window`, which quinn reads per packet through `&self`, fails the controller as well,
/// and that reading already gets the fixed window.
#[test]
fn a_panic_in_the_window_fails_the_controller() {
    let c = faulty(Fault::Window);
    assert_eq!(c.window(), FAILED_WINDOW);
    assert!(c.failed());
    assert!(c.watch().failed());
    assert_eq!(c.metrics().congestion_window, FAILED_WINDOW);
}

/// A copy of a failed controller is failed, shares its watch, and reads nothing of the failed
/// state; a copy of a live one is live and shares its watch as before.
#[test]
fn a_copy_keeps_the_failure_and_the_watch() {
    let live = faulty(Fault::None);
    let copy = live
        .clone_box()
        .into_any()
        .downcast::<Guarded>()
        .expect("a Guarded");
    assert!(!copy.failed());
    assert!(Arc::ptr_eq(&copy.watch(), &live.watch()));
    assert_eq!(copy.window(), INITIAL_WINDOW);

    let mut failed = faulty(Fault::OnEndAcks);
    end_acks(&mut failed, Instant::now());
    let copy = failed
        .clone_box()
        .into_any()
        .downcast::<Guarded>()
        .expect("a Guarded");
    assert!(copy.failed());
    assert!(Arc::ptr_eq(&copy.watch(), &failed.watch()));
    assert_eq!(copy.window(), FAILED_WINDOW);
    assert_eq!(copy.initial_window(), INITIAL_WINDOW);
}

/// The connection's task ends with `Failed` as soon as the controller it watches fails, without
/// waiting for its next look, and at its first look when the controller had failed before.
#[tokio::test(start_paused = true)]
async fn the_task_ends_at_once_when_the_controller_fails() {
    let mut c = faulty(Fault::OnEndAcks);
    let watch = c.watch();
    let task = tokio::spawn(run(move || Some(Arc::clone(&watch)), false, || {}));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!task.is_finished(), "a live controller keeps the task");

    end_acks(&mut c, Instant::now());
    // Less than the shortest wait between two looks.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(task.is_finished(), "the failure wakes the task");
    assert!(matches!(task.await, Ok(Ended::Failed(_))));

    let watch = c.watch();
    let again = tokio::spawn(run(move || Some(Arc::clone(&watch)), true, || {}));
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(matches!(again.await, Ok(Ended::Failed(_))));
}

/// The failure the task returns lets the failed controller's window hold nothing back once the
/// connection is closed, so that quinn's congestion check cannot keep the CONNECTION_CLOSE behind
/// queued stream data. Until then the window is the fixed one, and a copy answers as the original.
#[tokio::test(start_paused = true)]
async fn a_released_failure_answers_the_largest_window() {
    let mut c = faulty(Fault::OnEndAcks);
    let watch = c.watch();
    end_acks(&mut c, Instant::now());
    let failure = match tokio::spawn(run(move || Some(Arc::clone(&watch)), false, || {})).await {
        Ok(Ended::Failed(failure)) => failure,
        other => panic!("the task ends on the failure: {other:?}"),
    };
    assert_eq!(c.window(), FAILED_WINDOW, "before the close");
    failure.release_window();
    assert_eq!(c.window(), u64::MAX);
    assert_eq!(c.clone_box().window(), u64::MAX);
    assert_eq!(c.metrics().congestion_window, u64::MAX);
}

/// When quinn clones a live controller on IPv4 port rebinding, a panic on the cloned path followed
/// by `Failure::release_window` also releases the original controller's window if quinn restores
/// the old path to transmit `CONNECTION_CLOSE`.
#[tokio::test(start_paused = true)]
async fn released_failure_on_rebinding_clone_releases_restored_original_window() {
    let original = faulty(Fault::None);
    let mut copy = original
        .clone_box()
        .into_any()
        .downcast::<Guarded>()
        .expect("a Guarded");
    copy.bbr.fault = Fault::OnEndAcks;
    let watch = copy.watch();
    end_acks(&mut copy, Instant::now());
    let failure = match tokio::spawn(run(move || Some(Arc::clone(&watch)), false, || {})).await {
        Ok(Ended::Failed(failure)) => failure,
        other => panic!("the task ends on the failure: {other:?}"),
    };
    failure.release_window();
    assert_eq!(original.window(), u64::MAX);
}
