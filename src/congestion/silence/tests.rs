use std::sync::atomic::AtomicUsize;

use super::*;
use crate::congestion::Bbr;
use crate::congestion::test_support::{MIN_RTT, estimated, ms};
use crate::quicapi::congestion::Controller;

const MTU: u64 = 1200;

/// The most datagrams quinn sends in one batch (quinn 0.11.12 `MAX_TRANSMIT_SEGMENTS`), which
/// production reaches with GSO.
const BATCH: u64 = 10;

/// A controller with its estimate and minimum RTT taken at `t0`, an ACK batch at `t0` that left
/// nothing in flight, and the next send at `t0`, which fills its window. Returns the controller and
/// the window it stores.
fn full_at(t0: Instant) -> (Bbr, u64) {
    let mut c = estimated(t0);
    c.on_end_acks(t0, 0, false, None);
    let window = c.window;
    c.on_sent(t0, window, 0);
    (c, window)
}

/// quinn's loop over the datagrams of one batch (quinn-proto 0.11.19 `Connection::poll_transmit`)
/// for a sender with stream data queued, with `quinn` its own count of in-flight data at the start.
/// Before each datagram quinn reads the window once for its congestion check, which blocks the
/// datagram while that count, the packet built and not yet counted and the segment reach the
/// window, and once more for the pacer when the check has passed; the pacer passes after a second
/// of silence. Reports the batch to `on_sent`, and returns the datagrams sent and how many of them
/// the stored window would have blocked.
fn batch(c: &mut Bbr, now: Instant, quinn: u64) -> (u64, u64) {
    let (mut sent, mut past) = (0, 0);
    while sent < BATCH {
        let in_flight = quinn + sent.saturating_sub(1) * MTU;
        let untracked = if sent > 0 { MTU } else { 0 };
        let bytes_to_send = MTU + untracked;
        if in_flight + bytes_to_send >= c.window() {
            break;
        }
        let _pacer = c.window();
        if in_flight + bytes_to_send >= c.window {
            past += 1;
        }
        sent += 1;
    }
    if sent > 0 {
        c.on_sent(now, sent * MTU, 0);
    }
    (sent, past)
}

fn tickets(watch: &Watch) -> u64 {
    watch.tickets.load(Ordering::Relaxed)
}

#[test]
fn a_full_window_lets_one_datagram_past_it_per_ticket_after_the_silence() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    assert_eq!(c.window(), window, "no ticket, the stored window");

    assert!(
        !watch.tick(t0 + ms(999)),
        "a silence under a second is not due"
    );
    assert_eq!(batch(&mut c, t0 + ms(999), window), (0, 0));

    assert!(
        watch.tick(t0 + SILENCE),
        "due a second after the window filled"
    );
    assert_eq!(
        batch(&mut c, t0 + SILENCE, window),
        (1, 1),
        "one datagram out of a batch"
    );
    assert_eq!(c.record.silence_sends, 1);
    assert_eq!(c.window(), window, "the send took the ticket");
    assert_eq!(batch(&mut c, t0 + SILENCE, window + MTU), (0, 0));

    // The next look, a limit on: one more datagram.
    assert!(watch.tick(t0 + SILENCE * 2));
    assert_eq!(batch(&mut c, t0 + SILENCE * 2, window + MTU), (1, 1));
    assert_eq!(c.record.silence_sends, 2);
}

/// A silence with nothing queued: quinn does not read the window, so the ticket stays open, and no
/// later look issues another or wakes the driver, however long the silence lasts. The next stream
/// data takes the ticket and goes out.
#[test]
fn a_silence_with_nothing_queued_gets_one_ticket_and_one_wake() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    let wakes = (0..60)
        .filter(|&i| watch.tick(t0 + SILENCE + INTERVAL * i))
        .count();
    assert_eq!(wakes, 1, "one wake in 60 s");
    assert_eq!(tickets(&watch), 1);
    assert_eq!(batch(&mut c, t0 + SILENCE * 61, window), (1, 1));
    assert_eq!(c.record.silence_sends, 1);
    assert_eq!(c.window(), window);
}

/// The controller's count of in-flight data can differ from quinn's either way, and the reading
/// still lets out exactly one datagram per ticket while quinn's own count blocks it. High: by a
/// lost MTU probe, which quinn does not report, and by 15 kB as ACK-only batches made it before
/// batches under half a packet were left out. Low: by an MTU probe sent since the last ACK batch,
/// which quinn counts and does not report.
#[test]
fn a_reading_lets_out_one_datagram_per_ticket_whatever_the_error_of_the_count() {
    for (case, high, low) in [
        ("the counts agree", 0, 0),
        ("a batch of 15 kB only the count has", 15_000, 0),
        ("a lost MTU probe", 1472, 0),
        ("an MTU probe sent", 0, 1472),
    ] {
        // quinn's count at which it blocks the first datagram of a batch, from the least to the
        // most.
        for below in [MTU, 1, 0] {
            let t0 = Instant::now();
            let mut c = estimated(t0);
            c.on_end_acks(t0, 0, false, None);
            let window = c.window;
            let quinn = window - below + low;
            c.on_sent(t0, quinn + high - low, 0);
            let watch = c.watch();
            let mut now = t0;
            for send in 0..4 {
                now += SILENCE;
                assert!(watch.tick(now), "{case}, {below} below, send {send}");
                // A second look before the reading finds the ticket open and issues none.
                assert!(!watch.tick(now));
                let quinn = quinn + send * MTU;
                assert_eq!(
                    batch(&mut c, now, quinn),
                    (1, 1),
                    "{case}, {below} below, send {send}"
                );
            }
            assert_eq!(c.record.silence_sends, 4, "{case}, {below} below");
        }
    }
}

/// The sequence of the review that found the bound of an earlier answer: the count high by 2.7 kB
/// and three looks in the silence. Five datagrams went out of a batch of ten.
#[test]
fn a_count_high_by_a_batch_lets_out_one_datagram() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    c.on_sent(t0, 60 * 45, 0);
    let watch = c.watch();
    for i in 1..=3 {
        assert_eq!(watch.tick(t0 + SILENCE * i), i == 1);
    }
    assert_eq!(batch(&mut c, t0 + SILENCE * 3, window), (1, 1));
}

/// ACK-only batches, which quinn reports to `on_sent` and does not count in flight, are left out of
/// the controller's count.
#[test]
fn ack_only_batches_leave_the_count_where_it_was() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.on_end_acks(t0, 0, false, None);
    let window = c.window;
    c.on_sent(t0, window / 2, 0);
    for i in 0..300 {
        c.on_sent(t0 + ms(i), 50, 0);
    }
    assert_eq!(c.silence.in_flight, window / 2);
    assert!(!c.silence.full);
}

/// The sequence of the third review: a connection that only receives, a one-way upload, sends
/// nothing but ACK-only datagrams until the next ACK batch, up to the keep-alive 20 s away. Their
/// bytes, past a whole window, issue no ticket.
#[test]
fn a_connection_that_only_receives_gets_no_ticket() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.on_end_acks(t0, 0, true, None);
    let packets = c.window / 50 + 100;
    for i in 0..packets {
        c.on_sent(t0 + Duration::from_micros(i * 4000), 50, 0);
    }
    let watch = c.watch();
    assert_eq!(watch.due(), None);
    for s in 1..=20 {
        assert!(!watch.tick(t0 + Duration::from_secs(s)));
    }
    assert_eq!(c.record.silence_sends, 0);
}

/// A count high enough that the controller sees a full window where quinn has room: the reading
/// takes the ticket and lets out what the stored window lets out anyway, and `silence_sends`
/// counts a send that was not past the window.
#[test]
fn a_count_high_where_quinn_has_room_counts_a_send_that_was_not_past_the_window() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    assert!(watch.tick(t0 + SILENCE));
    assert_eq!(batch(&mut c, t0 + SILENCE, window - 10 * MTU), (9, 0));
    assert_eq!(c.record.silence_sends, 1);
}

/// The window is full when the count plus three packets reaches it.
#[test]
fn the_window_is_full_three_packets_short_of_it() {
    for (in_flight_short, full) in [(3 * MTU, true), (3 * MTU + 1, false)] {
        let t0 = Instant::now();
        let mut c = estimated(t0);
        c.on_end_acks(t0, 0, false, None);
        let window = c.window;
        c.on_sent(t0, window - in_flight_short, 0);
        assert_eq!(c.watch().due().is_some(), full, "{in_flight_short} short");
    }
}

/// A reading that sends nothing takes the ticket all the same. The time the silence is due has not
/// moved, so the next look issues another.
#[test]
fn a_reading_that_sends_nothing_loses_its_ticket_and_the_next_look_issues_another() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    assert!(watch.tick(t0 + SILENCE));
    assert!(!watch.tick(t0 + SILENCE), "a ticket is open");
    // `Connection::stats`, or the pacer's check blocking the datagram.
    assert_eq!(c.window(), u64::MAX);
    assert_eq!(batch(&mut c, t0 + SILENCE, window), (0, 0));
    assert_eq!(c.record.silence_sends, 0);
    assert!(watch.tick(t0 + SILENCE * 2), "the ticket was taken");
    assert_eq!(batch(&mut c, t0 + SILENCE * 2, window), (1, 1));
    assert_eq!(c.record.silence_sends, 1);
}

/// The count is of batches: a batch that follows a reading which took a ticket and sent nothing
/// counts as a send past the window, here a batch of quinn's two probes.
#[test]
fn a_batch_after_a_reading_that_took_a_ticket_counts_as_a_send() {
    let t0 = Instant::now();
    let (mut c, _) = full_at(t0);
    let watch = c.watch();
    assert!(watch.tick(t0 + SILENCE));
    assert_eq!(c.window(), u64::MAX);
    c.on_sent(t0 + SILENCE, 2 * MTU, 0);
    assert_eq!(c.record.silence_sends, 1);
}

/// quinn does not read the window while it has nothing ack-eliciting to send, so the ticket stays
/// open across an ACK-only batch, and the next datagram of stream data takes it.
#[test]
fn a_ticket_no_reading_takes_stays_open_for_the_next_stream_data() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    assert!(watch.tick(t0 + SILENCE));
    c.on_sent(t0 + SILENCE, 45, 0);
    assert_eq!(c.record.silence_sends, 0);
    assert_eq!(batch(&mut c, t0 + SILENCE + ms(300), window), (1, 1));
    assert_eq!(c.record.silence_sends, 1);
}

#[test]
fn an_ack_batch_drops_the_tickets_and_counts_the_silence_again() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    assert!(watch.tick(t0 + SILENCE));

    // An ACK of a packet sent before the silence, which leaves the window full.
    let t1 = t0 + SILENCE + ms(10);
    c.on_end_acks(t1, 2 * window, false, None);
    assert_eq!(c.window(), c.window, "the ACK batch dropped the ticket");
    assert!(!watch.tick(t1 + ms(999)), "the limit counts from the batch");
    assert!(watch.tick(t1 + SILENCE));
}

/// A silence gets at most [`SENDS_PER_SILENCE`] sends past the window, so that quinn's own probes,
/// cut to the minimum MTU, go out again. The next ACK batch starts the count again.
#[test]
fn a_silence_gets_at_most_twenty_sends_and_an_ack_batch_starts_the_count_again() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    let mut in_flight = window;
    let mut now = t0;
    for _ in 0..SENDS_PER_SILENCE {
        now += SILENCE;
        assert!(watch.tick(now));
        assert_eq!(batch(&mut c, now, in_flight), (1, 1));
        in_flight += MTU;
    }
    assert_eq!(c.record.silence_sends, SENDS_PER_SILENCE);
    assert_eq!(watch.due(), None, "nothing more is due in this silence");
    for _ in 0..10 {
        now += SILENCE;
        assert!(!watch.tick(now), "no 21st ticket");
        assert_eq!(batch(&mut c, now, in_flight), (0, 0));
    }
    // Even a ticket that raced in before the 20th send admits nothing more.
    watch.tickets.fetch_add(1, Ordering::Relaxed);
    assert_eq!(c.window(), c.window);

    // An ACK batch that leaves the window full: a new silence, with twenty sends of its own.
    now += ms(10);
    c.on_end_acks(now, in_flight, false, None);
    assert!(watch.tick(now + SILENCE));
    assert_eq!(batch(&mut c, now + SILENCE, in_flight), (1, 1));
    assert_eq!(c.record.silence_sends, SENDS_PER_SILENCE + 1);
}

#[test]
fn a_sender_whose_window_is_not_full_never_gets_a_ticket() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    // App-limited: half the window in flight, and more sent that still leaves room.
    c.on_end_acks(t0, 0, true, None);
    let window = c.window;
    c.on_end_acks(t0, window / 2, true, None);
    c.on_sent(t0, window / 4, 0);
    // Idle: nothing in flight.
    let mut idle = estimated(t0);
    idle.on_end_acks(t0, 0, true, None);
    for c in [&c, &idle] {
        let watch = c.watch();
        for s in 1..60 {
            assert!(!watch.tick(t0 + Duration::from_secs(s)));
        }
        assert_eq!(c.window(), c.window);
    }
    assert_eq!(c.record.silence_sends, 0);
}

/// A window that was full and that an ACK batch left room in has no silence: no look issues a
/// ticket while it idles, and the next fill sends nothing past the window until a silence of its
/// own has passed.
#[test]
fn a_window_that_an_ack_batch_left_room_in_has_no_silence() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    let t1 = t0 + ms(100);
    c.on_end_acks(t1, 0, true, None);
    assert_eq!(watch.due(), None);
    for s in 1..=5 {
        assert!(!watch.tick(t1 + Duration::from_secs(s)), "idle for {s} s");
    }
    let t2 = t1 + Duration::from_secs(5);
    let mut quinn = 0;
    while quinn + MTU < window {
        let (sent, past) = batch(&mut c, t2, quinn);
        assert_eq!(past, 0, "nothing past the window at the fill");
        if sent == 0 {
            break;
        }
        quinn += sent * MTU;
    }
    assert_eq!(c.record.silence_sends, 0);
    assert!(!watch.tick(t2 + ms(999)));
    assert!(watch.tick(t2 + SILENCE), "a silence counts from the fill");
}

/// A ticket issued while the window was full is dropped when a loss leaves room, and does not
/// survive to the next fill.
#[test]
fn a_ticket_from_before_the_window_left_room_does_not_survive_to_the_next_fill() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    assert!(watch.tick(t0 + SILENCE));
    c.on_congestion_event(t0 + SILENCE + ms(10), t0, false, 10 * MTU);
    assert_eq!(watch.due(), None);
    let t1 = t0 + SILENCE + ms(20);
    assert_eq!(batch(&mut c, t1, window - 10 * MTU), (9, 0));
    assert_eq!(c.window(), c.window);
    assert_eq!(c.record.silence_sends, 0);
}

/// A smaller MTU changes the window with no time of its own; a window that then has room has no
/// silence.
#[test]
fn an_mtu_change_that_leaves_room_ends_the_silence() {
    let t0 = Instant::now();
    let (mut c, _) = full_at(t0);
    let watch = c.watch();
    // Full for packets of 1200 bytes, with room for three of 600.
    c.on_end_acks(t0, c.window - 2000, false, None);
    assert!(watch.due().is_some());
    c.on_mtu_update(600);
    assert_eq!(
        watch.due(),
        None,
        "the window has room for packets of the new MTU"
    );
    assert!(!watch.tick(t0 + SILENCE));
}

#[test]
fn the_window_filling_later_starts_the_silence_then() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.on_end_acks(t0, 0, true, None);
    let window = c.window;
    let t1 = t0 + Duration::from_secs(5);
    c.on_sent(t1, window, 0);
    let watch = c.watch();
    assert!(
        !watch.tick(t1 + ms(999)),
        "an idle span before the window filled is no silence"
    );
    assert!(watch.tick(t1 + SILENCE));
}

#[test]
fn a_loss_that_leaves_room_in_the_window_ends_the_silence() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let watch = c.watch();
    c.on_congestion_event(t0 + ms(100), t0, false, 10 * MTU);
    assert!(
        !watch.tick(t0 + SILENCE),
        "the window had room, so quinn could send"
    );
    // quinn fills the room again: the silence counts from then.
    let t1 = t0 + ms(110);
    c.on_sent(t1, 10 * MTU, 0);
    assert!(!watch.tick(t1 + ms(999)));
    assert!(watch.tick(t1 + SILENCE));
    assert_eq!(batch(&mut c, t1 + SILENCE, window), (1, 1));
}

#[test]
fn the_limit_is_two_smoothed_rtts_on_a_slow_path() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.srtt = ms(800);
    c.on_end_acks(t0, 0, false, None);
    let window = c.window;
    c.on_sent(t0, window, 0);
    let watch = c.watch();
    assert!(!watch.tick(t0 + ms(1599)));
    assert!(watch.tick(t0 + ms(1600)));
}

#[test]
fn a_send_past_the_window_sets_the_next_one_a_limit_later() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.srtt = ms(800);
    c.on_end_acks(t0, 0, false, None);
    let window = c.window;
    c.on_sent(t0, window, 0);
    let watch = c.watch();
    let first = t0 + ms(1600);
    assert!(watch.tick(first));
    assert_eq!(batch(&mut c, first, window), (1, 1));
    assert!(
        !watch.tick(first + INTERVAL),
        "a look a second after the send is within the limit of 1.6 s"
    );
    assert!(!watch.tick(first + ms(1599)));
    assert!(watch.tick(first + ms(1600)));
    assert_eq!(batch(&mut c, first + ms(1600), window + MTU), (1, 1));
    assert_eq!(c.record.silence_sends, 2);
}

#[test]
fn a_send_past_the_window_changes_no_other_state() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    let (cap, estimate, min_rtt) = (c.cap, c.rate.max(), c.min_rtt);
    let watch = c.watch();
    for i in 1..=SENDS_PER_SILENCE {
        let now = t0 + SILENCE * u32::try_from(i).expect("twenty");
        assert!(watch.tick(now));
        assert_eq!(batch(&mut c, now, window + MTU * (i - 1)), (1, 1));
    }
    assert_eq!(c.record.silence_sends, SENDS_PER_SILENCE);
    assert_eq!((c.cap, c.rate.max(), c.min_rtt), (cap, estimate, min_rtt));
    assert_eq!(
        c.window, window,
        "the stored window is the one before the silence"
    );

    // The path is back. The ACK of the last packet declares the rest lost; the window is computed
    // as for any ACK batch with that loss, and the rule is closed.
    let t1 = t0 + SILENCE * 20 + MIN_RTT;
    let in_flight = window + SENDS_PER_SILENCE * MTU;
    c.record_ack(t1, t1 - MIN_RTT, MTU, false, c.srtt);
    c.on_end_acks(t1, in_flight - MTU, false, None);
    c.on_congestion_event(t1, t1 - INTERVAL, false, in_flight - MTU);
    assert_eq!(c.silence.in_flight, 0);
    assert_eq!(c.window(), c.window);
    assert!(!watch.tick(t1 + INTERVAL), "nothing in flight, nothing due");
}

#[test]
fn without_the_task_no_ticket_is_issued_and_the_window_is_the_stored_one() {
    let t0 = Instant::now();
    let (mut c, window) = full_at(t0);
    assert_eq!(batch(&mut c, t0 + Duration::from_secs(30), window), (0, 0));
    assert_eq!(c.record.silence_sends, 0);
}

/// Each look clones the controller under quinn's lock; the module documentation gives its size,
/// 1472 bytes in this build, which has a few fields more than the shipped one.
#[test]
fn the_controller_cloned_at_each_look_is_at_most_1472_bytes() {
    assert!(std::mem::size_of::<crate::congestion::Guarded>() <= 1472);
}

/// Every wait is from 1.0 to 1.5 s, and the draws are spread over the range.
#[test]
fn a_wait_is_drawn_from_one_to_one_and_a_half_seconds() {
    let mut rng = WaitRng::new();
    let waits: Vec<Duration> = (0..1000).map(|_| rng.next_wait()).collect();
    assert!(waits.iter().all(|w| (INTERVAL..=LONGEST_WAIT).contains(w)));
    let below = waits.iter().filter(|w| **w < INTERVAL + SPREAD / 2).count();
    assert!((400..=600).contains(&below), "{below} of 1000 below 1.25 s");
}

/// The task looks after each wait of 1.0 to 1.5 s at the watch of the connection's current
/// controller, and wakes the driver on each look that finds the silence due and no ticket open.
/// Here each wake leads to a reading that takes the ticket and sends nothing, until the last phase.
/// When quinn builds a new controller for a new path and keeps the old one, the task looks at the
/// new one only. A wake that leads to no reading is not repeated.
#[tokio::test(start_paused = true)]
async fn the_task_looks_at_the_current_controller_and_wakes_when_its_silence_is_due() {
    let t0 = tokio::time::Instant::now().into_std();
    let (first, _) = full_at(t0);
    let (second, _) = full_at(t0);
    let current = Arc::new(std::sync::Mutex::new(first.watch()));
    let wakes = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let task = tokio::spawn(run(
        {
            let current = Arc::clone(&current);
            move || Some(Arc::clone(&current.lock().expect("the test's lock")))
        },
        true,
        {
            let (current, wakes, reads) =
                (Arc::clone(&current), Arc::clone(&wakes), Arc::clone(&reads));
            move || {
                wakes.fetch_add(1, Ordering::Relaxed);
                if reads.load(Ordering::Relaxed) {
                    current.lock().expect("the test's lock").drop_tickets();
                }
            }
        },
    ));
    // Looks at 1.0 to 1.5 s, 2.0 to 3.0 s and 3.0 to 4.5 s, all due: two or three by 3.5 s.
    tokio::time::sleep(ms(3500)).await;
    let woken = wakes.load(Ordering::Relaxed);
    assert!((2..=3).contains(&woken), "{woken} wakes in 3.5 s");
    assert_eq!(
        tickets(&first.watch()),
        u64::try_from(woken).expect("small")
    );

    // A new path: the old controller is still held, as quinn holds it.
    *current.lock().expect("the test's lock") = second.watch();
    let before = tickets(&first.watch());
    tokio::time::sleep(ms(3000)).await;
    assert_eq!(
        tickets(&first.watch()),
        before,
        "no ticket for the old path"
    );
    assert!((2..=3).contains(&tickets(&second.watch())));

    // Wakes that lead to no reading: one, however long the silence lasts.
    reads.store(false, Ordering::Relaxed);
    let before = wakes.load(Ordering::Relaxed);
    tokio::time::sleep(ms(10_000)).await;
    assert_eq!(wakes.load(Ordering::Relaxed), before + 1);

    // Under another controller the task ends at its first look.
    task.abort();
    assert!(task.await.is_err_and(|e| e.is_cancelled()));
    let ended = tokio::spawn(run(|| None, true, || {}));
    tokio::time::sleep(LONGEST_WAIT).await;
    assert!(ended.is_finished());
    assert!(matches!(ended.await, Ok(Ended::Other)));
}
