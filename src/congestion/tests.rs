use std::sync::Mutex;

use super::rate::SAMPLES;
use super::test_support::{
    BANDWIDTH, FLOOR, MIN_RTT, SRTT, ack, build, capped, end_acks, estimated, interval, ms,
    starting,
};
use super::*;
use crate::quicapi;

#[test]
fn the_factory_starts_a_connection_in_its_startup_at_quinns_mtu() {
    let c = build(1300);
    assert_eq!(c.initial_window(), FLOOR);
    assert_eq!(c.window(), FLOOR);
    assert_eq!(c.mtu, 1300);
    assert!(!c.startup.ended, "a new connection starts in its startup");
    assert!(c.min_rtt.is_none() && c.probe.is_none() && c.rate.max().is_none());
    assert!(c.recovery.is_none());
}

/// The window is the cap, and outside a probe the cap is
/// `max(gain x bandwidth-delay product, initial window)`.
#[test]
fn the_window_is_the_cap_and_the_cap_never_goes_below_the_initial_window() {
    // The bytes acknowledged and how long after the interval started, then the cap and the window.
    for (bytes, after, cap, window, case) in [
        (
            1_500_000,
            SRTT - ms(1),
            None,
            FLOOR,
            "no sample yet, so no cap",
        ),
        (
            10_000,
            SRTT,
            Some(FLOOR),
            FLOOR,
            "1.25 x 100 kB/s x 60 ms is below the floor",
        ),
        (
            1_500_000,
            SRTT,
            Some(1_125_000),
            1_125_000,
            "1.25 x 15 MB/s x 60 ms",
        ),
    ] {
        let mut c = capped();
        let t0 = Instant::now();
        end_acks(&mut c, t0, false);
        ack(&mut c, t0 + after, MIN_RTT, bytes, false);
        end_acks(&mut c, t0 + after, false);

        assert_eq!(c.cap, cap, "{case}");
        assert_eq!(c.window(), window, "{case}");
        let metrics = c.metrics();
        assert_eq!(metrics.congestion_window, window, "{case}");
        assert_eq!(
            metrics.pacing_rate, None,
            "{case}: quinn paces from the window"
        );
    }
}

/// Before the first sample there is no cap, and the window is the initial window however many bytes
/// are acknowledged: it does not grow by them, and a loss during the startup does not lower it.
#[test]
fn before_the_first_sample_the_window_is_the_initial_window() {
    let mut c = starting();
    let t0 = Instant::now();
    end_acks(&mut c, t0, false);
    for n in 1..=9 {
        let at = t0 + ms(10 * n);
        ack(&mut c, at, MIN_RTT, 200_000, false);
        c.on_congestion_event(at, at - MIN_RTT, false, 1200);
        c.on_end_acks(at, 500_000, false, None);
        assert_eq!(c.cap, None, "no interval has closed at {n}0 ms");
        assert_eq!(c.window(), FLOOR, "at {n}0 ms");
    }
    assert_eq!(c.min_rtt.map(|(min, _)| min), Some(MIN_RTT));

    ack(&mut c, t0 + SRTT, MIN_RTT, 200_000, false);
    end_acks(&mut c, t0 + SRTT, false);
    assert_eq!(c.cap, Some(3_462_000), "2.885 x 20 MB/s x 60 ms");
    assert_eq!(
        c.window(),
        2_240_000,
        "the slow-start limit: 240 kB plus the 2 MB acknowledged"
    );
}

/// During the first startup the window follows the bytes acknowledged batch by batch, and the limit
/// ends with that startup for good.
#[test]
fn the_slow_start_limit_moves_with_each_batch_and_ends_with_the_first_startup() {
    let t0 = Instant::now();
    let mut c = starting();
    c.rate.samples = [BANDWIDTH; SAMPLES];
    ack(&mut c, t0, MIN_RTT, 0, false);
    end_acks(&mut c, t0, false);
    assert_eq!(c.cap, Some(2_596_500), "2.885 x 15 MB/s x 60 ms");
    assert_eq!(c.window(), FLOOR, "nothing acknowledged yet");

    // A batch that closes no sample interval still moves the limit.
    ack(&mut c, t0 + ms(10), MIN_RTT, 50_000, false);
    end_acks(&mut c, t0 + ms(10), false);
    assert_eq!(c.window(), FLOOR + 50_000);

    let mut t = t0 + ms(10);
    while !c.startup.ended {
        t = interval(&mut c, t, BANDWIDTH, false);
    }
    assert_eq!(c.slow_start, None);
    assert_eq!(Some(c.window()), c.cap, "the cap alone after the startup");

    // The startup gain comes back; the limit does not.
    c.startup = Startup::default();
    c.refresh();
    assert_eq!(c.cap, Some(2_596_500));
    assert_eq!(c.window(), 2_596_500);
}

#[test]
fn a_cap_too_large_for_u64_saturates_instead_of_wrapping() {
    let mut c = capped();
    c.rate.samples[0] = u64::MAX;
    c.min_rtt = Some((Duration::from_secs(1), Instant::now()));
    c.refresh();

    assert_eq!(c.cap, Some(u64::MAX));
    assert_eq!(c.window(), u64::MAX);
}

// The stored cap and window are refreshed at each change of an input. Each test below changes one
// input and reads the stored window at once.
#[test]
fn the_stored_window_follows_each_new_estimate() {
    let mut c = capped();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    t = interval(&mut c, t, 10_000_000, false);
    assert_eq!(c.window(), 750_000, "1.25 x 10 MB/s x 60 ms");
    interval(&mut c, t, 20_000_000, false);
    assert_eq!(c.window(), 1_500_000, "1.25 x 20 MB/s x 60 ms");
}

#[test]
fn the_stored_window_follows_the_end_of_the_startup() {
    let mut c = starting();
    let mut t = Instant::now();
    end_acks(&mut c, t, false);
    for _ in 0..3 {
        t = interval(&mut c, t, BANDWIDTH, false);
    }
    assert_eq!(c.window(), 2_596_500, "2.885 x 15 MB/s x 60 ms");
    interval(&mut c, t, BANDWIDTH, false);
    assert!(c.startup.ended, "the third sample without growth");
    assert_eq!(
        c.window(),
        1_125_000,
        "the same estimate at 1.25: 1.25 x 15 MB/s x 60 ms"
    );
}

#[test]
fn the_stored_window_follows_a_lower_minimum_rtt() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    assert_eq!(c.window(), 1_125_000);
    for after in [10, 11, 12] {
        ack(&mut c, t0 + ms(after), ms(30), 0, false);
    }
    assert_eq!(c.window(), 562_500, "1.25 x 15 MB/s x 30 ms");
}

#[test]
fn the_stored_window_follows_the_start_and_the_end_of_a_probe() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let t1 = t0 + ms(10_001);
    ack(&mut c, t1, ms(120), 0, false);
    assert_eq!(c.window(), 450_000, "the probe starts: 15 MB/s x 60 ms / 2");

    c.on_end_acks(t1, 0, false, None);
    assert_eq!(c.window(), 450_000, "in-flight data has fallen to it");
    // A packet sent at the clock's start comes back: the probe's round trip.
    ack(&mut c, t1 + ms(120), ms(120), 0, false);
    c.on_end_acks(t1 + ms(200), 0, false, None);
    assert!(c.probe.is_none());
    assert_eq!(
        c.window(),
        2_250_000,
        "the probe ends: 1.25 x 15 MB/s x 120 ms"
    );
}

/// A kept reading raises the window at the batch that closes it, with no sample interval, probe or
/// recovery changing in that batch.
#[test]
fn the_stored_window_follows_a_reading_that_closes() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    let t1 = t0 + ms(10_001);
    ack(&mut c, t1, ms(120), 0, false);
    // The round trip before the probe delivered 400 kB.
    ack(&mut c, t1 + ms(1), ms(61), 400_000, false);
    c.on_end_acks(t1 + ms(1), 0, false, None);
    // The probe delivered 100 kB of 150 kB.
    ack(&mut c, t1 + ms(150), ms(61), 100_000, false);
    c.on_congestion_event(t1 + ms(150), t1 + ms(90), false, 50_000);
    c.on_end_acks(t1 + ms(201), 0, false, None);
    assert!(c.probe.is_none());
    // A packet sent after the loss ends the recovery.
    ack(&mut c, t1 + ms(300), ms(61), 1_200, false);
    c.on_end_acks(t1 + ms(300), 0, false, None);
    assert!(c.recovery.is_none());
    assert_eq!(c.base.ppm(), 0);

    c.on_end_acks(t1 + ms(401), 0, false, None);
    assert_eq!(c.base.ppm(), 333_333, "50 kB lost of 150 kB");
    let stored = (c.cap, c.window);
    c.refresh();
    assert_eq!(stored, (c.cap, c.window));
}

#[test]
fn the_stored_window_follows_the_mtu() {
    let t0 = Instant::now();
    let mut c = estimated(t0);
    c.rate.samples = [10_000; SAMPLES];
    ack(&mut c, t0 + ms(10_001), ms(120), 0, false);
    assert_eq!(c.window(), 4 * 1200, "a probe window of four packets");
    c.on_mtu_update(1452);
    assert_eq!(c.window(), 4 * 1452);
}

/// What a [`Shadowed`] controller saw on a real connection.
#[derive(Debug, Default)]
struct Shadow {
    acks: u64,
    /// Every point where the stored cap or window differed from a fresh computation, or the
    /// controller did not hold quinn's smoothed RTT.
    mismatches: Vec<String>,
    min_rtt: Option<Duration>,
    estimate: Option<u64>,
}

/// A [`Bbr`] that quinn drives, which is the one way to call [`Controller::on_ack`] with a real
/// [`RttEstimator`], checked after every callback.
#[derive(Debug, Clone)]
struct Shadowed {
    capped: Bbr,
    shadow: Arc<Mutex<Shadow>>,
}

impl Shadowed {
    fn compare(&self, after: &str, srtt: Option<Duration>) {
        let mut shadow = self.shadow.lock().expect("the shadow lock");
        let mut fresh = self.capped.clone();
        fresh.refresh();
        let stored = (self.capped.cap, self.capped.window);
        // During the first startup the slow-start limit moves with each ACK and the window is
        // stored once per ACK batch, which is when quinn reads it next.
        let between_batches = after == "on_ack" && self.capped.slow_start.is_some();
        if (fresh.cap, fresh.window) != stored && !between_batches {
            let computed = (fresh.cap, fresh.window);
            shadow.mismatches.push(format!(
                "after {after}: stored {stored:?}, computed {computed:?}"
            ));
        }
        if let Some(srtt) = srtt
            && self.capped.srtt != srtt
        {
            let held = self.capped.srtt;
            shadow
                .mismatches
                .push(format!("after {after}: srtt {held:?}, quinn {srtt:?}"));
        }
        shadow.min_rtt = self.capped.min_rtt.map(|(min, _)| min);
        shadow.estimate = self.capped.rate.max();
    }
}

impl Controller for Shadowed {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.capped.on_ack(now, sent, bytes, app_limited, rtt);
        self.shadow.lock().expect("the shadow lock").acks += 1;
        self.compare("on_ack", Some(rtt.get()));
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.capped
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        self.compare("on_end_acks", None);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.capped
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        self.compare("on_congestion_event", None);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.capped.on_mtu_update(new_mtu);
        self.compare("on_mtu_update", None);
    }

    fn window(&self) -> u64 {
        self.capped.window()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.capped.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug)]
struct ShadowedConfig(Arc<Mutex<Shadow>>);
impl ControllerFactory for ShadowedConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Shadowed {
            capped: build(current_mtu),
            shadow: self.0.clone(),
        })
    }
}

/// `on_ack` hands `record_ack` quinn's smoothed RTT, and the stored cap and window match a fresh
/// computation after every callback: the server sends 8 MB over a real connection.
#[tokio::test]
async fn on_ack_records_quinns_smoothed_rtt_and_the_stored_window_stays_current() {
    const BYTES: usize = 8_000_000;
    let shadow = Arc::new(Mutex::new(Shadow::default()));
    let mut transport = quicapi::TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(ShadowedConfig(shadow.clone())));
    let (client, server) = crate::quic::tests::loopback_pair(transport).await;

    let write = async {
        let mut stream = server.open_uni().await.expect("open a stream");
        stream.write_all(&vec![0; BYTES]).await.expect("write");
        stream.finish().expect("finish");
        stream.stopped().await.expect("the peer reads to the end");
    };
    let read = async {
        let mut stream = client.accept_uni().await.expect("accept the stream");
        stream.read_to_end(BYTES).await.expect("read").len()
    };
    let ((), received) = tokio::join!(write, read);
    assert_eq!(received, BYTES);

    let shadow = shadow.lock().expect("the shadow lock");
    assert!(
        shadow.acks > 100,
        "only {} ACKs reached the controller",
        shadow.acks
    );
    assert_eq!(shadow.mismatches, Vec::<String>::new());
    assert!(
        shadow.min_rtt.is_some_and(|min| !min.is_zero()),
        "the RTT sample is now - sent: {:?}",
        shadow.min_rtt
    );
    assert!(shadow.estimate.is_some(), "on_ack fed the delivery rate");
}

#[test]
fn cap_for_saturates_across_extreme_u64_and_duration_bounds() {
    let steady = super::cap_for(
        u64::MAX,
        Duration::MAX,
        u64::MAX,
        400_000,
        u64::MAX,
        true,
        false,
    );
    assert_eq!(steady, u64::MAX);
    let probing = super::cap_for(u64::MAX, Duration::MAX, 1250, 0, u64::MAX, true, true);
    assert_eq!(probing, u64::MAX);
}
