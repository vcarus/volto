//! The `bbr` congestion controller: a window of at most 1.25 times the bandwidth-delay product it
//! measures, plus what the path's own loss takes out of it.
//!
//! It is the default (D108). The type is [`Bbr`]. It uses no part of quinn's BBR, whose estimate is
//! too high for its window to limit in-flight data. It measures its own delivery rate and minimum
//! RTT, and computes its window from them alone (D108).
//!
//! quinn holds it behind [`Guarded`] (`guard.rs`), which turns a panic in it into the end of its
//! connection rather than of the process: the server's connection task and `bauta`'s link close
//! the connection.
//!
//! The window is a gain times the delivery rate measured once per round trip (see `rate.rs`) times
//! the minimum RTT (see `min_rtt.rs`). The gain is 1.25 unless the path's loss has lowered it.
//!
//! quinn paces from the window (quinn-proto `src/connection/pacing.rs`, `Pacer::delay`, which adds
//! 1.25 windows of tokens per smoothed RTT), so the window also sets the pacing rate. In-flight
//! data sits at the window, and at 1.25 a quarter of a bandwidth-delay product stands in the
//! bottleneck queue when the queue can hold it. 1.25 is the highest pacing gain of BBR's ProbeBW
//! cycle. BBR's window gain of two is a ceiling above a sender that paces at the estimated rate. In
//! quinn the window is what the sender sends, so a gain of two keeps a whole bandwidth-delay
//! product queued and loses packets wherever the queue is shorter than that.
//!
//! # States
//!
//! - The startup (`startup.rs`): the startup gain of about 2.89 until the estimate stops growing or
//!   an interval loses more than the base loss explains. It returns when the estimate climbs back
//!   after a fall. Until the first startup has ended, the window is at most the initial window plus
//!   the bytes acknowledged so far.
//! - The steady state: the steady gain between 1.05 and 1.25 (`gain.rs`), times the factor that
//!   covers the path's base loss (`base_loss.rs`).
//! - A probe (`min_rtt.rs`): half the estimated bandwidth-delay product, and at least four packets,
//!   while the minimum RTT is measured again and the base loss is read.
//! - A recovery (`recovery.rs`), beside the other states: after a loss, in-flight data is held for
//!   a round trip.
//! - A silence (`silence.rs`), beside the other states: while the window has been full for a second
//!   (or two smoothed RTTs) and no ACK has arrived, one packet is let past it every 1.0 to 1.5 s,
//!   and never sooner than that time after the last one, at most 20 until the next ACK batch. So
//!   after an outage of up to about 20 s with data queued, quinn's probe timeout, which doubles at
//!   each expiry, does not decide when the peer hears from the sender again. A silence that begins
//!   with nothing queued, the last window of a transfer already in flight, still waits for it,
//!   because quinn reads the window only when it has data to send. `[limits] silence_sends = false`
//!   turns this off.
//!
//! # Invariants
//!
//! - Outside a recovery and a probe the window is never below `INITIAL_WINDOW` (D121). Until there
//!   is a delivery-rate sample and a minimum RTT, the window is the initial window.
//! - The steady gain is at most 1.25, so what is in flight and will arrive is at most 1.25
//!   bandwidth-delay products. The base-loss factor adds only what the path drops.
//! - The startup gain and the probe window do not take the base-loss factor.
//! - The recovery window limits the window only after the startup has ended.
//! - The window is computed when one of its inputs changes and stored, because quinn reads it
//!   before every packet it sends. The inputs are the estimate, the minimum RTT, the probe, the
//!   startup with its slow-start limit, the steady gain, the base loss, the recovery window and the
//!   MTU. Only a reading that takes a ticket during a silence gets more than the stored window.
//! - What the connection's record line reports at its end is counted in `record.rs`.
//!
//! Lab measurements are in `docs/configuration.md`.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::quicapi::congestion::{Controller, ControllerFactory, RttEstimator};

mod base_loss;
#[cfg(test)]
pub(crate) mod fault;
mod fuzzing;
mod gain;
mod guard;
#[cfg(test)]
mod line_sim;
mod min_rtt;
mod probes;
mod rate;
mod record;
mod recovery;
mod silence;
mod startup;
#[cfg(test)]
mod test_support;

#[cfg(not(test))]
use base_loss::BaseLoss;
use base_loss::READING_PACKETS;
#[cfg(kani)]
pub(crate) use base_loss::share_ppm;
#[cfg(test)]
pub(crate) use base_loss::{BaseLoss, Closed, EMPTY_PROBES, READINGS};
pub use fuzzing::Driven;
pub(crate) use gain::Gain;
#[cfg(test)]
pub(crate) use gain::MAX_WAIT as GAIN_MAX_WAIT;
use gain::WINDOW_PACKETS;
#[cfg(any(test, kani))]
pub(crate) use gain::{CWND_GAIN_PERMILLE, GAIN_FLOOR_PERMILLE};
pub(crate) use guard::Guarded;
#[cfg(any(test, kani))]
pub(crate) use guard::{FAILED_WINDOW, guarded_window};
use min_rtt::Probe;
#[cfg(any(test, kani))]
pub(crate) use min_rtt::{Arrivals, LowSamples};
#[cfg(not(any(test, kani)))]
use min_rtt::{Arrivals, LowSamples};
#[cfg(test)]
pub(crate) use probes::{CONFIRM_INTERVALS, InflationProbe, ProbeSchedule};
#[cfg(not(test))]
use probes::{InflationProbe, ProbeSchedule};
#[cfg(any(test, kani))]
pub(crate) use rate::DeliveryRate;
#[cfg(not(any(test, kani)))]
use rate::DeliveryRate;
#[cfg(test)]
pub(crate) use rate::SAMPLES as RATE_SAMPLES;
use rate::Sample;
use record::Counted;
#[cfg(test)]
pub(crate) use record::Counted as RecordCounted;
pub(crate) use record::Record;
use recovery::Recovery;
#[cfg(any(test, kani))]
pub(crate) use recovery::step_recovery_window;
pub(crate) use silence::{Ended, Silence, Watch};
#[cfg(test)]
pub(crate) use silence::{SENDS_PER_SILENCE, SILENCE};
#[cfg(any(test, kani))]
pub(crate) use startup::Startup;
#[cfg(not(any(test, kani)))]
use startup::Startup;

/// The window a connection starts with, and the floor of the window outside a probe and a recovery:
/// 200 packets of 1200 bytes, the default initial window of the BBR in quinn-proto 0.11
/// (`quinn::congestion::BbrConfig::default()`), which this controller replaced. On a path whose
/// bandwidth-delay product is under 192 kB the window is therefore above 1.25 of it. The floor was
/// measured against larger, smaller and adaptive ones and kept (D121).
pub(crate) const INITIAL_WINDOW: u64 = 200 * 1200;

/// The probe window as a multiple of the estimated bandwidth-delay product, in per mille: half, the
/// target of BBRv2's ProbeRTT.
const PROBE_GAIN_PERMILLE: u128 = 500;

/// The window until the estimate stops growing, in per mille: BBR's Startup gain, 2/ln 2, to three
/// decimals.
const STARTUP_GAIN_PERMILLE: u128 = 2_885;

/// The smallest probe window and the smallest recovery window, in packets: BBR's minimum congestion
/// window.
pub(crate) const MIN_WINDOW_PACKETS: u64 = 4;

/// How old a packet must be, as a multiple of the round-trip time, before quinn declares it lost
/// once a later packet has been acknowledged.
///
/// quinn's default is 9/8, the value RFC 9002 section 6.1.2 recommends. The same section notes:
/// "TCP's RACK \[RFC8985\] specifies a slightly larger threshold, equivalent to 5/4, for a similar
/// purpose." It allows other values and names what they cost: "Smaller thresholds reduce reordering
/// resilience and increase spurious retransmissions, and larger thresholds increase loss detection
/// delay." RFC 8985 section 6.2, step 4, gives RACK's value: "it starts with a conservative
/// RACK.reo_wnd of RACK.min_RTT/4."
///
/// The round-trip time quinn multiplies is the larger of the smoothed one and the latest sample, so
/// the allowance for a late packet is a quarter of it: 15 ms on a 60 ms path. On the reordering
/// path of D116 it declares far fewer late packets lost than 9/8. A packet that really was lost is
/// sent again an eighth of a round trip later, which costs throughput where the client's connection
/// window is tight (D116).
///
/// `src/quic/transport.rs` gives this value to quinn. The congestion controller reads it too: a
/// lost packet stays in flight for this many round trips, and the window covers that on a path with
/// base loss ([`LOSS_DELAY_EXTRA_PERMILLE`]). It is defined here, beside the window that reads it,
/// so that the transport imports from this module and this module imports nothing from the
/// transport.
pub(crate) const LOSS_TIME_THRESHOLD: f32 = 1.25;

/// How much longer than a round trip a lost packet stays in flight, in per mille of a round trip:
/// quinn's time threshold minus one, taken from [`LOSS_TIME_THRESHOLD`] above so that the two
/// cannot differ. quinn declares a packet lost once a later one has been acknowledged and its age
/// is the threshold times the RTT.
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
const LOSS_DELAY_EXTRA_PERMILLE: u128 = ((LOSS_TIME_THRESHOLD - 1.0) * 1000.0) as u128;

const _: () = assert!(
    LOSS_DELAY_EXTRA_PERMILLE <= 1000,
    "a threshold over two round trips is not what the window covers"
);

/// Monotonic count of [`BbrConfig::build`] calls across the process, allowing [`watch_controller`]
/// to skip `quic.congestion_state()` (`Guarded::clone_box`) when no new path controller has been
/// constructed since the last tick.
static BBR_BUILDS: AtomicU64 = AtomicU64::new(0);

/// What the `bbr` controller of `quic`'s current path shares with [`watch_controller`]; `None`
/// under another controller. quinn hands out a copy of the controller, and the copy holds the same
/// [`Watch`].
pub(crate) fn watch_of(quic: &crate::quicapi::Connection) -> Option<Arc<Watch>> {
    let controller = quic
        .congestion_state()
        .into_any()
        .downcast::<Guarded>()
        .ok()?;
    Some(controller.watch())
}

/// Returns `quic.stats()` when no D158 silence ticket is open on `quic`'s current `bbr` path, or
/// `None` when an unconsumed silence ticket is waiting for quinn's transmit driver (D158, D170).
///
/// `quinn::Connection::stats` calls `Controller::window()`, which consumes an open silence ticket
/// without transmitting a packet; periodic callers use this helper so probes are never stolen.
pub(crate) fn stats_if_no_open_ticket(
    quic: &crate::quicapi::Connection,
) -> Option<crate::quicapi::ConnectionStats> {
    if watch_of(quic).is_some_and(|watch| watch.has_open_ticket()) {
        return None;
    }
    Some(quic.stats())
}

/// The task of `silence.rs` for `quic`, which tracks the controller of the connection's current
/// path without cloning [`Guarded`] on ticks where no path migration occurred. With `tickets` it
/// runs the silence rule, and `wake` wakes quinn's driver. It returns [`Ended::Failed`] once a
/// panic has failed the controller (`guard.rs`), at once when the controller it watches fails, and
/// otherwise runs until it is dropped. Under a controller other than `bbr` it returns
/// [`Ended::Other`] at its first look. `src/conn.rs` runs it for each connection of the server
/// under `bbr`, and `src/client/link.rs` for each of `bauta`'s.
pub(crate) async fn watch_controller(
    quic: crate::quicapi::Connection,
    tickets: bool,
    wake: impl Fn(),
) -> Ended {
    let mut builds = BBR_BUILDS.load(Ordering::Acquire);
    let mut remote = quic.remote_address();
    let mut watch = watch_of(&quic);
    let mut migrated = false;
    silence::run(
        move || {
            let now_builds = BBR_BUILDS.load(Ordering::Acquire);
            let delta = now_builds.wrapping_sub(builds);
            builds = now_builds;
            let addr_changed = (migrated || delta == 1) && quic.remote_address() != remote;
            if delta >= 2 || addr_changed {
                migrated = true;
                remote = quic.remote_address();
                watch = watch_of(&quic);
            }
            watch.clone()
        },
        tickets,
        wake,
    )
    .await
}

/// Builds [`Bbr`] controllers.
#[derive(Debug, Clone, Default)]
pub(crate) struct BbrConfig;

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        BBR_BUILDS.fetch_add(1, Ordering::Release);
        Box::new(Guarded::new(Bbr::built(now, current_mtu)))
    }
}

/// A controller whose window is at most 1.25 times the measured bandwidth-delay product, plus what
/// the path's own loss takes out of it. See the [module documentation](self).
#[derive(Debug, Clone)]
pub(super) struct Bbr {
    rate: DeliveryRate,
    startup: Startup,
    /// The minimum RTT and when it was taken or last renewed; `None` before the first ACK.
    min_rtt: Option<(Duration, Instant)>,
    /// The samples under the minimum that are not confirmed yet, and during a probe the lowest
    /// samples of the probe.
    low: LowSamples,
    /// The probe in progress, if any.
    probe: Option<Probe>,
    /// quinn's smoothed RTT as it was before the latest ACK frame, since quinn updates it after
    /// `on_ack` and `on_end_acks`: how long a sample interval lasts.
    srtt: Duration,
    mtu: u64,
    /// Bytes acknowledged since the last ACK batch ended.
    acked: u64,
    /// Bytes lost since the last ACK batch ended.
    lost: u64,
    /// The recovery in progress, if any.
    recovery: Option<Recovery>,
    /// The slow-start limit of a new connection: the initial window plus the bytes acknowledged so
    /// far. `None` once the first startup has ended.
    slow_start: Option<u64>,
    /// The steady gain and the loss windows that move it.
    gain: Gain,
    /// The path's base loss and the reading in progress.
    base: BaseLoss,
    /// When the latest ACK batches arrived, for the rule on a sample after a silence
    /// (`min_rtt.rs`).
    acks: Arrivals,
    /// Early, repeat, and confirming probe schedule for base-loss readings (`probes.rs`, D117).
    probes: ProbeSchedule,
    /// Guarded early `ProbeRTT` detector for sustained steady-state RTT inflation (`probes.rs`,
    /// D108).
    inflation: InflationProbe,
    /// Lowest non-silent RTT sample observed during the open `DeliveryRate` interval outside a
    /// probe; cleared on probe entry and idle-interval resume (D108).
    interval_min_rtt: Option<Duration>,
    /// When the latest reading closed and what became of it, for `line_sim`.
    #[cfg(test)]
    last_closed: Option<(Instant, Closed)>,
    /// What [`Bbr::exit_packets`] returns; zero runs the startup's exit as it was before.
    #[cfg(test)]
    exit_packets: u64,
    /// Where this controller panics, for the tests of the boundary in `guard.rs`.
    #[cfg(test)]
    fault: fault::Fault,
    /// What [`Bbr::compute_cap`] returned when an input last changed.
    cap: Option<u64>,
    /// What [`Controller::window`] returns: the cap, or the initial window while there is none,
    /// lowered to the slow-start limit during the first startup and to the recovery window after
    /// the startup.
    window: u64,
    /// The cap and the window in force when the ACK that entered a probe arrived, kept until the
    /// sample interval that ACK is in has closed, for `record`. `None` at every other time.
    before_probe: Option<(Option<u64>, u64)>,
    /// What the connection's record line reports at its end; see [`Record`].
    record: Record,
    /// The sum of the times in flight of the bytes acknowledged since the last sample interval
    /// closed, in byte-microseconds, for `record`.
    flight: u128,
    /// In-flight data as the controller can count it since the last send: what the last ACK batch
    /// left in flight, less the bytes declared lost since. `None` once a packet has been sent after
    /// that batch. At zero, the next send is the first after an idle period, or an ACK-only packet
    /// sent in it, which [`DeliveryRate::resume`] tells apart.
    unsent: Option<u64>,
    /// The send past the window during a silence, and the in-flight data it is counted from.
    silence: Silence,
    /// Latched once `Bbr` fills the window or exceeds `INITIAL_WINDOW` during `Startup`, cleared
    /// only when `Startup` ends, so the FEC sender sees one monotonic unframed span instead of
    /// flickering on every ACK batch.
    startup_overshoot_latched: bool,
}

impl Bbr {
    /// A controller built at `now` for a path of `current_mtu`, as a new connection starts.
    fn built(now: Instant, current_mtu: u16) -> Self {
        Self {
            rate: DeliveryRate::default(),
            startup: Startup::default(),
            min_rtt: None,
            low: LowSamples::default(),
            probe: None,
            srtt: Duration::ZERO,
            mtu: current_mtu.into(),
            acked: 0,
            lost: 0,
            recovery: None,
            slow_start: Some(INITIAL_WINDOW),
            gain: Gain::default(),
            base: BaseLoss::default(),
            acks: Arrivals::default(),
            probes: ProbeSchedule::default(),
            inflation: InflationProbe::default(),
            interval_min_rtt: None,
            #[cfg(test)]
            last_closed: None,
            #[cfg(test)]
            exit_packets: READING_PACKETS,
            #[cfg(test)]
            fault: fault::Fault::None,
            cap: None,
            window: INITIAL_WINDOW,
            before_probe: None,
            record: Record::default(),
            flight: 0,
            unsent: None,
            silence: Silence::new(now),
            startup_overshoot_latched: false,
        }
    }

    /// What the controller has counted for the record line its connection ends with.
    pub(crate) fn record(&self) -> Record {
        self.record
    }

    /// The state the connection's task shares with this controller, for [`watch_controller`].
    pub(crate) fn watch(&self) -> Arc<Watch> {
        self.silence.watch()
    }

    /// The part of [`Controller::on_ack`] that is ours, split out because [`RttEstimator`] has no
    /// public constructor and the tests cannot make one.
    fn record_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        srtt: Duration,
    ) {
        self.srtt = srtt;
        let rtt = now.saturating_duration_since(sent);
        self.flight = self
            .flight
            .saturating_add(u128::from(bytes).saturating_mul(rtt.as_micros()));
        self.acked = self.acked.saturating_add(bytes);
        self.startup.on_ack(bytes);
        if let Some(limit) = &mut self.slow_start {
            *limit = limit.saturating_add(bytes);
        }
        // A probe holds the window below the path's rate on purpose, so its ACKs count as
        // app-limited and its low samples do not lower the estimate.
        let probing = self.probe.is_some();
        self.rate.on_ack(now, sent, bytes, app_limited || probing);
        self.acks.on_ack(now, srtt, rtt);
        self.on_rtt_sample(now, sent, rtt, app_limited);
        // After the sample, which can end the reading's span before this packet is counted.
        self.base.on_ack(sent, bytes);
    }

    /// The packets of the current MTU a startup counts before one interval can end it:
    /// [`READING_PACKETS`] (unless overridden by a unit test).
    fn exit_packets(&self) -> u64 {
        #[cfg(not(test))]
        {
            READING_PACKETS
        }
        #[cfg(test)]
        {
            self.exit_packets
        }
    }

    /// Runs the controller as it was before it read the base loss: the bound of [`BaseLoss`] at
    /// zero, so the base loss is always zero, no early probe, and the startup's one-interval exit
    /// from its first packet.
    #[cfg(test)]
    fn before_base_loss(&mut self) {
        self.base.bound = 0;
        self.base.early = u64::MAX;
        self.exit_packets = 0;
    }

    /// Stores the cap and the window after a change to one of their inputs.
    fn refresh(&mut self) {
        self.cap = self.compute_cap();
        let window = self.cap.unwrap_or(INITIAL_WINDOW);
        let window = self.slow_start.map_or(window, |limit| window.min(limit));
        self.window = match self.recovery {
            Some(recovery) if self.startup.ended => window.min(recovery.window),
            _ => window,
        };
        self.update_startup_overshoot();
    }

    /// Latches `startup_overshoot_latched` once `Startup` fills the window or grows `cap` above
    /// `INITIAL_WINDOW` and clears it only when `Startup` ends, mirroring the state onto `Watch`
    /// without altering any `Bbr` congestion-control state.
    fn update_startup_overshoot(&mut self) {
        if self.startup.ended {
            self.startup_overshoot_latched = false;
        } else if self.silence.is_full() || self.cap.is_some_and(|cap| cap > INITIAL_WINDOW) {
            self.startup_overshoot_latched = true;
        }
        self.silence
            .set_startup_overshoot(!self.startup.ended && self.startup_overshoot_latched);
    }

    /// One debug line per delivery-rate sample, with the terms that limit the window after the ACK
    /// batch that closed it. Off under the shipped `volto=info` filter.
    fn trace(&self, sample: &Sample, in_flight: u64) {
        tracing::debug!(
            sample_bytes_per_sec = sample.rate,
            estimate_bytes_per_sec = self.rate.max().unwrap_or(0),
            cap_bytes = self.cap.unwrap_or(0),
            recovery_bytes = self.recovery.map_or(0, |r| r.window),
            window_bytes = self.window,
            in_flight_bytes = in_flight,
            min_rtt_us = self.min_rtt.map_or_default(|(min, _)| min.as_micros()),
            srtt_us = self.srtt.as_micros(),
            ack_interval_us = sample.ack_elapsed.as_micros(),
            send_interval_us = sample.send_elapsed.as_micros(),
            gain_permille = self.gain.permille,
            base_loss_ppm = self.base.ppm(),
            startup = !self.startup.ended,
            app_limited = sample.app_limited,
            stored = sample.stored,
            probing = self.probe.is_some(),
            "bbr sample"
        );
    }

    /// What a closed sample interval moves, in this order: the startup, which hands over the
    /// interval's acknowledged and lost bytes, the record's counts, the early probe after the
    /// startup, the steady gain and the countdown to the probe that confirms a first reading. The
    /// caller refreshes the window.
    fn on_interval(&mut self, sample: &Sample) {
        let was_ended = self.startup.ended;
        let flight = std::mem::take(&mut self.flight);
        let interval_min_rtt = std::mem::take(&mut self.interval_min_rtt);
        let interval_gain_permille = self.gain.permille;
        let (cap, window) = self.before_probe.take().unwrap_or((self.cap, self.window));
        // Nothing below changes the estimate or the base loss.
        let estimate = self.rate.max().unwrap_or(0);
        let base_ppm = self.base.ppm();
        // 1.5 times the base loss: any lost byte while it is zero.
        let exit_above = base_ppm * 3 / 2;
        let (acked, lost) = self.startup.on_interval(
            estimate,
            sample.app_limited,
            exit_above,
            self.exit_packets() * self.mtu,
        );
        // The record's counts, with the cap, the window, the minimum RTT, the base loss and the
        // steady gain that held through the interval. The startup moves none of them; the steady
        // gain moves below, and the caller refreshes the cap. A probe's ACKs count as app-limited,
        // so an interval with a probe in it is left out with the others. The one exception is the
        // interval the ACK entering a probe closes: it is counted, and the entry has already set
        // the probe's cap, so the cap and the window are the ones kept from before the entry.
        if was_ended && !sample.app_limited {
            self.record.count(Counted {
                length: sample.ack_elapsed,
                rate: sample.rate,
                at_floor: cap.is_some_and(|cap| cap <= INITIAL_WINDOW),
                lossless: lost == 0,
                window,
                flight: (acked, flight),
                min_rtt: self.min_rtt.map_or(Duration::ZERO, |(min, _)| min),
                base_loss_ppm: base_ppm,
                gain_permille: self.gain.permille,
            });
        }
        self.after_startup_interval(was_ended);
        if self.startup.ended {
            self.slow_start = None;
            let packets = WINDOW_PACKETS * self.mtu;
            let probing = self.probe.is_some();
            // The guard's firings are counted here and not in the gain, which a startup sets back
            // to its default.
            if self.gain.on_interval(
                (acked, lost),
                probing,
                sample.app_limited,
                estimate,
                packets,
                base_ppm,
            ) {
                self.record.gain_guard_firings = self.record.gain_guard_firings.saturating_add(1);
            }
        } else {
            self.gain = Gain::default();
        }
        let steady = was_ended && self.startup.ended && self.probe.is_none() && !self.base.open();
        let inflated = interval_min_rtt.zip(self.min_rtt).map(|(rtt, (min, _))| {
            // Compute the steady window from the same `estimate` snapshot so an expiring bandwidth
            // slot does not pair the pre-refresh window with the post-expiry estimate.
            let steady_window = cap_for(
                estimate,
                min,
                interval_gain_permille,
                base_ppm,
                self.mtu,
                true,
                false,
            );
            probes::rtt_inflated(
                rtt,
                min,
                interval_gain_permille,
                base_ppm,
                steady_window,
                estimate,
            )
        });
        if self
            .inflation
            .on_interval(steady, sample.app_limited, inflated)
        {
            self.probes.arm_inflation_probe();
        }
        self.count_confirm();
    }

    /// The window limit, once there is a delivery-rate sample to compute it from: the steady gain
    /// times the bandwidth-delay product, the startup gain times it until the startup has ended, or
    /// half of it during a probe. The steady window also covers the base loss `p`: it is multiplied
    /// by (1 + t p) / (1 - p), where t is [`LOSS_DELAY_EXTRA_PERMILLE`] (D117).
    ///
    /// Outside a probe the limit is never below [`INITIAL_WINDOW`], so a connection that has
    /// measured a low rate is never slower to send than a fresh one.
    fn compute_cap(&self) -> Option<u64> {
        let bandwidth = self.rate.max()?;
        let (min_rtt, _) = self.min_rtt?;
        Some(cap_for(
            bandwidth,
            min_rtt,
            self.gain.permille,
            self.base.ppm(),
            self.mtu,
            self.startup.ended,
            self.probe.is_some(),
        ))
    }
}

/// Computes the congestion window cap from its pure inputs (D117, D121, D169).
///
/// Outside a probe the limit is never below [`INITIAL_WINDOW`]; during a probe it is at least
/// [`MIN_WINDOW_PACKETS`] packets of `mtu`. In steady state (`startup_ended && !probing`) the
/// base-loss factor `(1 + t p) / (1 - p)` with `t = LOSS_DELAY_EXTRA_PERMILLE` is applied.
pub(crate) fn cap_for(
    bandwidth: u64,
    min_rtt: Duration,
    gain_permille: u64,
    base_ppm: u64,
    mtu: u64,
    startup_ended: bool,
    probing: bool,
) -> u64 {
    let (gain_permille, floor) = if probing {
        (PROBE_GAIN_PERMILLE, MIN_WINDOW_PACKETS.saturating_mul(mtu))
    } else if startup_ended {
        (u128::from(gain_permille), INITIAL_WINDOW)
    } else {
        (STARTUP_GAIN_PERMILLE, INITIAL_WINDOW)
    };
    // Bytes per second times microseconds times per mille.
    let mut bytes = u128::from(bandwidth)
        .saturating_mul(min_rtt.as_micros())
        .saturating_mul(gain_permille)
        / 1_000_000_000;
    if !probing && startup_ended {
        // Parts per million times per mille.
        let base = u128::from(base_ppm);
        let factor =
            1_000_000_000u128.saturating_add(LOSS_DELAY_EXTRA_PERMILLE.saturating_mul(base));
        bytes = bytes.saturating_mul(factor) / (1_000_000u128.saturating_sub(base).max(1) * 1_000);
    }
    u64::try_from(bytes).unwrap_or(u64::MAX).max(floor)
}

impl Controller for Bbr {
    /// quinn calls this once per datagram batch, after its packets count as in flight (quinn-proto
    /// `src/connection/mod.rs`, `Connection::poll_transmit`).
    fn on_sent(&mut self, now: Instant, bytes: u64, _last_packet_number: u64) {
        if self.unsent.take() == Some(0) && self.rate.resume() {
            self.interval_min_rtt = None;
        }
        if self.silence.on_sent(now, bytes, self.window, self.mtu) {
            self.record.silence_sends = self.record.silence_sends.saturating_add(1);
            tracing::debug!(bytes, "a send past the window after a silence");
        }
        self.update_startup_overshoot();
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.record_ack(now, sent, bytes, app_limited, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        #[cfg(test)]
        fault::strike(self.fault, fault::Fault::OnEndAcks);
        // After the acknowledged packets and before the lost ones, which `on_congestion_event`
        // takes off.
        self.unsent = Some(in_flight);
        let probing_interval = self.probe.is_some() && self.before_probe.is_none();
        let sample = self
            .rate
            .on_end_acks(now, app_limited || probing_interval, self.srtt);
        if let Some(sample) = &sample {
            self.on_interval(sample);
            // `update_probe` reads the cap this interval set.
            self.refresh();
        }
        let probe_ended = self.update_probe(now, in_flight);
        let closed = self.on_reading(now);
        // Wait until Startup ends and any active ProbeRTT finishes so a mid-Startup cutoff arms an
        // unprotected probe on exit and an active probe finishes cleanly before its mixed reading
        // is discarded (D150).
        let unprotected_handoff = if self.startup.ended
            && self.probe.is_none()
            && self.silence.take_unprotected_transition()
        {
            self.base.clear_unprotected();
            self.probes.on_unprotected_handoff();
            true
        } else {
            false
        };
        let recovery_changed = self.update_recovery(now, in_flight);
        // Nothing above reads the window, so one refresh covers them all. The slow-start limit
        // moved with the bytes this batch acknowledged.
        if probe_ended
            || closed
            || unprotected_handoff
            || recovery_changed
            || self.slow_start.is_some()
        {
            self.refresh();
        }
        if let Some(sample) = &sample {
            self.trace(sample, in_flight);
        }
        self.silence
            .on_end_acks(now, in_flight, self.srtt, self.window, self.mtu);
        self.update_startup_overshoot();
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // quinn takes the same bytes out of in-flight data, except those of a lost MTU probe, which
        // it does not report.
        if let Some(unsent) = &mut self.unsent {
            *unsent = unsent.saturating_sub(lost_bytes);
        }
        self.startup.on_loss(lost_bytes);
        self.base.on_loss(sent, lost_bytes);
        self.lost = self.lost.saturating_add(lost_bytes);
        self.silence.on_lost(now, lost_bytes, self.window, self.mtu);
        self.update_startup_overshoot();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu.into();
        self.refresh();
        self.silence.on_window(self.window, self.mtu);
        self.update_startup_overshoot();
    }

    fn window(&self) -> u64 {
        #[cfg(test)]
        fault::strike(self.fault, fault::Fault::Window);
        self.silence.window(self.window)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests;
