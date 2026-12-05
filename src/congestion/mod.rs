//! The `bbr` congestion controller: a window of at most 1.25 times the
//! bandwidth-delay product it measures, plus what the path's own loss takes
//! out of it.
//!
//! It is the default (D108). The type is [`Bbr`]. It uses no part of quinn's
//! BBR, whose estimate is too high for its window to limit in-flight data. It
//! measures its own delivery rate and minimum RTT, and computes its window
//! from them alone (D108).
//!
//! The window is a gain times the delivery rate measured once per round trip
//! (see `rate.rs`) times the minimum RTT (see `min_rtt.rs`). The gain is 1.25
//! unless the path's loss has lowered it.
//!
//! quinn paces from the window (quinn-proto `src/connection/pacing.rs`,
//! `Pacer::delay`, which adds 1.25 windows of tokens per smoothed RTT), so the
//! window also sets the pacing rate. In-flight data sits at the window, and at
//! 1.25 a quarter of a bandwidth-delay product stands in the bottleneck queue
//! when the queue can hold it. 1.25 is the highest pacing gain of BBR's
//! ProbeBW cycle. BBR's window gain of two is a ceiling above a sender that
//! paces at the estimated rate. In quinn the window is what the sender sends,
//! so a gain of two keeps a whole bandwidth-delay product queued and loses
//! packets wherever the queue is shorter than that.
//!
//! # States
//!
//! - The startup (`startup.rs`): the startup gain of about 2.89 until the
//!   estimate stops growing or an interval loses more than the base loss
//!   explains. It returns when the estimate climbs back after a fall. Until
//!   the first startup has ended, the window is at most the initial window
//!   plus the bytes acknowledged so far.
//! - The steady state: the steady gain between 1.05 and 1.25 (`gain.rs`),
//!   times the factor that covers the path's base loss (`base_loss.rs`).
//! - A probe (`min_rtt.rs`): half the estimated bandwidth-delay product, and at
//!   least four packets, while the minimum RTT is measured again and the base
//!   loss is read.
//! - A recovery (`recovery.rs`), beside the other states: after a loss,
//!   in-flight data is held for a round trip.
//!
//! # Invariants
//!
//! - Outside a recovery and a probe the window is never below
//!   `INITIAL_WINDOW` (D121). Until there is a delivery-rate sample and a
//!   minimum RTT, the window is the initial window.
//! - The steady gain is at most 1.25, so what is in flight and will arrive is
//!   at most 1.25 bandwidth-delay products. The base-loss factor adds only
//!   what the path drops.
//! - The startup gain and the probe window do not take the base-loss factor.
//! - The recovery window limits the window only after the startup has ended.
//! - The window is computed when one of its inputs changes and stored,
//!   because quinn reads it before every packet it sends. The inputs are the
//!   estimate, the minimum RTT, the probe, the startup with its slow-start
//!   limit, the steady gain, the base loss, the recovery window and the MTU.
//! - What the connection's record line reports at its end is counted in
//!   `record.rs`.
//!
//! Lab measurements are in `docs/configuration.md`.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::quicapi::congestion::{Controller, ControllerFactory, RttEstimator};

mod base_loss;
mod gain;
#[cfg(test)]
mod line_sim;
mod min_rtt;
mod rate;
mod record;
mod recovery;
mod startup;
#[cfg(test)]
mod test_support;

use base_loss::{BaseLoss, Closed, READING_PACKETS};
use gain::{Gain, WINDOW_PACKETS};
use min_rtt::{LowSamples, Probe};
use rate::{DeliveryRate, Sample};
use record::Counted;
pub use record::Record;
use recovery::Recovery;
use startup::Startup;

/// The window a connection starts with, and the floor of the window outside a
/// probe and a recovery: 200 packets of 1200 bytes, the default initial window
/// of the BBR in quinn-proto 0.11 (`quinn::congestion::BbrConfig::default()`),
/// which this controller replaced. On a path whose bandwidth-delay product is
/// under 192 kB the window is therefore above 1.25 of it. The floor was
/// measured against larger, smaller and adaptive ones and kept (D121).
const INITIAL_WINDOW: u64 = 200 * 1200;

/// The probe window as a multiple of the estimated bandwidth-delay product, in
/// per mille: half, the target of BBRv2's ProbeRTT.
const PROBE_GAIN_PERMILLE: u128 = 500;

/// The window until the estimate stops growing, in per mille: BBR's Startup
/// gain, 2/ln 2, to three decimals.
const STARTUP_GAIN_PERMILLE: u128 = 2_885;

/// How long a sample under the minimum waits for the others that confirm it.
const LOW_SAMPLE_LIFETIME: Duration = Duration::from_secs(1);

/// How long a minimum RTT holds without a sample equal to it or a confirmed
/// lower one before a probe measures it again: BBR's MinRTTFilterLen.
const MIN_RTT_LIFETIME: Duration = Duration::from_secs(10);

/// How many sample intervals after a first reading of 5 percent or more the
/// probe that confirms it is due: the estimate's window, so that the reading
/// acts for about as long as the estimate holds a sample. Our own value (D117).
const CONFIRM_INTERVALS: usize = rate::SAMPLES;

/// The shortest time a probe holds its window once in-flight data has fallen
/// to it: BBR's ProbeRTTDuration.
const PROBE_TIME: Duration = Duration::from_millis(200);

/// The smallest probe window and the smallest recovery window, in packets:
/// BBR's minimum congestion window.
const MIN_WINDOW_PACKETS: u64 = 4;

/// How old a packet must be, as a multiple of the round-trip time, before
/// quinn declares it lost once a later packet has been acknowledged.
///
/// quinn's default is 9/8, the value RFC 9002 section 6.1.2 recommends. The
/// same section notes: "TCP's RACK \[RFC8985\] specifies a slightly larger
/// threshold, equivalent to 5/4, for a similar purpose." It allows other
/// values and names what they cost: "Smaller thresholds reduce reordering
/// resilience and increase spurious retransmissions, and larger thresholds
/// increase loss detection delay." RFC 8985 section 6.2, step 4, gives RACK's
/// value: "it starts with a conservative RACK.reo_wnd of RACK.min_RTT/4."
///
/// The round-trip time quinn multiplies is the larger of the smoothed one and
/// the latest sample, so the allowance for a late packet is a quarter of it:
/// 15 ms on a 60 ms path. On the reordering path of D116 it declares far fewer
/// late packets lost than 9/8. A packet that really was lost is sent again an
/// eighth of a round trip later, which costs throughput where the client's
/// connection window is tight (D116).
///
/// `src/quic/transport.rs` gives this value to quinn. The congestion
/// controller reads it too: a lost packet stays in flight for this many round
/// trips, and the window covers that on a path with base loss
/// ([`LOSS_DELAY_EXTRA_PERMILLE`]). It is defined here, beside the window that
/// reads it, so that the transport imports from this module and this module
/// imports nothing from the transport.
pub(crate) const LOSS_TIME_THRESHOLD: f32 = 1.25;

/// How much longer than a round trip a lost packet stays in flight, in per
/// mille of a round trip: quinn's time threshold minus one, taken from
/// [`LOSS_TIME_THRESHOLD`] above so that the two cannot differ. quinn
/// declares a packet lost once a later one has been acknowledged and its age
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

/// Builds [`Bbr`] controllers.
#[derive(Debug, Clone, Default)]
pub struct BbrConfig;

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr {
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
            probe_due: false,
            repeat: false,
            confirm: None,
            #[cfg(test)]
            last_closed: None,
            #[cfg(test)]
            exit_packets: READING_PACKETS,
            cap: None,
            window: INITIAL_WINDOW,
            before_probe: None,
            record: Record::default(),
            flight: 0,
            unsent: None,
        })
    }
}

/// A controller whose window is at most 1.25 times the measured
/// bandwidth-delay product, plus what the path's own loss takes out of it.
/// See the [module documentation](self).
#[derive(Debug, Clone)]
pub struct Bbr {
    rate: DeliveryRate,
    startup: Startup,
    /// The minimum RTT and when it was taken or last renewed; `None` before
    /// the first ACK.
    min_rtt: Option<(Duration, Instant)>,
    /// The samples under the minimum that are not confirmed yet, and during a
    /// probe the lowest samples of the probe.
    low: LowSamples,
    /// The probe in progress, if any.
    probe: Option<Probe>,
    /// quinn's smoothed RTT as it was before the latest ACK frame, since quinn
    /// updates it after `on_ack` and `on_end_acks`: how long a sample interval
    /// lasts.
    srtt: Duration,
    mtu: u64,
    /// Bytes acknowledged since the last ACK batch ended.
    acked: u64,
    /// Bytes lost since the last ACK batch ended.
    lost: u64,
    /// The recovery in progress, if any.
    recovery: Option<Recovery>,
    /// The slow-start limit of a new connection: the initial window plus the
    /// bytes acknowledged so far. `None` once the first startup has ended.
    slow_start: Option<u64>,
    /// The steady gain and the loss windows that move it.
    gain: Gain,
    /// The path's base loss and the reading in progress.
    base: BaseLoss,
    /// Whether the minimum RTT's lifetime is treated as over, so that a probe
    /// starts at the next ACK whose sample is above the minimum RTT, that
    /// does not find the sender app-limited and that comes while no reading
    /// is open: set when a startup that lost [`base_loss::EARLY_PROBE_PPM`]
    /// of its bytes or more ends with no reading kept, again for `repeat`,
    /// and when `confirm` runs out. The rules of these three fields are in
    /// the [`base_loss`] documentation (D117).
    probe_due: bool,
    /// Whether the early probe repeats: set with `probe_due` at the end of a
    /// startup. Cleared once a reading is kept, when a probe closes short
    /// having counted under a quarter of [`READING_PACKETS`] or with its carry
    /// under [`base_loss::EARLY_PROBE_PPM`] lost, and when a probe is
    /// unverified or clears the base loss. A probe dropped as an outage leaves
    /// it as it is. While it is set, a probe whose reading closes short makes
    /// the next one due at once.
    repeat: bool,
    /// Sample intervals, not counting those of a probe, until the probe that
    /// confirms a first reading is due.
    confirm: Option<usize>,
    /// When the latest reading closed and what became of it, for `line_sim`.
    #[cfg(test)]
    last_closed: Option<(Instant, Closed)>,
    /// What [`Bbr::exit_packets`] returns; zero runs the startup's exit as it
    /// was before.
    #[cfg(test)]
    exit_packets: u64,
    /// What [`Bbr::compute_cap`] returned when an input last changed.
    cap: Option<u64>,
    /// What [`Controller::window`] returns: the cap, or the initial window
    /// while there is none, lowered to the slow-start limit during the first
    /// startup and to the recovery window after the startup.
    window: u64,
    /// The cap and the window in force when the ACK that entered a probe
    /// arrived, kept until the sample interval that ACK is in has closed, for
    /// `record`. `None` at every other time.
    before_probe: Option<(Option<u64>, u64)>,
    /// What the connection's record line reports at its end; see [`Record`].
    record: Record,
    /// The sum of the times in flight of the bytes acknowledged since the
    /// last sample interval closed, in byte-microseconds, for `record`.
    flight: u128,
    /// In-flight data as the controller can count it since the last send: what
    /// the last ACK batch left in flight, less the bytes declared lost since.
    /// `None` once a packet has been sent after that batch. At zero, the next
    /// send is the first after an idle period, or an ACK-only packet sent in
    /// it, which [`DeliveryRate::resume`] tells apart.
    unsent: Option<u64>,
}

impl Bbr {
    /// What the controller has counted for the record line its connection
    /// ends with.
    pub fn record(&self) -> Record {
        self.record
    }

    /// The part of [`Controller::on_ack`] that is ours, split out because
    /// [`RttEstimator`] has no public constructor and the tests cannot make one.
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
            .saturating_add(u128::from(bytes) * rtt.as_micros());
        self.acked = self.acked.saturating_add(bytes);
        self.startup.on_ack(bytes);
        self.base.on_ack(sent, bytes);
        if let Some(limit) = &mut self.slow_start {
            *limit = limit.saturating_add(bytes);
        }
        // A probe holds the window below the path's rate on purpose, so its ACKs
        // count as app-limited and its low samples do not lower the estimate.
        let probing = self.probe.is_some();
        self.rate.on_ack(sent, bytes, app_limited || probing);
        if let Some(probe) = &mut self.probe {
            probe.min = probe.min.min(rtt);
            self.low.add(now, rtt, None);
            return;
        }
        match self.min_rtt {
            Some((min, at)) if rtt > min => {
                let expired =
                    self.probe_due || now.saturating_duration_since(at) > MIN_RTT_LIFETIME;
                if !app_limited && expired && !self.base.open() {
                    self.probe_due = false;
                    // The round trip before the probe, by send time.
                    self.base.enter(now, min);
                    // This ACK is already in the open sample interval, and it
                    // did not count as a probe's. The record counts that
                    // interval with the cap and the window that held the
                    // sender through it, not the probe's.
                    self.before_probe = Some((self.cap, self.window));
                    self.probe = Some(Probe {
                        min: rtt,
                        ends: None,
                    });
                    self.low = LowSamples::default();
                    self.low.add(now, rtt, None);
                    self.refresh();
                }
            }
            // An equal sample only restarts the lifetime.
            Some((min, _)) if rtt == min => self.min_rtt = Some((rtt, now)),
            // A lower sample waits for two more arrival times that confirm it.
            Some(_) => {
                self.low.add(now, rtt, Some(LOW_SAMPLE_LIFETIME));
                if let Some(confirmed) = self.low.confirmed() {
                    self.min_rtt = Some((confirmed, now));
                    self.low = LowSamples::default();
                    self.refresh();
                }
            }
            None => {
                self.min_rtt = Some((rtt, now));
                self.refresh();
            }
        }
    }

    /// Starts the probe's clock once in-flight data has fallen to the probe
    /// window, and ends the probe when that time is up. Returns whether the
    /// probe ended.
    fn update_probe(&mut self, now: Instant, in_flight: u64) -> bool {
        let cap = self.cap;
        let Some(probe) = &mut self.probe else {
            return false;
        };
        match probe.ends {
            None if cap.is_none_or(|cap| in_flight <= cap) => {
                probe.ends = Some(now + PROBE_TIME.max(self.srtt));
                self.base.begin(now);
            }
            Some(ends) if now >= ends => {
                self.base.end(now);
                // A probe too short for the confirmations takes its lowest sample.
                let min = self.low.confirmed().unwrap_or(probe.min);
                self.min_rtt = Some((min, now));
                self.low = LowSamples::default();
                self.probe = None;
                return true;
            }
            _ => {}
        }
        false
    }

    /// The packets of the current MTU a startup counts before one interval
    /// can end it: [`READING_PACKETS`].
    #[cfg(not(test))]
    fn exit_packets(&self) -> u64 {
        READING_PACKETS
    }

    /// The packets of the current MTU a startup counts before one interval
    /// can end it: [`READING_PACKETS`] unless a test has set another value.
    #[cfg(test)]
    fn exit_packets(&self) -> u64 {
        self.exit_packets
    }

    /// Runs the controller as it was before it read the base loss: the bound
    /// of [`BaseLoss`] at zero, so the base loss is always zero, no early
    /// probe, and the startup's one-interval exit from its first packet.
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
    }

    /// One debug line per delivery-rate sample, with the terms that limit the
    /// window after the ACK batch that closed it. Off under the shipped
    /// `volto=info` filter.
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

    /// What a closed sample interval moves, in this order: the startup,
    /// which hands over the interval's acknowledged and lost bytes, the
    /// record's counts, the early probe after the startup, the steady gain
    /// and the countdown to the probe that confirms a first reading. The
    /// caller refreshes the window.
    fn on_interval(&mut self, sample: &Sample) {
        let was_ended = self.startup.ended;
        let flight = std::mem::take(&mut self.flight);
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
        // The record's counts, with the cap, the window, the minimum RTT, the
        // base loss and the steady gain that held through the interval. The
        // startup moves none of them; the steady gain moves below, and the
        // caller refreshes the cap. A probe's ACKs count as app-limited, so
        // an interval with a probe in it is left out with the others. The
        // one exception is the interval the ACK entering a probe closes: it
        // is counted, and the entry has already set the probe's cap, so the
        // cap and the window are the ones kept from before the entry.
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
        if self.startup.ended
            && !was_ended
            && !self.base.has_reading()
            && self.startup.lost_ppm() >= self.base.early_probe_ppm()
        {
            self.probe_due = true;
            self.repeat = true;
        }
        if self.startup.ended {
            self.slow_start = None;
            let packets = WINDOW_PACKETS * self.mtu;
            let probing = self.probe.is_some();
            self.gain.on_interval(
                (acked, lost),
                probing,
                sample.app_limited,
                estimate,
                packets,
                base_ppm,
            );
        } else {
            self.gain = Gain::default();
        }
        if self.probe.is_none()
            && let Some(left) = self.confirm
        {
            if left <= 1 {
                self.confirm = None;
                self.probe_due = true;
            } else {
                self.confirm = Some(left - 1);
            }
        }
    }

    /// Closes the base-loss reading when it is due, and moves the probes it
    /// makes due: the confirming probe and the repeat of the early probe.
    /// Returns whether a reading closed, which can change the window.
    fn on_reading(&mut self, now: Instant) -> bool {
        let least = READING_PACKETS * self.mtu;
        let was_zero = self.base.ppm() == 0;
        let closed = self.base.close(now, self.srtt, least);
        if closed != Closed::No {
            #[cfg(test)]
            {
                self.last_closed = Some((now, closed));
            }
            tracing::debug!(
                outcome = ?closed,
                base_loss_ppm = self.base.ppm(),
                "bbr reading"
            );
        }
        match closed {
            Closed::Kept { .. } if was_zero && self.base.ppm() >= self.base.early_probe_ppm() => {
                // A reading that takes the base loss up from zero acts at once
                // and is confirmed by one more probe.
                self.confirm = Some(CONFIRM_INTERVALS);
            }
            Closed::Unverified { .. } | Closed::Cleared { .. } => {
                // What arrived did not fall with what was sent: the startup's
                // loss was a limit's, and probing again soon tells nothing more.
                self.repeat = false;
            }
            Closed::Short { own, lost_ppm, .. } if self.repeat => {
                // At least a quarter of a reading, so that four such probes
                // complete one, and a loss that a reading is needed for. Under
                // either, the regular probes take the carry further.
                if own.saturating_mul(4) >= least && lost_ppm >= self.base.early_probe_ppm() {
                    self.probe_due = true;
                } else {
                    self.repeat = false;
                }
            }
            _ => {}
        }
        if self.base.has_reading() {
            self.repeat = false;
        }
        closed != Closed::No
    }

    /// The window limit, once there is a delivery-rate sample to compute it
    /// from: the steady gain times the bandwidth-delay product, the startup
    /// gain times it until the startup has ended, or half of it during a probe.
    /// The steady window also covers the base loss `p`: it is multiplied by
    /// (1 + t p) / (1 - p), where t is [`LOSS_DELAY_EXTRA_PERMILLE`] (D117).
    ///
    /// Outside a probe the limit is never below [`INITIAL_WINDOW`], so a
    /// connection that has measured a low rate is never slower to send than a
    /// fresh one.
    fn compute_cap(&self) -> Option<u64> {
        let bandwidth = self.rate.max()?;
        let (min_rtt, _) = self.min_rtt?;
        let (gain_permille, floor) = match self.probe {
            None if self.startup.ended => (u128::from(self.gain.permille), INITIAL_WINDOW),
            None => (STARTUP_GAIN_PERMILLE, INITIAL_WINDOW),
            Some(_) => (PROBE_GAIN_PERMILLE, MIN_WINDOW_PACKETS * self.mtu),
        };
        // Bytes per second times microseconds times per mille.
        let mut bytes = u128::from(bandwidth) * min_rtt.as_micros() * gain_permille / 1_000_000_000;
        if self.probe.is_none() && self.startup.ended {
            // Parts per million times per mille.
            let base = u128::from(self.base.ppm());
            bytes = bytes * (1_000_000_000 + LOSS_DELAY_EXTRA_PERMILLE * base)
                / (1_000_000u128.saturating_sub(base).max(1) * 1_000);
        }
        Some(u64::try_from(bytes).unwrap_or(u64::MAX).max(floor))
    }
}

impl Controller for Bbr {
    /// quinn calls this once per datagram batch, after its packets count as
    /// in flight (quinn-proto `src/connection/mod.rs`,
    /// `Connection::poll_transmit`).
    fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {
        if self.unsent.take() == Some(0) {
            self.rate.resume();
        }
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
        // After the acknowledged packets and before the lost ones, which
        // `on_congestion_event` takes off.
        self.unsent = Some(in_flight);
        let sample = self.rate.on_end_acks(now, app_limited, self.srtt);
        if let Some(sample) = &sample {
            self.on_interval(sample);
            // `update_probe` reads the cap this interval set.
            self.refresh();
        }
        let probe_ended = self.update_probe(now, in_flight);
        let closed = self.on_reading(now);
        let recovery_changed = self.update_recovery(now, in_flight);
        // Nothing above reads the window, so one refresh covers them all. The
        // slow-start limit moved with the bytes this batch acknowledged.
        if probe_ended || closed || recovery_changed || self.slow_start.is_some() {
            self.refresh();
        }
        if let Some(sample) = &sample {
            self.trace(sample, in_flight);
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // quinn takes the same bytes out of in-flight data, except those of a
        // lost MTU probe, which it does not report.
        if let Some(unsent) = &mut self.unsent {
            *unsent = unsent.saturating_sub(lost_bytes);
        }
        self.startup.on_loss(lost_bytes);
        self.base.on_loss(sent, lost_bytes);
        self.lost = self.lost.saturating_add(lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu.into();
        self.refresh();
    }

    fn window(&self) -> u64 {
        self.window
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
