//! What a run measured, and how it is printed.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::path::Scenario;
use super::sim::{Second, Sim};
use crate::congestion::Record;
use crate::congestion::base_loss::{Closed, READINGS};

/// What a run measured. Rates are megabits per second of packet bytes.
#[derive(Debug, Clone)]
pub(super) struct Report {
    pub(super) send: f64,
    pub(super) delivered: f64,
    /// Packets declared lost over packets sent.
    pub(super) lost_share: f64,
    /// The mean of [`Controller::window`] in kilobytes.
    window_kb: f64,
    /// The mean bandwidth estimate.
    pub(super) estimate: f64,
    /// The lowest and the highest per-second mean of the estimate.
    estimate_range: (f64, f64),
    in_flight_over_window: f64,
    /// The share of the time the cap is [`INITIAL_WINDOW`].
    pub(super) floor_share: f64,
    /// The mean steady gain in per mille.
    pub(super) gain: f64,
    /// The share of the time the recovery window is below the window the cap would give, after the
    /// startup has ended.
    pub(super) recovery_binding: f64,
    /// The mean base loss the controller uses.
    pub(super) base: f64,
    /// The share of the time a probe is in progress.
    probe_share: f64,
    /// The delivered rate over the last 10 s.
    pub(super) delivered_end: f64,
    /// The delivered rate over the first 5 s.
    delivered_first: f64,
    /// Bytes declared lost before the first startup ended.
    pub(super) startup_lost: u64,
    /// When the first startup ended, in seconds.
    pub(super) startup_end: Option<f64>,
    /// The estimate when the first startup ended, in Mbit/s.
    pub(super) startup_end_estimate: f64,
    /// Each base-loss reading the controller kept: when, in seconds, and the share.
    pub(super) readings: Vec<(f64, f64)>,
    /// When each probe started, in seconds.
    pub(super) probes: Vec<f64>,
    /// How many packets were sent while each probe held its window, which are the packets its
    /// reading counts.
    pub(super) probe_packets: Vec<u64>,
    /// The estimate in Mbit/s when each probe started, and the share of the packets sent in the
    /// round trip before it that had been acknowledged before it was entered, which its reading
    /// cannot count.
    pub(super) probe_starts: Vec<(f64, f64)>,
    /// When each reading closed, in seconds, and what became of it.
    pub(super) closes: Vec<(f64, String)>,
    /// Each change of the minimum RTT: when, in seconds, the new value in milliseconds, and whether
    /// it was lowered rather than renewed by an equal sample or taken by a probe.
    pub(super) min_rtt_changes: Vec<(f64, f64, bool)>,
    /// Whether the run stopped before the measurement span.
    span_empty: bool,
    /// When the window reached `Scenario::stop_window`, in seconds.
    pub(super) stopped: Option<f64>,
    /// When `Scenario::transfer` bytes had arrived, in seconds.
    pub(super) transferred: Option<f64>,
    /// With [`Scenario::idle`], the megabytes that arrived in the first 1, 2 and 5 s after the idle
    /// span ended.
    pub(super) resumed: [f64; 3],
    /// How long after the idle span ended `Scenario::resumed_transfer` bytes had arrived, in
    /// seconds.
    pub(super) resumed_transfer: Option<f64>,
    /// How many times the probe timeout fired.
    pub(super) timeouts: u32,
    /// When each probe timeout fired, in seconds.
    pub(super) timeouts_at: Vec<f64>,
    /// When each send past the window during a silence went out, in seconds.
    pub(super) silence_sends_at: Vec<f64>,
    /// Packets sent during the outage that reached the receiver.
    pub(super) passed: u64,
    /// The share of 100 ms spans with packets sent in which the path's drop stages dropped none,
    /// and the mean packets an episode dropped.
    pub(super) clean_spans: f64,
    pub(super) per_episode: f64,
    /// Packets sent and packets the drop stages dropped, per 100 ms.
    pub(super) spans: Vec<(u32, u32)>,
    pub(super) seconds: Vec<Second>,
    /// What the controller counted for the record line, over the whole run.
    pub(super) record: Record,
}

/// The loss the drop stages caused, as the production captures were read: the mean, the lowest and
/// highest mean of 8 s stages, the share of 200 ms windows (two 100 ms bins) that lost 5, 10 and 17
/// percent or more, and the share of pairs of windows 0.6 s apart whose lower one lost 5 and 10
/// percent or more. Bins in which nothing was sent are left out.
fn window_stats(spans: &[(u32, u32)]) -> String {
    let share = |(sent, dropped): (u32, u32)| f64::from(dropped) / f64::from(sent.max(1));
    let windows: Vec<f64> = spans
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|w| w[0].0 > 0 && w[1].0 > 0)
        .map(|w| share((w[0].0 + w[1].0, w[0].1 + w[1].1)))
        .collect();
    let stages: Vec<f64> = spans
        .as_chunks::<80>()
        .0
        .iter()
        .map(|stage| {
            let (sent, dropped) = stage.iter().fold((0, 0), |(a, b), &(s, d)| (a + s, b + d));
            share((sent, dropped))
        })
        .collect();
    let at = |list: &[f64], level: f64| {
        to_f64(u64::try_from(list.iter().filter(|&&w| w >= level).count()).unwrap_or(0))
            / to_f64(u64::try_from(list.len()).unwrap_or(0)).max(1.0)
    };
    let lower: Vec<f64> = windows.windows(4).map(|w| w[0].min(w[3])).collect();
    let (sent, dropped) = spans.iter().fold((0u64, 0u64), |(a, b), &(s, d)| {
        (a + u64::from(s), b + u64::from(d))
    });
    let lo = stages.iter().copied().fold(f64::MAX, f64::min);
    let hi = stages.iter().copied().fold(0.0, f64::max);
    format!(
        "mean {:.3}, stages {lo:.3} to {hi:.3}, windows at 5/10/17 percent {:.3}/{:.3}/{:.3}, \
         lower of two 0.6 s apart at 5/10 percent {:.3}/{:.3}",
        to_f64(dropped) / to_f64(sent.max(1)),
        at(&windows, 0.05),
        at(&windows, 0.10),
        at(&windows, 0.17),
        at(&lower, 0.05),
        at(&lower, 0.10),
    )
}

/// A reading's close in words, with its ratio of arrival rates.
pub(super) fn describe(closed: Closed) -> String {
    let ratio = |ppm: u64| to_f64(ppm) / 1e6;
    match closed {
        Closed::No => "no close".to_owned(),
        Closed::Kept { ratio_ppm, .. } => format!("kept, ratio {:.3}", ratio(ratio_ppm)),
        Closed::Short {
            ratio_ppm, cleared, ..
        } => format!(
            "short, ratio {:.3}{}",
            ratio(ratio_ppm),
            if cleared { ", cleared" } else { "" }
        ),
        Closed::Unverified {
            ratio_ppm,
            sent_ppm,
        } => match (ratio_ppm, sent_ppm) {
            (Some(ppm), Some(sent)) => format!(
                "unverified, ratio {:.3}, sent {:.3}",
                ratio(ppm),
                ratio(sent)
            ),
            _ => "unverified, nothing before".to_owned(),
        },
        Closed::Cleared {
            ratio_ppm,
            sent_ppm,
        } => format!(
            "cleared, ratio {:.3}, sent {:.3}",
            ratio(ratio_ppm),
            ratio(sent_ppm)
        ),
        Closed::Dropped { cleared } => {
            format!(
                "dropped as an outage{}",
                if cleared { ", cleared" } else { "" }
            )
        }
    }
}

/// Nanoseconds as a [`Duration`] since the start of the run.
pub(super) fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).expect("a run is shorter than 584 years")
}

#[allow(clippy::as_conversions, clippy::cast_precision_loss)]
pub(super) fn to_f64(x: u64) -> f64 {
    x as f64
}

#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub(super) fn to_u64(x: f64) -> u64 {
    x as u64
}

pub(super) fn seconds_of(ns: u64) -> f64 {
    to_f64(ns) / 1e9
}

impl Sim {
    pub(super) fn report(&self) -> Report {
        let filled = self
            .obs
            .seconds
            .iter()
            .rposition(|s| s.nanos > 0.0)
            .map_or(0, |i| i + 1);
        let seconds = &self.obs.seconds[..filled];
        let span = &seconds[usize::try_from(self.sc.warmup).unwrap_or(0).min(filled)..];
        let n = to_f64(u64::try_from(span.len()).unwrap_or(0)).max(1.0);
        let mbps = |bytes: u64| to_f64(bytes) * 8.0 / 1e6;
        let sum = |f: &dyn Fn(&Second) -> f64| span.iter().map(f).sum::<f64>();
        let time = sum(&|s| s.nanos).max(1.0);
        let sent: u64 = span.iter().map(|s| s.sent).sum();
        let lost: u64 = span.iter().map(|s| s.lost).sum();
        let estimate_range = span
            .iter()
            .map(|s| s.estimate / s.nanos.max(1.0))
            .fold((f64::MAX, f64::MIN), |(lo, hi), x| (lo.min(x), hi.max(x)));
        let mean_of = |part: &[Second]| {
            part.iter().map(|s| mbps(s.delivered)).sum::<f64>()
                / to_f64(u64::try_from(part.len()).unwrap_or(0)).max(1.0)
        };
        let used: Vec<&(u32, u32)> = self.obs.spans.iter().filter(|s| s.0 > 0).collect();
        let clean = used.iter().filter(|s| s.1 == 0).count();
        Report {
            send: mbps(sent) / n,
            delivered: sum(&|s| mbps(s.delivered)) / n,
            lost_share: to_f64(lost) / to_f64(sent.max(1)),
            window_kb: sum(&|s| s.window) / time / 1e3,
            estimate: sum(&|s| s.estimate) / time,
            estimate_range,
            in_flight_over_window: sum(&|s| s.in_flight_share) / time,
            floor_share: sum(&|s| s.floor) / time,
            gain: sum(&|s| s.gain) / time,
            recovery_binding: sum(&|s| s.recovery_binding) / time,
            base: sum(&|s| s.base) / time,
            probe_share: sum(&|s| s.probe) / time,
            delivered_end: mean_of(&seconds[filled.saturating_sub(10)..]),
            delivered_first: mean_of(&seconds[..filled.min(5)]),
            startup_lost: self.obs.startup_lost,
            startup_end: self.obs.startup_end.map(seconds_of),
            startup_end_estimate: to_f64(self.obs.startup_end_estimate) * 8.0 / 1e6,
            readings: self
                .obs
                .readings
                .iter()
                .map(|&(at, ppm)| (seconds_of(at), to_f64(ppm) / 1e6))
                .collect(),
            probes: self.obs.probes.iter().copied().map(seconds_of).collect(),
            probe_packets: self.obs.probe_packets.clone(),
            probe_starts: self.obs.probe_starts.clone(),
            closes: self
                .obs
                .closes
                .iter()
                .map(|(at, what)| (seconds_of(*at), what.clone()))
                .collect(),
            min_rtt_changes: self
                .obs
                .min_rtt_changes
                .iter()
                .map(|&(at, value, lower)| (seconds_of(at), value.as_secs_f64() * 1e3, lower))
                .collect(),
            span_empty: span.is_empty(),
            stopped: self.obs.stopped.map(seconds_of),
            transferred: self.obs.transferred.map(seconds_of),
            resumed: self.obs.resumed.map(|bytes| to_f64(bytes) / 1e6),
            resumed_transfer: self.obs.resumed_transferred.map(seconds_of),
            timeouts: self.obs.timeouts,
            timeouts_at: self
                .obs
                .timeouts_at
                .iter()
                .copied()
                .map(seconds_of)
                .collect(),
            silence_sends_at: self
                .obs
                .silence_sends_at
                .iter()
                .copied()
                .map(seconds_of)
                .collect(),
            passed: self.obs.passed,
            clean_spans: to_f64(u64::try_from(clean).unwrap_or(0))
                / to_f64(u64::try_from(used.len()).unwrap_or(0)).max(1.0),
            per_episode: to_f64(self.path.episode_drops) / to_f64(self.path.episodes.max(1)),
            spans: self.obs.spans.clone(),
            seconds: seconds.to_vec(),
            record: self.c.record(),
        }
    }
}

/// Runs `sc` and prints its summary, and its per-second series when `series` is set.
pub(super) fn run(name: &str, sc: Scenario, series: bool) -> Report {
    let r = Sim::new(sc).run();
    let mode = if sc.before { "before" } else { "after" };
    if r.record.silence_samples > 0 {
        println!(
            "{name} {mode} seed {}: samples after a silence {}",
            sc.seed, r.record.silence_samples
        );
    }
    if r.record.silence_sends > 0 {
        println!(
            "{name} {mode} seed {}: sends past the window during a silence {}",
            sc.seed, r.record.silence_sends
        );
    }
    // A run that stopped before the measurement span has no means.
    let f = |x: f64, places: usize| {
        if r.span_empty {
            "none".to_owned()
        } else {
            format!("{x:.places$}")
        }
    };
    println!(
        "{name} {mode} seed {}: send {} delivered {} sent/delivered {} lost {} \
         window {} kB estimate {} ({} to {}) in-flight/window {} \
         floor {} gain {} recovery {} base {} probe {} \
         first 5 s {:.1} last 10 s {:.1} startup lost {:.0} kB ends {} stopped {} \
         timeouts {} first reading {} first probe {}",
        sc.seed,
        f(r.send, 1),
        f(r.delivered, 1),
        f(r.send / r.delivered.max(1e-9), 3),
        f(r.lost_share, 3),
        f(r.window_kb, 0),
        f(r.estimate, 1),
        f(r.estimate_range.0, 1),
        f(r.estimate_range.1, 1),
        f(r.in_flight_over_window, 3),
        f(r.floor_share, 2),
        f(r.gain, 0),
        f(r.recovery_binding, 2),
        f(r.base, 3),
        f(r.probe_share, 3),
        r.delivered_first,
        r.delivered_end,
        to_f64(r.startup_lost) / 1e3,
        r.startup_end
            .map_or_else(|| "never".to_owned(), |t| format!("{t:.2} s")),
        r.stopped
            .map_or_else(|| "no".to_owned(), |t| format!("at {t:.2} s")),
        r.timeouts,
        r.readings
            .first()
            .map_or_else(|| "none".to_owned(), |(t, p)| format!("{p:.3} at {t:.2} s")),
        r.probes
            .first()
            .map_or_else(|| "none".to_owned(), |t| format!("at {t:.2} s")),
    );
    if series {
        let readings: Vec<String> = r
            .readings
            .iter()
            .map(|(t, p)| format!("{t:.2} s: {p:.3}"))
            .collect();
        println!("  {name} {mode} readings: {}", readings.join(", "));
        println!(
            "  {name} {mode} startup end estimate: {:.2} Mbit/s",
            r.startup_end_estimate
        );
        println!(
            "  {name} {mode} transferred: {}",
            r.transferred
                .map_or_else(|| "no".to_owned(), |t| format!("at {t:.2} s"))
        );
        let probes: Vec<String> = r
            .probes
            .iter()
            .zip(&r.probe_packets)
            .zip(&r.probe_starts)
            .map(|((t, n), (e, missed))| {
                format!("{t:.2} s: {n} packets, estimate {e:.1}, missed {missed:.3}")
            })
            .collect();
        println!("  {name} {mode} probes: {}", probes.join("; "));
        let closes: Vec<String> = r
            .closes
            .iter()
            .map(|(t, what)| format!("{t:.2} s: {what}"))
            .collect();
        println!("  {name} {mode} closes: {}", closes.join("; "));
        println!("  {name} {mode} windows: {}", window_stats(&r.spans));
        let lowered = r.min_rtt_changes.iter().filter(|c| c.2).count();
        let renewed = r.min_rtt_changes.len() - lowered;
        let last = r.min_rtt_changes.last().map_or_else(
            || "none".to_owned(),
            |(t, v, _)| format!("{v:.3} ms at {t:.2} s"),
        );
        let gap = r
            .min_rtt_changes
            .windows(2)
            .map(|w| w[1].0 - w[0].0)
            .fold(0.0_f64, f64::max);
        println!(
            "  {name} {mode} min rtt: {lowered} lowered, {renewed} renewed or taken by a probe, \
             last {last}, longest gap {gap:.2} s"
        );
        let changes: Vec<String> = r
            .min_rtt_changes
            .iter()
            .map(|(t, v, lower)| {
                format!("{t:.2} s {v:.3} ms{}", if *lower { " lower" } else { "" })
            })
            .collect();
        println!("  {name} {mode} min rtt changes: {}", changes.join(", "));
        for (i, s) in r.seconds.iter().enumerate() {
            let t = s.nanos.max(1.0);
            println!(
                "  {name} {mode} t={i:>3} send {:>6.1} delivered {:>6.1} lost {:>6.1} \
                 window {:>6.0} kB estimate {:>6.1} in-flight/window {:.3} floor {:.2} \
                 gain {:.0} recovery {:.2} base {:.3} probe {:.2}",
                to_f64(s.sent) * 8.0 / 1e6,
                to_f64(s.delivered) * 8.0 / 1e6,
                to_f64(s.lost) * 8.0 / 1e6,
                s.window / t / 1e3,
                s.estimate / t,
                s.in_flight_share / t,
                s.floor / t,
                s.gain / t,
                s.recovery_binding / t,
                s.base / t,
                s.probe / t,
            );
        }
    }
    r
}

/// Runs `sc` before and after the base loss, in that order.
pub(super) fn both(name: &str, sc: Scenario, series: bool) -> (Report, Report) {
    (run(name, sc.before(), series), run(name, sc, series))
}

/// Whether the series is printed: set `LINE_SIM_SERIES=1` with `--nocapture`.
pub(super) fn series() -> bool {
    std::env::var_os("LINE_SIM_SERIES").is_some()
}

/// What a run observes of the controller and the path, for its report.
pub(super) struct Observations {
    pub(super) timeouts: u32,
    /// When each probe timeout fired, and when each send past the window went out.
    pub(super) timeouts_at: Vec<u64>,
    pub(super) silence_sends_at: Vec<u64>,
    pub(super) startup_end: Option<u64>,
    pub(super) startup_end_estimate: u64,
    pub(super) startup_lost: u64,
    /// The base-loss ring as last seen, to find each new reading.
    pub(super) seen: (usize, usize, [u64; READINGS]),
    pub(super) readings: Vec<(u64, u64)>,
    /// When each probe started.
    pub(super) probes: Vec<u64>,
    /// The packets sent while each probe held its window.
    pub(super) probe_packets: Vec<u64>,
    pub(super) probe_starts: Vec<(f64, f64)>,
    /// The share missed at the latest probe entry, until `observe` takes it.
    pub(super) entry_missed: Option<f64>,
    /// The send times of the packets acknowledged in the last two seconds.
    pub(super) recent_acks: VecDeque<u64>,
    /// The latest reading's close as last seen, and the closes.
    pub(super) closed_seen: Option<(Instant, Closed)>,
    pub(super) closes: Vec<(u64, String)>,
    /// The minimum RTT as last seen, and its changes.
    pub(super) min_rtt_seen: Option<(Duration, Instant)>,
    pub(super) min_rtt_changes: Vec<(u64, Duration, bool)>,
    /// The latest time no probe was in progress.
    pub(super) probe_seen: u64,
    pub(super) stopped: Option<u64>,
    /// Bytes that have arrived at the receiver, and when they first reached `Scenario::transfer`.
    pub(super) arrived: u64,
    /// Packets sent during the outage that reached the receiver, which only `Outage::pass` lets
    /// through.
    pub(super) passed: u64,
    pub(super) transferred: Option<u64>,
    /// Bytes that have arrived after the idle span, in all and in its first 1, 2 and 5 s, and when
    /// they first reached `Scenario::resumed_transfer`.
    pub(super) resumed_arrived: u64,
    pub(super) resumed: [u64; 3],
    pub(super) resumed_transferred: Option<u64>,
    /// Packets sent and packets the drop stages dropped, per 100 ms.
    pub(super) spans: Vec<(u32, u32)>,
    pub(super) clock: u64,
    pub(super) seconds: Vec<Second>,
}

impl Observations {
    pub(super) fn second(&mut self, ns: u64) -> Option<&mut Second> {
        self.seconds
            .get_mut(usize::try_from(ns / 1_000_000_000).unwrap_or(usize::MAX))
    }

    pub(super) fn span(&mut self, ns: u64) -> Option<&mut (u32, u32)> {
        self.spans
            .get_mut(usize::try_from(ns / 100_000_000).unwrap_or(usize::MAX))
    }
}
