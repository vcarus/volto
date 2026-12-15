//! The print-only scenarios: measurement tools for reports, run by hand with
//! `--ignored --nocapture`.

use std::time::Duration;

use super::copied::LossRule;
use super::path::{Episodes, Handshake, Outage, Scenario};
use super::report::{both, run, series, to_f64};
use super::{SEEDS, V4_EPISODES};

/// [`Scenario::bound_ppm`] from `LINE_SIM_BOUND_PPM`, for the scenarios that take it from the
/// environment.
fn bound_from_env() -> Option<u64> {
    std::env::var("LINE_SIM_BOUND_PPM")
        .ok()
        .and_then(|v| v.parse().ok())
}

/// V1: the drop share from 0 to 0.40 at 85 ms behind a policer of 200 Mbit/s and 1 MB, under both
/// loss rules, before and after. Prints only.
#[test]
#[ignore = "a sweep for a report"]
fn a_sweep_of_the_drop_share_behind_a_policer_at_85_ms() {
    let shares: Vec<u32> = (0..=8)
        .map(|i| i * 5)
        .chain([16, 17, 18, 19, 21, 22])
        .collect();
    for rule in [LossRule::Ours, LossRule::QuinnDefault] {
        for &percent in &shares {
            let p = f64::from(percent) / 100.0;
            for seed in SEEDS {
                let mut sc = Scenario::new(85, p, seed).policer(200.0, 1e6);
                sc.loss_rule = rule;
                both(&format!("V1 {rule:?} p {p:.2}"), sc, false);
            }
        }
    }
}

/// V4: the policer of V3 with loss in episodes. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn a_policer_with_loss_in_episodes() {
    for depth in [0.25e6, 1e6, 4e6] {
        for seed in SEEDS {
            let mut sc = Scenario::new(55, 0.0, seed).policer(191.5, depth);
            sc.episodes = Some(V4_EPISODES);
            let name = format!("V4 depth {:.2} MB", depth / 1e6);
            let (_, after) = both(&name, sc, series());
            println!(
                "  {name} seed {seed}: clean 100 ms spans {:.2}, packets per episode {:.0}",
                after.clean_spans, after.per_episode
            );
        }
    }
}

/// V5: a policer of 96 Mbit/s at 85 ms with 12 and 20 percent dropped. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn a_policer_at_96_mbit_s_with_random_loss() {
    for p in [0.12, 0.20] {
        for seed in SEEDS {
            let sc = Scenario::new(85, p, seed).policer(96.0, 1e6);
            both(&format!("V5 p {p:.2}"), sc, series());
        }
    }
}

/// V6: a queue of 150 Mbit/s and 50 kB at 60 ms, without loss (S6) and with 2 percent dropped (S8).
/// Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn a_short_queue_with_and_without_random_loss() {
    for p in [0.0, 0.02] {
        for seed in SEEDS {
            let sc = Scenario::new(60, p, seed).queue(150.0, 50e3);
            both(&format!("V6 p {p:.2}"), sc, series());
        }
    }
}

/// V7: 20 percent dropped at 85 ms behind a policer of 200 Mbit/s, 40 s with the per-second series.
/// Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn twenty_percent_dropped_behind_a_policer_second_by_second() {
    for seed in SEEDS {
        let mut sc = Scenario::new(85, 0.20, seed).policer(200.0, 1e6);
        sc.seconds = 40;
        let (_, after) = both("V7", sc, seed == 1);
        let target = 0.9 * 0.8 * 200.0;
        let reached = after
            .seconds
            .iter()
            .position(|s| to_f64(s.delivered) * 8.0 / 1e6 >= target);
        println!("  V7 seed {seed}: first second at 90 percent: {reached:?}");
    }
}

/// V8: the drop share steps from 0.10 to 0.25 at 20 s and back at 40 s, behind a policer of 200
/// Mbit/s at 85 ms. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn a_drop_share_that_steps_up_and_back() {
    for seed in SEEDS {
        let mut sc = Scenario::new(85, 0.10, seed).policer(200.0, 1e6);
        sc.drop_steps = &[(20, 0.25), (40, 0.10)];
        sc.seconds = 70;
        both("V8", sc, seed == 1);
    }
}

/// V9: everything dropped for 150 ms at 25 s, once outside a probe and once during one, behind a
/// policer of 191.5 Mbit/s at 55 ms. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn an_outage_of_150_ms() {
    for in_probe in [false, true] {
        for seed in SEEDS {
            let mut sc = Scenario::new(55, 0.0, seed).policer(191.5, 1e6);
            sc.outage = Some(Outage {
                at: Duration::from_secs(25),
                length: Duration::from_millis(150),
                in_probe,
                both: false,
                pass: None,
            });
            let name = if in_probe { "V9 in a probe" } else { "V9" };
            both(name, sc, seed == 1);
        }
    }
}

/// V10: transfers of 15 s at 85 ms behind a policer of 200 Mbit/s and 1 MB, with 15 and 23 percent
/// dropped, measured over the whole 15 s. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn short_transfers_behind_a_policer_with_random_loss() {
    for p in [0.15, 0.23] {
        for seed in SEEDS {
            let mut sc = Scenario::new(85, p, seed).policer(200.0, 1e6);
            sc.seconds = 15;
            sc.warmup = 0;
            both(&format!("V10 p {p:.2}"), sc, false);
        }
    }
}

/// A slow path with base loss: 85 ms, a policer of 40 Mbit/s and 1 MB, a fifth of the packets
/// dropped. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn a_slow_policer_with_a_fifth_dropped() {
    for seed in SEEDS {
        let sc = Scenario::new(85, 0.20, seed).policer(40.0, 1e6);
        both("slow lossy", sc, series());
    }
}

/// An outage of 150 ms in the first probe from 5 s on, behind a policer of 60 Mbit/s and 20 kB at
/// 60 ms. The probe that the startup's loss brings forward has already given a reading at about 0.7
/// s, so the outage's reading is not the only one; it reads near 1 and is dropped. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn an_outage_in_a_probe_behind_60_mbit_s() {
    for seed in SEEDS {
        let mut sc = Scenario::new(60, 0.0, seed).policer(60.0, 20e3);
        sc.seconds = 40;
        sc.warmup = 0;
        sc.outage = Some(Outage {
            at: Duration::from_secs(5),
            length: Duration::from_millis(150),
            in_probe: true,
            both: false,
            pass: None,
        });
        both("outage in a probe", sc, seed == 1);
    }
}

/// Three seconds at 90 percent dropped, from 25 s, on a path that drops a fifth of the packets
/// behind a policer of 200 Mbit/s at 85 ms. The episode lowers the estimate under half of its
/// highest value, and the climb back brings the startup back. A total outage does not: without ACKs
/// no sample interval closes and the estimate stays. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn a_loss_episode_that_brings_the_startup_back() {
    for seed in SEEDS {
        let mut sc = Scenario::new(85, 0.20, seed).policer(200.0, 1e6);
        sc.seconds = 45;
        sc.drop_steps = &[(25, 0.90), (28, 0.20)];
        both("loss episode", sc, seed == 1);
    }
}

/// Loss in episodes calibrated to a production rate-limit line in a typical evening: 0.5 s quiet
/// and 0.05 s lossy on average, 30 percent lost in the lossy state. The capture read, in stages of
/// 8 s, a mean loss of 1.5 to 4.0 percent, 200 ms windows at 5, 10 and 17 percent or more in 8 to
/// 24, 1 to 13 and 0 to 8 percent of the windows, and the lower of two windows 0.6 s apart at 5 and
/// 10 percent or more in 0 to 14 and 0 to 6 percent. On a sender held at about 41 Mbit/s for 240 s,
/// three seeds, this setting read a mean of 0.023 to 0.024, stages of 0.7 to 4.3 percent, windows
/// in 18 to 19, 9 and 2 to 3 percent, and the lower of two in 3 to 4 and 1 percent.
const TYPICAL_EPISODES: Episodes = Episodes {
    quiet: Duration::from_millis(500),
    lossy: Duration::from_millis(50),
    share: 0.30,
};

/// Loss in episodes calibrated to the same line in a bad evening: 0.3 s quiet and 0.2 s lossy on
/// average, 20 percent lost in the lossy state. The capture read a mean of 6.5 to 10.3 percent per
/// stage, windows at 5, 10 and 17 percent or more in 44 to 74, 21 to 45 and 12 to 21 percent, and
/// the lower of two in 15 to 58 and 3 to 26 percent. This setting read a mean of 0.078 to 0.081,
/// stages of 3.9 to 11.1 percent, windows in 53 to 55, 38 to 39 and 21 to 22 percent, and the lower
/// of two in 28 to 31 and 14 to 16 percent: within the capture except windows at 17 percent, at or
/// just above its top, and stages that spread wider than its own.
const DENSE_EPISODES: Episodes = Episodes {
    quiet: Duration::from_millis(300),
    lossy: Duration::from_millis(200),
    share: 0.20,
};

/// The calibrated episodes behind the policer of 191.5 Mbit/s and 1 MB at 55 ms, 120 s, three
/// seeds, with the window statistics. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn a_policer_with_loss_in_episodes_calibrated_to_production() {
    for (name, episodes) in [("typical", TYPICAL_EPISODES), ("dense", DENSE_EPISODES)] {
        for seed in SEEDS {
            let mut sc = Scenario::new(55, 0.0, seed).policer(191.5, 1e6);
            sc.episodes = Some(episodes);
            sc.seconds = 120;
            both(&format!("{name} episodes"), sc, true);
        }
    }
}

/// Recorded loss sequences in place of the random share, for a report. Every `.txt` file of the
/// directory `LINE_SIM_TRACE_DIR` whose name starts with `LINE_SIM_TRACE_PREFIX` is one sequence, a
/// `0` per dropped packet and a `1` per delivered one. Each runs from three starting points behind
/// a policer of each rate in `LINE_SIM_TRACE_MBPS` (megabits per second, separated by commas) with
/// 1 MB, at `LINE_SIM_TRACE_RTT_MS`. With `LINE_SIM_TRACE_STRETCH` each recorded packet's fate is
/// met by that many packets in a row, and with `LINE_SIM_BOUND_PPM` the base loss is bounded at
/// that many parts per million. Prints only.
#[test]
#[ignore = "a scenario for a report"]
fn recorded_loss_sequences() {
    let Ok(dir) = std::env::var("LINE_SIM_TRACE_DIR") else {
        return;
    };
    let prefix = std::env::var("LINE_SIM_TRACE_PREFIX").unwrap_or_default();
    let limits: Vec<f64> = std::env::var("LINE_SIM_TRACE_MBPS")
        .unwrap_or_else(|_| "90,150".to_owned())
        .split(',')
        .filter_map(|v| v.parse().ok())
        .collect();
    let rtt_ms: u64 = std::env::var("LINE_SIM_TRACE_RTT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(90);
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .expect("the directory of sequences")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".txt"))
        })
        .collect();
    files.sort();
    for path in files {
        let bytes: Vec<u8> = std::fs::read(&path)
            .expect("a sequence")
            .into_iter()
            .filter(|b| *b == b'0' || *b == b'1')
            .collect();
        let trace: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        let dropped = trace.iter().filter(|&&b| b == b'0').count();
        let share = to_f64(u64::try_from(dropped).unwrap_or(u64::MAX))
            / to_f64(u64::try_from(trace.len()).unwrap_or(u64::MAX));
        let label = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("sequence")
            .to_owned();
        for &mbps in &limits {
            for third in 0..3 {
                let mut sc = Scenario::new(rtt_ms, 0.0, 1).policer(mbps, 1e6);
                sc.trace = Some(trace);
                sc.trace_start = trace.len() / 3 * third;
                sc.trace_stretch = std::env::var("LINE_SIM_TRACE_STRETCH")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1);
                sc.bound_ppm = bound_from_env();
                let name = format!("T {label} {mbps:.0} start{third}");
                let (before, after) = both(&name, sc, series());
                let own: Vec<String> = after
                    .readings
                    .iter()
                    .map(|(at, p)| format!("{p:.3}@{at:.0}"))
                    .collect();
                println!(
                    "  TRACE {label} limit {mbps:.0} start {third}: recorded {share:.3} | \
                     delivered after {:.1} before {:.1} ratio {:.2} | after floor {:.2} base {:.3} \
                     sent/delivered {:.3} | before floor {:.2} | readings {}",
                    after.delivered,
                    before.delivered,
                    after.delivered / before.delivered.max(1e-9),
                    after.floor_share,
                    after.base,
                    after.send / after.delivered.max(1e-9),
                    before.floor_share,
                    own.join(" ")
                );
            }
        }
    }
}

/// One scenario from environment variables, with its series: `LINE_SIM_RTT_MS` (85),
/// `LINE_SIM_DROP` (0), `LINE_SIM_POLICER_MBPS` and `LINE_SIM_DEPTH` (none, 1 MB),
/// `LINE_SIM_QUEUE_MBPS` and `LINE_SIM_QUEUE_BYTES` (none, 50 kB), `LINE_SIM_SECONDS` (60),
/// `LINE_SIM_WARMUP` (10), `LINE_SIM_STOP_BYTES` (a window that ends the run; none),
/// `LINE_SIM_TRANSFER_BYTES` (bytes whose arrival ends the run; none), `LINE_SIM_STEP_AT` and
/// `LINE_SIM_STEP_DROP` (a drop share from that second on; none), `LINE_SIM_CLIENT_WINDOW` (none),
/// `LINE_SIM_HANDSHAKE` (`packets,flights,bulk_ms`; none), `LINE_SIM_DROP_PACKETS` (none),
/// `LINE_SIM_TRACE_MS` (none), `LINE_SIM_JITTER_US` (100), `LINE_SIM_EPISODES` (the episodes of V4,
/// or `quiet_ms,lossy_ms,share`), `LINE_SIM_OUTAGE_AT_MS`, `LINE_SIM_OUTAGE_LEN_MS` (150) and
/// `LINE_SIM_OUTAGE_IN_PROBE`, `LINE_SIM_SEED` (1), `LINE_SIM_QUINN_RULE` for quinn's default loss
/// rule, and `LINE_SIM_BOUND_PPM` (the bound of the base loss; 400000). Runs the controller before
/// the base loss and as it is. Prints only.
#[test]
#[ignore = "a scenario for exploring"]
fn a_scenario_from_the_environment() {
    fn env<T: std::str::FromStr>(name: &str, default: T) -> T {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }
    let mut sc = Scenario::new(
        env("LINE_SIM_RTT_MS", 85),
        env("LINE_SIM_DROP", 0.0),
        env("LINE_SIM_SEED", 1),
    );
    let policer: f64 = env("LINE_SIM_POLICER_MBPS", 0.0);
    if policer > 0.0 {
        sc = sc.policer(policer, env("LINE_SIM_DEPTH", 1e6));
    }
    let queue: f64 = env("LINE_SIM_QUEUE_MBPS", 0.0);
    if queue > 0.0 {
        sc = sc.queue(queue, env("LINE_SIM_QUEUE_BYTES", 50e3));
    }
    sc.bound_ppm = bound_from_env();
    sc.seconds = env("LINE_SIM_SECONDS", 60);
    sc.warmup = env("LINE_SIM_WARMUP", 10);
    let stop: u64 = env("LINE_SIM_STOP_BYTES", 0);
    if stop > 0 {
        sc.stop_window = Some(stop);
    }
    let transfer: u64 = env("LINE_SIM_TRANSFER_BYTES", 0);
    if transfer > 0 {
        sc.transfer = Some(transfer);
    }
    if std::env::var_os("LINE_SIM_QUINN_RULE").is_some() {
        sc.loss_rule = LossRule::QuinnDefault;
    }
    if let Some(value) = std::env::var_os("LINE_SIM_HANDSHAKE") {
        let parts: Vec<u64> = value
            .to_string_lossy()
            .split(',')
            .filter_map(|v| v.parse().ok())
            .collect();
        if let [packets, flights, bulk_ms] = parts[..] {
            sc.handshake = Some(Handshake {
                packets,
                flights,
                bulk: Duration::from_millis(bulk_ms),
            });
        }
    }
    if let Some(value) = std::env::var_os("LINE_SIM_DROP_PACKETS") {
        let numbers: Vec<u64> = value
            .to_string_lossy()
            .split(',')
            .filter_map(|v| v.parse().ok())
            .collect();
        sc.drop_packets = Box::leak(numbers.into_boxed_slice());
    }
    let window: u64 = env("LINE_SIM_CLIENT_WINDOW", 0);
    if window > 0 {
        sc.client_window = Some(window);
    }
    sc.ack_jitter = Duration::from_micros(env("LINE_SIM_JITTER_US", 100));
    sc.trace_until = Duration::from_millis(env("LINE_SIM_TRACE_MS", 0));
    if let Some(value) = std::env::var_os("LINE_SIM_EPISODES") {
        let parts: Vec<f64> = value
            .to_string_lossy()
            .split(',')
            .filter_map(|v| v.parse().ok())
            .collect();
        sc.episodes = Some(match parts[..] {
            [quiet, lossy, share] => Episodes {
                quiet: Duration::from_secs_f64(quiet / 1e3),
                lossy: Duration::from_secs_f64(lossy / 1e3),
                share,
            },
            _ => V4_EPISODES,
        });
    }
    let outage_at: u64 = env("LINE_SIM_OUTAGE_AT_MS", 0);
    if outage_at > 0 {
        sc.outage = Some(Outage {
            at: Duration::from_millis(outage_at),
            length: Duration::from_millis(env("LINE_SIM_OUTAGE_LEN_MS", 150)),
            in_probe: std::env::var_os("LINE_SIM_OUTAGE_IN_PROBE").is_some(),
            both: false,
            pass: None,
        });
    }
    let step_at: u64 = env("LINE_SIM_STEP_AT", 0);
    if step_at > 0 {
        let step: &'static [(u64, f64)] =
            Box::leak(vec![(step_at, env("LINE_SIM_STEP_DROP", 0.0))].into_boxed_slice());
        sc.drop_steps = step;
    }
    run("env", sc.before(), true);
    run("env", sc, true);
}
