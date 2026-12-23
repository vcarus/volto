//! Replays the *shape* of production traffic against a lab server.
//!
//! # The gap this closes
//!
//! Every other binary in this suite drives the server the way a script drives it: open a tunnel,
//! use it, close it, assert. Production drives it the way an application does -- dozens of
//! connections at once, hundreds of tunnels on each, targets that repeat, a client that vanishes
//! mid-transfer and comes back with a new connection a second later, and a link with 80-95 ms of
//! round trip under all of it. A whole class of question has therefore only ever been askable of
//! production, and the standing example is a protocol-violation investigation that was closed as
//! "not reproducible in the lab" when the lab was never shaped like the thing it was trying to
//! reproduce.
//!
//! This binary takes a shape profile -- what `tests/replay/shape_extract.py` distils out of the
//! server's own log -- and drives a lab server with it: connections arriving on the measured
//! interarrival distribution, living for measured lifetimes, carrying measured numbers of tunnels
//! at measured spacings, split between TCP and UDP in the measured proportion, going to a target
//! set with the measured fan-out, ending in the measured mix of idle timeouts, clean closes and
//! protocol violations, and restarting in bursts that abort whatever was in flight.
//!
//! # What the run is worth, and what it is not
//!
//! What it reproduces:
//!
//! * **Arrival and departure structure.** Interarrival, lifetime, concurrency and the close-reason
//!   mix all come from the capture.
//! * **Tunnel structure.** Count per connection, spacing, TCP/UDP split, address-literal share
//!   (which decides whether a request costs a name lookup at all -- D90), blackholed share, and
//!   fan-out over distinct targets.
//! * **Asynchrony.** Tunnels overlap, connections overlap, and restart bursts kill live connections
//!   with transfers still running.
//! * **The server's own accounting.** The lab server writes the same log lines production does, so
//!   the same extractor reads both and the two profiles are comparable field by field.
//!
//! What it cannot reproduce, and no amount of tuning here will:
//!
//! * **The path -- unless one is injected.** By default everything is loopback: sub-millisecond RTT
//!   against production's 80-95 ms, and no loss at all against a link whose p90 connection loses
//!   13% of its packets. Congestion control, MTU discovery and the loss-driven half of the server's
//!   behaviour are then not under test at all. `initial_rtt_ms` is set to the production value so
//!   the server's own timers start where production's do, which is as close as loopback gets.
//!
//!   `VOLTO_REPLAY_NETEM` removes that limit where the host allows it: on Linux
//!   with `CAP_NET_ADMIN` it puts a real qdisc on the QUIC four-tuple -- 90 ms
//!   round trip, per-packet loss, a rate and a 1500-byte device MTU -- and
//!   leaves the server-to-target hop alone. See `replay/netem.rs` for what it
//!   shapes and why, and `replay/lossy-lab.sh` for the container that can run
//!   it. A shaped run checks itself: it asserts that the server independently
//!   measured the round trip it was given, because a replay that believes it is
//!   lossy and is not would file a loopback result under a lossy heading.
//! * **Payload sizes.** The log records transport bytes per connection, not
//!   payload per tunnel, so a tunnel's transfer size is derived from
//!   `tx_bytes + rx_bytes` divided by the connection's tunnel count. That
//!   over-counts (it includes QUIC framing, ACKs, retransmissions) and it
//!   flattens the variation between tunnels on one connection.
//! * **Tunnel lifetime.** Nothing at INFO level records when a tunnel *ends*,
//!   so a replayed tunnel lives exactly as long as its transfer takes.
//! * **Time, and with it connection lifetime.** Wall-clock hours are compressed
//!   by a configurable factor. What compression preserves is every *ratio* --
//!   tunnels per connection, the close-reason mix, the arrival-to-lifetime
//!   relationship -- because arrivals, lifetimes and spacings are all divided
//!   by the same number.
//!
//!   A connection's quiet time cannot be replayed: the keep-alive that carries
//!   production connections through long gaps would also stop an idle-ended
//!   connection from ever timing out.
//!
//!   So the planner shortens what it cannot hold: a gap longer than the lab's
//!   idle timeout, and the quiet tail after a connection's last tunnel. Both
//!   are counted and printed. The consequence is that a replayed connection
//!   lives for its working time plus one idle timeout and no more, and
//!   **lifetime and concurrency are the two rows a comparison should not
//!   believe**. They read high at strong compression, where one idle timeout
//!   dwarfs a working phase compressed to milliseconds, and low at weak
//!   compression, where the clamped tail is shorter than production's. Every
//!   other row is unaffected.
//!
//! # Running it
//!
//! ```sh
//! cargo test --release --test it_replay -- --ignored --nocapture
//! ```
//!
//! Every knob is an environment variable, so a heavier run needs no rebuild:
//!
//! | Variable | Default | Meaning |
//! |---|---|---|
//! | `VOLTO_REPLAY_PROFILE` | `tests/replay/profiles/host-b.json` | the shape to replay |
//! | `VOLTO_REPLAY_SECONDS` | `30` | wall-clock seconds of load |
//! | `VOLTO_REPLAY_COMPRESSION` | `1000` | production seconds per wall second |
//! | `VOLTO_REPLAY_SEED` | `24061` | the whole run is a function of this |
//! | `VOLTO_REPLAY_IDLE_SECS` | `2` | the lab server's idle timeout |
//! | `VOLTO_REPLAY_MAX_TRANSFER` | `65536` | ceiling on one tunnel's transfer |
//! | `VOLTO_REPLAY_MAX_TUNNELS` | `512` | ceiling on one connection's tunnels |
//! | `VOLTO_REPLAY_TARGETS` | `64` | distinct lab targets to spread over |
//! | `VOLTO_REPLAY_LOG` | a temp file | where the server's own log is written |
//! | `VOLTO_REPLAY_NETEM` | `off` | the path to put the connection on: `off`, a preset (`clean`, `steady`, `spike`, `severe`) or a spec such as `spike,rtt=80,downloss=20` |
//!
//! The run prints the log's path. Feeding that file back through `shape_extract.py` produces a lab
//! profile in the same schema as the production one, which is what makes the comparison a
//! comparison rather than two lists of numbers.
//!
//! # What is asserted
//!
//! Almost nothing, on purpose: this is a measurement, and a measurement that fails the build when
//! production shifts is worse than no measurement. The assertions that are here are the ones a
//! replay is uniquely able to make, and none of them is about a rate:
//!
//! * **No close this server decided on.** The plan closes some connections with
//!   H3_GENERAL_PROTOCOL_ERROR on purpose, because production does. A close the *server* decided on
//!   is different in kind: it means it found fault with a client that commits no offence, and that
//!   is exactly the signal this harness exists to catch. A close the peer decided on with a code
//!   the plan never sends fails too, as the harness misreporting what it drove, and so does a
//!   transport error either end found in the other: every transport ending but a stateless reset,
//!   which the harness's own endpoint churn causes.
//! * **No dropped datagrams.** Every UDP session's datagrams must reach it. A datagram for a
//!   Quarter Stream ID no session claims, or one a full queue could not take, shows up here. A
//!   Quarter-Stream-ID mix-up in the server's answers does not, and the cross-talk check below is
//!   what catches it.
//!
//!   The path relaxes this assertion, to the shape the path can cause and no
//!   further. A session sends its next packet only
//!   once the last was answered and gives up on the first answer that does not
//!   come back, so a lossy path can cost each session exactly one drop -- the
//!   packet it gets away after the server's `udp_session_timeout` has reclaimed
//!   the session. A shaped run is therefore held to one drop per session where
//!   an unshaped one is still held to zero. Production's own 0.038 drops per
//!   connection are this phenomenon.
//! * **No cross-talk.** Every tunnel's echo carries that tunnel's own tag, and
//!   no answer arrives under a Quarter Stream ID no session of its connection
//!   ever claimed (see `Router`): a misrouted answer lands on another session
//!   or, far more often with UDP this rare, on an id nothing holds.
//! * **No lost UDP answer on an unshaped run.** Loopback loses nothing, so a
//!   session left waiting for an answer is the server's doing. This is the
//!   other assertion the path relaxes: a shaped run is not held to it.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: the capture
// arithmetic is over numbers this file counted itself.
#![allow(clippy::as_conversions)]

mod common;

#[path = "replay/netem.rs"]
mod netem;

#[path = "replay/shape.rs"]
mod shape;

#[path = "replay/driver.rs"]
mod driver;

#[path = "replay/lablog.rs"]
mod lablog;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{SharedBuffer, TestServer};
use tokio::time::{Instant, sleep_until};

use driver::{Live, Run, Slots, Tally, Targets, join_all, run_connection};
use lablog::{LabLog, read_log};
use shape::Json;

/// The credentials the replayed client presents on every request.
///
/// Production authenticates every CONNECT, so a replay that skipped it would leave out a field
/// decode and a constant-time comparison per tunnel.
const USER: &str = "replay";
const PASSWORD: &str = "replay-password";

/// How long one request may take to be answered before the tunnel is written off. Generous: this is
/// loopback, and the interesting case is a request that is never answered at all.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection may take to be established before it is written off.
///
/// The same bound the rest of the harness uses, and on a shaped path it is reached: at the severe
/// tier's 42% per-packet loss a QUIC handshake needs several flights that mostly do not arrive, and
/// the server has meanwhile given up on it at its own `max_idle_timeout`. What matters is that
/// reaching it is a *result* -- one counted handshake that did not happen -- rather than the end of
/// the run.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The lab server's `max_connections`, written into its config rather than left to the default so
/// that [`CONNECTION_CEILING_SHARE`] has something to be a share *of*. The value is the program
/// default, which is what the captured hosts run.
const LAB_MAX_CONNECTIONS: usize = 256;

/// How much of the server's own connection limit this harness will occupy.
///
/// A guard rail, not a shaper. At the cap the server does two correct things -- it evicts the
/// oldest connection that has never authenticated (D76) and refuses what it cannot make room for --
/// and a run that reached them would be measuring its own scheduling rather than the path: the
/// numbers would carry a population of connections that never ran, and the log would carry closes
/// that look like the server finding fault. So the harness stops short of the cap by a quarter,
/// which is far above anything the plan asks for (its own peak concurrency is in the low tens) and
/// so never binds on a path that can execute the plan. When it does bind the run says so, in
/// `arrivals that waited` and `never started`, and those two numbers are the signal that a tier's
/// shortfall is the harness's and not the server's.
const CONNECTION_CEILING_SHARE: (usize, usize) = (3, 4);

/// How long a transfer may take.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(20);

/// Bytes written to a tunnel in one go.
const CHUNK: usize = 4096;

// --------------------------------------------------------------------------
// Settings
// --------------------------------------------------------------------------

struct Settings {
    profile: String,
    seed: u64,
    wall_seconds: u64,
    compression: f64,
    idle_seconds: u64,
    max_transfer: u32,
    max_tunnels: u64,
    targets: usize,
    log_path: std::path::PathBuf,
    /// The path to put the QUIC connection on, or `None` for loopback.
    netem: Option<netem::Spec>,
}

/// The variable `name` parsed, or `fallback` when it is unset.
///
/// A value that is set and does not parse stops the run with the variable's name:
/// `VOLTO_REPLAY_SECONDS=3O` is a typing error, not a request for the default.
fn env_or<T: std::str::FromStr>(name: &str, fallback: T) -> T {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{name}={value:?} does not parse")),
        Err(std::env::VarError::NotPresent) => fallback,
        Err(std::env::VarError::NotUnicode(value)) => {
            panic!("{name}={value:?} is not UTF-8")
        }
    }
}

impl Settings {
    fn from_env() -> Self {
        let default_profile = format!(
            "{}/tests/replay/profiles/host-b.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let default_log = common::scratch_path("replay-server").with_extension("log");

        Self {
            profile: std::env::var("VOLTO_REPLAY_PROFILE").unwrap_or(default_profile),
            seed: env_or("VOLTO_REPLAY_SEED", 24_061u64),
            wall_seconds: env_or("VOLTO_REPLAY_SECONDS", 30u64),
            compression: env_or("VOLTO_REPLAY_COMPRESSION", 1000.0f64),
            idle_seconds: env_or("VOLTO_REPLAY_IDLE_SECS", 2u64),
            max_transfer: env_or("VOLTO_REPLAY_MAX_TRANSFER", 65_536u32),
            max_tunnels: env_or("VOLTO_REPLAY_MAX_TUNNELS", 512u64),
            targets: env_or("VOLTO_REPLAY_TARGETS", 64usize),
            log_path: std::env::var("VOLTO_REPLAY_LOG")
                .map(std::path::PathBuf::from)
                .unwrap_or(default_log),
            netem: netem::Spec::parse(&std::env::var("VOLTO_REPLAY_NETEM").unwrap_or_default())
                .unwrap_or_else(|error| panic!("{error}")),
        }
    }

    /// The lab server's configuration.
    ///
    /// The MTU and initial-RTT keys are the values the captured hosts ran with when the profiles
    /// were taken, so the server's own timers and packet sizes start where production's did.
    /// `mtu_upper_bound = 1464` is what `script/config.example.toml` shipped up to v1.1.1; the
    /// example and the hosts have since moved to 1436 (D81), and the profiles were not recaptured,
    /// so the harness keeps the value they were taken under. Everything else is the program
    /// default, which is what those hosts use -- including `max_connections`, spelled out here
    /// rather than left implicit only because [`CONNECTION_CEILING_SHARE`] is a share of it and a
    /// default that moved would silently move the harness's own ceiling with it.
    fn config(&self) -> String {
        format!(
            "[auth]\n\
             users = [{{ username = \"{USER}\", password = \"{PASSWORD}\" }}]\n\
             [limits]\n\
             max_connections = {max_connections}\n\
             max_idle_timeout = {idle}\n\
             keep_alive_interval = 0\n\
             udp_session_timeout = {udp}\n\
             initial_mtu = 1242\n\
             mtu_upper_bound = 1464\n\
             initial_rtt_ms = 150\n\
             [security]\n\
             allow_private_networks = true\n",
            max_connections = LAB_MAX_CONNECTIONS,
            idle = self.idle_seconds,
            // The production 180s scaled the same way everything else is, with the config's own
            // floor of one second under it.
            udp = ((180.0 / self.compression).round() as u64).max(1),
        )
    }
}

/// `shape_extract.py` still reads the log lines the server writes now.
///
/// `tests/replay/shape_extract_test.py` holds the fixture lines and the checks. It is run from here
/// so that `cargo test`, locally and in CI, runs it. `-I` keeps the environment and the working
/// directory out of the interpreter's import path, and `-B` writes no bytecode into the checkout.
/// When no `python3` is on `PATH` the test is skipped with the reason printed, except under CI (the
/// `CI` variable set), where the run must have it and the test fails.
#[test]
fn the_shape_extractor_reads_the_current_log_lines() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/replay/shape_extract_test.py"
    );
    let output = match std::process::Command::new("python3")
        .args(["-I", "-B", script])
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                std::env::var_os("CI").is_none(),
                "no python3 on PATH to run {script}, and CI must run it"
            );
            eprintln!("skipped: no python3 on PATH to run {script}");
            return;
        }
        Err(error) => panic!("python3 must be runnable: {error}"),
    };
    assert!(
        output.status.success(),
        "{script} failed with {}:\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// --------------------------------------------------------------------------
// The run
// --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[ignore = "replay: minutes of shaped load; run it with --release --nocapture"]
async fn production_shapes_are_replayed() {
    let settings = Settings::from_env();

    let text = std::fs::read_to_string(&settings.profile).unwrap_or_else(|error| {
        panic!(
            "the shape profile {} must be readable: {error}",
            settings.profile
        )
    });
    let profile = Json::parse(&text).expect("the shape profile must be valid JSON");

    let scaling = shape::Scaling {
        wall_seconds: settings.wall_seconds,
        compression: settings.compression,
        // The idle timeout that was in force when the capture was taken. The server configures 60
        // seconds and both captured hosts run that default, but RFC 9000 §10.1 makes the effective
        // value the smaller of the two advertisements and the client advertises 30 -- so 30 is what
        // an idle-ended connection in the capture actually waited out. See
        // `DEFAULT_MAX_IDLE_TIMEOUT` in `src/config/mod.rs`.
        production_idle_seconds: 30,
        max_transfer: settings.max_transfer,
        max_tunnels: settings.max_tunnels,
        // Three quarters of the idle timeout: far enough under it that a gap planned to the
        // millisecond cannot become a timeout in practice.
        max_gap_ms: (settings.idle_seconds * 1000) * 3 / 4,
    };
    let plan = shape::plan(&profile, scaling, settings.seed);

    let buffer = SharedBuffer::shared("info");
    let server = Arc::new(TestServer::start_with(&settings.config()).await);

    // After the server has a port and before any client has used it. The guard is held for the
    // whole run and takes the qdisc tree down with it, including on the way out of a panic.
    let shaper = settings
        .netem
        .clone()
        .map(|spec| netem::Shaper::install(spec, server.addr.port()));

    let targets = Arc::new(Targets::spawn(settings.targets).await);
    let tally = Arc::new(Tally::default());
    let live: Live = Arc::new(Mutex::new(Vec::new()));
    let slots =
        Slots::new(LAB_MAX_CONNECTIONS * CONNECTION_CEILING_SHARE.0 / CONNECTION_CEILING_SHARE.1);

    let planned_tunnels: usize = plan.connections.iter().map(|c| c.tunnels.len()).sum();
    println!(
        "\n--- replay plan ---\n\
         profile               {}\n\
         seed                  {}\n\
         wall seconds          {}\n\
         compression           {:.0}x  ({:.2} production hours in {} seconds)\n\
         lab idle timeout      {}s = {:.0} production-seconds against production's {}s,\n\
         \x20                     so an idle-ended connection holds its slot {:.0}x too long\n\
         \x20                     and measured lifetime and concurrency read high by about that\n\
         connections planned   {}\n\
         tunnels planned       {}\n\
         lab targets           {} TCP, {} UDP\n\
         harness ceiling       {} connections at once, against the server's own {}\n\
         from joint table      {} of {} connections\n\
         capped tunnel counts  {}\n\
         capped transfers      {}\n\
         collapsed spacings    {}\n\
         shortened gaps        {}  (a silence the lab idle timer would have ended)\n\
         shortened tails       {}  (the same, after a connection's last tunnel)\n\
         tunnels past window   {}\n",
        settings.profile,
        settings.seed,
        settings.wall_seconds,
        settings.compression,
        settings.wall_seconds as f64 * settings.compression / 3600.0,
        settings.wall_seconds,
        settings.idle_seconds,
        settings.idle_seconds as f64 * settings.compression,
        scaling.production_idle_seconds,
        settings.idle_seconds as f64 * settings.compression
            / scaling.production_idle_seconds as f64,
        plan.connections.len(),
        planned_tunnels,
        targets.echo.len(),
        targets.udp.len(),
        slots.ceiling,
        LAB_MAX_CONNECTIONS,
        plan.compromises.from_joint_table,
        plan.connections.len(),
        plan.compromises.tunnel_counts_capped,
        plan.compromises.transfers_capped,
        plan.compromises.spacings_collapsed,
        plan.compromises.gaps_shortened,
        plan.compromises.active_windows_shortened,
        plan.compromises.tunnels_past_window,
    );

    match &shaper {
        None => println!(
            "--- path ---\n\
             loopback, unshaped. Sub-millisecond round trip, no loss: the\n\
             loss-driven half of the server is not under test in this run.\n"
        ),
        Some(shaper) => {
            let spec = shaper.spec();
            println!(
                "--- path ---\n\
                 spec                  {}\n\
                 round trip            {:.0} ms  ({:.0} up + {:.0} down, jitter {:.0} ms each)\n\
                 loss                  {}% up, {}% down  (independent per packet)\n\
                 rate                  {} up, {} down\n\
                 device MTU            {}   (the server probes up to mtu_upper_bound)\n\
                 netem backlog         {} packets each way\n",
                spec.name,
                spec.round_trip_ms(),
                spec.up.delay_ms,
                spec.down.delay_ms,
                spec.up.jitter_ms,
                spec.up.loss_percent,
                spec.down.loss_percent,
                spec.up.rate,
                spec.down.rate,
                spec.mtu,
                spec.limit,
            );
        }
    }

    let start = Instant::now();
    let run_end = start + Duration::from_secs(settings.wall_seconds);
    let idle_release = run_end + Duration::from_secs(settings.idle_seconds + 3);
    let outlive_release = idle_release + Duration::from_secs(5);

    let run = Run {
        server: server.clone(),
        targets: targets.clone(),
        tally: tally.clone(),
        live: live.clone(),
        slots: slots.clone(),
        run_end,
        idle_release,
        outlive_release,
        // A third of the lab idle timeout, so two keep-alives can go missing before the server's
        // timer fires.
        keep_alive: Duration::from_millis(settings.idle_seconds * 1000 / 3),
    };
    let mut drivers = Vec::with_capacity(plan.connections.len());
    for (index, connection) in plan.connections.into_iter().enumerate() {
        sleep_until(start + Duration::from_millis(connection.start_ms)).await;
        drivers.push(tokio::spawn(run_connection(
            run.clone(),
            connection,
            index as u64,
        )));
    }
    drop(run);

    // Every driver returns once its connection has ended the way its plan said, which for an idle
    // ending is after the server's timer has had time to fire.
    join_all(drivers, true).await;

    // Nothing is left driving. Wait one lab idle timeout and a second more past the last driver, or
    // to `outlive_release` if that is later, so the server's idle timer has ended every connection
    // whose plan ends in silence and the last closing lines are written. What is open then is the
    // `Outlive` connections, which their keep-alive holds. Then take the server down. A connection
    // still open is logged with `reason="drained"` when its drain completes inside the grace, and
    // with `reason="grace_expired"` when the grace runs out first; an `Outlive` connection has no
    // tunnel left, so its drain completes.
    let settled = Instant::now() + Duration::from_secs(settings.idle_seconds + 1);
    sleep_until(outlive_release.max(settled)).await;
    let mut server =
        Arc::try_unwrap(server).unwrap_or_else(|_| panic!("the server outlived every driver"));
    server.shutdown();
    server.wait_until_stopped(Duration::from_secs(30)).await;

    let log = buffer.contents();
    std::fs::write(&settings.log_path, &log).expect("write the server log");
    let summary = read_log(&log);

    let elapsed = start.elapsed();
    println!(
        "--- client side ---\n\
         wall clock            {:.1}s\n\
         connections started   {} ({} handshakes produced no client)\n\
         no client, by ending  {:?}\n\
         peak connections      {} at once, against a ceiling of {} and the server's {}\n\
         arrivals that waited  {} for a slot ({} ms in total)\n\
         never started         {}  (at the ceiling for the rest of the window)\n\
         overran their window  {}  (still working when their planned active window\n\
         \x20                     closed, so they held their slot past it)\n\
         endings driven        idle {}, peer_close {}, protocol_violation {}, outlive {}\n\
         outlived the run      {}  (outlive connections still open at the shutdown)\n\
         burst aborts          {}\n\
         still live at hand-off {}  (kept until the connection ended, never dropped live)\n\
         tunnels requested     {} ({} never asked for: the connection went first)\n\
         tunnels opened (200)  {}\n\
         tunnels refused       {} {:?}\n\
         tunnels failed        {}\n\
         transfers aborted     {}  (the connection closed under one: a restart burst, or its own\n\
         \x20                     planned close while a transfer or a UDP exchange ran)\n\
         transfers completed   {} ({} bytes echoed)\n\
         blackholes            {} closed empty, {} carried data\n\
         udp sessions          {} ({} round trips, {} lost, {} late answers)\n\
         cross-talk            {}\n",
        elapsed.as_secs_f64(),
        tally.connections_started.load(Ordering::Relaxed),
        tally.handshakes_failed.load(Ordering::Relaxed),
        tally.handshake_endings.lock().expect("handshake lock"),
        tally.live_peak.load(Ordering::Relaxed),
        slots.ceiling,
        LAB_MAX_CONNECTIONS,
        tally.arrivals_delayed.load(Ordering::Relaxed),
        tally.arrival_delay_ms.load(Ordering::Relaxed),
        tally.connections_never_started.load(Ordering::Relaxed),
        tally.connections_overrunning.load(Ordering::Relaxed),
        tally.ended_idle.load(Ordering::Relaxed),
        tally.ended_peer_close.load(Ordering::Relaxed),
        tally.ended_violation.load(Ordering::Relaxed),
        tally.ended_outlive.load(Ordering::Relaxed),
        tally.outlived.load(Ordering::Relaxed),
        tally.aborted_by_burst.load(Ordering::Relaxed),
        tally.handed_over_live.load(Ordering::Relaxed),
        tally.tunnels_requested.load(Ordering::Relaxed),
        tally.tunnels_skipped.load(Ordering::Relaxed),
        tally.tunnels_opened.load(Ordering::Relaxed),
        tally.tunnels_refused.load(Ordering::Relaxed),
        tally.refusals.lock().expect("refusal lock"),
        tally.tunnels_failed.load(Ordering::Relaxed),
        tally.tunnels_aborted.load(Ordering::Relaxed),
        tally.tunnels_transferred.load(Ordering::Relaxed),
        tally.bytes_echoed.load(Ordering::Relaxed),
        tally.blackholes_closed_empty.load(Ordering::Relaxed),
        tally.blackholes_unexpected.load(Ordering::Relaxed),
        tally.udp_sessions.load(Ordering::Relaxed),
        tally.udp_round_trips.load(Ordering::Relaxed),
        tally.udp_lost.load(Ordering::Relaxed),
        tally.udp_late.load(Ordering::Relaxed),
        tally.crosstalk.load(Ordering::Relaxed),
    );

    let mut reasons: Vec<_> = summary.by_reason.iter().collect();
    reasons.sort();
    println!(
        "--- server side, off its own log ---\n\
         established           {}\n\
         closed                {}\n\
         close reasons         {:?}\n\
         protocol violations   {}  ({:.4} per 1000 connections, {:.4} per 1000 tunnels)\n\
         decided by the server {} {:?}\n\
         unexpected peer codes {} {:?}\n\
         transport endings     {:?}\n\
         tunnels reported      {}\n\
         dropped datagrams     {}\n\
         packets               {} sent, {} lost\n\
         log written to        {}\n",
        summary.established,
        summary.closed,
        reasons,
        summary.violations,
        1000.0 * summary.violations as f64 / summary.established.max(1) as f64,
        1000.0 * summary.violations as f64 / summary.tunnels.max(1) as f64,
        summary.server_decided.len(),
        summary.server_decided,
        summary.unexpected_peer_codes.len(),
        summary.unexpected_peer_codes,
        summary.transport_endings,
        summary.tunnels,
        summary.dropped_datagrams,
        summary.sent_packets,
        summary.lost_packets,
        settings.log_path.display(),
    );

    // What the path actually did, from both ends of it: the qdisc's own counters, and the numbers
    // the server independently arrived at. They are printed together because either alone is easy
    // to misread -- the qdisc counts what it was handed, the server counts what it concluded, and
    // the two agreeing is the evidence that the run was shaped at all.
    let median_rtt = LabLog::median(&summary.rtt_ms);
    let median_mtu = LabLog::median(&summary.mtu);
    let loss_permille = 1000.0 * summary.lost_packets as f64 / summary.sent_packets.max(1) as f64;
    println!(
        "--- path, as measured ---\n\
         server's own rtt      {} ms median over {} closes\n\
         server's own loss     {:.3} per 1000 packets sent  ({} of {})\n\
         path mtu settled at   {} median\n\
         mtu black holes       {} over {} connections\n",
        median_rtt,
        summary.rtt_ms.len(),
        loss_permille,
        summary.lost_packets,
        summary.sent_packets,
        median_mtu,
        summary.mtu_black_holes,
        summary.connections_with_black_holes,
    );

    if let Some(shaper) = &shaper {
        let (up, down) = shaper.counters();

        // The independent measurement of the downlink, and the one to quote: the server counted
        // what it sent and the kernel counted what came out the far side, with nothing in common
        // between the two counters. The qdisc's own two numbers are in different units and cannot
        // be divided -- see `netem::Counters` -- so they are printed as what they are.
        let downlink_lost = summary.sent_packets.saturating_sub(down.delivered);
        let downlink_loss = 100.0 * downlink_lost as f64 / summary.sent_packets.max(1) as f64;
        let batch = if down.loss_draws == 0 {
            0.0
        } else {
            downlink_lost as f64 / down.loss_draws as f64
        };

        println!(
            "--- path, as the qdisc saw it ---\n\
             client to server      {} datagrams delivered, {} loss draws\n\
             server to client      {} datagrams delivered, {} loss draws\n\
             downlink loss         {:.2}% against {}% asked\n\
             \x20                     ({} sent by the server, {} never delivered;\n\
             \x20                      a draw took {:.2} datagrams, which is the GSO batch)\n",
            up.delivered,
            up.loss_draws,
            down.delivered,
            down.loss_draws,
            downlink_loss,
            shaper.spec().down.loss_percent,
            summary.sent_packets,
            downlink_lost,
            batch,
        );

        // The whole run is worthless if the shaping was not live, and a qdisc that failed to attach
        // fails silently as far as the sockets on it are concerned. So the run refuses to report a
        // finding it cannot stand behind: the server must independently have measured a round trip
        // in the neighbourhood of the one that was asked for, and the qdisc must have carried the
        // traffic. Half the configured round trip is the threshold, which no loopback run has ever
        // come near.
        let floor = (shaper.spec().round_trip_ms() / 2.0) as u64;
        assert!(
            median_rtt >= floor,
            "netem was installed but the server measured a {median_rtt} ms median \
             round trip, under the {floor} ms this run needs to be believable. \
             The shaping did not reach the connection: nothing in this run is \
             evidence about a lossy path."
        );
        assert!(
            up.delivered > 0 && down.delivered > 0,
            "netem was installed but carried no packets ({up:?} up, {down:?} down): \
             the filters did not match the connection's four-tuple."
        );

        // Delay and delivery do not show that the loss was applied: a qdisc built without its
        // `loss` argument still delays and delivers. A tier that asks for loss has to show netem
        // deleting something. The loss model draws once per packet the qdisc holds, and one packet
        // can be a whole GSO batch (see `netem::Counters`), so the deletions to expect are counted
        // in batches. Taking every batch as 128 segments, twice the UDP GSO limit Linux long had,
        // underestimates them. Below 20 expected deletions a run may lose nothing by chance, and
        // the check is skipped there rather than made flaky.
        let asked = shaper.spec().down.loss_percent;
        let expected_deletions = summary.sent_packets as f64 / 128.0 * asked / 100.0;
        if expected_deletions >= 20.0 {
            assert!(
                down.loss_draws > 0,
                "netem was asked for {asked}% downlink loss and deleted nothing over \
                 {} datagrams the server sent: this run carried no loss, and its \
                 results are loopback results under a lossy heading.",
                summary.sent_packets
            );
        }
    }

    // The assertions a replay is uniquely able to make. Everything above is a measurement and is
    // printed rather than asserted; these are about the server having done something wrong under a
    // load nothing else produces.
    //
    // Which end decided a close is the whole distinction here. A close this server decided on -- a
    // protocol violation it detected in the client, or the authentication budget -- is news,
    // because this client commits neither offence. A close the *peer* decided on with a code the
    // plan never sends would be the harness lying about what it drove. A transport ending is news
    // unless it is the stateless reset the harness's own churn causes: see
    // `LabLog::transport_endings`.
    //
    // The floor under all three comes first, and it is here for the reason `it_log_lines` and
    // `it_clock` keep theirs: everything below is satisfied by a `LabLog::default()`, so a log scan
    // that has gone blind reports that the server did nothing wrong while measuring nothing at all.
    // `read_log` recognises a line by three free-text substrings and `number` answers zero for a
    // field it cannot find, so a reworded message or a changed field syntax is enough to empty it
    // -- and `it_log_lines` does not notice, which is keyed by `log_id`.
    assert!(
        summary.established > 0 && summary.closed > 0,
        "the scan of {} found {} established and {} closed connections, which \
         cannot be true of a run whose clients started {} handshakes: the \
         reader is broken, not the run clean",
        settings.log_path.display(),
        summary.established,
        summary.closed,
        tally.connections_started.load(Ordering::Relaxed),
    );
    assert_eq!(
        summary
            .by_reason
            .get("receive_budget")
            .copied()
            .unwrap_or(0),
        0,
        "an honest replay client must never be closed for exceeding the unauthenticated receive \
         budget"
    );
    if shaper.is_none() {
        assert_eq!(
            summary.by_reason.get("evicted").copied().unwrap_or(0),
            0,
            "an unshaped replay must not evict honest clients"
        );
        assert_eq!(
            summary.by_reason.get("grace_expired").copied().unwrap_or(0),
            0,
            "an unshaped replay must not expire shutdown grace"
        );
    }
    assert_eq!(
        summary.server_decided,
        Vec::<String>::new(),
        "the server decided to close connections, having found fault with a \
         client that committed none"
    );
    assert_eq!(
        summary.unexpected_peer_codes,
        Vec::<String>::new(),
        "a connection was closed with an application code this run never sends"
    );
    assert_eq!(
        summary.transport_endings_that_are_news(),
        Vec::<String>::new(),
        "a connection ended on a transport error one of its two ends found in the \
         other, which neither end of this run should give cause for"
    );
    // Inbound datagram drops. A shaped lab reproduces them, and the shape is precise enough to
    // bound. A CONNECT-UDP session here sends its next packet only once the last one has been
    // answered, and gives up on the first answer that does not come back -- so a session gets at
    // most one packet away after the server's own `udp_session_timeout` has reclaimed it, and at
    // most one of its datagrams can arrive at a Quarter Stream ID nothing claims any more. One drop
    // per session is therefore the whole of what a path can cause. A routing fault that drops
    // datagrams in proportion to the datagrams sent rather than to the sessions opened stays
    // caught. A Quarter-Stream-ID mix-up in the server's answers is the cross-talk check's to
    // catch, below.
    //
    // The relaxation is the shaping and nothing else: an unshaped run is still held to zero, and to
    // no lost answer, since loopback loses none.
    let udp_sessions = tally.udp_sessions.load(Ordering::Relaxed);
    match &shaper {
        None => assert_eq!(
            summary.dropped_datagrams, 0,
            "the server dropped inbound datagrams instead of delivering them, \
             on a path that cannot lose one"
        ),
        Some(_) => assert!(
            summary.dropped_datagrams <= udp_sessions,
            "the server dropped {} inbound datagrams over {udp_sessions} \
             CONNECT-UDP sessions. A lossy path can cost each session one -- the \
             packet it sends after its answer was lost and the session timed out \
             -- and no more, so this is a routing fault rather than the path.",
            summary.dropped_datagrams,
        ),
    }
    if shaper.is_none() {
        assert_eq!(
            tally.udp_lost.load(Ordering::Relaxed),
            0,
            "a CONNECT-UDP session waited out an answer that never came, on a path \
             that cannot lose one"
        );
        // Every connection planned to outlive the run and still open at its end is the server's to
        // end, and only those: the settle wait above has let every other one go.
        assert_eq!(
            summary.by_reason.get("drained").copied().unwrap_or(0),
            tally.outlived.load(Ordering::Relaxed),
            "the shutdown drained other connections than the {} the plan left open \
             ({} planned to outlive the run)",
            tally.outlived.load(Ordering::Relaxed),
            tally.ended_outlive.load(Ordering::Relaxed),
        );
    }
    // Both a tunnel handed another tunnel's bytes and an answer under an id no session of its
    // connection claimed (`Router::route`).
    assert_eq!(
        tally.crosstalk.load(Ordering::Relaxed),
        0,
        "a tunnel was handed another tunnel's data, or an answer arrived under a \
         Quarter Stream ID no session of its connection claimed"
    );
}
