//! Every production log statement in `src/` is accounted for.
//!
//! D97 settled that log volume is a bounded resource: `journald` rate limiting counts *lines*, per
//! unit, so a peer that can provoke one production-level line per request does not merely fill a
//! disk -- it spends this service's whole allowance and the genuine lines that follow are dropped.
//! The rule it left behind is that a production line a peer can repeat at will goes through
//! [`volto::logfmt::Sampler`]'s doubling schedule, or is deliberately unsampled for a reason
//! somebody wrote down.
//!
//! `it_log_amplification` is the *behavioural* half of that rule: it drives its scenarios and
//! counts what reaches a capturing subscriber. What it cannot see is a `warn!` added tomorrow, on a
//! path no probe walks, reaching production with nobody having asked the question. This is the
//! other half: every `info!`, `warn!` and `error!` in `src/` has to appear in the table below,
//! saying what bounds it and why. Adding a production log line is then a deliberate act with a
//! diff, and so is deleting one.
//!
//! # The key is the `log_id`
//!
//! Every production statement carries a `log_id` field: eight lowercase letters and digits,
//! generated once and never changed. That id, and not the message text, is what this table is keyed
//! by, and it is what an operator greps the journal for. The rule it buys is in D100: an id is
//! permanent, a reworded line keeps its id, a new line gets a new one, and an id is never reused.
//! The message and the file stay in the table as the columns a human reads, so rewording a line
//! means updating its row without arguing about its bound again.
//!
//! The level is a column too, held to the source the same way, because it is what the operator
//! reads the line by: the shipped filter keeps or drops it by level, and journald files it under
//! the matching priority. A page that states the level of a quoted `log_id` is held to the column.
//! So are the names of the fields a line writes, in order: they are what a script or the patrol
//! reads out of the line.
//!
//! # What is in scope
//!
//! `info!`, `warn!` and `error!`, because the shipped filter is `info`
//! (`script/config.example.toml`, `docs/configuration.md`) and those are the three levels that
//! survive it. `debug!` and `trace!` are out: an operator has to turn them on, and D97 deliberately
//! left the per-packet debug lines unsampled.
//!
//! The shipped `info` passes those three levels from every crate, not only from this one, and this
//! table holds only `src/`. A dependency's line at INFO, WARN or ERROR is bounded by one rule
//! instead of a row each: the subscriber (`src/subscriber/third_party.rs`) writes it at the 1st,
//! 2nd, 4th ... occurrence of its call site in the process, with `occurrences=` giving the count,
//! unless the filter in force shows that crate at DEBUG. `it_log_amplification` drives the
//! dependency line a peer could buy one per packet (D97, audit 33 F1) and counts what reaches the
//! journal. `error!` is in even though nothing a peer does
//! reaches one today -- the point of the gate is that the first one to be reachable is a decision
//! rather than an accident.
//!
//! A line a connection can write before it has authenticated is bounded per connection, and at the
//! accept rate that still outruns journald's allowance (audit 33 F2). Its row is
//! [`Bound::BeforeAuthentication`], and its id is in `volto::subscriber::BEFORE_AUTHENTICATION`, the
//! list the subscriber's budget for the whole process is keyed by (`src/subscriber/budget.rs`).
//! [`every_line_before_authentication_draws_on_the_budget`] holds the two equal, and
//! `it_log_amplification` drives a server whose budget is spent and counts what each connection
//! writes.
//!
//! Comments are excluded, so the prose explaining a line does not count as the
//! line. Test-only items are excluded, and so is a file its parent declares
//! test-only, so the syslog-formatter test in `subscriber/tests.rs` -- which
//! writes one event per level on purpose -- is not mistaken for something a
//! peer can reach. An item is test-only when its `#[cfg]` can hold only under
//! `test`: `#[cfg(test)]`, and a compound such as `#[cfg(all(test, unix))]`.
//! `#[cfg(any(test, feature = "x"))]` is production code, because a build
//! with the feature compiles it.
//!
//! # What this gate does *not* claim
//!
//! It does not prove that an entry marked [`Bound::Sampled`] really reaches a sampler on every
//! path; that is what `it_log_amplification`'s probes and the unit tests beside each call site are
//! for. What it proves is that the set of production log statements in `src/` is exactly the set
//! somebody has answered the D97 question about. Membership is the invariant; the reason column is
//! where the answer lives.

#[path = "common/scripts.rs"]
mod scripts;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use scripts::{code_lines, literal_len, read_text, repo_root, rust_files, source_root};

/// What keeps one production log statement from becoming a flood.
///
/// Every entry in [`ACCOUNTED`] carries one of these plus a sentence saying why it applies *there*.
/// The enum is the vocabulary D97 argues in; the sentence is the argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    /// Not reachable by a peer at all: this is the operator's own start, reload, shutdown or
    /// signal, and there are as many of them as the operator asked for.
    Lifecycle,
    /// At most one per QUIC connection, so a peer pays a whole handshake per line. D76 bounds an
    /// unauthenticated connection in time, bytes and concurrency at once, which is what makes that
    /// price real. At the accept rate it is not price enough for a line a connection can write
    /// before it authenticates (audit 33 F2): such a line is [`Bound::BeforeAuthentication`].
    PerConnection,
    /// A line a connection can write before it has authenticated: bounded per connection, or by
    /// `security.max_auth_failures`, and on top of that by the budget for the whole process in
    /// `src/subscriber/budget.rs` while the connection has not authenticated. Its id is in
    /// `volto::subscriber::BEFORE_AUTHENTICATION`, which
    /// [`every_line_before_authentication_draws_on_the_budget`] holds equal to these rows.
    BeforeAuthentication,
    /// Written by a timer, at most once per period for the whole process, whatever peers send.
    Periodic,
    /// One per tunnel or session: the access log. Deliberately unsampled -- an access log that
    /// drops records is not an access log. For a CONNECT-UDP session, `it_log_amplification` pins
    /// the whole INFO cost to exactly this one line.
    PerTunnel,
    /// Peer-repeatable, and bounded by [`volto::logfmt::Sampler`]'s doubling schedule.
    Sampled,
    /// Peer-repeatable, unsampled, and deliberately so. The reason has to say what makes each line
    /// expensive enough for the peer that there is no flood to bound.
    UnsampledOnPurpose,
}

/// The level a log statement writes at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    /// The level the macro `name` writes at, or `None` for `event!`, whose level is its first
    /// argument.
    fn of_macro(name: &str) -> Option<Self> {
        match name {
            "info!" => Some(Self::Info),
            "warn!" => Some(Self::Warn),
            "error!" => Some(Self::Error),
            _ => None,
        }
    }

    /// The level a `Level::` constant names: `Level::WARN`, and the same constant through a path
    /// such as `tracing::Level::WARN`.
    fn of_constant(argument: &str) -> Option<Self> {
        let (path, constant) = argument.rsplit_once("Level::")?;
        let path_only = path.is_empty()
            || (path.ends_with("::")
                && path
                    .chars()
                    .all(|ch| is_identifier(ch) || ch == ':' || ch.is_whitespace()));
        if !path_only {
            return None;
        }
        match constant.trim() {
            "TRACE" => Some(Self::Trace),
            "DEBUG" => Some(Self::Debug),
            "INFO" => Some(Self::Info),
            "WARN" => Some(Self::Warn),
            "ERROR" => Some(Self::Error),
            _ => None,
        }
    }
}

/// One production log statement, and the answer to "what bounds this?".
struct Accounted {
    /// The statement's permanent id: the value of its `log_id` field.
    ///
    /// The key. Eight lowercase letters and digits, generated once, never changed and never reused
    /// (D100).
    id: &'static str,
    /// The file it lives in, relative to `src/`.
    ///
    /// A column for the reader rather than part of the key, so that moving a statement between
    /// files is a row to update and not a bound to re-argue.
    /// [`every_entry_names_its_statements_file_and_message`] holds it to the source.
    file: &'static str,
    /// The level it writes at: the macro's name, or the `Level::` argument of an `event!`.
    ///
    /// The level decides whether the shipped `info` filter keeps the line and which journald
    /// priority files it, so `journalctl -p` and an alert read it.
    /// [`every_entry_names_its_statements_file_and_message`] holds it to the source, and
    /// [`every_level_a_page_states_beside_a_log_id_is_the_level_it_is_written_at`] holds the pages
    /// to it.
    level: Level,
    /// The message it writes, exactly -- the last string literal of the macro invocation, with
    /// Rust's escapes resolved.
    ///
    /// A column for the reader, for the same reason the file is one, and held to the source by the
    /// same test.
    message: &'static str,
    /// The names of the fields it writes, `log_id` included, in the order the formatter prints them
    /// after the message.
    ///
    /// Scripts and the patrol read a line by these names, so a field renamed, removed, added or
    /// moved changes what they read. Held to the source by the same test as the message.
    fields: &'static [&'static str],
    /// Which kind of bound applies.
    bound: Bound,
    /// Why it applies here. One line, and it has to be about *this* statement.
    reason: &'static str,
}

/// Every production log statement in `src/`, and why each cannot become a flood.
///
/// Keyed by [`Accounted::id`]: a new line and a deleted line both fail this gate until somebody
/// edits this table, and a reworded one keeps its row because it keeps its id. The four entries D97
/// calls deliberately unsampled carry that ADR's own reasoning, so the argument lives beside the
/// line rather than only in a document `src/` cannot see.
const ACCOUNTED: &[Accounted] = &[
    Accounted {
        id: "2rquy1sk",
        file: "conn/mod.rs",
        level: Level::Info,
        message: "sent GOAWAY, draining tunnels",
        fields: &["log_id", "remote", "live_tunnels"],
        bound: Bound::PerConnection,
        reason: "The shutdown arm is guarded by `going_away`, so it runs once per \
                 connection, and only after the operator asked for a shutdown. A \
                 shutdown line, so outside the budget before authentication.",
    },
    Accounted {
        id: "2l3q6ors",
        file: "conn/mod.rs",
        level: Level::Info,
        message: "every tunnel finished after GOAWAY",
        fields: &["log_id", "remote"],
        bound: Bound::PerConnection,
        reason: "The last thing a draining connection says before its loop ends; \
                 the arm is guarded by `going_away` and the loop breaks on it. A \
                 shutdown line, so outside the budget before authentication.",
    },
    Accounted {
        id: "3gmzhaq7",
        file: "conn/request.rs",
        level: Level::Warn,
        message: "authentication failed",
        fields: &["log_id", "stream_id", "remote", "username", "reason"],
        bound: Bound::BeforeAuthentication,
        reason: "At most `security.max_auth_failures` per connection, which is \
                 closed when they run out, so guessing costs a handshake. Before the \
                 connection authenticates, also the budget for the process.",
    },
    Accounted {
        id: "4fmkbtxl",
        file: "conn/request.rs",
        level: Level::Warn,
        message: "closing the connection after repeated authentication failures",
        fields: &["log_id", "remote", "failures"],
        bound: Bound::BeforeAuthentication,
        reason: "Written once, immediately before the close that ends the \
                 connection, so there cannot be a second one on it. Before the \
                 connection authenticates, also the budget for the process.",
    },
    Accounted {
        id: "6qq80h9t",
        file: "conn/request.rs",
        level: Level::Warn,
        message: "connection is at its tunnel limit; further refusals on this connection are \
                  logged at debug level until the count doubles",
        fields: &["log_id", "stream_id", "remote", "live", "refusals"],
        bound: Bound::Sampled,
        reason: "Every request past the quota is refused this way at one HEADERS \
                 frame apiece, so `Context::limit_refusals` samples it and the \
                 reports carry the running total.",
    },
    Accounted {
        id: "pwvkbp0x",
        file: "conn/mod.rs",
        level: Level::Error,
        message: "the congestion controller stopped on a panic; closing the connection",
        fields: &["log_id", "remote", "panics"],
        bound: Bound::Sampled,
        reason: "Sampled across connections by `CONTROLLER_PANICS` on powers of two, \
                 and the arm that writes it breaks the connection's loop.",
    },
    Accounted {
        id: "f9be058r",
        file: "bin/volto/main.rs",
        level: Level::Warn,
        message: "{warning}",
        fields: &["log_id"],
        bound: Bound::Lifecycle,
        reason: "One per warning the loaded configuration produced, at startup, \
                 before any peer exists.",
    },
    Accounted {
        id: "fle471bm",
        file: "bin/volto/main.rs",
        level: Level::Info,
        message: "volto stopped",
        fields: &["log_id"],
        bound: Bound::Lifecycle,
        reason: "The last line the process writes.",
    },
    Accounted {
        id: "9lq1eh39",
        file: "bin/volto/main.rs",
        level: Level::Error,
        message: "the QUIC endpoint stopped without a shutdown; exiting with an error \
                  so that the service manager starts volto again",
        fields: &["log_id"],
        bound: Bound::Lifecycle,
        reason: "Once, as the last line the process writes: the accept loop has \
                 ended and the process exits after it (D124).",
    },
    Accounted {
        id: "huvnt4b6",
        file: "bin/volto/signals.rs",
        level: Level::Warn,
        message: "could not install the SIGHUP handler; reload is unavailable",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "Once at startup, on the path that then gives up on reload \
                 entirely.",
    },
    Accounted {
        id: "w2k9x5m7",
        file: "bin/volto/signals.rs",
        level: Level::Warn,
        message: "could not install the SIGUSR1 handler; live status is unavailable",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "Once at startup, on the path that then gives up on SIGUSR1 \
                 status snapshots.",
    },
    Accounted {
        id: "ihxwv0oi",
        file: "bin/volto/signals.rs",
        level: Level::Info,
        message: "received SIGHUP, reloading configuration",
        fields: &["log_id", "path"],
        bound: Bound::Lifecycle,
        reason: "One per SIGHUP, and a signal comes from the host's own operator \
                 or from `certbot`, never from a peer.",
    },
    Accounted {
        id: "k977pzqe",
        file: "bin/volto/signals.rs",
        level: Level::Error,
        message: "configuration reload failed; the running configuration is unchanged",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "At most one per SIGHUP, on the same operator-driven path.",
    },
    Accounted {
        id: "r7m2xq4p",
        file: "bin/volto/signals.rs",
        level: Level::Error,
        message: "the configuration reload task panicked; the running configuration \
                  may have changed",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "At most one per SIGHUP, on the same operator-driven path, and only \
                 when the blocking task itself panicked.",
    },
    Accounted {
        id: "b7h2k9m4",
        file: "bin/bauta/signals.rs",
        level: Level::Info,
        message: "received SIGHUP, reloading configuration",
        fields: &["log_id", "path"],
        bound: Bound::Lifecycle,
        reason: "One per SIGHUP sent to bauta by the local operator.",
    },
    Accounted {
        id: "c4p8v2n6",
        file: "bin/bauta/signals.rs",
        level: Level::Error,
        message: "configuration reload failed; the running configuration is unchanged",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "At most one per SIGHUP sent to bauta when the file cannot be read or validated.",
    },
    Accounted {
        id: "d9w3x5q1",
        file: "bin/bauta/signals.rs",
        level: Level::Error,
        message: "the configuration reload task panicked; the running configuration is unchanged",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "At most one per SIGHUP sent to bauta, and only when the blocking task panicked.",
    },
    Accounted {
        id: "f2t6j8r3",
        file: "bin/bauta/signals.rs",
        level: Level::Warn,
        message: "{warning}",
        fields: &["log_id"],
        bound: Bound::Lifecycle,
        reason: "One per configuration warning produced by a successful bauta SIGHUP reload.",
    },
    Accounted {
        id: "h8m4p2v7",
        file: "bin/bauta/signals.rs",
        level: Level::Info,
        message: "applied reloaded settings for new connections",
        fields: &["log_id", "reloaded"],
        bound: Bound::Lifecycle,
        reason: "At most one per successful bauta SIGHUP reload when any hot-reloadable \
                 setting outside [log] changed.",
    },
    Accounted {
        id: "g5y1z4s8",
        file: "bin/bauta/signals.rs",
        level: Level::Warn,
        message: "startup-only settings changed and were not reloaded; send SIGUSR1 or \
                  restart bauta to apply them",
        fields: &["log_id", "changed"],
        bound: Bound::Lifecycle,
        reason: "At most one per successful bauta SIGHUP reload when any startup-only \
                 setting differs from startup.",
    },
    Accounted {
        id: "retzfd0c",
        file: "subscriber.rs",
        level: Level::Info,
        message: "log.level changed, and the new filter is in force",
        fields: &["log_id", "previous", "level"],
        bound: Bound::Lifecycle,
        reason: "At most one per successful reload, and only when the operator's \
                 own file changed log.level while log.level chose the filter; a \
                 reload starts with SIGHUP.",
    },
    Accounted {
        id: "7xbev1yj",
        file: "subscriber.rs",
        level: Level::Warn,
        message: "log.level changed, but RUST_LOG is set and overrides it; the filter in \
                  force is unchanged. Unset RUST_LOG in the service environment and restart \
                  for log.level to apply.",
        fields: &["log_id", "previous", "configured", "rust_log"],
        bound: Bound::Lifecycle,
        reason: "At most one per successful reload, and only when the operator's \
                 own file changed log.level since the last reload while RUST_LOG \
                 chose the filter; a reload starts with SIGHUP.",
    },
    Accounted {
        id: "u0squu9v",
        file: "subscriber.rs",
        level: Level::Error,
        message: "log.level could not be applied; the filter in force is unchanged",
        fields: &["log_id", "error", "level"],
        bound: Bound::Lifecycle,
        reason: "At most one per successful reload whose log.level differs from \
                 the filter in force, and only when that filter fails to build or \
                 to replace the old one; a reload starts with SIGHUP.",
    },
    Accounted {
        id: "c3n8kq2w",
        file: "subscriber.rs",
        level: Level::Warn,
        message: "RUST_LOG is set but is not a valid filter, so it was ignored; \
                  log.level is in force instead. Fix or unset RUST_LOG and restart.",
        fields: &["log_id", "error", "level"],
        bound: Bound::Lifecycle,
        reason: "Once at startup, before any peer exists, and only when the \
                 operator's own environment sets a value that does not parse \
                 or that would enable no log line.",
    },
    Accounted {
        id: "q2piagmb",
        file: "subscriber/budget.rs",
        level: Level::Warn,
        message: "lines of connections that had not authenticated were withheld \
                  over the log budget",
        fields: &[
            "log_id",
            "withheld",
            "withheld_7l4svyo3",
            "withheld_3gmzhaq7",
            "withheld_4fmkbtxl",
            "withheld_8ro19wv6",
            "withheld_9pds6tk6",
        ],
        bound: Bound::Periodic,
        reason: "The summary of the budget before authentication: at most one per \
                 `SUMMARY_PERIOD` of 10 s for the process, and only when a line \
                 was withheld, however many peers there are.",
    },
    Accounted {
        id: "kuce6ga8",
        file: "bin/volto/signals.rs",
        level: Level::Warn,
        message: "could not install the SIGTERM handler",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "Once at startup; the watcher then waits for SIGINT alone.",
    },
    Accounted {
        id: "mkf6oai0",
        file: "bin/volto/signals.rs",
        level: Level::Warn,
        message: "could not wait for SIGINT",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "Once at startup; the watcher then waits for SIGTERM alone.",
    },
    Accounted {
        id: "osdc324g",
        file: "bin/volto/signals.rs",
        level: Level::Info,
        message: "received a termination signal",
        fields: &["log_id", "signal"],
        bound: Bound::Lifecycle,
        reason: "Once: the watcher fires the shutdown trigger and ends.",
    },
    Accounted {
        id: "r387h9om",
        file: "bin/volto/signals.rs",
        level: Level::Warn,
        message: "could not wait for Ctrl-C",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "The non-unix arm of the same watcher, and it returns after it.",
    },
    Accounted {
        id: "rob6myh8",
        file: "bin/volto/signals.rs",
        level: Level::Info,
        message: "received Ctrl-C",
        fields: &["log_id"],
        bound: Bound::Lifecycle,
        reason: "The non-unix arm of the same watcher, once per process.",
    },
    Accounted {
        id: "m4r8k2p9",
        file: "quic/status.rs",
        level: Level::Info,
        message: "summarised pre-handshake and handshake refusals",
        fields: &[
            "log_id",
            "total",
            "mask_time",
            "mask_other",
            "gate_ech_required",
            "gate_ech_failed",
            "gate_sni",
            "gate_replay",
            "gate_other",
            "full_refused",
            "handshake_failed",
            "handshake_peer",
            "handshake_crypto",
            "handshake_other",
            "handshake_timeout",
        ],
        bound: Bound::Periodic,
        reason: "Written by `Server::run` at most once per `REFUSAL_SUMMARY_PERIOD` of \
                 60 s and only when at least one refusal occurred, carrying numeric \
                 counts only.",
    },
    Accounted {
        id: "p6n3v8t4",
        file: "quic/status.rs",
        level: Level::Info,
        message: "live server status",
        fields: &[
            "log_id",
            "open_connections",
            "living_slots",
            "closing_slots",
            "unauthenticated_charge",
            "fec_flows",
            "fec_active_senders",
            "fec_active_receivers",
            "refused_mask_time",
            "refused_mask_other",
            "refused_gate_ech_required",
            "refused_gate_ech_failed",
            "refused_gate_sni",
            "refused_gate_replay",
            "refused_gate_other",
            "refused_full",
            "refused_handshake_failed",
            "refused_handshake_peer",
            "refused_handshake_crypto",
            "refused_handshake_other",
            "refused_handshake_timeout",
        ],
        bound: Bound::Lifecycle,
        reason: "Written on operator-sent SIGUSR1 and rate-limited by a 1 s \
                 cooldown; never reachable by a peer.",
    },
    Accounted {
        id: "77jqt7xj",
        file: "quic/server.rs",
        level: Level::Info,
        message: "accepting QUIC connections",
        fields: &[
            "log_id",
            "version",
            "listen",
            "alpn",
            "expected_sni",
            "grace_secs",
            "so_rcvbuf",
            "so_sndbuf",
            "cert",
            "ml_dsa_cert",
            "ech",
            "ech_config_id",
            "ech_previous_config_id",
            "ech_public_name",
            "require_ech",
            "obfuscation",
            "fec",
            "session_auth",
        ],
        bound: Bound::Lifecycle,
        reason: "Once, when the endpoint starts its accept loop.",
    },
    Accounted {
        id: "7l4svyo3",
        file: "quic/server/serve.rs",
        level: Level::Info,
        message: "connection established",
        fields: &[
            "log_id",
            "remote",
            "alpn",
            "server_name",
            "ech",
            "group",
            "rtt_ms",
        ],
        bound: Bound::BeforeAuthentication,
        reason: "One per completed QUIC handshake, which is the price D76 makes \
                 a peer pay before it can write anything at all, and always \
                 before any request, so always the budget for the process too.",
    },
    Accounted {
        id: "8ro19wv6",
        file: "quic/close.rs",
        level: Level::Info,
        message: "connection closed",
        fields: &[
            "log_id",
            "remote",
            "remote_now",
            "reason",
            "rtt_ms",
            "mtu",
            "mtu_black_holes",
            "tunnels",
            "dropped_datagrams",
            "dropped_early",
            "dropped_unclaimed",
            "dropped_ended",
            "dropped_queue_full",
            "dropped_other",
            "tx_bytes",
            "rx_bytes",
            "sent_packets",
            "lost_packets",
            "failed_resolves",
            "failed_connects",
            "failed_setup_ms",
            "auth_count",
            "auth_rx_bytes",
            "auth_rx_datagrams",
            "auth_rx_frames",
            "fec_sent",
            "fec_protected",
            "fec_over",
            "fec_bursts",
            "fec_repairs_sent",
            "fec_repairs_extra",
            "fec_repairs_refused",
            "fec_covered",
            "fec_arrived",
            "fec_lost",
            "fec_recovered",
            "fec_repairs_received",
            "fec_asked",
            "fec_asked_most",
            "fec_peer_lost",
            "fec_peer_recovered",
        ],
        bound: Bound::BeforeAuthentication,
        reason: "The other end of the same pair: one per connection, carrying the \
                 counters that were collected for it. For a connection that never \
                 authenticated, also the budget for the process.",
    },
    Accounted {
        id: "9pds6tk6",
        file: "quic/close.rs",
        level: Level::Warn,
        message: "connection closed with error",
        fields: &[
            "log_id",
            "remote",
            "remote_now",
            "error",
            "rtt_ms",
            "mtu",
            "mtu_black_holes",
            "tunnels",
            "dropped_datagrams",
            "dropped_early",
            "dropped_unclaimed",
            "dropped_ended",
            "dropped_queue_full",
            "dropped_other",
            "tx_bytes",
            "rx_bytes",
            "sent_packets",
            "lost_packets",
            "failed_resolves",
            "failed_connects",
            "failed_setup_ms",
            "auth_count",
            "auth_rx_bytes",
            "auth_rx_datagrams",
            "auth_rx_frames",
            "fec_sent",
            "fec_protected",
            "fec_over",
            "fec_bursts",
            "fec_repairs_sent",
            "fec_repairs_extra",
            "fec_repairs_refused",
            "fec_covered",
            "fec_arrived",
            "fec_lost",
            "fec_recovered",
            "fec_repairs_received",
            "fec_asked",
            "fec_asked_most",
            "fec_peer_lost",
            "fec_peer_recovered",
        ],
        bound: Bound::BeforeAuthentication,
        reason: "The same line for a connection that ended badly -- one per \
                 connection, and the budget for the process for one that never \
                 authenticated. What a peer can write *into* it is D97's fifth \
                 rule, held by `logfmt::peer_error`, not by the volume.",
    },
    Accounted {
        id: "7x7xt92f",
        file: "quic/server.rs",
        level: Level::Info,
        message: "shutting down: no new connections, letting existing tunnels finish",
        fields: &["log_id", "open_connections", "grace_secs"],
        bound: Bound::Lifecycle,
        reason: "Once, when `drain` closes the door.",
    },
    Accounted {
        id: "85kda9tt",
        file: "quic/server.rs",
        level: Level::Info,
        message: "every connection finished within the grace period",
        fields: &["log_id"],
        bound: Bound::Lifecycle,
        reason: "One of the two outcomes of the single drain, written once.",
    },
    Accounted {
        id: "89143be4",
        file: "quic/server.rs",
        level: Level::Warn,
        message: "grace period expired, closing the remaining connections",
        fields: &["log_id", "open_connections", "grace_secs"],
        bound: Bound::Lifecycle,
        reason: "The other outcome of the same single drain.",
    },
    Accounted {
        id: "q3v8ktd2",
        file: "quic/server/serve.rs",
        level: Level::Error,
        message: "a TLS callback stopped on a panic; the handshake failed, the server goes on, \
                  further ones are logged as the count doubles",
        fields: &["log_id", "remote", "panics"],
        bound: Bound::Sampled,
        reason: "A panic in a TLS callback ends that handshake and the server goes on, so \
                 a panic a peer could repeat would repeat the line once per handshake, \
                 before authentication, where the budget leaves an ERROR line alone. \
                 `TLS_PANICS` samples it for the whole process and each report carries \
                 the total. No panic there is known to be reachable.",
    },
    Accounted {
        id: "aie853ib",
        file: "quic/reload.rs",
        level: Level::Info,
        message: "configuration reloaded; new connections will use it",
        fields: &[
            "log_id",
            "path",
            "users",
            "cert",
            "ml_dsa_cert",
            "ech",
            "ech_config_id",
            "ech_previous_config_id",
            "ech_public_name",
            "require_ech",
            "expected_sni",
            "session_auth",
        ],
        bound: Bound::Lifecycle,
        reason: "One per successful reload, and a reload starts with SIGHUP.",
    },
    Accounted {
        id: "amplq5bv",
        file: "quic/reload.rs",
        level: Level::Warn,
        message: "server.listen changed, but a reload cannot move the listening socket; the \
                  server is still bound where it started. Restart to apply it.",
        fields: &["log_id", "bound", "configured"],
        bound: Bound::Lifecycle,
        reason: "At most one per reload, and only when the operator's own file \
                 names a different address than the one the endpoint was bound \
                 with; a reload starts with SIGHUP.",
    },
    Accounted {
        id: "q3vx8n2d",
        file: "quic/reload.rs",
        level: Level::Warn,
        message: "server.obfuscation_key changed, but a reload cannot change the key the \
                  socket was built with; the server keeps the key it started with. Restart \
                  to apply it.",
        fields: &["log_id", "bound", "configured"],
        bound: Bound::Lifecycle,
        reason: "At most one per reload, and only when the operator's own file sets, \
                 removes or replaces the key the server started with; a reload starts \
                 with SIGHUP.",
    },
    Accounted {
        id: "c7nw2ref",
        file: "quic/reload.rs",
        level: Level::Warn,
        message: "server.fec changed, but a reload cannot add or remove the layer the socket \
                  was built with; the server keeps what it started with. Restart to apply it.",
        fields: &["log_id", "bound", "configured"],
        bound: Bound::Lifecycle,
        reason: "At most one per reload, and only when the operator's own file \
                 turns the key on or off; a reload starts with SIGHUP.",
    },
    Accounted {
        id: "om0np2q6",
        file: "quic/reload.rs",
        level: Level::Warn,
        message: "a startup-only socket buffer changed, but a reload cannot resize the \
                  socket the endpoint is bound to; it keeps the size it started with. \
                  Restart to apply it.",
        fields: &["log_id", "key", "bound", "configured"],
        bound: Bound::Lifecycle,
        reason: "At most two per reload, one per direction, and only when the \
                 operator's own file asks for a size the socket was not bound \
                 with; a reload starts with SIGHUP.",
    },
    Accounted {
        id: "bg9ux69o",
        file: "quic/reload.rs",
        level: Level::Warn,
        message: "{warning}",
        fields: &["log_id"],
        bound: Bound::Lifecycle,
        reason: "One per warning the reloaded configuration produced, on the same \
                 operator-driven path.",
    },
    Accounted {
        id: "bt1hbfco",
        file: "quic/socket.rs",
        level: Level::Warn,
        message: "RLIMIT_NOFILE leaves no room for limits.max_connections x \
                  limits.max_targets_per_conn: clients at their quotas can exhaust the \
                  process. Raise LimitNOFILE (systemd) or lower either limit.",
        fields: &[
            "log_id",
            "fd_soft_limit",
            "max_connections",
            "max_targets_per_conn",
            "needed",
        ],
        bound: Bound::Lifecycle,
        reason: "At most one per bind or reload: it is a verdict on the \
                 configuration against the process's own fd limit.",
    },
    Accounted {
        id: "djabk3lf",
        file: "quic/socket.rs",
        level: Level::Warn,
        message: "the kernel refused the UDP socket buffer {} asks for, so the socket keeps the \
                  operating system default. Lower the value, or raise this host's ceiling ({} on \
                  Linux, kern.ipc.maxsockbuf on macOS).",
        fields: &["log_id", "key", "requested", "error"],
        bound: Bound::Lifecycle,
        reason: "At most one per socket buffer at bind time, so two per process \
                 start.",
    },
    Accounted {
        id: "einsvqj5",
        file: "quic/socket.rs",
        level: Level::Warn,
        message: "the kernel granted less UDP socket buffer than {} asks for: a burst that \
                  outruns this socket is dropped there, silently, and has to be sent again. Raise \
                  this host's ceiling (sysctl -w {}=<bytes> on Linux, kern.ipc.maxsockbuf on \
                  macOS) or lower {} so it stops asking for more than the host allows.",
        fields: &["log_id", "key", "requested", "actual"],
        bound: Bound::Lifecycle,
        reason: "The read-back half of the same bind-time check, and skipped \
                 entirely when the refusal above already spoke.",
    },
    Accounted {
        id: "t9hu0cd2",
        file: "tunnel/admit.rs",
        level: Level::Info,
        message: "every address of the target is a DNS blackhole",
        fields: &["log_id", "remote", "stream_id", "host", "port", "addresses"],
        bound: Bound::UnsampledOnPurpose,
        reason: "D97's exemption: this is D49's evidence line, and it fires on \
                 ordinary ad-blocked traffic rather than on an attack -- an \
                 operator reading it needs the record of which name it was, not a \
                 sample. `logfmt::addresses` is what bounds its length.",
    },
    Accounted {
        id: "ucmaf4w6",
        file: "tunnel/admit.rs",
        level: Level::Info,
        message: "every address of the target is prohibited by policy; further refusals on this \
                  connection are logged at debug level until the count doubles",
        fields: &[
            "log_id",
            "remote",
            "stream_id",
            "host",
            "port",
            "addresses",
            "refusals",
        ],
        bound: Bound::Sampled,
        reason: "The cheapest production line in the server -- an IP literal takes \
                 no resolver slot and holds no socket -- so a port scan is 65535 of \
                 them. `Context::policy_refusals` turns that into 16.",
    },
    Accounted {
        id: "2htspka7",
        file: "tunnel/admit.rs",
        level: Level::Warn,
        message: "could not tell whether this host holds a target address, so it is not dialled; \
                  further ones on this connection are logged at debug level until the count \
                  doubles",
        fields: &[
            "log_id",
            "remote",
            "stream_id",
            "host",
            "port",
            "address",
            "error",
            "unknown",
        ],
        bound: Bound::Sampled,
        reason: "While this host is short of descriptors or buffers, every address a peer \
                 names can draw one. `Context::unknown_probes` puts the connection's lines \
                 on the doubling schedule.",
    },
    Accounted {
        id: "rr3u3t70",
        file: "tunnel/tcp.rs",
        level: Level::Info,
        message: "tcp tunnel established",
        fields: &[
            "log_id",
            "remote",
            "stream_id",
            "authority",
            "target",
            "resolve_ms",
            "connect_ms",
            "attempts",
            "setup_ms",
        ],
        bound: Bound::PerTunnel,
        reason: "D97's exemption: this is the access log, and an access log that \
                 drops records is not an access log. One line per tunnel is the \
                 same floor `it_log_amplification` pins for a UDP session.",
    },
    Accounted {
        id: "uemzs420",
        file: "tunnel/udp/setup.rs",
        level: Level::Info,
        message: "udp session established",
        fields: &[
            "log_id",
            "remote",
            "stream_id",
            "quarter_stream_id",
            "host",
            "port",
            "target",
            "datagrams_at_setup",
            "resolve_ms",
            "setup_ms",
        ],
        bound: Bound::PerTunnel,
        reason: "D97's exemption, and the cheapest tunnel there is, so this is the \
                 floor probe: `it_log_amplification` asserts exactly one line per \
                 session and no more.",
    },
    Accounted {
        id: "wh1im9zt",
        file: "tunnel/udp/session.rs",
        level: Level::Warn,
        message: "client sent an oversized UDP payload, aborting the session",
        fields: &["log_id", "remote", "quarter_stream_id", "length"],
        bound: Bound::UnsampledOnPurpose,
        reason: "D97's exemption: a payload over `MAX_UDP_PAYLOAD` costs the peer \
                 at least 64 KiB to send and the session ends on the spot, so there \
                 is no flood to bound -- one line per 64 KiB and per session.",
    },
    Accounted {
        id: "ybux2nd9",
        file: "tunnel/udp/path.rs",
        level: Level::Info,
        message: "target packet too large for a QUIC datagram, dropping; further drops on this \
                  session are logged at debug level until the count doubles",
        fields: &[
            "log_id",
            "remote",
            "quarter_stream_id",
            "encoded_len",
            "limit",
            "mtu",
            "drops",
        ],
        bound: Bound::Sampled,
        reason: "A large DNS answer or a QUIC-in-QUIC flow clears the datagram \
                 limit routinely, so these arrive per packet; the session's \
                 `oversize_drops` sampler picks the 1st, 2nd, 4th and so on.",
    },
    Accounted {
        id: "xc3zqhh7",
        file: "tunnel/udp/session.rs",
        level: Level::Warn,
        message: "the connection's unanswered packet budget is spent, closing this session; \
                  further closures on this connection are logged at debug level until the count \
                  doubles",
        fields: &[
            "log_id",
            "remote",
            "stream_id",
            "quarter_stream_id",
            "closures",
        ],
        bound: Bound::Sampled,
        reason: "One per session a peer opens once the connection's total is \
                 spent, and opening a session costs a stream and a HEADERS frame \
                 -- cheap enough to repeat, so the connection's \
                 `unanswered_closures` sampler picks the 1st, 2nd, 4th and so on.",
    },
    Accounted {
        id: "zh8bm6bi",
        file: "tunnel/udp/path.rs",
        level: Level::Info,
        message: "QUIC datagram send buffer full, older datagrams evicted; further evictions on \
                  this session are logged at debug level until the count doubles",
        fields: &[
            "log_id",
            "remote",
            "stream_id",
            "quarter_stream_id",
            "space",
            "len",
            "evictions",
        ],
        bound: Bound::Sampled,
        reason: "Also per packet once quinn's send queue has fallen behind; the \
                 session's `evictions` sampler bounds it the same way.",
    },
    Accounted {
        id: "wkj009dk",
        file: "systemd.rs",
        level: Level::Warn,
        message: "NOTIFY_SOCKET cannot be used, so the service manager is not notified",
        fields: &["log_id", "notify_socket", "reason"],
        bound: Bound::Lifecycle,
        reason: "Once at startup, from the environment the service manager or the \
                 operator set, before any peer exists.",
    },
    Accounted {
        id: "h6ro04gv",
        file: "systemd.rs",
        level: Level::Warn,
        message: "could not connect to the service manager's notification socket, \
                  so it is not notified",
        fields: &["log_id", "notify_socket", "error"],
        bound: Bound::Lifecycle,
        reason: "Once at startup: the notifier is then absent and nothing tries \
                 the socket again.",
    },
    Accounted {
        id: "kyd7134y",
        file: "systemd.rs",
        level: Level::Warn,
        message: "could not tell the service manager that volto is ready",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "Once at startup: readiness is sent one time, after the listener \
                 is bound.",
    },
    Accounted {
        id: "4s9p4dd7",
        file: "systemd.rs",
        level: Level::Warn,
        message: "the watchdog variables cannot be used, so no keep-alive is sent",
        fields: &["log_id", "watchdog_usec", "watchdog_pid", "reason"],
        bound: Bound::Lifecycle,
        reason: "Once at startup, from the environment the service manager or the \
                 operator set; no keep-alive is tried after it.",
    },
    Accounted {
        id: "30nndon9",
        file: "systemd.rs",
        level: Level::Warn,
        message: "could not send the watchdog keep-alive to the service manager; \
                  further failures are logged when the count doubles",
        fields: &["log_id", "error", "failures"],
        bound: Bound::Sampled,
        reason: "At most one attempt per heartbeat period, half of `WatchdogSec=`, \
                 and the keep-alive's own sampler writes the 1st, 2nd, 4th failure \
                 and so on. No peer can cause one.",
    },
    Accounted {
        id: "36uj2u7o",
        file: "tls/awslc/client.rs",
        level: Level::Warn,
        message: "TLS: a client session could not start",
        fields: &["log_id", "error"],
        bound: Bound::PerConnection,
        reason: "At most once per connection the client starts, and before any \
                 packet is sent, so no peer can cause one. Building the client \
                 configuration already ran every call that could fail here, so \
                 what is left is an allocation failure inside AWS-LC.",
    },
    Accounted {
        id: "rz70dow1",
        file: "client/link.rs",
        level: Level::Info,
        message: "connected to the server",
        fields: &[
            "log_id",
            "server",
            "address",
            "interface",
            "datapath",
            "handshake_ms",
            "ech",
            "group",
            "signature",
            "flights",
            "failed_attempts",
            "refused_requests",
            "failing_for_s",
        ],
        bound: Bound::PerConnection,
        reason: "The client's line for a connection it opened, once per handshake \
                 that completed. A new connection is opened only when the last \
                 one ended or received GOAWAY.",
    },
    Accounted {
        id: "i5hynbmv",
        file: "client/link.rs",
        level: Level::Info,
        message: "the connection to the server ended",
        fields: &[
            "log_id",
            "server",
            "reason",
            "code",
            "slept_s",
            "age_s",
            "goaway",
            "tx_datagrams",
            "tx_bytes",
            "rx_datagrams",
            "rx_bytes",
            "lost_packets",
            "rtt_ms",
            "acks_sent",
            "acks_received",
        ],
        bound: Bound::PerConnection,
        reason: "Once per connection the client opened, when it ends, so at most \
                 one per `rz70dow1` line.",
    },
    Accounted {
        id: "selaej2v",
        file: "client/link.rs",
        level: Level::Error,
        message: "the congestion controller stopped on a panic; closing the connection, and \
                  the next request opens a new one",
        fields: &["log_id", "server"],
        bound: Bound::PerConnection,
        reason: "Written when the watch of the connection's controller ends on a \
                 failed controller, which happens at most once: the task stops \
                 watching after it. So at most one per `rz70dow1` line.",
    },
    Accounted {
        id: "fq3c8x1e",
        file: "quic/fec/control.rs",
        level: Level::Info,
        message: "fec flow ended",
        fields: &[
            "log_id",
            "remote",
            "flow",
            "ended",
            "fec_sent",
            "fec_protected",
            "fec_over",
            "fec_bursts",
            "fec_repairs_sent",
            "fec_repairs_extra",
            "fec_repairs_refused",
            "fec_covered",
            "fec_arrived",
            "fec_lost",
            "fec_recovered",
            "fec_repairs_received",
            "fec_asked",
            "fec_asked_most",
        ],
        bound: Bound::PerConnection,
        reason: "At most one per connection bauta opens, when the flow the server \
                 named for it ends, and connections are opened at most once per \
                 attempt.",
    },
    Accounted {
        id: "sb751up7",
        file: "client/link.rs",
        level: Level::Error,
        message: "cannot connect to the server; further failures are logged only when \
                  the reason changes or after a connection succeeds",
        fields: &[
            "log_id",
            "server",
            "reason",
            "step",
            "flights",
            "rx_datagrams",
            "rx_bytes",
        ],
        bound: Bound::PerConnection,
        reason: "At most one per failed attempt, and attempts are at least 0.5 s \
                 apart, doubling to 10 s. A failure with the reason already logged \
                 is not logged again, so a server that stays unreachable writes \
                 one line.",
    },
    Accounted {
        id: "9yb31u25",
        file: "client/mod.rs",
        level: Level::Warn,
        message: "{warning}",
        fields: &["log_id"],
        bound: Bound::Lifecycle,
        reason: "One per warning the loaded configuration produced, at startup.",
    },
    Accounted {
        id: "rsrl181d",
        file: "client/mod.rs",
        level: Level::Info,
        message: "bauta is listening for SOCKS5 clients",
        fields: &["log_id", "version", "listen", "obfuscation", "fec"],
        bound: Bound::Lifecycle,
        reason: "Once, when the client has bound its listener.",
    },
    Accounted {
        id: "9fl3u4f6",
        file: "client/mod.rs",
        level: Level::Info,
        message: "bauta stopped",
        fields: &[
            "log_id",
            "failed_attempts",
            "refused_requests",
            "failing_for_s",
        ],
        bound: Bound::Lifecycle,
        reason: "The last line the client writes, after SIGTERM or SIGINT, or at the quiet \
                 moment or the limit after SIGUSR1.",
    },
    Accounted {
        id: "wqym29sy",
        file: "client/mod.rs",
        level: Level::Info,
        message: "bauta stops when its tunnels have been quiet, or when the limit has passed",
        fields: &["log_id", "quiet_secs", "limit_secs"],
        bound: Bound::Lifecycle,
        reason: "Once per process, at the first SIGUSR1; a later one writes nothing.",
    },
    Accounted {
        id: "k3v8pq2d",
        file: "client/mod.rs",
        level: Level::Info,
        message: "the limit of the quiet stop has passed, so bauta stops with tunnels open",
        fields: &["log_id", "connections"],
        bound: Bound::Lifecycle,
        reason: "At most once per process, at the end of the wait a SIGUSR1 started, just \
                 before `bauta stopped`.",
    },
    Accounted {
        id: "n4w8fb2k",
        file: "quic/nw.rs",
        level: Level::Warn,
        message: "Network.framework flows kept failing, so the client sends over a plain UDP socket from now on",
        fields: &["log_id", "failed_flows", "local"],
        bound: Bound::Lifecycle,
        reason: "Once per client endpoint, when it binds the plain socket that replaces the Network.framework datapath for good.",
    },
    Accounted {
        id: "v7k2q9mx",
        file: "quic/nw.rs",
        level: Level::Warn,
        message: "the plain UDP socket could not take over from the failed Network.framework flows, so the client carries nothing until a connection attempt opens it",
        fields: &["log_id", "error"],
        bound: Bound::Lifecycle,
        reason: "Once per client endpoint, in place of the line above, when the plain socket cannot be bound or put under the endpoint. A later attempt that fails to open it reports through `sb751up7`, not here.",
    },
    Accounted {
        id: "k8n3w5p2",
        file: "quic/nw/socket.rs",
        level: Level::Error,
        message: "a Network.framework flow callback stopped on a panic; the flow fails, further \
                  ones are logged as the count doubles",
        fields: &["log_id", "flow", "remote", "panics"],
        bound: Bound::Sampled,
        reason: "A panic caught at the Network.framework shim FFI callback boundary fails that \
                 one `NwSocket` flow and reports `Report::Broken` to the supervisor; \
                 `NW_FLOW_PANICS` samples the line on powers of two with `panics` carrying the \
                 running total.",
    },
    Accounted {
        id: "8vd0bqqa",
        file: "gate.rs",
        level: Level::Error,
        message: "a socket layer stopped on a panic while sending; the datagram is dropped, \
                  further ones are logged as the count doubles",
        fields: &["log_id", "destination", "panics"],
        bound: Bound::Sampled,
        reason: "A send that panics drops its datagram and the endpoint goes on, up to \
                 sixteen times, so a panic a peer could repeat would repeat the line; \
                 `SEND_PANICS` samples it for the whole process and each report \
                 carries the total. The seventeenth fails the endpoint (`5oyrlnag`).",
    },
    Accounted {
        id: "5oyrlnag",
        file: "gate.rs",
        level: Level::Error,
        message: "a socket layer stopped on a panic; the endpoint stops",
        fields: &["log_id", "side"],
        bound: Bound::UnsampledOnPurpose,
        reason: "Once per process: written only by the call that sets the gate's \
                 flag, after a panic while receiving or the seventeenth while \
                 sending. The flag fails every later receive without running the \
                 layers, quinn's endpoint driver ends, and the process exits through \
                 `Stopped::EndpointLost`. A peer pays a restart per line.",
    },
    Accounted {
        id: "7dbwuq34",
        file: "h3/handle/established.rs",
        level: Level::Error,
        message: "a task serving the HTTP/3 connection stopped on a panic; closing the connection",
        fields: &["log_id", "remote", "task", "panics"],
        bound: Bound::Sampled,
        reason: "Sampled across connections by `H3_PANICS` on powers of two, and \
                 written only by the call that stored the connection's close record.",
    },
    Accounted {
        id: "v8k3n6p2",
        file: "quic/received.rs",
        level: Level::Error,
        message: "a client socket layer stopped on a panic while sending; the datagram is \
                  dropped, further ones are logged as the count doubles",
        fields: &["log_id", "destination", "panics"],
        bound: Bound::Sampled,
        reason: "A send that panics drops its datagram and the client endpoint goes on, \
                 up to sixteen times; `CLIENT_SEND_PANICS` samples it on powers of two \
                 and each report carries the total. The seventeenth fails the endpoint \
                 (`t4r9w2m7`).",
    },
    Accounted {
        id: "t4r9w2m7",
        file: "quic/received.rs",
        level: Level::Error,
        message: "a client socket layer stopped on a panic; the endpoint stops",
        fields: &["log_id", "side"],
        bound: Bound::UnsampledOnPurpose,
        reason: "Once per client endpoint: written only by the call that sets the \
                 shared `failed` flag, after a panic while receiving or the seventeenth \
                 while sending. The flag fails every later receive across all sockets of \
                 the endpoint and wakes `Client::run` to exit with `Stopped::EndpointLost`.",
    },
    Accounted {
        id: "c4m9x2p7",
        file: "client/mod.rs",
        level: Level::Error,
        message: "the QUIC endpoint stopped without a shutdown; bauta stops with an error",
        fields: &[
            "log_id",
            "failed_attempts",
            "refused_requests",
            "failing_for_s",
        ],
        bound: Bound::UnsampledOnPurpose,
        reason: "Once per process: written when `Client::run` exits on \
                 `Stopped::EndpointLost` after a client socket panic or fatal receive \
                 error, right before `bauta` returns status 1 for Surge to respawn.",
    },
];

/// The macros a production log line is written with, named up to the `!`.
///
/// A call is the name, optional whitespace, and an opening `(`, `[` or `{`. [`read_file`] refuses a
/// name followed by anything else.
///
/// `event!` is listed though `src/` writes none, so the first one is red; its level is an argument,
/// so `event!(Level::DEBUG, ..)` is accounted too, which is the safe direction. Its level is read
/// from that argument when it is a `Level::` constant, and the call is refused when it is not.
const PRODUCTION_MACROS: [&str; 4] = ["info!", "warn!", "error!", "event!"];

/// The names of [`PRODUCTION_MACROS`] without the `!`, as a `use` item names them.
const LEVEL_NAMES: [&str; 4] = ["info", "warn", "error", "event"];

/// A production log statement found in `src/`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Statement {
    /// The file, relative to `src/`.
    file: String,
    /// The line the macro's name is on.
    line: usize,
    /// The value of its `log_id` field, or `None` when it has none.
    ///
    /// `None` is the whole point of the option: a statement written without one has to be red
    /// rather than invisible.
    id: Option<String>,
    /// The level it writes at.
    level: Level,
    /// The message the statement writes.
    message: String,
    /// The names of the fields it writes, in the order the formatter prints them; see
    /// [`field_names`].
    fields: Vec<String>,
}

impl Statement {
    /// How the failure messages name it.
    fn located(&self) -> String {
        format!("src/{}:{}: {:?}", self.file, self.line, self.message)
    }
}

/// The value of the `log_id` field inside one macro invocation.
///
/// Read out of the invocation's own source rather than through [`invocation`], which takes the
/// *last* literal because that is where `tracing` puts the message. `log_id` is a field, so it is
/// found by name: the whole word `log_id` outside any literal, its `=`, and the string literal
/// after it. A field whose name ends in `log_id`, such as `catalog_id`, is not it.
fn log_id(invocation: &str) -> Option<String> {
    const FIELD: &str = "log_id";
    let mut at = 0;
    while at < invocation.len() {
        if let Some(len) = literal_len(invocation, at) {
            at += len;
            continue;
        }
        let rest = &invocation[at..];
        if rest.starts_with(FIELD)
            && !invocation[..at]
                .chars()
                .next_back()
                .is_some_and(is_identifier)
            && !rest[FIELD.len()..]
                .chars()
                .next()
                .is_some_and(is_identifier)
        {
            let value = rest[FIELD.len()..].trim_start().strip_prefix('=')?;
            let value = value.trim_start().strip_prefix('"')?;
            let end = value.find('"')?;
            return Some(value[..end].to_string());
        }
        at += rest.chars().next().map_or(1, char::len_utf8);
    }
    None
}

/// Whether `id` is the shape D100 requires: eight lowercase letters and digits.
fn well_formed(id: &str) -> bool {
    id.len() == 8
        && id
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
}

/// `text` with the comments and the test-only items blanked out, line for line; see
/// [`test_only_attribute`] for what marks one.
///
/// Line for line matters: the result is joined back together with newlines and keeps the same line
/// count as the file, so an offset into it still names a line an operator can open.
///
/// A test-only item is skipped to its own end rather than to the end of the file, because several
/// of them in this crate are a single function, a single `impl` or a single `const` with production
/// code after them (`logfmt::Sampler::seen`, `h3::frame`'s test-only accessor, `quic::transport`'s
/// test-only window). See [`test_item_len`] for where an item ends.
fn production_code(text: &str) -> String {
    split_tests(text).0
}

/// One walk over the code of `text`, for [`production_code`] and
/// [`test_module_files`]: the code with the comments and the test-only items
/// blanked out, line for line, and the names of the modules it declares
/// test-only with their body in a file of their own.
fn split_tests(text: &str) -> (String, BTreeSet<String>) {
    let code: String = code_lines(text)
        .into_iter()
        .map(|line| line.unwrap_or_default() + "\n")
        .collect();

    let mut out = String::with_capacity(code.len());
    let mut names = BTreeSet::new();
    let mut at = 0;
    while at < code.len() {
        let rest = &code[at..];
        if let Some(attribute) = test_only_attribute(rest) {
            let len = test_item_len(&code, at, attribute);
            if let Some(name) = file_module_name(&rest[attribute..len]) {
                names.insert(name.to_string());
            }
            out.extend(rest[..len].chars().filter(|ch| *ch == '\n'));
            at += len;
            continue;
        }
        let len =
            literal_len(&code, at).unwrap_or_else(|| rest.chars().next().map_or(1, char::len_utf8));
        out.push_str(&rest[..len]);
        at += len;
    }

    (out, names)
}

/// The length in bytes of the `#[cfg(...)]` attribute at the start of `rest` when it marks its item
/// as test code, and `None` otherwise.
///
/// It does when its predicate can hold only under `test`; see [`requires_test`]. So `#[cfg(test)]`
/// and `#[cfg(all(test, unix))]` mark test code, and `#[cfg(any(test, feature = "x"))]` and
/// `#[cfg(not(test))]` mark code that a production build can compile.
fn test_only_attribute(rest: &str) -> Option<usize> {
    if !rest.starts_with("#[cfg(") {
        return None;
    }
    let len = balanced_len(rest);
    let predicate = rest[..len].strip_prefix("#[cfg(")?.strip_suffix(")]")?;
    requires_test(predicate).then_some(len)
}

/// Whether a `cfg` predicate can hold only when `test` does: `test` itself, an `all(...)` with such
/// a predicate among its arguments, or an `any(...)` whose every argument is one. `not(...)` and
/// every other predicate can hold in a production build.
fn requires_test(predicate: &str) -> bool {
    let predicate = predicate.trim();
    let inner = |name: &str| {
        predicate
            .strip_prefix(name)
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('('))
            .and_then(|rest| rest.strip_suffix(')'))
    };
    if predicate == "test" {
        return true;
    }
    if let Some(all) = inner("all") {
        return arguments(all).into_iter().any(requires_test);
    }
    if let Some(any) = inner("any") {
        let options = arguments(any);
        return !options.is_empty() && options.into_iter().all(requires_test);
    }
    false
}

/// The length in bytes of the test-only item that starts at byte `at` of `code`, its attribute
/// included, the attribute being `attribute` bytes long.
///
/// The item ends at the brace that closes its body, at a `;` or a `,` outside any bracket, or just
/// before a bracket that closes one it is inside. Literals are skipped whole, so a `'{'` or a `"}"`
/// does not count as a brace.
///
/// A `,` outside any bracket also occurs inside an item, in a generic list such as `<A, B>`, and
/// then the item is taken to end early. That error is loud: the rest of the test item is read as
/// production code, and a log statement there fails the gate. The opposite error, an end found too
/// late, would blank production code and hide a statement nobody has accounted for. No rule here
/// can produce it as long as the brackets in the item balance, which the Rust compiler already
/// requires.
fn test_item_len(code: &str, at: usize, attribute: usize) -> usize {
    let mut depth = 0isize;
    let mut index = at + attribute;

    while index < code.len() {
        if let Some(len) = literal_len(code, index) {
            index += len;
            continue;
        }
        let ch = code[index..].chars().next().expect("index is inside code");
        match ch {
            '{' | '[' | '(' => depth += 1,
            '}' | ']' | ')' => {
                depth -= 1;
                if depth < 0 {
                    return index - at;
                }
                if depth == 0 && ch == '}' {
                    return index + 1 - at;
                }
            }
            ';' | ',' if depth == 0 => return index + 1 - at,
            _ => {}
        }
        index += ch.len_utf8();
    }

    code.len() - at
}

/// The names of the modules `text` declares test-only with their body in a file of their own, such
/// as `tests` for `#[cfg(test)] mod tests;` and for `#[cfg(all(test, unix))] mod tests;`.
///
/// [`production_code`] cannot blank such a module, because the attribute is in the parent's text
/// and the body in another file. [`is_test_file`] uses this to leave the file out instead.
fn test_module_files(text: &str) -> BTreeSet<String> {
    split_tests(text).1
}

/// The module's name when `item` is `mod NAME;`, a module whose body is a file, after any further
/// attributes and a visibility.
fn file_module_name(item: &str) -> Option<&str> {
    let mut rest = item.trim_start();
    while rest.starts_with("#[") {
        rest = rest[balanced_len(rest)..].trim_start();
    }
    if let Some(after) = rest.strip_prefix("pub") {
        rest = after.trim_start();
        if rest.starts_with('(') {
            rest = rest[balanced_len(rest)..].trim_start();
        }
    }
    let after = rest.strip_prefix("mod")?;
    if !after.starts_with(char::is_whitespace) {
        return None;
    }
    let name = after.trim_start().strip_suffix(';')?.trim_end();
    (!name.is_empty() && name.chars().all(is_identifier)).then_some(name)
}

/// Whether the file at `relative`, a path under `src/`, is test code as a whole: the module file
/// that declares it does so test-only, or is such a file itself.
///
/// This is how D133 lays out a test module of 300 lines or more: a sibling `tests.rs`, declared
/// with `#[cfg(test)] mod tests;`. Nothing in that file's own text says it is test code. `modules`
/// returns what [`test_module_files`] reads out of a file under `src/`, or `None` when there is no
/// such file. A crate root, `lib.rs` or `main.rs`, has no parent and is production code. `#[path]`
/// is not read, because this crate does not use it.
fn is_test_file(relative: &Path, modules: &dyn Fn(&Path) -> Option<BTreeSet<String>>) -> bool {
    let stem = relative.file_stem().and_then(|stem| stem.to_str());
    let directory = relative.parent().unwrap_or(Path::new(""));
    let (name, home) = match stem {
        None | Some("lib" | "main") => return false,
        Some("mod") => match directory.file_name().and_then(|name| name.to_str()) {
            Some(name) => (name, directory.parent().unwrap_or(Path::new(""))),
            None => return false,
        },
        Some(stem) => (stem, directory),
    };

    // The files that can declare a module whose file is in `home`.
    let parents: Vec<PathBuf> = if home.as_os_str().is_empty() {
        vec![PathBuf::from("lib.rs"), PathBuf::from("main.rs")]
    } else {
        vec![
            home.with_extension("rs"),
            home.join("mod.rs"),
            home.join("main.rs"),
            home.join("lib.rs"),
        ]
    };
    parents.iter().any(|parent| {
        modules(parent).is_some_and(|names| names.contains(name) || is_test_file(parent, modules))
    })
}

/// A production file under `src/`: its path relative to `src/`, and its code as [`production_code`]
/// returns it.
struct Source {
    file: String,
    code: String,
}

/// Every `.rs` file under `src/` that is not test code as a whole by [`is_test_file`], with its
/// production code.
///
/// Each file is read and walked once per run of this binary, and every test that reads the source
/// shares the result: the walk of a parent that [`is_test_file`] asks about is the one its own
/// entry already made.
fn production_sources() -> &'static [Source] {
    static SOURCES: OnceLock<Vec<Source>> = OnceLock::new();
    SOURCES.get_or_init(|| {
        let root = source_root();
        assert!(
            root.is_dir(),
            "there is no {} to scan: this gate cannot pass by finding nothing",
            root.display()
        );
        let walked: BTreeMap<PathBuf, (String, BTreeSet<String>)> = rust_files(&root)
            .into_iter()
            .map(|path| {
                let walk = split_tests(&read_text(&path));
                (path.trim_prefix(&root).to_path_buf(), walk)
            })
            .collect();
        let modules = |relative: &Path| walked.get(relative).map(|(_, names)| names.clone());
        walked
            .iter()
            .filter(|(relative, _)| !is_test_file(relative, &modules))
            .map(|(relative, (code, _))| Source {
                file: relative.display().to_string(),
                code: code.clone(),
            })
            .collect()
    })
}

/// The line an offset into [`production_code`]'s output belongs to.
fn line_at(code: &str, offset: usize) -> usize {
    code[..offset].bytes().filter(|byte| *byte == b'\n').count() + 1
}

/// A string literal's text, with Rust's escapes resolved.
///
/// The one that matters here is the line continuation: a long message is
/// written as `"... further \` newline `    ones are ..."`, where the backslash
/// eats the newline *and* the indentation after it. Resolving it is what lets
/// the table quote the message an operator will actually read in the journal.
fn unescape(chars: impl Iterator<Item = char>) -> String {
    let mut out = String::new();
    let mut chars = chars.peekable();

    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('\n') => {
                while chars.peek().is_some_and(|ch| ch.is_whitespace()) {
                    chars.next();
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }

    out
}

/// The index in `chars` just past the closing delimiter of the macro invocation opened at `open`.
///
/// Uses [`literal_len`] so character literals like `'"'`, raw strings, and byte strings cannot
/// skew bracket balancing. The three kinds of bracket are counted as one depth, which the
/// compiler's own balancing makes safe.
fn invocation_end(code: &str, chars: &[(usize, char)], open: usize) -> usize {
    let mut depth = 0usize;
    let mut index = open;

    while index < chars.len() {
        let byte_at = chars[index].0;
        if let Some(len) = literal_len(code, byte_at) {
            let after_byte = byte_at + len;
            while index < chars.len() && chars[index].0 < after_byte {
                index += 1;
            }
            continue;
        }
        match chars[index].1 {
            '(' | '[' | '{' => {
                depth += 1;
                index += 1;
            }
            ')' | ']' | '}' => {
                depth -= 1;
                index += 1;
                if depth == 0 {
                    return index;
                }
            }
            _ => index += 1,
        }
    }

    chars.len()
}

/// Decodes a Rust string or raw string literal into its string content.
fn decode_string_literal(literal: &str) -> String {
    if let Some(rest) = literal.strip_prefix('"') {
        let inner = rest.strip_suffix('"').unwrap_or(rest);
        return unescape(inner.chars());
    }
    if let Some(rest) = literal.strip_prefix('r') {
        let hashes = rest.bytes().take_while(|&b| b == b'#').count();
        let after_open = &rest[hashes..];
        if let Some(body) = after_open.strip_prefix('"') {
            let suffix_len = 1 + hashes;
            if body.len() >= suffix_len {
                return body[..body.len() - suffix_len].to_owned();
            }
        }
    }
    String::new()
}

/// The top-level arguments of a macro invocation, `body` being the text between its delimiters:
/// split at each comma outside any bracket and any literal, each trimmed, and the empty tail a
/// trailing comma leaves dropped.
fn arguments(body: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let (mut depth, mut start, mut at) = (0usize, 0, 0);
    while at < body.len() {
        if let Some(len) = literal_len(body, at) {
            at += len;
            continue;
        }
        let ch = body[at..].chars().next().expect("at is inside body");
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(body[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
        at += ch.len_utf8();
    }
    let last = body[start..].trim();
    if !last.is_empty() {
        items.push(last);
    }
    items
}

/// The arguments after the ones that name no field and no level: `target:`, `parent:` and `name:`,
/// which `tracing`'s macros take before the rest.
fn after_prefixes<'a>(items: &'a [&'a str]) -> &'a [&'a str] {
    let prefixed = |item: &str| {
        ["target", "parent", "name"].iter().any(|key| {
            item.strip_prefix(key)
                .map(str::trim_start)
                .is_some_and(|rest| rest.starts_with(':') && !rest.starts_with("::"))
        })
    };
    let skip = items.iter().take_while(|item| prefixed(item)).count();
    &items[skip..]
}

/// The level the invocation of `name`, whose arguments are `items`, writes at.
///
/// `info!`, `warn!` and `error!` carry it in their name. `event!` carries it as its first argument
/// after the prefixes, which is read when it is a `Level::` constant and refused otherwise, because
/// a level held in a variable is one the scanner cannot see.
fn statement_level(name: &str, items: &[&str]) -> Result<Level, String> {
    if let Some(level) = Level::of_macro(name) {
        return Ok(level);
    }
    let first = after_prefixes(items).first().copied().unwrap_or_default();
    Level::of_constant(first).ok_or_else(|| {
        format!(
            "an `event!` whose level is {first:?}, not a `Level::` constant, so the \
             scanner cannot read the level it writes at"
        )
    })
}

/// The names of the fields an invocation writes, in the order the formatter prints them, `items`
/// being its arguments after the prefixes and, for an `event!`, after the level.
///
/// The rules are `tracing`'s own (its `fieldset!` macro), one argument at a time:
///
/// - `name = value`, `name = ?value` and `name = %value` write `name`;
/// - `?name`, `%name` and a bare `name` write `name`;
/// - a name is one identifier or several joined by `.`, written as the formatter prints it: `a.b`,
///   with a raw identifier's `r#` taken off;
/// - `"name" = value` writes the text of the literal;
/// - the first argument that is none of these is the message, a string literal, and every argument
///   after it is a value of its format string.
///
/// Refused, loudly, as a shape the scanner cannot read: a name given as a constant in braces
/// (`{ NAME } = value`), a `?` or `%` before something that is not a name, and a message that is
/// not a string literal, such as a `format_args!` call or what is left of a value whose top-level
/// comma [`arguments`] split.
fn field_names_and_message(items: &[&str]) -> Result<(Vec<String>, String), String> {
    let mut names = Vec::new();
    for item in items {
        if (item.starts_with('"') || item.starts_with("r\"") || item.starts_with("r#"))
            && let Some(len) = literal_len(item, 0)
        {
            let after = item[len..].trim_start();
            if item.starts_with('"') && after.starts_with('=') && !after.starts_with("==") {
                let text = item[1..len.saturating_sub(1).max(1)].chars();
                names.push(unescape(text));
                continue;
            }
            // The message: what follows is its format arguments.
            return Ok((names, decode_string_literal(&item[..len])));
        }
        if item.starts_with('{') {
            return Err(format!(
                "a field named by a constant, `{item}`, whose name the scanner cannot read"
            ));
        }
        let sigil = item.starts_with(['?', '%']);
        let after_sigil = if sigil { item[1..].trim_start() } else { item };
        let (name, rest) = field_path(after_sigil);
        let rest = rest.trim_start();
        let is_field = !name.is_empty()
            && (rest.is_empty() || (!sigil && rest.starts_with('=') && !rest.starts_with("==")));
        if is_field {
            names.push(name);
            continue;
        }
        if sigil {
            return Err(format!(
                "`{item}`: a `?` or `%` before something that is not a field name"
            ));
        }
        return Err(format!(
            "`{item}` is neither a field nor a string literal message, so the \
             scanner cannot tell the fields from the message"
        ));
    }
    Ok((names, String::new()))
}

/// The field name at the start of `text`, as the formatter prints it, and the text after it:
/// identifiers joined by `.`, each with a raw identifier's `r#` taken off. Empty when `text` does
/// not start with an identifier.
fn field_path(text: &str) -> (String, &str) {
    let mut segments = Vec::new();
    let mut rest = text;
    loop {
        let raw = rest.strip_prefix("r#").unwrap_or(rest);
        let len = raw
            .char_indices()
            .find(|(_, ch)| !is_identifier(*ch))
            .map_or(raw.len(), |(at, _)| at);
        let segment = &raw[..len];
        if segment.is_empty() || segment.starts_with(|ch: char| ch.is_ascii_digit()) {
            break;
        }
        segments.push(segment);
        rest = &raw[len..];
        match rest.strip_prefix('.') {
            Some(after) if after.starts_with(|ch: char| is_identifier(ch)) => rest = after,
            _ => break,
        }
    }
    if segments.is_empty() {
        return (String::new(), text);
    }
    (segments.join("."), rest)
}

/// Whether `ch` could be part of an identifier, and so whether a macro name starting here is really
/// the start of one.
fn is_identifier(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// What the scanner read out of one file.
struct FileScan {
    /// The production log statements it found.
    statements: Vec<Statement>,
    /// Each place where a log line could be written in a shape the scanner cannot read, named
    /// `src/<file>:<line>` with the reason.
    refused: Vec<String>,
}

/// Every production log statement in one file's code.
///
/// Panics, naming each place, if [`read_file`] refused any part of the file: a shape the scanner
/// cannot read is a failure, not a file with fewer lines.
fn log_statements(file: &str, code: &str) -> Vec<Statement> {
    let scanned = read_file(file, code);
    assert!(
        scanned.refused.is_empty(),
        "the log-line scanner cannot read these places, so it cannot account for \
         the lines they may write; rewrite them as a plain statement:\n  {}",
        scanned.refused.join("\n  ")
    );
    scanned.statements
}

/// The production log statements in one file's code, and the places it refuses.
///
/// Four shapes can write a production line without a statement the scan would read, and each is
/// refused where it occurs: a level macro name with no delimiter after it, a `use` that imports a
/// level macro under another name, a `macro_rules!` whose body calls a level macro or a macro
/// passed in as `$name!`, and a `#[instrument]` attribute with `err` or `ret`, which writes an
/// event of its own. A call with brackets or braces is read like one with parentheses. A statement
/// whose level the scanner cannot read, an `event!` whose level is not a `Level::` constant, is
/// refused too.
fn read_file(file: &str, code: &str) -> FileScan {
    let chars: Vec<(usize, char)> = code.char_indices().collect();
    let mut scanned = FileScan {
        statements: Vec::new(),
        refused: Vec::new(),
    };
    let mut index = 0;

    while index < chars.len() {
        let (offset, _) = chars[index];

        // A literal is text, never a macro. Skipping a `'"'` as one character is what keeps its
        // quote from being read as the start of a string.
        if let Some(len) = literal_len(code, offset) {
            index += code[offset..offset + len].chars().count();
            continue;
        }

        // `tracing::warn!` is reached through a path, so what precedes the name may be a colon;
        // what it may not be is another identifier character, which is what would make this the
        // tail of a different name.
        let starts_a_name = index == 0 || !is_identifier(chars[index - 1].1);
        if !starts_a_name {
            index += 1;
            continue;
        }
        let rest = &code[offset..];

        if let Some(name) = PRODUCTION_MACROS
            .iter()
            .find(|name| rest.starts_with(**name))
        {
            let mut open = index + name.chars().count();
            while chars.get(open).is_some_and(|(_, ch)| ch.is_whitespace()) {
                open += 1;
            }
            if !chars
                .get(open)
                .is_some_and(|(_, ch)| matches!(ch, '(' | '[' | '{'))
            {
                scanned.refused.push(format!(
                    "src/{file}:{}: `{name}` with no delimiter after it",
                    line_at(code, offset)
                ));
                index = open;
                continue;
            }
            let end = invocation_end(code, &chars, open);
            // The invocation's own source, for the field lookup: `end` is an index into `chars`
            // just past the closing delimiter, and the last invocation in a file ends at the end of
            // it.
            let close = chars
                .get(end)
                .map_or(code.len(), |(byte_offset, _)| *byte_offset);
            // Between the delimiters: each is one byte.
            let body = &code[chars[open].0 + 1..close.saturating_sub(1).max(chars[open].0 + 1)];
            let line = line_at(code, offset);
            let items = arguments(body);
            let read = statement_level(name, &items).and_then(|level| {
                // An `event!`'s first argument after the prefixes is its level.
                let skip = usize::from(Level::of_macro(name).is_none());
                let rest = after_prefixes(&items).get(skip..).unwrap_or_default();
                field_names_and_message(rest).map(|(fields, message)| (level, fields, message))
            });
            match read {
                Ok((level, fields, message)) => scanned.statements.push(Statement {
                    file: file.to_string(),
                    line,
                    id: log_id(&code[offset..close]),
                    level,
                    message,
                    fields,
                }),
                Err(reason) => scanned.refused.push(format!("src/{file}:{line}: {reason}")),
            }
            index = end;
            continue;
        }

        if let Some(reason) = unreadable(rest) {
            scanned
                .refused
                .push(format!("src/{file}:{}: {reason}", line_at(code, offset)));
        }
        index += 1;
    }

    scanned
}

/// Why the item at the start of `rest` can write a log line the scan cannot read, or `None` when it
/// cannot.
fn unreadable(rest: &str) -> Option<&'static str> {
    let words = |item: &str| -> Vec<String> {
        item.split(|ch: char| !is_identifier(ch))
            .filter(|word| !word.is_empty())
            .map(str::to_string)
            .collect()
    };

    if rest.starts_with("use ") {
        let item = words(&rest[..rest.find(';').unwrap_or(rest.len())]);
        let renamed = item
            .windows(2)
            .any(|pair| LEVEL_NAMES.contains(&pair[0].as_str()) && pair[1] == "as");
        if item.iter().any(|word| word == "tracing") && renamed {
            return Some("a level macro imported under another name");
        }
    }

    if let Some(after) = rest.strip_prefix("macro_rules!") {
        let body = &after[..balanced_len(after)];
        let calls_a_level = PRODUCTION_MACROS.iter().any(|name| {
            body.match_indices(name)
                .any(|(at, _)| !body[..at].chars().next_back().is_some_and(is_identifier))
        });
        let calls_a_parameter = body.match_indices('$').any(|(at, _)| {
            let name: String = body[at + 1..]
                .chars()
                .take_while(|ch| is_identifier(*ch))
                .collect();
            !name.is_empty() && body[at + 1 + name.len()..].starts_with('!')
        });
        if calls_a_level || calls_a_parameter {
            return Some(
                "a `macro_rules!` that writes a log line, whose callers' level and \
                 `log_id` the scanner cannot see",
            );
        }
    }

    if let Some(after) = rest.strip_prefix("#[") {
        let attribute = words(&after[..balanced_len(rest) - 2]);
        let writes_an_event = attribute.iter().any(|word| word == "err" || word == "ret");
        if attribute.iter().any(|word| word == "instrument") && writes_an_event {
            return Some(
                "an `#[instrument]` with `err` or `ret`, which writes an event of its own",
            );
        }
    }

    None
}

/// The length in bytes of `text` up to and including the bracket that closes the first one opened
/// in it, literals skipped; all of `text` if none closes.
fn balanced_len(text: &str) -> usize {
    let mut depth = 0usize;
    let mut at = 0;
    while at < text.len() {
        if let Some(len) = literal_len(text, at) {
            at += len;
            continue;
        }
        let ch = text[at..].chars().next().expect("at is inside text");
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
        at += ch.len_utf8();
    }
    text.len()
}

/// Every production log statement in `src/`, in a stable order: read once per run of this binary
/// and shared by the tests that read it.
fn scan() -> &'static [Statement] {
    static STATEMENTS: OnceLock<Vec<Statement>> = OnceLock::new();
    STATEMENTS.get_or_init(|| {
        let mut found: Vec<Statement> = production_sources()
            .iter()
            .flat_map(|source| log_statements(&source.file, &source.code))
            .collect();
        found.sort();
        found
    })
}

/// Nothing writes a production log line without somebody having said what bounds it.
#[test]
fn every_production_log_statement_is_accounted_for() {
    let found = scan();

    // The way a source-scanning gate fails without saying so: it stops finding anything and reports
    // that everything is accounted for. A scanner that has gone partly blind is caught by
    // `the_table_names_no_statement_that_is_gone` instead, which turns every statement it stopped
    // seeing into a stale entry.
    assert!(
        !found.is_empty(),
        "the scanner found no production log statement at all in {}, which cannot \
         be true of this crate: the gate is broken, not satisfied",
        source_root().display()
    );

    let table: BTreeSet<&str> = ACCOUNTED.iter().map(|entry| entry.id).collect();

    let unaccounted: Vec<String> = found
        .iter()
        .filter(|statement| statement.id.as_deref().is_none_or(|id| !table.contains(id)))
        .map(Statement::located)
        .collect();

    assert!(
        unaccounted.is_empty(),
        "{} production log statement(s) nobody has answered D97 for. A line at \
         `info` or above is one a peer may be able to repeat: give it a fresh \
         `log_id`, say what bounds it -- a `logfmt::Sampler`, a configured \
         budget, one per connection, one per tunnel -- and add it to `ACCOUNTED` \
         in this file with the reason:\n  {}",
        unaccounted.len(),
        unaccounted.join("\n  ")
    );
}

/// A production log line an operator cannot grep for by id is not one this gate can key, so the
/// field is required and its shape is fixed.
///
/// Three failures in one test because they are one rule: the id has to be there, it has to be eight
/// lowercase letters and digits, and it has to belong to this statement alone. A duplicate is the
/// dangerous one -- two lines would share a row, and the reason written for one of them would
/// silently cover the other.
#[test]
fn every_production_log_statement_carries_its_own_well_formed_log_id() {
    let found = scan();
    assert!(!found.is_empty(), "the scanner found nothing to check");

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for statement in found {
        let Some(id) = statement.id.as_deref() else {
            panic!(
                "{} has no `log_id` field. Every production log line carries one, \
                 so that the journal can be grepped by it and this file can key \
                 its table on it (D100).",
                statement.located()
            );
        };
        assert!(
            well_formed(id),
            "{} has `log_id = {id:?}`, which is not eight lowercase letters and \
             digits (D100)",
            statement.located()
        );
        assert!(
            seen.insert(id),
            "{} repeats `log_id = {id:?}`, which another statement already uses: \
             an id names one line and is never reused (D100)",
            statement.located()
        );
    }
}

/// The table may not outlive the lines it describes.
///
/// A stale entry is worse than a missing one: it makes the gate look like it is guarding something
/// it is not, and it keeps a reason alive for a line that no longer exists to be judged against it.
#[test]
fn the_table_names_no_statement_that_is_gone() {
    let found: BTreeSet<&str> = scan().iter().filter_map(|s| s.id.as_deref()).collect();

    let stale: Vec<String> = ACCOUNTED
        .iter()
        .filter(|entry| !found.contains(entry.id))
        .map(|entry| format!("{}: src/{}: {:?}", entry.id, entry.file, entry.message))
        .collect();

    assert!(
        stale.is_empty(),
        "{} entr(y/ies) in `ACCOUNTED` match no statement in `src/`. A log line \
         that was deleted takes its entry with it, and an id is never reused for \
         a different line:\n  {}",
        stale.len(),
        stale.join("\n  ")
    );
}

/// The file, level, message and fields columns say what the source says.
///
/// They are not part of the key, so a moved, reworded, re-levelled or re-fielded statement keeps
/// its row, and this test makes that row be updated with it.
#[test]
fn every_entry_names_its_statements_file_and_message() {
    let found = scan();
    assert!(!found.is_empty(), "the scanner found nothing to check");

    let mut wrong = Vec::new();
    for statement in found {
        let Some(entry) = ACCOUNTED
            .iter()
            .find(|entry| statement.id.as_deref() == Some(entry.id))
        else {
            continue;
        };
        if entry.file != statement.file {
            wrong.push(format!(
                "{}: `file` is {:?} in the table, and the statement is in src/{}",
                entry.id, entry.file, statement.file
            ));
        }
        if entry.message != statement.message {
            wrong.push(format!(
                "{}: `message` is {:?} in the table, and src/{}:{} writes {:?}",
                entry.id, entry.message, statement.file, statement.line, statement.message
            ));
        }
        if entry.level != statement.level {
            wrong.push(format!(
                "{}: `level` is {:?} in the table, and src/{}:{} writes it at {:?}. The \
                 level decides whether the shipped `info` filter keeps the line and \
                 the journald priority it is filed under, so `journalctl -p` and an alert \
                 on it read a different set of lines. If the change is meant, copy it into \
                 the row and name it in the release notes; if not, restore the macro",
                entry.id, entry.level, statement.file, statement.line, statement.level
            ));
        }
        if entry.fields != statement.fields {
            wrong.push(format!(
                "{}: `fields` is {:?} in the table, and src/{}:{} writes {:?}. Operators' \
                 scripts and the patrol read these fields by name, so a field renamed, \
                 removed, added or moved changes what they read. If the change is meant, \
                 copy it into the row and name it in the release notes; if not, restore \
                 the field",
                entry.id, entry.fields, statement.file, statement.line, statement.fields
            ));
        }
    }

    assert!(
        wrong.is_empty(),
        "{} column(s) of `ACCOUNTED` in this file differ from the statement they \
         describe; copy the source into the row:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

/// Every `log_id=` a tracked page quotes names a statement in `src/`.
///
/// The pages are `README.md`, `SECURITY.md` and every `*.md` under `docs/`. A quote is `log_id=`
/// followed by the id, with or without the double quotes the journal writes around it.
#[test]
fn every_log_id_the_docs_quote_names_a_statement() {
    let ids: BTreeSet<&str> = scan().iter().filter_map(|s| s.id.as_deref()).collect();

    let root = repo_root();
    let mut quoted = 0;
    let mut unknown = Vec::new();
    for page in &tracked_pages() {
        let text = read_text(page);
        for (_, id) in quoted_log_ids(&text) {
            quoted += 1;
            if !ids.contains(id.as_str()) {
                let relative = page.trim_prefix(&root);
                unknown.push(format!("{}: log_id={id}", relative.display()));
            }
        }
    }

    assert!(
        quoted > 0,
        "no page quotes a `log_id=` at all, and docs/deployment.md does: the reader \
         is broken, not the pages"
    );
    assert!(
        unknown.is_empty(),
        "these pages quote a `log_id` that no production statement in src/ carries:\n  {}",
        unknown.join("\n  ")
    );
}

/// The tracked pages a `log_id` may be quoted on: `README.md`, `SECURITY.md` and every `*.md` under
/// `docs/`.
fn tracked_pages() -> Vec<PathBuf> {
    let root = repo_root();
    let mut pages = vec![root.join("README.md"), root.join("SECURITY.md")];
    let docs = fs::read_dir(root.join("docs")).expect("docs/ must exist");
    pages.extend(
        docs.map(|entry| entry.expect("directory entry").path())
            .filter(|path| path.extension().is_some_and(|kind| kind == "md")),
    );
    pages
}

/// Each `log_id=` quote in `text`: its byte offset and the id after it, with or without the double
/// quotes the journal writes around it.
fn quoted_log_ids(text: &str) -> Vec<(usize, String)> {
    text.match_indices("log_id=")
        .map(|(offset, _)| {
            let rest = text[offset + "log_id=".len()..].trim_start_matches('"');
            let id = rest
                .chars()
                .take_while(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
                .collect();
            (offset, id)
        })
        .collect()
}

/// The phrases that state a level in a sentence of a page, and the level each states.
///
/// These are the phrasings the pages use beside a quoted `log_id`: "logs `log_id=…` at `err`", with
/// the journald priority name, and "logs one warning (`log_id=…`, …)". The rest are the same phrase
/// with the other spellings a page uses for a level: the priority name in backticks, or the
/// formatter's word in capitals.
const STATED_LEVELS: [(&str, Level); 15] = [
    ("at `err`", Level::Error),
    ("at `error`", Level::Error),
    ("at `ERROR`", Level::Error),
    ("at ERROR", Level::Error),
    ("at `warning`", Level::Warn),
    ("at `warn`", Level::Warn),
    ("at `WARN`", Level::Warn),
    ("at WARN", Level::Warn),
    ("one warning", Level::Warn),
    ("a warning", Level::Warn),
    ("at `info`", Level::Info),
    ("at `INFO`", Level::Info),
    ("at INFO", Level::Info),
    ("at `debug`", Level::Debug),
    ("at `DEBUG`", Level::Debug),
];

/// The sentence (or single markdown table row) of `text` that holds the byte `at`: from the end of
/// the sentence before it to the end of its own, where a sentence ends at a `.` followed by white
/// space, a blank line, or a markdown table boundary.
fn sentence_around(text: &str, at: usize) -> &str {
    let line_start = text[..at].rfind('\n').map_or(0, |pos| pos + 1);
    let line_end = text[at..].find('\n').map_or(text.len(), |pos| at + pos);
    let line = text[line_start..line_end].trim();
    if line.starts_with('|') {
        return line;
    }
    let ends = |text: &str| -> Vec<usize> {
        let mut ends: Vec<usize> = text
            .match_indices(". ")
            .chain(text.match_indices(".\n"))
            .map(|(end, _)| end + 1)
            .chain(text.match_indices("\n\n").map(|(end, _)| end))
            .chain(text.match_indices("\n|").map(|(end, _)| end))
            .collect();
        ends.sort_unstable();
        ends
    };
    let start = ends(&text[..at]).last().copied().unwrap_or(0);
    let end = ends(&text[at..]).first().map_or(text.len(), |end| at + end);
    text[start..end].trim()
}

/// The level stated in the first cell of a markdown table row (`| \`error\` | ...`), if any.
fn table_row_level(row: &str) -> Option<Level> {
    let cell = row.strip_prefix('|')?.split('|').next()?.trim();
    let token = cell.strip_prefix('`')?.strip_suffix('`')?;
    match token {
        "err" | "error" | "ERROR" => Some(Level::Error),
        "warn" | "warning" | "WARN" => Some(Level::Warn),
        "info" | "INFO" => Some(Level::Info),
        "debug" | "DEBUG" => Some(Level::Debug),
        _ => None,
    }
}

/// The levels the phrases of [`STATED_LEVELS`] (or a leading level column in a markdown table row)
/// state in `sentence`, each phrase matched as whole words.
fn stated_levels(sentence: &str) -> BTreeSet<Level> {
    let word = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut levels: BTreeSet<Level> = STATED_LEVELS
        .iter()
        .filter(|(phrase, _)| {
            sentence.match_indices(phrase).any(|(at, _)| {
                !sentence[..at].chars().next_back().is_some_and(word)
                    && !sentence[at + phrase.len()..]
                        .chars()
                        .next()
                        .is_some_and(word)
            })
        })
        .map(|(_, level)| *level)
        .collect();
    if let Some(level) = table_row_level(sentence) {
        levels.insert(level);
    }
    levels
}

/// A level a page states beside a quoted `log_id` is the level the table, and so the source, writes
/// that line at.
///
/// A sentence that quotes one or more ids and states a level with one of the [`STATED_LEVELS`]
/// phrases states it for each id it quotes. A sentence that states two levels is refused, because
/// the reader cannot tell which id each belongs to. A level stated in another sentence, such as the
/// paragraph before a fenced `grep log_id=…` block, is not read.
#[test]
fn every_level_a_page_states_beside_a_log_id_is_the_level_it_is_written_at() {
    let root = repo_root();
    let mut held = 0;
    let mut wrong = Vec::new();
    for page in &tracked_pages() {
        let text = read_text(page);
        let relative = page.trim_prefix(&root).display().to_string();
        for (offset, id) in quoted_log_ids(&text) {
            let sentence = sentence_around(&text, offset);
            let levels = stated_levels(sentence);
            let stated = match levels.len() {
                0 => continue,
                1 => *levels.first().expect("one level"),
                _ => {
                    wrong.push(format!(
                        "{relative}: a sentence states {levels:?} beside log_id={id}, and the \
                         reader cannot tell which is its level: {sentence:?}"
                    ));
                    continue;
                }
            };
            held += 1;
            let Some(entry) = ACCOUNTED.iter().find(|entry| entry.id == id) else {
                // `every_log_id_the_docs_quote_names_a_statement` names it.
                continue;
            };
            if entry.level != stated {
                wrong.push(format!(
                    "{relative}: says log_id={id} is written at {stated:?}, and src/{} \
                     writes it at {:?}: {sentence:?}",
                    entry.file, entry.level
                ));
            }
        }
    }

    assert!(
        held >= 12,
        "only {held} quoted `log_id` had a level read beside it across docs/deployment.md, \
         docs/architecture.md, and docs/bauta.md: the reader is broken, not the pages"
    );
    assert!(
        wrong.is_empty(),
        "a page states a level for a log line that the source does not write it \
         at. An operator filters the journal by that level, so the page or the \
         line is wrong:\n  {}",
        wrong.join("\n  ")
    );
}

/// Every entry answers the question, and answers it once.
#[test]
fn every_entry_carries_a_reason_and_a_distinct_key() {
    let mut keys = BTreeSet::new();
    for entry in ACCOUNTED {
        assert!(
            well_formed(entry.id),
            "src/{}: {:?} has `id = {:?}`, which is not eight lowercase letters \
             and digits (D100)",
            entry.file,
            entry.message,
            entry.id
        );
        assert!(
            !entry.reason.trim().is_empty(),
            "{}: src/{}: {:?} has no reason, which is the only thing this table \
             is for",
            entry.id,
            entry.file,
            entry.message
        );
        assert!(
            !entry.message.trim().is_empty(),
            "{}: src/{}: an entry with no message tells a reader nothing about \
             the line it accounts for",
            entry.id,
            entry.file
        );
        assert!(
            keys.insert(entry.id),
            "{} is in the table twice, so one of the two reasons is unreachable",
            entry.id
        );
    }
}

/// The lines of audit 33's table 1 that a connection writes before it has authenticated.
///
/// Pinned here so that a row moved back to [`Bound::PerConnection`] fails, together with its id
/// taken out of the budget's list. `2rquy1sk` and `2l3q6ors` are in that table too and are left
/// out: they are written for the operator's shutdown.
const AUDIT_33_TABLE_1: [&str; 5] = ["7l4svyo3", "3gmzhaq7", "4fmkbtxl", "8ro19wv6", "9pds6tk6"];

/// The rows bounded [`Bound::BeforeAuthentication`] are exactly the lines the subscriber's budget
/// is keyed by, and include every line of audit 33's table 1.
///
/// The budget withholds a line by its `log_id`, so a line a connection can write before it
/// authenticates and whose id is not in the list is written however many peers make it. Its row
/// has to say `BeforeAuthentication`, and this test then fails until the id is in the list. Each
/// such line is INFO or WARN, because the budget leaves an ERROR line alone.
#[test]
fn every_line_before_authentication_draws_on_the_budget() {
    let marked: BTreeSet<&str> = ACCOUNTED
        .iter()
        .filter(|entry| entry.bound == Bound::BeforeAuthentication)
        .map(|entry| entry.id)
        .collect();
    let budgeted: BTreeSet<&str> = volto::subscriber::BEFORE_AUTHENTICATION
        .into_iter()
        .collect();

    assert_eq!(
        marked, budgeted,
        "the rows bounded `BeforeAuthentication` in this file and \
         `volto::subscriber::BEFORE_AUTHENTICATION` name different lines; a line a \
         connection can write before it authenticates draws on the budget only when \
         its id is in that list"
    );
    for id in AUDIT_33_TABLE_1 {
        assert!(
            marked.contains(id),
            "{id} is in audit 33's table 1, a line a connection writes before it \
             authenticates, and its row is not bounded `BeforeAuthentication`"
        );
    }
    for entry in ACCOUNTED
        .iter()
        .filter(|entry| entry.bound == Bound::BeforeAuthentication)
    {
        assert!(
            matches!(entry.level, Level::Info | Level::Warn),
            "{}: the budget withholds INFO and WARN only, and the row says {:?}",
            entry.id,
            entry.level
        );
    }
}

/// An entry that claims the doubling schedule has to be in a file that has one.
///
/// A smoke check, not a proof: what really pins the wiring is `it_log_amplification`, which counts
/// the lines a storm buys, and the unit tests beside each sampler. What this catches is the cheap
/// mistake -- marking a line `Sampled` in a file where no sampler exists -- which is exactly what
/// somebody reaching for the quietest entry in the enum would do.
#[test]
fn a_sampled_entry_lives_beside_a_sampler() {
    let root = source_root();
    let per_file: BTreeMap<&str, BTreeSet<String>> = production_sources()
        .iter()
        .map(|source| (source.file.as_str(), sampler_names_in(&source.code)))
        .collect();
    let shared_context_samplers = per_file
        .get("tunnel/context.rs")
        .cloned()
        .unwrap_or_default();
    assert!(
        per_file.values().any(|names| !names.is_empty()),
        "no `logfmt::Sampler` field or local found in {}: the reader is broken",
        root.display()
    );

    for entry in ACCOUNTED.iter().filter(|e| e.bound == Bound::Sampled) {
        let code = &production_sources()
            .iter()
            .find(|source| source.file == entry.file)
            .unwrap_or_else(|| panic!("src/{} is not a production file", entry.file))
            .code;
        let local = per_file.get(entry.file).into_iter().flatten();
        let allowed: BTreeSet<&String> = local.chain(shared_context_samplers.iter()).collect();
        let records = allowed.iter().any(|name| {
            code.match_indices(&format!("{name}.record()"))
                .any(|(at, _)| !code[..at].chars().next_back().is_some_and(is_identifier))
        });
        assert!(
            records,
            "src/{}: {:?} is marked as sampled, but nothing in that file records \
             into a `logfmt::Sampler` declared in that file or `tunnel/context.rs` \
             (checked {allowed:?})",
            entry.file, entry.message
        );
    }
}

/// The names `code` gives a `logfmt::Sampler`: a field, static, parameter, or local typed as one
/// (including `&Sampler`), or bound to `Sampler::new()`.
fn sampler_names_in(code: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (at, _) in code.match_indices("Sampler") {
        let before = code[..at]
            .trim_end_matches("crate::logfmt::")
            .trim_end_matches("logfmt::")
            .trim_end()
            .trim_end_matches('&')
            .trim_end();
        let Some(before) = before
            .strip_suffix(':')
            .or_else(|| before.strip_suffix('='))
        else {
            continue;
        };
        let before = before.trim_end();
        let start = before
            .char_indices()
            .rev()
            .take_while(|(_, ch)| is_identifier(*ch))
            .last()
            .map_or(before.len(), |(at, _)| at);
        if start < before.len() {
            names.insert(before[start..].to_string());
        }
    }
    names
}

/// Each shape that writes a line without a plain statement is read or refused, never skipped.
#[test]
fn the_scanner_reads_or_refuses_every_shape_that_writes_a_line() {
    let refused = |code: &str| read_file("x.rs", &production_code(code)).refused;

    // 1. Brackets and braces are delimiters like parentheses, and rustfmt leaves them as they are.
    //    A space before the delimiter is read too.
    let delimited = log_statements(
        "x.rs",
        "warn!{ log_id = \"aa11bb22\", \"braced\" };\n\
         warn![log_id = \"cc33dd44\", \"bracketed\"];\n\
         warn! (log_id = \"ee55ff66\", \"spaced\");\n\
         info!(log_id = \"11223344\", sep = '\"', \"msg: {}\", \"arg\");\n\
         info!(log_id = \"55667788\", r#\"raw ) \" msg\"#, \"trailing\");\n",
    );
    assert_eq!(
        delimited
            .iter()
            .map(|s| (s.line, s.id.as_deref(), s.message.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (1, Some("aa11bb22"), "braced"),
            (2, Some("cc33dd44"), "bracketed"),
            (3, Some("ee55ff66"), "spaced"),
            (4, Some("11223344"), "msg: {}"),
            (5, Some("55667788"), "raw ) \" msg"),
        ]
    );

    // 2. A level macro imported under another name has calls the scan cannot find, so the import is
    //    refused where it is.
    for import in [
        "use tracing::warn as alert;\n",
        "use tracing::{debug, info as note};\n",
    ] {
        let places = refused(&format!("{import}fn f() {{ note!(\"x\"); }}\n"));
        assert_eq!(places.len(), 1, "{import:?}: {places:?}");
        assert!(places[0].starts_with("src/x.rs:1: "), "{places:?}");
    }
    assert!(
        refused("use tracing::{debug, info, warn};\nuse std::io::Error as IoError;\n").is_empty(),
        "an import by the macro's own name, or a rename of something else, is fine"
    );

    // 3. A wrapper whose body calls a macro passed in as `$level!`, or a level macro itself, hides
    //    its callers' level and `log_id`.
    for wrapper in [
        "macro_rules! close_line {\n    ($level:ident, $($field:tt)*) => { $level!($($field)*) };\n}\n",
        "macro_rules! loud {\n    ($($field:tt)*) => { warn!($($field)*) };\n}\n",
    ] {
        let places = refused(&format!("fn g() {{}}\n{wrapper}"));
        assert!(
            places.iter().any(|place| place.starts_with("src/x.rs:2: ")),
            "{wrapper:?}: {places:?}"
        );
    }
    assert!(
        refused("macro_rules! codes {\n    ($value:expr) => { const X: u64 = $value; };\n}\n")
            .is_empty(),
        "a macro that writes no line is fine"
    );

    // 4. `#[instrument]` with `err` or `ret` writes an event with no macro text.
    for attribute in [
        "#[tracing::instrument(err)]\n",
        "#[instrument(skip(self), ret)]\n",
    ] {
        let places = refused(&format!("fn g() {{}}\n{attribute}fn f() {{}}\n"));
        assert_eq!(places.len(), 1, "{attribute:?}: {places:?}");
        assert!(places[0].starts_with("src/x.rs:2: "), "{places:?}");
    }
    assert!(
        refused("#[instrument(skip(retries))]\nfn f() {}\n").is_empty(),
        "a span with no event is fine, and `retries` is not `ret`"
    );

    // 5. `log_id` is the whole field name, so a field whose name ends in it is not read as the id,
    //    and neither is a mention inside a literal.
    let named = log_statements(
        "x.rs",
        "info!(catalog_id = \"zzzz9999\", note = \"log_id = \\\"yyyy8888\\\"\", \
         log_id = \"ab12cd34\", \"m\");\n",
    );
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].id.as_deref(), Some("ab12cd34"));

    // 6. The fields are named as `tracing` names them, in order: a field set with or without `?` or
    //    `%`, a shorthand one, a dotted one, a raw identifier without its `r#`, a literal name. The
    //    arguments of the message's format string are not fields, and an `event!`'s level and the
    //    `target:` before it are neither.
    let fielded = log_statements(
        "x.rs",
        "warn!(log_id = \"ab12cd34\", a = 1, b = ?x, c = %y, ?d, %e, f, g.h = 2, \
         %self.addr, r#type = 3, \"spaced name\" = 4, \"m {} {}\", i, j);\n\
         event!(target: \"volto::x\", Level::INFO, k = 1, \"m\");\n\
         info!(log_id = \"cd34ef56\", n = a == b, \"m\");\n\
         info!(log_id = \"ef56ab12\");\n",
    );
    assert_eq!(
        fielded.iter().map(|s| s.fields.clone()).collect::<Vec<_>>(),
        vec![
            vec![
                "log_id",
                "a",
                "b",
                "c",
                "d",
                "e",
                "f",
                "g.h",
                "self.addr",
                "type",
                "spaced name",
            ],
            vec!["k"],
            vec!["log_id", "n"],
            vec!["log_id"],
        ]
    );

    // 7. A shape whose fields the scanner cannot name is refused: a name given as a constant in
    //    braces, a `?` before an expression, a message that is not a literal, and the pieces a
    //    top-level comma inside angle brackets leaves.
    for call in [
        "warn!(log_id = \"ab12cd34\", { NAME } = 1, \"m\");\n",
        "warn!(log_id = \"ab12cd34\", ?x.len(), \"m\");\n",
        "warn!(log_id = \"ab12cd34\", format_args!(\"m {}\", 1));\n",
        "warn!(log_id = \"ab12cd34\", v = Vec::<u8, Global>::new(), \"m\");\n",
    ] {
        let places = refused(call);
        assert_eq!(places.len(), 1, "{call:?}: {places:?}");
        assert!(places[0].starts_with("src/x.rs:1: "), "{places:?}");
    }
}

/// The scanner can fail, which is the half a passing gate never shows.
#[test]
fn the_scanner_finds_a_statement_and_leaves_the_prose_about_it_alone() {
    // A one-line call, fields and all.
    let one = log_statements(
        "x.rs",
        "    info!(log_id = \"ab12cd34\", live = n, \"sent GOAWAY\");\n",
    );
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].line, 1);
    assert_eq!(one[0].message, "sent GOAWAY");
    assert_eq!(
        one[0].id.as_deref(),
        Some("ab12cd34"),
        "the id is a field read by name, and the message is still the last literal"
    );

    // The field missing is the case the gate exists to catch, and the scanner has to report it as
    // absent rather than take some other literal for it.
    let anonymous = log_statements("x.rs", "    info!(live = n, \"sent GOAWAY\");\n");
    assert_eq!(anonymous.len(), 1);
    assert_eq!(anonymous[0].id, None);

    // The shape most of this crate's calls take: several lines, the message last, and a `\`
    // continuation inside it.
    let spread = production_code(
        "fn f() {\n\
         \x20   warn!(\n\
         \x20       log_id = \"9zzq0w1e\",\n\
         \x20       stream_id,\n\
         \x20       \"at the limit; further refusals are logged \\\n\
         \x20        at debug level\"\n\
         \x20   );\n\
         }\n",
    );
    let spread = log_statements("x.rs", &spread);
    assert_eq!(spread.len(), 1);
    assert_eq!(spread[0].id.as_deref(), Some("9zzq0w1e"));
    assert_eq!(
        spread[0].line, 2,
        "a statement is named by the macro's line"
    );
    assert_eq!(
        spread[0].message, "at the limit; further refusals are logged at debug level",
        "the continuation's newline and indentation are not part of the message"
    );

    // A comment about a log line is not a log line, and neither is a mention of the macro inside a
    // message.
    let prose = production_code(
        "// warn!(\"about to warn\");\n\
         /// The first drop is worth an `info!`.\n\
         fn f() { debug!(\"quiet\"); }\n",
    );
    assert!(log_statements("x.rs", &prose).is_empty());

    // `event!`, whose level is an argument.
    let evented = log_statements(
        "x.rs",
        "    tracing::event!(Level::WARN, log_id = \"55ab77cd\", \"the sentinel fired\");\n",
    );
    assert_eq!(evented.len(), 1);
    assert_eq!(evented[0].message, "the sentinel fired");
    assert_eq!(evented[0].id.as_deref(), Some("55ab77cd"));
    assert_eq!(evented[0].level, Level::Warn);
    let quiet = log_statements("x.rs", "    event!(Level::DEBUG, \"quiet\");\n");
    assert_eq!(
        quiet.iter().map(|s| s.level).collect::<Vec<_>>(),
        vec![Level::Debug],
        "an `event!` is accounted whatever level it names, because the level is \
         an argument rather than part of the spelling"
    );

    // The level is the macro's name, or an `event!`'s `Level::` argument after any `target:` or
    // `parent:`, through any path. A level in a variable is refused: the scanner cannot see what it
    // holds.
    let levelled = log_statements(
        "x.rs",
        "info!(\"i\");\nwarn!(\"w\");\nerror!(\"e\");\n\
         event!(target: \"volto::x\", parent: None, tracing::Level::ERROR, \"t\");\n",
    );
    assert_eq!(
        levelled.iter().map(|s| s.level).collect::<Vec<_>>(),
        vec![Level::Info, Level::Warn, Level::Error, Level::Error]
    );
    let variable = read_file("x.rs", "event!(level, log_id = \"ab12cd34\", \"m\");\n");
    assert!(variable.statements.is_empty());
    assert_eq!(variable.refused.len(), 1, "{:?}", variable.refused);
    assert!(
        variable.refused[0].starts_with("src/x.rs:1: an `event!` whose level is \"level\""),
        "{:?}",
        variable.refused
    );

    // Parentheses inside a message are message, not structure -- a naive balance would end the
    // invocation early and take the wrong literal.
    let parens = log_statements(
        "x.rs",
        "info!(log_id = \"pp00qq11\", n, \"a limit (D77) was reached\");\n",
    );
    assert_eq!(parens.len(), 1);
    assert_eq!(parens[0].message, "a limit (D77) was reached");
    assert_eq!(parens[0].id.as_deref(), Some("pp00qq11"));

    // Two statements in one file: the field lookup is per invocation, so the second may not pick up
    // the first one's id.
    let pair = log_statements(
        "x.rs",
        "info!(log_id = \"aaaa1111\", \"first\");\ninfo!(log_id = \"bbbb2222\", \"second\");\n",
    );
    assert_eq!(
        pair.iter()
            .map(|s| (s.id.as_deref(), s.message.as_str()))
            .collect::<Vec<_>>(),
        vec![(Some("aaaa1111"), "first"), (Some("bbbb2222"), "second")]
    );

    // The shape rule itself, since nothing in `src/` may break it.
    assert!(well_formed("ab12cd34"));
    assert!(!well_formed("ab12cd3"), "seven characters is not eight");
    assert!(!well_formed("ab12cd345"), "nine characters is not eight");
    assert!(!well_formed("AB12cd34"), "an id is lowercase");
    assert!(!well_formed("ab12-d34"), "an id is letters and digits only");

    // A test module writes log lines nobody can reach, and is blanked whole -- while the production
    // code after it survives, which is what a skip-to-end-of-file rule would get wrong.
    let with_tests = production_code(
        "info!(\"production\");\n\
         #[cfg(test)]\n\
         mod tests {\n\
         \x20   fn c() { warn!(\"a warning\"); }\n\
         }\n\
         info!(\"production again\");\n",
    );
    let statements = log_statements("x.rs", &with_tests);
    assert_eq!(
        statements
            .iter()
            .map(|s| s.message.as_str())
            .collect::<Vec<_>>(),
        vec!["production", "production again"]
    );
    assert_eq!(statements[1].line, 6, "blanking must not renumber the file");

    // A test module whose body is a file of its own is test code as a whole, which its parent's
    // `#[cfg(test)]` says and its own text does not, and so is a module that file declares. A
    // module declared without the attribute, or after a test-only item that ends before it, or
    // after the attribute in a comment, is production code.
    let tree = std::collections::BTreeMap::from([
        ("lib.rs", "mod logic;\nmod config;\n"),
        (
            "logic.rs",
            "#[cfg(test)]\nmod tests;\nmod tested;\n#[cfg(test)]\nfn helper() {}\nmod helper;\n",
        ),
        ("logic/tests.rs", "mod helpers;\n"),
        (
            "bin/tool/main.rs",
            "#[cfg(test)]\n#[allow(dead_code)]\npub(crate) mod checks;\nmod run;\n",
        ),
        (
            "config/mod.rs",
            "#[cfg(test)]\nmod tests;\n// #[cfg(test)]\nmod quoted;\n",
        ),
    ]);
    let read = |path: &Path| tree.get(path.to_str()?).map(|text| test_module_files(text));
    for (file, test) in [
        ("lib.rs", false),
        ("logic.rs", false),
        ("logic/tests.rs", true),
        ("logic/tests/helpers.rs", true),
        ("logic/tested.rs", false),
        ("logic/helper.rs", false),
        ("bin/tool/main.rs", false),
        ("bin/tool/checks.rs", true),
        ("bin/tool/run.rs", false),
        ("config/mod.rs", false),
        ("config/tests.rs", true),
        ("config/quoted.rs", false),
    ] {
        assert_eq!(is_test_file(Path::new(file), &read), test, "{file}");
    }

    // A compound `cfg` that can hold only under `test` marks test code, as `#[cfg(test)]` does, for
    // an item and for a module in a file of its own. One that a production build can satisfy does
    // not: `any(test, ..)` holds under the feature alone, and `not(test)` holds outside tests.
    let compound = production_code(
        "#[cfg(all(test, unix))]\n\
         fn t() { warn!(\"test-only\"); }\n\
         #[cfg(any(test, feature = \"x\"))]\n\
         fn f() { warn!(log_id = \"aa00bb11\", \"under a feature too\"); }\n\
         #[cfg(not(test))]\n\
         fn g() { warn!(log_id = \"cc22dd33\", \"outside tests\"); }\n",
    );
    assert_eq!(
        log_statements("x.rs", &compound)
            .iter()
            .map(|s| (s.line, s.message.as_str()))
            .collect::<Vec<_>>(),
        vec![(4, "under a feature too"), (6, "outside tests")]
    );
    let compound_tree = std::collections::BTreeMap::from([(
        "lib.rs",
        "#[cfg(all(test, unix))]\nmod tests;\n#[cfg(any(test, feature = \"x\"))]\nmod helpers;\n",
    )]);
    let read = |path: &Path| {
        compound_tree
            .get(path.to_str()?)
            .map(|text| test_module_files(text))
    };
    assert!(is_test_file(Path::new("tests.rs"), &read));
    assert!(!is_test_file(Path::new("helpers.rs"), &read));

    // A test-only item with no braces ends at its `;`, and the production code after it is still
    // read.
    let test_const = production_code(
        "#[cfg(test)]\n\
         const WINDOW: u64 = 1;\n\
         fn f() { warn!(log_id = \"ee55ff66\", \"after a test-only const\"); }\n",
    );
    let statements = log_statements("x.rs", &test_const);
    assert_eq!(statements.len(), 1, "{test_const:?}");
    assert_eq!(statements[0].line, 3);
    assert_eq!(statements[0].message, "after a test-only const");

    // A test-only struct field or match arm ends at its `,`, and the next one is production code.
    let test_arm = production_code(
        "match x {\n\
         \x20   #[cfg(test)]\n\
         \x20   0 => (),\n\
         \x20   _ => warn!(log_id = \"aa77bb88\", \"the next arm\"),\n\
         }\n",
    );
    assert_eq!(
        log_statements("x.rs", &test_arm)
            .iter()
            .map(|s| s.message.as_str())
            .collect::<Vec<_>>(),
        vec!["the next arm"]
    );

    // A character literal holding a quote is one character, not the start of a string; neither is a
    // quote escaped inside one. A lifetime is not a literal at all. Read as a string, the first
    // quote would hide everything after it.
    let quoted = production_code(
        "fn q(c: char) -> bool { c == '\"' || c == '\\'' }\n\
         fn r<'a>(s: &'a str) -> &'a str { s }\n\
         fn f() { warn!(log_id = \"cc00dd11\", \"after a quote character\"); }\n",
    );
    let statements = log_statements("x.rs", &quoted);
    assert_eq!(statements.len(), 1, "{quoted:?}");
    assert_eq!(statements[0].line, 3);
    assert_eq!(statements[0].message, "after a quote character");

    // A `//` inside a string is not a comment, whether the string is on one line or continues onto
    // the next, and a raw string's inner quotes do not close it.
    let url = production_code(
        "const HOME: &str = \"https://example.invalid\"; fn f() { warn!(log_id = \"dd22ee33\", \"on the same line\"); }\n\
         const LONG: &str = \"first line \\\n\
         \x20   https://example.invalid/second\";\n\
         const RAW: &str = r#\"a \"quoted\" // word\"#;\n\
         fn g() { warn!(log_id = \"ff44aa55\", \"after the strings\"); }\n",
    );
    assert_eq!(
        log_statements("x.rs", &url)
            .iter()
            .map(|s| (s.line, s.message.as_str()))
            .collect::<Vec<_>>(),
        vec![(1, "on the same line"), (5, "after the strings")],
        "{url:?}"
    );

    // A block comment is a comment, and a macro inside one is prose.
    let block = production_code(
        "/* warn!(\"in a block\"); /* nested */ still a comment */\n\
         fn f() { /* inline */ warn!(log_id = \"bb66cc77\", \"after a block\"); }\n",
    );
    assert_eq!(
        log_statements("x.rs", &block)
            .iter()
            .map(|s| s.message.as_str())
            .collect::<Vec<_>>(),
        vec!["after a block"]
    );
}
