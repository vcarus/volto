//! What `--check-config` and `--diagnostics` print, before any runtime or subscriber exists.

use std::io::{self, Write};
use std::path::Path;

use volto::config::Config;
use volto::logfmt::{RustLogStatus, format_ech_entries, or_unlimited, uname};
pub(super) use volto::logfmt::{to_stderr, to_stdout};
use volto::quic::DerivedBudgets;
use volto::tls::{
    EchKey, IdentityInspection, KeyMatch, inspect_classical_identity, inspect_ml_dsa_identity,
    summarize_ech_config_list,
};

/// Says that the file loaded, and repeats what starting on it would warn about.
///
/// Reached only when [`Config::load`] has already succeeded. The failure is the `?` in `start`,
/// which prints the error the service would print at startup on the same file, the answer
/// `script/deploy.sh` relies on (D93, D94).
///
/// What it therefore covers is exactly what `Config::load` covers: the TOML itself, every table's
/// refusal of a key it does not know, and every range and cross-field rule in `Config::validate`,
/// the certificate and key existing as files and the leaf certificate, when the file reads as PEM,
/// being one the server's TLS takes included. What it does not cover is left to startup: whether
/// the port is free, a certificate file that does not read as PEM, whether the private key parses
/// and matches the certificate, and whether `RLIMIT_NOFILE` (a property of the unit, not of the
/// file) leaves room for the configured quotas. `docs/configuration.md` says so to the operator.
///
/// One thing outside the file is judged: `RUST_LOG`, when it is set in this process's environment,
/// by the rule startup holds it to. A value that would stop the start fails the check with
/// startup's message (the `?` in `start`); one that startup would ignore in favour of `log.level`
/// is `rust_log_ignored`, reported here as a warning. `script/deploy.sh` runs the check with the
/// service unit's own `RUST_LOG` for that reason.
///
/// The warnings go to stderr and leave the status alone. They are the ones the service logs at
/// startup on the same file, and none of them describes a configuration that fails to start, so
/// making them fatal here would refuse to deploy a host that runs perfectly well.
pub(super) fn report_config_check(path: &Path, config: &Config, rust_log_ignored: Option<&str>) {
    to_stderr(|err| {
        for warning in config.warnings() {
            writeln!(err, "warning: {warning}")?;
        }
        if let Some(reason) = rust_log_ignored {
            writeln!(
                err,
                "warning: RUST_LOG would be ignored at startup and log.level used: {reason}"
            )?;
        }
        Ok(())
    });

    to_stdout(|out| {
        writeln!(
            out,
            "{}: loads and validates on volto {}",
            path.display(),
            env!("CARGO_PKG_VERSION")
        )
    });
}

/// Prints the support bundle `--diagnostics` promises.
///
/// The version, the file as this binary parsed it, static TLS identity and ECH preflight
/// summaries, derived operational budgets, warnings, descriptor limits, UDP buffer sysctls and the
/// kernel, in one paste.
///
/// What it deliberately does not do bounds the trust it needs. Nothing is bound, connected or
/// resolved, no journal is read, no wall clock is read, and nothing goes through `tracing`: the
/// subscriber is not installed at this point in `main` and this output is not a log line, so
/// D100's accounted set is untouched. Everything here is either this process's own memory, static
/// reads of the configured certificate, private-key and ECH files, a `getrlimit` on itself, four
/// files under `/proc/sys`, the `exe` link, `comm` and `limits` of the processes listed under
/// `/proc`, or one `uname` system call. Every file inspection and `/proc/<pid>` read is allowed to
/// fail: a refused, missing or non-PEM file becomes a line saying so, never a non-zero exit.
///
/// Passwords and obfuscation keys are redacted because `Config` is printed through its `Debug`
/// (`impl Debug for config::User` renders the password as `<redacted>` and `ObfuscationKey`
/// renders as `ObfuscationKey(<redacted>)`), and private key bytes are never printed.
pub(super) fn report_diagnostics(path: &Path, config: &Config, rust_log: RustLogStatus<'_>) {
    to_stdout(|out| write_diagnostics(out, path, config, rust_log));
}

/// The text of [`report_diagnostics`], ended by the first failed write.
fn write_diagnostics(
    out: &mut dyn Write,
    path: &Path,
    config: &Config,
    rust_log: RustLogStatus<'_>,
) -> io::Result<()> {
    writeln!(out, "volto {} diagnostics", env!("CARGO_PKG_VERSION"))?;
    writeln!(out)?;
    writeln!(out, "[configuration]")?;
    writeln!(out, "path = {}", path.display())?;
    writeln!(out)?;
    writeln!(out, "[server]\n{:#?}", config.server)?;
    writeln!(out)?;
    writeln!(out, "[auth]\n{:#?}", config.auth)?;
    writeln!(out)?;
    // After serde's defaults, so these are the values the server would run on and not the subset
    // the file happens to name.
    writeln!(out, "[limits]\n{:#?}", config.limits)?;
    writeln!(out)?;
    writeln!(out, "[security]\n{:#?}", config.security)?;
    writeln!(out)?;
    writeln!(out, "[log]\n{:#?}", config.log)?;
    writeln!(out, "{}", rust_log.log_line())?;
    writeln!(out)?;

    // Inspect each configured certificate/key pair and ECH key once so `[tls identity]`, `[ech]`,
    // and `[warnings]` share the parsed results without reading PEM files twice.
    let classical = inspect_classical_identity(
        &config.server.cert,
        &config.server.key,
        &config.security.expected_sni,
    );
    let ml_dsa = match (&config.server.ml_dsa_cert, &config.server.ml_dsa_key) {
        (Some(cert), Some(key)) => Some(inspect_ml_dsa_identity(cert, key)),
        _ => None,
    };
    let ech_key = config
        .server
        .ech_key
        .as_deref()
        .map(|path| EchKey::load_as("server.ech_key", path));
    let ech_previous_key = config
        .server
        .ech_previous_key
        .as_deref()
        .map(|path| EchKey::load_as("server.ech_previous_key", path));

    writeln!(out, "[tls identity]")?;
    write_tls_identity(out, config, &classical, ml_dsa.as_ref())?;
    writeln!(out)?;

    writeln!(out, "[ech]")?;
    write_ech_section(out, ech_key.as_ref(), ech_previous_key.as_ref())?;
    writeln!(out)?;

    let (soft, hard) = volto::net::fd_limits();
    writeln!(out, "[derived budgets]")?;
    write_derived_budgets(out, config, soft)?;
    writeln!(out)?;

    writeln!(out, "[warnings]")?;
    let warnings = config.warnings_with_inspections(
        classical.as_ref().ok(),
        ml_dsa.as_ref().and_then(|result| result.as_ref().ok()),
        ech_key.as_ref().and_then(|result| result.as_ref().ok()),
        ech_previous_key
            .as_ref()
            .and_then(|result| result.as_ref().ok()),
    );
    let rust_log_warning = rust_log.warning_line();
    if warnings.is_empty() && rust_log_warning.is_none() {
        writeln!(out, "none")?;
    }
    for warning in &warnings {
        writeln!(out, "{warning}")?;
    }
    if let Some(warning) = rust_log_warning {
        writeln!(out, "{warning}")?;
    }
    writeln!(out)?;

    writeln!(out, "[file descriptors]")?;
    writeln!(out, "RLIMIT_NOFILE soft = {}", or_unlimited(soft))?;
    writeln!(out, "RLIMIT_NOFILE hard = {}", or_unlimited(hard))?;
    writeln!(
        out,
        "these two are this process's own limits, not the service's \
         (the service's are in /proc/<MainPID>/limits)"
    )?;
    write_service_fd_limits(out)?;
    writeln!(out)?;

    writeln!(out, "[udp socket buffers]")?;
    write_udp_buffer_sysctls(out)?;
    writeln!(out)?;

    writeln!(out, "[operating system]")?;
    writeln!(out, "{}", uname())
}

/// Prints the static TLS certificate and key preflight summary for both configured pairs.
fn write_tls_identity(
    out: &mut dyn Write,
    config: &Config,
    classical: &anyhow::Result<IdentityInspection>,
    ml_dsa: Option<&anyhow::Result<IdentityInspection>>,
) -> io::Result<()> {
    writeln!(out, "server.cert = {}", config.server.cert.display())?;
    writeln!(out, "server.key = {}", config.server.key.display())?;
    match classical {
        Ok(info) => write_identity_fields(out, "", info, Some(&config.security.expected_sni))?,
        Err(error) => writeln!(out, "cert = unreadable ({error:#})")?,
    }

    match (
        &config.server.ml_dsa_cert,
        &config.server.ml_dsa_key,
        ml_dsa,
    ) {
        (Some(cert), Some(key), Some(result)) => {
            writeln!(out, "server.ml_dsa_cert = {}", cert.display())?;
            writeln!(out, "server.ml_dsa_key = {}", key.display())?;
            match result {
                Ok(info) => write_identity_fields(out, "ml_dsa_", info, None)?,
                Err(error) => writeln!(out, "ml_dsa_cert = unreadable ({error:#})")?,
            }
        }
        _ => {
            writeln!(out, "server.ml_dsa_cert = none")?;
            writeln!(out, "server.ml_dsa_key = none")?;
        }
    }
    Ok(())
}

/// Formats the inspected fields of one certificate/key pair with an optional key prefix.
fn write_identity_fields(
    out: &mut dyn Write,
    prefix: &str,
    info: &IdentityInspection,
    expected_sni: Option<&[String]>,
) -> io::Result<()> {
    writeln!(out, "{prefix}chain_len = {}", info.chain_len)?;
    writeln!(out, "{prefix}leaf_sha256 = {}", info.leaf_sha256)?;
    writeln!(out, "{prefix}leaf_algorithm = {}", info.leaf_algorithm)?;
    writeln!(out, "{prefix}not_before = {}", info.not_before)?;
    writeln!(out, "{prefix}not_after = {}", info.not_after)?;
    writeln!(out, "{prefix}window_ordered = {}", info.window_ordered)?;
    if let Some(expected) = expected_sni {
        if expected.is_empty() {
            writeln!(out, "{prefix}expected_sni_coverage = none configured")?;
        } else if info.uncovered_sni.is_empty() {
            writeln!(out, "{prefix}expected_sni_coverage = covered")?;
        } else {
            writeln!(
                out,
                "{prefix}expected_sni_coverage = uncovered ({})",
                info.uncovered_sni.join(", ")
            )?;
        }
    }
    match &info.key_match {
        KeyMatch::Matched => writeln!(out, "{prefix}key_match = matched"),
        KeyMatch::Mismatched(reason) => writeln!(out, "{prefix}key_match = mismatched ({reason})"),
        KeyMatch::Unreadable(reason) => writeln!(out, "{prefix}key_match = unreadable ({reason})"),
    }
}

/// Prints decoded `ECHConfigList` metadata for configured ECH key files without exposing secrets.
fn write_ech_section(
    out: &mut dyn Write,
    ech_key: Option<&anyhow::Result<EchKey>>,
    ech_previous_key: Option<&anyhow::Result<EchKey>>,
) -> io::Result<()> {
    write_ech_key_line(out, "ech_key", ech_key)?;
    write_ech_key_line(out, "ech_previous_key", ech_previous_key)
}

/// Prints one decoded ECH key line, degrading gracefully when unreadable.
fn write_ech_key_line(
    out: &mut dyn Write,
    label: &str,
    loaded: Option<&anyhow::Result<EchKey>>,
) -> io::Result<()> {
    let Some(loaded) = loaded else {
        return writeln!(out, "{label} = none");
    };
    match loaded
        .as_ref()
        .map_err(|error| format!("{error:#}"))
        .and_then(|key| {
            summarize_ech_config_list(&key.config_list()).map_err(|error| format!("{error:#}"))
        }) {
        Ok(entries) => writeln!(out, "{label} = {}", format_ech_entries(&entries)),
        Err(error) => writeln!(out, "{label} = unreadable ({error})"),
    }
}

/// Prints read-only operational budgets derived from `config` and compares `fd_budget` against
/// this process's soft `RLIMIT_NOFILE`.
fn write_derived_budgets(
    out: &mut dyn Write,
    config: &Config,
    fd_soft_limit: Option<u64>,
) -> io::Result<()> {
    let budgets = DerivedBudgets::from_config(config);
    let fd_status = match fd_soft_limit {
        None => "unlimited".to_owned(),
        Some(soft) if soft >= budgets.fd_budget => {
            format!("sufficient ({soft} soft >= {} needed)", budgets.fd_budget)
        }
        Some(soft) => format!("tight ({soft} soft < {} needed)", budgets.fd_budget),
    };
    writeln!(out, "fd_budget = {} ({fd_status})", budgets.fd_budget)?;
    writeln!(
        out,
        "resolver_blocking_threads = {}",
        budgets.resolver_blocking_threads
    )?;
    writeln!(
        out,
        "unanswered_udp_connection_budget = {}",
        budgets.unanswered_udp_connection_budget
    )?;
    writeln!(
        out,
        "pre_auth_bidi_streams = {}",
        budgets.pre_auth_bidi_streams
    )?;
    writeln!(
        out,
        "authenticated_bidi_streams = {}",
        budgets.authenticated_bidi_streams
    )?;
    writeln!(
        out,
        "pre_auth_connection_receive_window_bytes = {}",
        budgets.pre_auth_connection_receive_window_bytes
    )?;
    writeln!(
        out,
        "authenticated_connection_receive_window_bytes = {}",
        budgets.authenticated_connection_receive_window_bytes
    )?;
    writeln!(
        out,
        "stream_receive_window_bytes = {}",
        budgets.stream_receive_window_bytes
    )?;
    match budgets.masked_stream_receive_window_bytes {
        Some(bytes) => writeln!(out, "masked_stream_receive_window_bytes = {bytes}")?,
        None => writeln!(out, "masked_stream_receive_window_bytes = -")?,
    }
    writeln!(out, "send_window_bytes = {}", budgets.send_window_bytes)?;
    writeln!(
        out,
        "pre_auth_connection_receive_budget_bytes = {}",
        budgets.pre_auth_connection_receive_budget_bytes
    )?;
    writeln!(
        out,
        "pre_auth_endpoint_receive_budget_bytes = {}",
        budgets.pre_auth_endpoint_receive_budget_bytes
    )
}

/// The four `net.core` values `docs/deployment.md` tells an operator to look at.
///
/// Read as files rather than by shelling out to `sysctl`, so the bundle does not depend on a binary
/// being installed, and only on Linux: these keys do not exist on the macOS development host, where
/// the equivalent ceiling is `kern.ipc.maxsockbuf` and the two are not comparable enough to print
/// side by side.
#[cfg(target_os = "linux")]
fn write_udp_buffer_sysctls(out: &mut dyn Write) -> io::Result<()> {
    for key in ["rmem_default", "rmem_max", "wmem_default", "wmem_max"] {
        let path = format!("/proc/sys/net/core/{key}");
        match std::fs::read_to_string(&path) {
            Ok(value) => writeln!(out, "net.core.{key} = {}", value.trim())?,
            Err(error) => writeln!(out, "net.core.{key} = unreadable ({error})")?,
        }
    }
    Ok(())
}

/// The same section where `/proc/sys/net/core` does not exist.
#[cfg(not(target_os = "linux"))]
fn write_udp_buffer_sysctls(out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "not available on this platform (net.core.* is Linux only)"
    )
}

/// The descriptor limits of the running volto service, if one is running.
///
/// The two `getrlimit` lines above are this process's own, usually an SSH shell's, which can differ
/// from the unit's `LimitNOFILE`. The service's figure is in `/proc/<pid>/limits`, so it is read
/// here.
///
/// The pid is found by walking `/proc`, with no process run and no assumption about the unit's
/// name. A process counts as this service when its `comm` is `volto`, or when its `exe` link
/// resolves to this binary. Both tests are needed: `comm` is only a name, and the `exe` link is
/// unreadable without ptrace rights over the target and reads `(deleted)` once the deploy script
/// has replaced the file. Neither is proof, so every match is printed with its pid.
///
/// Nothing here can fail the run: every read that fails is reported as a line of its own. The error
/// returned is a failed write to `out`.
#[cfg(target_os = "linux")]
fn write_service_fd_limits(out: &mut dyn Write) -> io::Result<()> {
    let entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(error) => {
            return writeln!(
                out,
                "the service's limits could not be looked up (/proc: {error})"
            );
        }
    };

    let own_pid = std::process::id();
    // `None` when this binary's own path cannot be read, which leaves `comm` as the only test
    // rather than matching every process against nothing. `/proc/self/exe` is what `current_exe`
    // reads on Linux, so the comparison is link target against link target.
    let own_exe = std::env::current_exe().ok();

    let mut pids: Vec<u32> = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            // Everything under /proc that is not a pid, such as `sys` itself.
            continue;
        };
        if pid == own_pid {
            continue;
        }

        let directory = Path::new("/proc").join(pid.to_string());
        let by_name = std::fs::read_to_string(directory.join("comm"))
            .is_ok_and(|comm| comm.trim() == "volto");
        let by_path = || {
            std::fs::read_link(directory.join("exe"))
                .is_ok_and(|exe| own_exe.as_deref() == Some(exe.as_path()))
        };
        if by_name || by_path() {
            pids.push(pid);
        }
    }
    pids.sort_unstable();

    if pids.is_empty() {
        return writeln!(out, "no running volto process was found under /proc");
    }

    for pid in pids {
        let path = format!("/proc/{pid}/limits");
        match std::fs::read_to_string(&path) {
            Ok(limits) => match volto::net::max_open_files(&limits) {
                Some((soft, hard)) => {
                    writeln!(
                        out,
                        "service pid {pid} Max open files soft = {}",
                        or_unlimited(soft)
                    )?;
                    writeln!(
                        out,
                        "service pid {pid} Max open files hard = {}",
                        or_unlimited(hard)
                    )?;
                }
                None => writeln!(
                    out,
                    "service pid {pid} has no readable Max open files row in {path}"
                )?,
            },
            Err(error) => writeln!(out, "service pid {pid} limits unreadable ({path}: {error})")?,
        }
    }
    Ok(())
}

/// The same lines where there is no `/proc` to walk.
#[cfg(not(target_os = "linux"))]
fn write_service_fd_limits(out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "the service's own limits are not available on this platform (/proc is Linux only)"
    )
}
