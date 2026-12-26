//! What `--check-config` and `--diagnostics` print, before any runtime or subscriber exists.

use std::io::{self, Write};
use std::path::Path;

use volto::client::VERSION;
use volto::client::config::{Config, Diagnostics};
use volto::logfmt::{RustLogStatus, format_ech_entries, or_unlimited, to_stderr, to_stdout, uname};
use volto::tls::EchConfigEntry;

/// Prints the result of `--check-config` and any startup warnings.
pub(super) fn report_config_check(path: &Path, config: &Config, rust_log_ignored: Option<&str>) {
    to_stderr(|err| {
        for warning in &config.warnings {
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
            "{}: loads and validates on bauta {VERSION}",
            path.display()
        )
    });
}

/// Prints the redacted support bundle `--diagnostics` promises.
///
/// Nothing is bound, connected, or spawned, and nothing goes through `tracing`. Secrets
/// (`auth.password` and `server.obfuscation_key`) are never present in [`Diagnostics`].
pub(super) fn report_diagnostics(
    path: &Path,
    diagnostics: &Diagnostics,
    rust_log: RustLogStatus<'_>,
) {
    to_stdout(|out| write_diagnostics(out, path, diagnostics, rust_log));
}

/// The text of [`report_diagnostics`], ended by the first failed write.
fn write_diagnostics(
    out: &mut dyn Write,
    path: &Path,
    diagnostics: &Diagnostics,
    rust_log: RustLogStatus<'_>,
) -> io::Result<()> {
    writeln!(out, "bauta {VERSION} diagnostics")?;
    writeln!(out)?;

    writeln!(out, "[configuration]")?;
    writeln!(out, "path = {}", path.display())?;
    writeln!(out)?;

    writeln!(out, "[server]")?;
    writeln!(out, "address = {}", diagnostics.address)?;
    writeln!(out, "address_mode = {}", diagnostics.address_mode)?;
    match diagnostics.socks5_proxy {
        Some(proxy) => writeln!(out, "socks5_proxy = {proxy}")?,
        None => writeln!(out, "socks5_proxy = none")?,
    }
    writeln!(out, "sni = {}", diagnostics.sni)?;
    writeln!(out, "certificate_pin = {}", diagnostics.certificate_pin)?;
    write_ech(out, diagnostics.ech.as_deref())?;
    writeln!(out, "datapath = {}", diagnostics.datapath)?;
    writeln!(
        out,
        "obfuscation_key = {}",
        if diagnostics.obfuscation_key_set {
            "set"
        } else {
            "none"
        }
    )?;
    match diagnostics.fec {
        Some((burst_mb, rate_mbps)) => writeln!(
            out,
            "fec = on (burst_mb = {burst_mb}, rate_mbps = {rate_mbps})"
        )?,
        None => writeln!(out, "fec = off")?,
    }
    writeln!(out, "initial_rtt_ms = {}", diagnostics.initial_rtt_ms)?;
    writeln!(
        out,
        "transport = proxy_overhead={} initial_mtu={} mtu_upper_bound={} max_udp_payload_size={}",
        diagnostics.transport.proxy_overhead,
        diagnostics.transport.initial_mtu,
        diagnostics.transport.mtu_upper_bound,
        diagnostics.transport.max_udp_payload_size,
    )?;
    writeln!(out)?;

    writeln!(out, "[auth]")?;
    writeln!(out, "username = {}", diagnostics.username)?;
    writeln!(out, "password = \"<redacted>\"")?;
    writeln!(out)?;

    writeln!(out, "[socks5]")?;
    writeln!(out, "listen = {}", diagnostics.listen)?;
    writeln!(out)?;

    writeln!(out, "[surge]")?;
    match &diagnostics.surge_cli {
        Some(cli) => {
            writeln!(out, "used = true")?;
            writeln!(out, "cli = {}", cli.display())?;
            writeln!(out, "cli_exists = {}", cli.is_file())?;
        }
        None => writeln!(out, "used = false")?,
    }
    writeln!(out)?;

    writeln!(out, "[log]")?;
    writeln!(out, "level = {}", diagnostics.log_level)?;
    writeln!(out, "{}", rust_log.log_line())?;
    writeln!(out)?;

    writeln!(out, "[derived budgets]")?;
    let budgets = diagnostics.derived_budgets();
    writeln!(out, "max_udp_flows = {}", budgets.max_udp_flows)?;
    writeln!(
        out,
        "stream_receive_window_bytes = {}",
        budgets.stream_receive_window_bytes
    )?;
    writeln!(
        out,
        "connection_receive_window_bytes = {}",
        budgets.connection_receive_window_bytes
    )?;
    writeln!(out, "send_window_bytes = {}", budgets.send_window_bytes)?;
    writeln!(out, "idle_timeout_secs = {}", budgets.idle_timeout_secs)?;
    writeln!(out, "stall_probe_ms = {}", budgets.stall_probe_ms)?;
    writeln!(out, "stall_detach_ms = {}", budgets.stall_detach_ms)?;
    if let Some((min, max)) = budgets.randomized_initial_mtu_range {
        writeln!(out, "randomized_initial_mtu_range = {min}..={max}")?;
    }
    writeln!(out)?;

    writeln!(out, "[warnings]")?;
    let rust_log_warning = rust_log.warning_line();
    if diagnostics.warnings.is_empty() && rust_log_warning.is_none() {
        writeln!(out, "none")?;
    } else {
        for warning in &diagnostics.warnings {
            writeln!(out, "{warning}")?;
        }
        if let Some(warning) = rust_log_warning {
            writeln!(out, "{warning}")?;
        }
    }
    writeln!(out)?;

    writeln!(out, "[file descriptors]")?;
    let (soft, hard) = volto::net::fd_limits();
    writeln!(out, "RLIMIT_NOFILE soft = {}", or_unlimited(soft))?;
    writeln!(out, "RLIMIT_NOFILE hard = {}", or_unlimited(hard))?;
    writeln!(out)?;

    writeln!(out, "[operating system]")?;
    writeln!(out, "{}", uname())
}

/// Formats the `ech = ...` line from decoded `ECHConfigList` entries.
fn write_ech(out: &mut dyn Write, ech: Option<&[EchConfigEntry]>) -> io::Result<()> {
    match ech {
        Some(entries) => writeln!(out, "ech = {}", format_ech_entries(entries)),
        None => writeln!(out, "ech = none"),
    }
}
