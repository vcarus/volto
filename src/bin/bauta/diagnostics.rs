//! What `--check-config` and `--diagnostics` print, before any runtime or subscriber exists.

use std::io::{self, Write};
use std::path::Path;

use volto::client::VERSION;
use volto::client::config::Diagnostics;
use volto::logfmt::{RustLogStatus, format_ech_entries, or_unlimited, to_stdout, uname};
use volto::tls::EchConfigEntry;

/// Prints the redacted support bundle `--diagnostics` promises.
///
/// Nothing is bound, connected, or spawned, and nothing goes through `tracing`. Secrets
/// (`auth.password` and `server.obfuscation_key`) are never present in [`Diagnostics`].
pub(super) fn report_diagnostics(path: &Path, diagnostics: &Diagnostics, rust_log: RustLogStatus) {
    to_stdout(|out| write_diagnostics(out, path, diagnostics, rust_log));
}

/// The text of [`report_diagnostics`], ended by the first failed write.
fn write_diagnostics(
    out: &mut dyn Write,
    path: &Path,
    diagnostics: &Diagnostics,
    rust_log: RustLogStatus,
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
            writeln!(out, "cli_executable = {}", cli_executable(cli))?;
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
    writeln!(
        out,
        "{}",
        format_nofile_soft_line(soft, budgets.max_udp_flows)
    )?;
    writeln!(out, "RLIMIT_NOFILE hard = {}", or_unlimited(hard))?;
    writeln!(out)?;

    writeln!(out, "[operating system]")?;
    writeln!(out, "{}", uname())
}

/// Headroom above `max_udp_flows` reserved for the SOCKS5 listener, QUIC socket, concurrent TCP
/// tunnels, and stdio/log descriptors when assessing soft `RLIMIT_NOFILE`.
const NOFILE_TCP_HEADROOM: u64 = 64;

/// Formats the `RLIMIT_NOFILE soft = ...` line with an actionable verdict against `max_udp_flows`
/// plus [`NOFILE_TCP_HEADROOM`].
fn format_nofile_soft_line(soft: Option<u64>, max_udp_flows: usize) -> String {
    let needed = u64::try_from(max_udp_flows)
        .unwrap_or(u64::MAX)
        .saturating_add(NOFILE_TCP_HEADROOM);
    let value = or_unlimited(soft);
    match soft {
        Some(limit) if limit < needed => format!(
            "RLIMIT_NOFILE soft = {value} (tight for max_udp_flows = {max_udp_flows} plus \
             concurrent TCP tunnels; raise ulimit -n)"
        ),
        _ => {
            format!("RLIMIT_NOFILE soft = {value} (sufficient for max_udp_flows = {max_udp_flows})")
        }
    }
}

/// Reports whether `path` is a regular file (following symlinks) with an execute bit on Unix,
/// matching the `surge.cli` preflight check in `client::config`.
fn cli_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path)
            .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Formats the `ech = ...` line from decoded `ECHConfigList` entries.
fn write_ech(out: &mut dyn Write, ech: Option<&[EchConfigEntry]>) -> io::Result<()> {
    match ech {
        Some(entries) => writeln!(out, "ech = {}", format_ech_entries(entries)),
        None => writeln!(out, "ech = none"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_executable_checks_file_existence_and_unix_execute_bits() {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = TempDir(
            std::env::temp_dir().join(format!("bauta-diag-cli-exec-{}", std::process::id())),
        );
        std::fs::create_dir_all(&dir.0).expect("create temp dir");
        assert!(!cli_executable(&dir.0), "directory is not executable");
        assert!(
            !cli_executable(&dir.0.join("missing")),
            "missing file is not executable"
        );

        let file = dir.0.join("surge-cli");
        std::fs::write(&file, b"#!/bin/sh\n").expect("write stub");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 0644");
            assert!(!cli_executable(&file), "0644 file is not executable");

            for mode in [0o755, 0o100, 0o010, 0o001] {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode))
                    .expect("chmod executable");
                assert!(
                    cli_executable(&file),
                    "mode {mode:04o} should be executable"
                );
            }
        }

        #[cfg(not(unix))]
        assert!(cli_executable(&file));
    }

    #[test]
    fn nofile_soft_line_reports_tight_sufficient_and_unlimited() {
        assert_eq!(
            format_nofile_soft_line(None, 128),
            "RLIMIT_NOFILE soft = unlimited (sufficient for max_udp_flows = 128)"
        );
        assert_eq!(
            format_nofile_soft_line(Some(191), 128),
            "RLIMIT_NOFILE soft = 191 (tight for max_udp_flows = 128 plus concurrent TCP tunnels; \
             raise ulimit -n)"
        );
        assert_eq!(
            format_nofile_soft_line(Some(192), 128),
            "RLIMIT_NOFILE soft = 192 (sufficient for max_udp_flows = 128)"
        );
        assert_eq!(
            format_nofile_soft_line(Some(4096), 128),
            "RLIMIT_NOFILE soft = 4096 (sufficient for max_udp_flows = 128)"
        );
    }
}
