//! What `--check-config` and `--diagnostics` print, before any runtime or subscriber exists.

use std::io::{self, Write};
use std::path::Path;

use volto::client::VERSION;
use volto::client::config::{Config, Diagnostics};
use volto::logfmt::{to_stderr, to_stdout};
use volto::tls::EchConfigEntry;

/// How `RUST_LOG` interacts with `log.level` in this process's environment.
pub(super) enum RustLogStatus<'a> {
    /// `RUST_LOG` is not set.
    Unset,
    /// `RUST_LOG` is set and valid, so it overrides `log.level`.
    Overrides,
    /// `RUST_LOG` is set but invalid, so `log.level` is used instead.
    Ignored(&'a str),
}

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
    match rust_log {
        RustLogStatus::Unset => writeln!(out, "rust_log = unset")?,
        RustLogStatus::Overrides => writeln!(out, "rust_log = overrides log.level")?,
        RustLogStatus::Ignored(reason) => writeln!(out, "rust_log = ignored ({reason})")?,
    }
    writeln!(out)?;

    writeln!(out, "[warnings]")?;
    let rust_log_warning = match rust_log {
        RustLogStatus::Ignored(reason) => Some(format!(
            "RUST_LOG would be ignored at startup and log.level used: {reason}"
        )),
        RustLogStatus::Unset | RustLogStatus::Overrides => None,
    };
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
    let Some(entries) = ech else {
        return writeln!(out, "ech = none");
    };
    write!(out, "ech = ")?;
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            write!(out, "; ")?;
        }
        match entry {
            EchConfigEntry::Supported {
                config_id,
                kem,
                public_name,
                max_name_length,
            } => write!(
                out,
                "config_id={config_id} kem={kem:#06x} public_name={public_name} max_name_length={max_name_length}"
            )?,
            EchConfigEntry::Unknown { version } => {
                write!(out, "version={version:#06x} (ignored)")?;
            }
        }
    }
    writeln!(out)
}

/// A `getrlimit` value, where absent means `RLIM_INFINITY`.
fn or_unlimited(limit: Option<u64>) -> String {
    limit.map_or_else(|| "unlimited".to_owned(), |value| value.to_string())
}

/// The kernel's name, release and machine, read with the system call so no `uname` program is
/// needed.
fn uname() -> String {
    let uts = rustix::system::uname();
    format!(
        "{} {} {}",
        uts.sysname().to_string_lossy(),
        uts.release().to_string_lossy(),
        uts.machine().to_string_lossy()
    )
}
