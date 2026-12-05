//! What `--check-config` and `--diagnostics` print, before any runtime or
//! subscriber exists.

use std::io::{self, Write};
use std::path::Path;

use volto::config::Config;

/// Runs `write` on a locked stdout and drops the error it returns.
///
/// A report's reader can go before the report is written, as
/// `volto --diagnostics | head -n 3` does. A Rust binary ignores `SIGPIPE`, so
/// the next write fails with a broken pipe, and `println!` panics on that:
/// status 101 and a panic message where the command promises its own status.
/// Here the first failed write ends the report, and the command keeps the
/// status it has without the output, since nobody reads the rest.
pub(super) fn to_stdout(write: impl FnOnce(&mut dyn Write) -> io::Result<()>) {
    let _ = write(&mut io::stdout().lock());
}

/// [`to_stdout`] for stderr, which can be closed the same way.
pub(super) fn to_stderr(write: impl FnOnce(&mut dyn Write) -> io::Result<()>) {
    let _ = write(&mut io::stderr().lock());
}

/// Says that the file loaded, and repeats what starting on it would warn about.
///
/// Reached only when [`Config::load`] has already succeeded. The failure is
/// the `?` in `start`, which prints the error the service would print at
/// startup on the same file, the answer `script/deploy.sh` relies on (D93, D94).
///
/// What it therefore covers is exactly what `Config::load` covers: the TOML
/// itself, every table's refusal of a key it does not know, and every range and
/// cross-field rule in `Config::validate`, the certificate and key existing as
/// files and the leaf certificate, when the file reads as PEM, being one the
/// server's TLS takes included. What it does not cover is left to startup:
/// whether the port is free, a certificate file that does not read as PEM,
/// whether the private key parses and matches the certificate, and whether
/// `RLIMIT_NOFILE` (a property of the unit, not of the file) leaves room for the
/// configured quotas. `docs/configuration.md` says so to the operator.
///
/// One thing outside the file is judged: `RUST_LOG`, when it is set in this
/// process's environment, by the rule startup holds it to. A value that would
/// stop the start fails the check with startup's message (the `?` in
/// `start`); one that startup would ignore in favour of `log.level` is
/// `rust_log_ignored`, reported here as a warning. `script/deploy.sh` runs the
/// check with the service unit's own `RUST_LOG` for that reason.
///
/// The warnings go to stderr and leave the status alone. They are the ones the
/// service logs at startup on the same file, and none of them describes a
/// configuration that fails to start, so making them fatal here would refuse to
/// deploy a host that runs perfectly well.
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
/// The version, the file as this binary parsed it, the descriptor limits, the
/// UDP buffer sysctls and the kernel, in one paste.
///
/// What it deliberately does not do bounds the trust it needs. Nothing is bound,
/// connected or resolved, no journal is read, and nothing goes through
/// `tracing`: the subscriber is not installed at this point in `main` and this
/// output is not a log line, so D100's accounted set is untouched. Everything
/// here is either this process's own memory, a `getrlimit` on itself, four files
/// under `/proc/sys`, the `exe` link, `comm` and `limits` of the processes
/// listed under `/proc`, or one `uname` system call. The `/proc/<pid>` reads are
/// Linux only and every one of them is allowed to fail: a refused or missing
/// file becomes a line saying so, never a non-zero exit.
///
/// Passwords are redacted because `Config` is printed through its `Debug`, and
/// `impl Debug for config::User` renders the password as `<redacted>`.
pub(super) fn report_diagnostics(path: &Path, config: &Config) {
    to_stdout(|out| write_diagnostics(out, path, config));
}

/// The text of [`report_diagnostics`], ended by the first failed write.
fn write_diagnostics(out: &mut dyn Write, path: &Path, config: &Config) -> io::Result<()> {
    writeln!(out, "volto {} diagnostics", env!("CARGO_PKG_VERSION"))?;
    writeln!(out)?;
    writeln!(out, "[configuration]")?;
    writeln!(out, "path = {}", path.display())?;
    writeln!(out)?;
    writeln!(out, "[server]\n{:#?}", config.server)?;
    writeln!(out)?;
    writeln!(out, "[auth]\n{:#?}", config.auth)?;
    writeln!(out)?;
    // After serde's defaults, so these are the values the server would run on
    // and not the subset the file happens to name.
    writeln!(out, "[limits]\n{:#?}", config.limits)?;
    writeln!(out)?;
    writeln!(out, "[security]\n{:#?}", config.security)?;
    writeln!(out)?;
    writeln!(out, "[log]\n{:#?}", config.log)?;
    writeln!(out)?;

    writeln!(out, "[warnings]")?;
    let warnings = config.warnings();
    if warnings.is_empty() {
        writeln!(out, "none")?;
    }
    for warning in &warnings {
        writeln!(out, "{warning}")?;
    }
    writeln!(out)?;

    writeln!(out, "[file descriptors]")?;
    let (soft, hard) = volto::net::fd_limits();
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

/// A `getrlimit` value, where absent means `RLIM_INFINITY`.
fn or_unlimited(limit: Option<u64>) -> String {
    limit.map_or_else(|| "unlimited".to_string(), |value| value.to_string())
}

/// The four `net.core` values `docs/deployment.md` tells an operator to look at.
///
/// Read as files rather than by shelling out to `sysctl`, so the bundle does not
/// depend on a binary being installed, and only on Linux: these keys do not
/// exist on the macOS development host, where the equivalent ceiling is
/// `kern.ipc.maxsockbuf` and the two are not comparable enough to print side by
/// side.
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
/// The two `getrlimit` lines above are this process's own, usually an SSH
/// shell's, which can differ from the unit's `LimitNOFILE`. The service's
/// figure is in `/proc/<pid>/limits`, so it is read here.
///
/// The pid is found by walking `/proc`, with no process run and no assumption
/// about the unit's name. A process counts as this service when its `comm` is
/// `volto`, or when its `exe` link resolves to this binary. Both tests are
/// needed: `comm` is only a name, and the `exe` link is unreadable without
/// ptrace rights over the target and reads `(deleted)` once the deploy script
/// has replaced the file. Neither is proof, so every match is printed with its
/// pid.
///
/// Nothing here can fail the run: every read that fails is reported as a line
/// of its own. The error returned is a failed write to `out`.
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
    // `None` when this binary's own path cannot be read, which leaves `comm` as
    // the only test rather than matching every process against nothing.
    // `/proc/self/exe` is what `current_exe` reads on Linux, so the comparison
    // is link target against link target.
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

/// The kernel's name, release and machine, the three words `uname -srm`
/// prints, read with the system call so that no `uname` program is needed.
fn uname() -> String {
    let uts = rustix::system::uname();
    format!(
        "{} {} {}",
        uts.sysname().to_string_lossy(),
        uts.release().to_string_lossy(),
        uts.machine().to_string_lossy()
    )
}
