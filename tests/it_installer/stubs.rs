//! The stand-ins the install path runs against: the root stubs, the one stand-in `systemctl`, the
//! argv recorders, and the pty runner for the terminal reports.

use super::*;

/// Writes, in `dir`, a recorder for each of `tools` that appends the tool's name and arguments to
/// `dir/argv.log` and then runs it: the stand-in of the same name in `stubs` when there is one, the
/// host's tool otherwise. Returns `dir`, which a run then uses as its whole `PATH`.
pub(crate) fn plant_argv_recorders(dir: &Path, stubs: &Path, tools: &[&str]) -> PathBuf {
    fs::create_dir_all(dir).expect("the recorder directory must be creatable");
    let log = dir.join("argv.log");
    for tool in tools {
        let stub = stubs.join(tool);
        let target = if stub.is_file() {
            stub
        } else {
            real_tool(tool)
        };
        write_executable(
            &dir.join(tool),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"{tool} $*\" >> '{}'\nexec '{}' \"$@\"\n",
                log.display(),
                target.display()
            ),
        );
    }
    dir.to_path_buf()
}

/// Every tool the installer runs on `--print-config` and on a first install, and `cat`, which the
/// stand-ins run as well. The list is what the runs of
/// [`the_password_is_on_no_command_line_the_installer_runs`] call, with nothing else on `PATH`, and
/// that test holds it to exactly that.
pub(crate) const INSTALLER_TOOLS: &[&str] = &[
    "awk",
    "cat",
    "chmod",
    "chown",
    "cut",
    "date",
    "dirname",
    "grep",
    "hostname",
    "id",
    "install",
    "mktemp",
    "mv",
    "openssl",
    "rm",
    "sleep",
    "systemctl",
    "ufw",
    "wc",
];

/// Looked up by the installer with `command -v` and never run.
pub(crate) const LOOKED_UP_ONLY: &[&str] = &["apt-get"];

/// Exports to the bash that `command` runs a `command_not_found_handle` that appends the name of
/// each command it could not find to `log`. bash 4 and later run that function for every such
/// command, one whose error output goes to `/dev/null` included.
pub(crate) fn record_missing_commands<'a>(command: &'a mut Command, log: &Path) -> &'a mut Command {
    command.env(
        "BASH_FUNC_command_not_found_handle%%",
        format!(
            "() {{ printf '%s\\n' \"$1\" >> '{}'; return 127; }}",
            log.display()
        ),
    )
}

/// Writes stand-ins for the commands the install path needs root or a Debian host for, and an `mv`
/// that fails on its `fail_at`-th call. Returns the directory to put in front of `PATH`.
///
/// `id -u` prints 0 and `id -u volto` succeeds, so the root check passes and no user is created.
/// `apt-get` is only looked up before the certificate step. `systemctl` is [`plant_systemctl`]'s,
/// for a service whose status is `service_status` throughout. `chown` changes nothing and records
/// its arguments in `chown.log`. `install` records its arguments in `install.log`, drops its `-o`
/// and `-g` arguments, which name a user this host does not have, and runs the real `install`. `mv`
/// counts its calls in `mv-calls` beside it. `sleep` returns at once: the installer waits before
/// its health check and before its report, and the stand-in `systemctl` answers at once.
pub(crate) fn plant_root_stubs(root: &Path, fail_at: usize, service_status: &str) -> PathBuf {
    let dir = root.join("stubs");
    fs::create_dir_all(&dir).expect("the stub directory must be creatable");

    write_executable(
        &dir.join("id"),
        "#!/bin/sh\nif [ \"$#\" -eq 1 ] && [ \"$1\" = -u ]; then echo 0; fi\nexit 0\n",
    );
    plant_systemctl(&dir, Service::steady(service_status));
    write_executable(&dir.join("sleep"), "#!/bin/sh\nexit 0\n");
    write_executable(&dir.join("apt-get"), "#!/bin/sh\nexit 0\n");
    write_executable(
        &dir.join("chown"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
            dir.join("chown.log").display()
        ),
    );
    write_executable(
        &dir.join("install"),
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{log}'\n\
             skip=\n\
             for arg do\n\
             \x20 shift\n\
             \x20 if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             \x20 case \"$arg\" in -o|-g) skip=1; continue ;; esac\n\
             \x20 set -- \"$@\" \"$arg\"\n\
             done\n\
             exec '{}' \"$@\"\n",
            real_tool("install").display(),
            log = dir.join("install.log").display(),
        ),
    );
    write_executable(
        &dir.join("mv"),
        &format!(
            "#!/bin/sh\n\
             count_file='{count}'\n\
             n=$(( $(cat \"$count_file\" 2>/dev/null || echo 0) + 1 ))\n\
             echo \"$n\" >\"$count_file\"\n\
             if [ \"$n\" -eq {fail_at} ]; then\n\
             \x20 echo \"mv stub: forced failure on call $n\" >&2\n\
             \x20 exit 1\n\
             fi\n\
             exec '{real}' \"$@\"\n",
            count = dir.join("mv-calls").display(),
            real = real_tool("mv").display(),
        ),
    );
    dir
}

/// How the stand-in `systemctl` of [`plant_systemctl`] answers.
#[derive(Clone, Copy)]
pub(crate) struct Service<'a> {
    /// What `is-active` reports until the first `start` or `restart`: `active`, or a status that is
    /// not, such as `failed` or `inactive`.
    pub(crate) status: &'a str,
    /// What `is-active` reports from the first `start` or `restart` on, when that differs: a
    /// service that comes up and then dies.
    pub(crate) after_start: Option<&'a str>,
    /// The exit status of `start volto`.
    pub(crate) start: u8,
    /// The exit status of `restart volto`.
    pub(crate) restart: u8,
    /// A call on which the stand-in sends a signal to the script: the call, the signal's name, and
    /// whether only the first such call sends it.
    pub(crate) signal: Option<(&'a str, &'a str, bool)>,
}

impl<'a> Service<'a> {
    /// A service whose status is `status` throughout, and every call succeeds.
    pub(crate) fn steady(status: &'a str) -> Self {
        Service {
            status,
            after_start: None,
            start: 0,
            restart: 0,
            signal: None,
        }
    }
}

/// Writes the stand-in `systemctl` into `stubs`, answering as `service` says.
///
/// `show` is a query: it is recorded in `systemctl-show.log` and answers `show -p Environment` from
/// `unit-environment` beside it. Every other call is recorded in `systemctl.log`, so the sequences
/// the tests assert are the sequences of actions. `is-active --quiet` exits 0 when the status is
/// `active` and 3 otherwise; the plain form prints the status and exits the same way. `start` and
/// `restart` exit as `service` says, and every other call exits 0.
pub(crate) fn plant_systemctl(stubs: &Path, service: Service<'_>) {
    let started = stubs.join("systemctl-started");
    let after_start = service.after_start.map_or(String::new(), |status| {
        format!(
            "[ -e '{started}' ] && status='{status}'\n",
            started = started.display()
        )
    });
    let signal = service
        .signal
        .map_or(String::new(), |(call, signal, once)| {
            let marker = stubs.join("systemctl-signalled");
            let once = if once {
                format!("[ ! -e '{m}' ] && : > '{m}' && ", m = marker.display())
            } else {
                String::new()
            };
            // The stand-in is run by the script's own shell, so `$PPID` is the script.
            format!("[ \"$*\" = '{call}' ] && {once}kill -{signal} \"$PPID\"\n")
        });
    write_executable(
        &stubs.join("systemctl"),
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = show ]; then\n\
             \x20 printf '%s\\n' \"$*\" >> '{shown}'\n\
             \x20 [ \"$3\" = Environment ] && cat '{environment}' 2>/dev/null\n\
             \x20 exit 0\n\
             fi\n\
             printf '%s\\n' \"$*\" >> '{log}'\n\
             {signal}\
             status='{status}'\n\
             {after_start}\
             case \"$1\" in\n\
             \x20 start) : > '{started}'; exit {start} ;;\n\
             \x20 restart) : > '{started}'; exit {restart} ;;\n\
             \x20 is-active)\n\
             \x20   [ \"$2\" = --quiet ] || echo \"$status\"\n\
             \x20   [ \"$status\" = active ] || exit 3\n\
             \x20   exit 0 ;;\n\
             esac\n\
             exit 0\n",
            log = stubs.join("systemctl.log").display(),
            shown = stubs.join("systemctl-show.log").display(),
            environment = stubs.join("unit-environment").display(),
            started = started.display(),
            status = service.status,
            start = service.start,
            restart = service.restart,
        ),
    );
}

/// Replaces the stand-in `systemctl` in `stubs` with one for an active service whose
/// `restart volto` fails.
pub(crate) fn restart_fails(stubs: &Path) {
    plant_systemctl(
        stubs,
        Service {
            restart: 1,
            ..Service::steady("active")
        },
    );
}

/// Whether a `python3` is on `PATH`. The tests that need one say so and are skipped without it.
pub(crate) fn python3_on_path(test: &str) -> bool {
    match Command::new("python3").arg("--version").output() {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("{test} skipped: no python3 on PATH");
            false
        }
        Err(error) => panic!("python3 must be runnable: {error}"),
    }
}

/// Runs the full install path on a terminal that Python's `pty.spawn` gives it, with `root` and
/// `stubs` as [`run_full_install_with_stubs`] takes them and the real binary. What the run prints
/// reaches the returned stdout.
pub(crate) fn run_install_on_a_terminal(root: &Path, stubs: &Path, args: &[&str]) -> Output {
    run_within_deadline(&mut install_on_a_terminal(root, stubs, args))
}

/// The command [`run_install_on_a_terminal`] runs, for a caller that sets more on it. Python copies
/// its own stdin, null unless the caller sets it, into the terminal.
pub(crate) fn install_on_a_terminal(root: &Path, stubs: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("python3");
    command
        .args([
            "-c",
            "import os, pty, sys\n\
             sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))",
        ])
        .arg(real_tool("bash"))
        .arg(installer_script())
        .args([
            "--binary",
            real_binary().to_str().expect("a UTF-8 path to the binary"),
        ])
        .args(args);
    in_the_checkout_without_installer_variables(&mut command);
    command
        .env("VOLTO_INSTALL_ROOT", root)
        .env("PATH", path_with_stubs(stubs));
    command
}
