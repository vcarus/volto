//! The stand-ins the install path runs against: the root stubs, the one stand-in `systemctl`, the
//! argv recorders, and the pty runner for the terminal reports.

use super::*;

/// Writes, in `dir`, a recorder for each of `tools` that appends the tool's name and arguments to
/// `dir/argv.log` and then runs it: the stand-in of the same name in `stubs` when there is one, the
/// host's tool otherwise. Returns `dir`, which a run then uses as its whole `PATH`.
///
/// `dir` and `stubs` must be siblings and `stubs` must be called `stubs`. A recorder finds both
/// from its own path with shell expansions alone, since `PATH` holds nothing but the recorders, so
/// its text is the same in every test. It runs a stand-in by the path `stubs.join(tool)` names, so
/// the paths a stand-in hands to a recorded `cat` are the test's own paths.
pub(crate) fn plant_argv_recorders(dir: &Path, stubs: &Path, tools: &[&str]) -> PathBuf {
    assert_eq!(
        Some(stubs),
        dir.parent().map(|parent| parent.join("stubs")).as_deref(),
        "the recorders find the stand-ins as their sibling directory `stubs`"
    );
    fs::create_dir_all(dir).expect("the recorder directory must be creatable");
    for tool in tools {
        let target = if stubs.join(tool).is_file() {
            format!("\"${{0%/*/*}}/stubs/{tool}\"")
        } else {
            format!("'{}'", real_tool(tool).display())
        };
        write_shared_executable(
            &dir.join(tool),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"{tool} $*\" >> \"${{0%/*}}/argv.log\"\nexec {target} \"$@\"\n"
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
///
/// Every stand-in here is written with [`write_shared_executable`] and finds its log beside itself
/// through `${0%/*}`. `fail_at` stays in the text of `mv`: the tests use five values of it.
pub(crate) fn plant_root_stubs(root: &Path, fail_at: usize, service_status: &str) -> PathBuf {
    let dir = root.join("stubs");
    fs::create_dir_all(&dir).expect("the stub directory must be creatable");

    write_shared_executable(
        &dir.join("id"),
        "#!/bin/sh\nif [ \"$#\" -eq 1 ] && [ \"$1\" = -u ]; then echo 0; fi\nexit 0\n",
    );
    plant_systemctl(&dir, Service::steady(service_status));
    write_shared_executable(&dir.join("sleep"), "#!/bin/sh\nexit 0\n");
    write_shared_executable(&dir.join("apt-get"), "#!/bin/sh\nexit 0\n");
    write_shared_executable(
        &dir.join("chown"),
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${0%/*}/chown.log\"\n",
    );
    write_shared_executable(
        &dir.join("install"),
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"${{0%/*}}/install.log\"\n\
             skip=\n\
             for arg do\n\
             \x20 shift\n\
             \x20 if [ -n \"$skip\" ]; then skip=; continue; fi\n\
             \x20 case \"$arg\" in -o|-g) skip=1; continue ;; esac\n\
             \x20 set -- \"$@\" \"$arg\"\n\
             done\n\
             exec '{}' \"$@\"\n",
            real_tool("install").display(),
        ),
    );
    write_shared_executable(
        &dir.join("mv"),
        &format!(
            "#!/bin/sh\n\
             count_file=\"${{0%/*}}/mv-calls\"\n\
             n=$(( $(cat \"$count_file\" 2>/dev/null || echo 0) + 1 ))\n\
             echo \"$n\" >\"$count_file\"\n\
             if [ \"$n\" -eq {fail_at} ]; then\n\
             \x20 echo \"mv stub: forced failure on call $n\" >&2\n\
             \x20 exit 1\n\
             fi\n\
             exec '{real}' \"$@\"\n",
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
/// `active` and 3 otherwise; the plain form prints the status and exits the same way.
/// `is-failed --quiet` exits 0 when the status is `failed` and 1 otherwise. `start` and `restart`
/// exit as `service` says, and every other call exits 0.
///
/// Its files are named from `${0%/*}`, and what `service` says stays in the text, so a test shares
/// the file with every other test that plants the same service.
pub(crate) fn plant_systemctl(stubs: &Path, service: Service<'_>) {
    let after_start = service.after_start.map_or(String::new(), |status| {
        format!("[ -e \"$dir/systemctl-started\" ] && status='{status}'\n")
    });
    let signal = service
        .signal
        .map_or(String::new(), |(call, signal, once)| {
            let once = if once {
                "[ ! -e \"$dir/systemctl-signalled\" ] && : > \"$dir/systemctl-signalled\" && "
            } else {
                ""
            };
            // The stand-in is run by the script's own shell, so `$PPID` is the script.
            format!("[ \"$*\" = '{call}' ] && {once}kill -{signal} \"$PPID\"\n")
        });
    write_shared_executable(
        &stubs.join("systemctl"),
        &format!(
            "#!/bin/sh\n\
             dir=${{0%/*}}\n\
             if [ \"$1\" = show ]; then\n\
             \x20 printf '%s\\n' \"$*\" >> \"$dir/systemctl-show.log\"\n\
             \x20 [ \"$3\" = Environment ] && cat \"$dir/unit-environment\" 2>/dev/null\n\
             \x20 [ \"$3\" = EnvironmentFiles ] && cat \"$dir/unit-environment-files\" 2>/dev/null\n\
             \x20 exit 0\n\
             fi\n\
             printf '%s\\n' \"$*\" >> \"$dir/systemctl.log\"\n\
             {signal}\
             status='{status}'\n\
             {after_start}\
             case \"$1\" in\n\
             \x20 start) : > \"$dir/systemctl-started\"; exit {start} ;;\n\
             \x20 restart) : > \"$dir/systemctl-started\"; exit {restart} ;;\n\
             \x20 is-active)\n\
             \x20   [ \"$2\" = --quiet ] || echo \"$status\"\n\
             \x20   [ \"$status\" = active ] || exit 3\n\
             \x20   exit 0 ;;\n\
             \x20 is-failed)\n\
             \x20   [ \"$status\" = failed ] || exit 1\n\
             \x20   exit 0 ;;\n\
             esac\n\
             exit 0\n",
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

/// Whether a `python3` is on `PATH`. Panics on macOS or in CI so tests never silently skip there.
pub(crate) fn python3_on_path(test: &str) -> bool {
    match Command::new("python3").arg("--version").output() {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                !cfg!(target_os = "macos") && std::env::var_os("CI").is_none(),
                "{test}: python3 must be on PATH in CI and on macOS"
            );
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
