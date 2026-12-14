//! The stand-in host for runs of the real install path: `Host`, the service it runs and the release
//! candidates it publishes.

use super::*;

// ---------------------------------------------------------------------------
// The install path, end to end
// ---------------------------------------------------------------------------

/// The release the end-to-end runs install by name. It is from before signing, so
/// `--allow-unsigned` applies to it and no release key is needed.
pub(crate) const UNSIGNED_TAG: &str = "v1.3.7";

/// The archive of [`UNSIGNED_TAG`] that an x86_64 host downloads.
pub(crate) const UNSIGNED_ARCHIVE: &str = "volto-1.3.7-x86_64-unknown-linux-musl.tar.gz";

/// The version the planted install reports.
pub(crate) const INSTALLED_VERSION: &str = "1.3.6";

/// How the stand-in `systemctl` answers for the volto service.
#[derive(Clone, Copy)]
pub(crate) enum Service {
    /// `restart` succeeds and the service is active afterwards.
    ComesUp,
    /// `restart` fails, which ends the run inside the swap window.
    RestartFails,
    /// `restart` succeeds and the health check finds the service inactive.
    DiesAfterRestart,
    /// The first `daemon-reload` sends the named signal to the script, as a Ctrl-C, a dropped SSH
    /// session or a stop of the timer's service does, before the restart is issued. Everything else
    /// succeeds.
    InterruptedBeforeRestart(&'static str),
    /// Every `restart volto` sends the named signal to the script and then succeeds, as systemd
    /// finishes a restart job whose `systemctl` is gone. The rollback's own restart is signalled
    /// too.
    InterruptedDuringRestart(&'static str),
}

/// How the binary inside a published release answers `--check-config`.
///
/// Every candidate records the `RUST_LOG` its check ran with, or `<unset>`, one line per check, in
/// `logs/check-rust-log`.
#[derive(Clone, Copy)]
pub(crate) enum Candidate {
    LoadsTheConfig,
    RefusesTheConfig,
    /// Loads the config, and refuses `RUST_LOG=quinn=debug` with the real binary's message, as the
    /// real rule does (`it_cli` holds the real binary to that refusal).
    RefusesASilencingRustLog,
    /// Runs, and predates `--check-config`: its `--help` exits 0 and names no such flag, and any
    /// other argument is a usage error.
    PredatesTheFlag,
    /// A file the kernel refuses to execute, as it refuses a binary of another architecture: an ELF
    /// header and then text.
    CannotBeExecuted,
    /// A script whose interpreter does not exist.
    HasNoInterpreter,
}

/// How the stand-in installer inside a published release answers `--help`, which `deploy.sh` reads
/// for the options it is about to pass on.
#[derive(Clone, Copy)]
pub(crate) enum Installer {
    /// With the usage text of the checkout's installer.
    Current,
    /// With the options of the installer in release v2.3.1, the last one before `--ml-dsa`,
    /// `--obfuscation-key`, `--sni-gate`, `--require-ech` and `--interactive`.
    V2_3_1,
    /// With the options of the installer in release v2.7.0, the last one before `--fec`.
    V2_7_0,
}

/// How the stand-in server answers a request for one file, in place of serving it.
#[derive(Clone, Copy)]
pub(crate) enum Answer {
    /// An HTTP status of 400 or above, after which curl with `-f` ends with status 22.
    Status(u16),
    /// No answer at all, after which curl ends with status 7, its status for a refused connection.
    Nothing,
}

/// The option lines of the usage text of `script/install-selfsigned.sh` in release v2.3.1, without
/// their descriptions.
const V2_3_1_INSTALLER_OPTIONS: &str = "  -b, --binary PATH\n  -s, --sni NAME\n  -p, --port PORT\n  \
     -u, --username NAME\n  -w, --password PASS\n  -e, --ech-public-name NAME\n  -f, --force\n      \
     --replace-binary\n      --print-config\n      --check-config\n  -h, --help";

/// The option lines of the usage text of `script/install-selfsigned.sh` in release v2.7.0, each with
/// the first line of its description. The installer knows `--obfuscation-key` there and not `--fec`.
const V2_7_0_INSTALLER_OPTIONS: &str = r"  -b, --binary PATH    volto binary to install   (default: ./target/release/volto)
  -s, --sni NAME       certificate name and SNI; a host name: letters,
  -p, --port PORT      UDP port to listen on     (default: 443, and on a host
  -u, --username NAME  proxy username            (default: surge)
  -w, --password PASS  proxy password            (default: generated)
  -e, --ech-public-name NAME
      --require-ech    also drop every handshake without ECH on a first install:
      --sni-gate       also turn on the SNI gate on a first install: write
      --ml-dsa         also generate an ML-DSA certificate for the certificate
      --obfuscation-key
  -i, --interactive    on a first install, ask for every choice that neither
  -f, --force          regenerate the certificate even if one exists, under
      --replace-binary on a host that already has /etc/volto/config.toml,
      --print-config   print the config that would be generated, then exit
      --check-config   generate the config this run would install and ask the
  -h, --help           show this help";

/// A host for a run of the real install path of `script/deploy.sh`.
///
/// `root` is `VOLTO_DEPLOY_ROOT`. `stubs` holds the commands that need root, a Linux host, systemd
/// or the network: `id` reports root, `uname` reports an x86_64 Linux host, `chown` records its
/// arguments in `logs` and changes nothing, `sleep` returns at once, `sha256sum` runs `shasum`, and
/// `systemctl` and `curl` record their arguments in `logs`. `curl` serves the files under
/// `release/<tag>/` by the last two parts of the URL it is asked for, and answers the
/// latest-release lookup with the URL in `logs/latest`. A file that is not there is answered with
/// 404, and [`Host::answer`] sets another answer for one file. It fails as real curl with `-f`
/// fails, with status 22 after an HTTP error and status 7 without an answer, and it writes
/// `%{http_code}` and `%{url_effective}` of `-w` as real curl does. Everything else the script
/// runs is the host's own: `install`, `tar`, `mktemp`, `cmp`, `readlink`, `awk` and `bash`.
pub(crate) struct Host {
    /// Holds the tree the paths below are in.
    pub(crate) _base: Scratch,
    pub(crate) root: PathBuf,
    pub(crate) stubs: PathBuf,
    pub(crate) release: PathBuf,
    pub(crate) staging: PathBuf,
    pub(crate) logs: PathBuf,
    /// `TMPDIR` for the run, so a test can see what the run left behind.
    pub(crate) tmp: PathBuf,
}

impl Host {
    pub(crate) fn new(name: &str, service: Service) -> Host {
        let base = scratch_tree(
            "deploy",
            &format!("e2e-{name}"),
            &[
                "root/usr/local/bin",
                "root/usr/local/sbin",
                "root/etc/volto",
                "root/etc/systemd/system",
                "root/run",
                "stubs",
                "release",
                "staging",
                "logs",
                "tmp",
            ],
        );
        let host = Host {
            root: base.join("root"),
            stubs: base.join("stubs"),
            release: base.join("release"),
            staging: base.join("staging"),
            logs: base.join("logs"),
            tmp: base.join("tmp"),
            _base: base,
        };

        // `id -u volto` answers the uid in `logs/volto-uid`, or a uid no file here belongs to, so
        // the ownership migration finds nothing to move unless a test asks for it.
        write_executable(
            &host.stubs.join("id"),
            &format!(
                "#!/bin/sh\n\
                 if [ \"$*\" = '-u volto' ]; then cat '{uid}' 2>/dev/null || echo 2147483646; exit 0; fi\n\
                 echo 0\n",
                uid = host.logs.join("volto-uid").display(),
            ),
        );
        write_executable(
            &host.stubs.join("chown"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                host.logs.join("chown").display()
            ),
        );
        write_executable(
            &host.stubs.join("uname"),
            "#!/bin/sh\ncase \"$1\" in -m) echo x86_64 ;; *) echo Linux ;; esac\n",
        );
        write_executable(&host.stubs.join("sleep"), "#!/bin/sh\nexit 0\n");
        write_executable(
            &host.stubs.join("sha256sum"),
            "#!/bin/sh\nexec shasum -a 256 \"$@\"\n",
        );

        let (restart, active) = match service {
            Service::RestartFails => (1, 0),
            Service::DiesAfterRestart => (0, 1),
            Service::ComesUp
            | Service::InterruptedBeforeRestart(_)
            | Service::InterruptedDuringRestart(_) => (0, 0),
        };
        // The stand-in is run by the script's own shell, so `$PPID` is the script.
        let interrupt = match service {
            Service::InterruptedBeforeRestart(signal) => format!(
                "[ \"$*\" = daemon-reload ] && [ ! -e '{marker}' ] && : > '{marker}' && kill -{signal} \"$PPID\"\n",
                marker = host.logs.join("interrupted").display(),
            ),
            Service::InterruptedDuringRestart(signal) => {
                format!("[ \"$*\" = 'restart volto' ] && kill -{signal} \"$PPID\"\n")
            }
            _ => String::new(),
        };
        // `show` is a query, recorded apart from the calls that act on the service so that every
        // sequence asserted below stays the sequence of actions. It answers the unit's Environment=
        // words from `logs/unit-environment` and its EnvironmentFile= list from
        // `logs/unit-environment-files`, empty when the file is absent. A unit's LoadState is the
        // text of `logs/load-state` when a test wrote one. Otherwise it is what systemd 255 says of
        // the file under the root: `bad-setting` for a `Type=oneshot` service that sets
        // `RestartForceExitStatus=`, `not-found` for no file, and `loaded` for any other.
        write_executable(
            &host.stubs.join("systemctl"),
            &format!(
                "#!/bin/sh\n\
                 case \"$*\" in\n\
                 \x20 'show -p Environment --value volto') printf '%s\\n' \"$*\" >> '{shown}'; cat '{environment}' 2>/dev/null; exit 0 ;;\n\
                 \x20 'show -p EnvironmentFiles --value volto') printf '%s\\n' \"$*\" >> '{shown}'; cat '{files}' 2>/dev/null; exit 0 ;;\n\
                 \x20 'show -p LoadState --value '*)\n\
                 \x20   printf '%s\\n' \"$*\" >> '{shown}'\n\
                 \x20   [ ! -f '{forced}' ] || {{ cat '{forced}'; exit 0; }}\n\
                 \x20   file='{units}'/\"$5\"\n\
                 \x20   if [ ! -f \"$file\" ]; then echo not-found\n\
                 \x20   elif grep -qx 'Type=oneshot' \"$file\" && grep -q '^RestartForceExitStatus=' \"$file\"; then echo bad-setting\n\
                 \x20   else echo loaded; fi\n\
                 \x20   exit 0 ;;\n\
                 esac\n\
                 printf '%s\\n' \"$*\" >> '{log}'\n\
                 {interrupt}\
                 case \"$*\" in\n\
                 \x20 'restart volto') exit {restart} ;;\n\
                 \x20 'is-active --quiet volto') exit {active} ;;\n\
                 \x20 'is-active volto') [ {active} -eq 0 ] && echo active || echo failed; exit {active} ;;\n\
                 esac\n\
                 exit 0\n",
                log = host.logs.join("systemctl").display(),
                shown = host.logs.join("systemctl-show").display(),
                environment = host.logs.join("unit-environment").display(),
                files = host.logs.join("unit-environment-files").display(),
                forced = host.logs.join("load-state").display(),
                units = host.root.join("etc/systemd/system").display(),
            ),
        );
        write_executable(
            &host.stubs.join("curl"),
            &format!(
                "#!/bin/sh\n\
                 out= write= url= connect= max=\n\
                 while [ $# -gt 0 ]; do\n\
                 \x20 case \"$1\" in\n\
                 \x20   -o) out=\"$2\"; shift 2 ;;\n\
                 \x20   -w) write=\"$2\"; shift 2 ;;\n\
                 \x20   --connect-timeout) connect=\"$2\"; shift 2 ;;\n\
                 \x20   --max-time) max=\"$2\"; shift 2 ;;\n\
                 \x20   --retry|--retry-max-time) shift 2 ;;\n\
                 \x20   -*) shift ;;\n\
                 \x20   *) url=\"$1\"; shift ;;\n\
                 \x20 esac\n\
                 done\n\
                 if [ -z \"$connect\" ] || [ -z \"$max\" ]; then\n\
                 \x20 printf '%s\\n' \"$url\" >> '{unbounded}'\n\
                 \x20 echo \"curl stand-in: $url is fetched without --connect-timeout and --max-time\" >&2\n\
                 \x20 exit 2\n\
                 fi\n\
                 printf '%s\\n' \"$url\" >> '{log}'\n\
                 case \"$url\" in\n\
                 \x20 */releases/latest) file='{latest}' ;;\n\
                 \x20 *) tag=\"${{url%/*}}\"; file='{release}'/\"${{tag##*/}}/${{url##*/}}\" ;;\n\
                 esac\n\
                 answer=\n\
                 [ ! -f '{answers}'/\"${{url##*/}}\" ] || answer=\"$(cat '{answers}'/\"${{url##*/}}\")\"\n\
                 if [ -z \"$answer\" ]; then\n\
                 \x20 if [ -f \"$file\" ]; then answer=200; else answer=404; fi\n\
                 fi\n\
                 effective=\"$url\"\n\
                 if [ \"$answer\" = 200 ]; then\n\
                 \x20 case \"$url\" in\n\
                 \x20   */releases/latest) effective=\"$(cat \"$file\")\" ;;\n\
                 \x20   *) cp \"$file\" \"$out\" ;;\n\
                 \x20 esac\n\
                 fi\n\
                 code=\"$answer\"\n\
                 [ \"$answer\" != none ] || code=000\n\
                 [ -z \"$write\" ] || printf '%s' \"$write\" | sed -e \"s|%{{http_code}}|$code|g\" -e \"s|%{{url_effective}}|$effective|g\"\n\
                 case \"$answer\" in\n\
                 \x20 200) exit 0 ;;\n\
                 \x20 none) echo \"curl: (7) Failed to connect: the stand-in server does not answer\" >&2; exit 7 ;;\n\
                 \x20 *) echo \"curl: (22) The requested URL returned error: $answer\" >&2; exit 22 ;;\n\
                 esac\n",
                log = host.logs.join("curl").display(),
                unbounded = host.logs.join("curl-unbounded").display(),
                latest = host.logs.join("latest").display(),
                release = host.release.display(),
                answers = host.logs.join("answers").display(),
            ),
        );
        host
    }

    pub(crate) fn bin(&self) -> PathBuf {
        self.root.join("usr/local/bin/volto")
    }

    pub(crate) fn unit(&self) -> PathBuf {
        self.root.join("etc/systemd/system/volto.service")
    }

    pub(crate) fn installed_script(&self) -> PathBuf {
        self.root.join("usr/local/sbin/volto-deploy")
    }

    /// Plants an install of [`INSTALLED_VERSION`] with its config and unit.
    pub(crate) fn plant_install(&self) {
        plant_binary(&self.root, INSTALLED_VERSION);
        plant_config(&self.root);
        plant_unit(&self.root);
    }

    /// Publishes `tag` for x86_64 without a signature: the archive, with a binary that answers
    /// `--check-config` as `candidate` says, and the `SHA256SUMS` that lists it. Returns the
    /// binary's text.
    pub(crate) fn publish(&self, tag: &str, candidate: Candidate) -> String {
        self.publish_with_mode(tag, candidate, 0o755)
    }

    /// [`Host::publish`], with the binary in the archive at `mode`.
    pub(crate) fn publish_with_mode(&self, tag: &str, candidate: Candidate, mode: u32) -> String {
        self.publish_for(tag, candidate, mode, "x86_64-unknown-linux-musl")
    }

    /// [`Host::publish_with_mode`], with the archive built for `target`.
    pub(crate) fn publish_for(
        &self,
        tag: &str,
        candidate: Candidate,
        mode: u32,
        target: &str,
    ) -> String {
        self.publish_with_installer(tag, candidate, mode, target, Installer::Current)
    }

    /// [`Host::publish_for`], with the stand-in installer answering `--help` as `installer` says.
    pub(crate) fn publish_with_installer(
        &self,
        tag: &str,
        candidate: Candidate,
        mode: u32,
        target: &str,
        installer: Installer,
    ) -> String {
        let version = tag.trim_start_matches('v');
        let name = format!("volto-{version}-{target}");
        let unpacked = self.staging.join(&name);
        fs::create_dir_all(unpacked.join("script")).expect("the staging tree must be creatable");

        let verdict = match candidate {
            Candidate::LoadsTheConfig
            | Candidate::PredatesTheFlag
            | Candidate::CannotBeExecuted
            | Candidate::HasNoInterpreter => "echo \"$3 loads\"; exit 0".to_owned(),
            Candidate::RefusesTheConfig => {
                "echo \"error: failed to parse config file $3: unknown field\" >&2; exit 1"
                    .to_owned()
            }
            Candidate::RefusesASilencingRustLog => {
                "if [ \"${RUST_LOG-}\" = quinn=debug ]; then \
                 echo 'Error: RUST_LOG = \"quinn=debug\" turns off the log lines of this server' >&2; \
                 exit 1; fi; echo \"$3 loads\"; exit 0"
                    .to_owned()
            }
        };
        let verdict = format!(
            "printf '%s\\n' \"${{RUST_LOG-<unset>}}\" >> '{}'; {verdict}",
            self.logs.join("check-rust-log").display()
        );
        let binary = match candidate {
            Candidate::PredatesTheFlag => format!(
                "#!/bin/sh\n\
                 # the binary inside the {tag} archive, from before --check-config\n\
                 case \"$1\" in\n\
                 \x20 --version) echo \"volto {version}\" ;;\n\
                 \x20 --help) echo 'Usage: volto [OPTIONS]' ;;\n\
                 \x20 *) echo \"error: unexpected argument '$1' found\" >&2; exit 2 ;;\n\
                 esac\n"
            ),
            // The ELF magic, a 64-bit little-endian header and the x86_64 machine, then text: the
            // NUL on the first line makes the shell read it as a binary, and the kernel refuses the
            // format.
            Candidate::CannotBeExecuted => format!(
                "\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0\n\
                 the binary inside the {tag} archive, which this host cannot execute\n"
            ),
            Candidate::HasNoInterpreter => format!(
                "#!/nonexistent/volto-interpreter\n\
                 # the binary inside the {tag} archive, for an interpreter this host lacks\n"
            ),
            _ => format!(
                "#!/bin/sh\n\
                 # the binary inside the {tag} archive\n\
                 case \"$1\" in\n\
                 \x20 --version) echo \"volto {version}\" ;;\n\
                 \x20 --help) echo '      --check-config  Load the configuration and exit' ;;\n\
                 \x20 --check-config) {verdict} ;;\n\
                 esac\n"
            ),
        };
        write_executable(&unpacked.join("volto"), &binary);
        fs::set_permissions(unpacked.join("volto"), fs::Permissions::from_mode(mode))
            .expect("the binary's mode must be settable");
        write_executable(
            &unpacked.join("script/deploy.sh"),
            "#!/bin/sh\n# the copy of deploy.sh inside the release archive\nexit 1\n",
        );
        fs::write(
            unpacked.join("script/masque.service"),
            "# the unit inside the release archive\n",
        )
        .expect("the unit must be writable");
        // `--help` is a question `deploy.sh` asks before the run, so it is answered and not
        // recorded: the log holds the runs.
        let help = match installer {
            Installer::Current => format!(
                "exec bash '{}' --help",
                repo_root().join("script/install-selfsigned.sh").display()
            ),
            Installer::V2_3_1 => format!("printf '%s\\n' '{V2_3_1_INSTALLER_OPTIONS}'; exit 0"),
            Installer::V2_7_0 => format!("printf '%s\\n' '{V2_7_0_INSTALLER_OPTIONS}'; exit 0"),
        };
        write_executable(
            &unpacked.join("script/install-selfsigned.sh"),
            &format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = --help ]; then {help}; fi\n\
                 printf 'VOLTO_INSTALL_ROOT=%s %s\\n' \"$VOLTO_INSTALL_ROOT\" \"$*\" >> '{}'\n\
                 printf '%s\\n' \"$PASSWORD\" >> '{}'\n",
                self.logs.join("installer").display(),
                self.logs.join("installer-password").display()
            ),
        );

        let published = self.release.join(tag);
        fs::create_dir_all(&published).expect("the release directory must be creatable");
        let archive = published.join(format!("{name}.tar.gz"));
        let tar = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&self.staging)
            .arg(&name)
            // macOS tar would otherwise add AppleDouble entries for extended attributes.
            .env("COPYFILE_DISABLE", "1")
            .output()
            .expect("tar must be runnable");
        assert!(tar.status.success(), "tar failed: {}", stderr_of(&tar));
        fs::write(
            published.join("SHA256SUMS"),
            format!("{}  {name}.tar.gz\n", sha256_hex(&archive)),
        )
        .expect("the checksum list must be writable");

        binary
    }

    /// Signs the published `SHA256SUMS` of `tag` with a key made for this host, and returns that
    /// key's public half.
    pub(crate) fn sign_release(&self, tag: &str) -> String {
        let signer = generate_key(&self.logs, "test-signer");
        sign(
            &self.logs,
            "test-signer",
            SIGN_NAMESPACE,
            &self.release.join(tag).join("SHA256SUMS"),
        );
        signer
    }

    /// Replaces `tar` with a stand-in that records its arguments in `logs/tar` and runs the host's
    /// own.
    pub(crate) fn record_tar(&self) {
        write_executable(
            &self.stubs.join("tar"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
                self.logs.join("tar").display(),
                real_tool("tar").display()
            ),
        );
    }

    /// Makes the stand-in server give `answer` to every request whose URL ends in `/file`. The
    /// latest-release lookup is the file `latest`.
    pub(crate) fn answer(&self, file: &str, answer: Answer) {
        let answers = self.logs.join("answers");
        fs::create_dir_all(&answers).expect("the answers directory must be creatable");
        let text = match answer {
            Answer::Status(code) => {
                assert!(
                    code >= 400,
                    "the stand-in serves files only from the release tree"
                );
                code.to_string()
            }
            Answer::Nothing => "none".to_owned(),
        };
        fs::write(answers.join(file), text).expect("the answer must be writable");
    }

    /// Makes the latest-release lookup answer `tag`.
    pub(crate) fn mark_latest(&self, tag: &str) {
        fs::write(
            self.logs.join("latest"),
            format!("https://github.com/example/volto/releases/tag/{tag}"),
        )
        .expect("the latest marker must be writable");
    }

    /// A run of `script/deploy.sh` on this host: [`deploy`] with the stubs, the release page's
    /// repository and the run's `TMPDIR`.
    pub(crate) fn command(&self) -> Command {
        self.command_running(&deploy_script())
    }

    /// [`Host::command`], running the script at `script` in place of `script/deploy.sh`.
    pub(crate) fn command_running(&self, script: &Path) -> Command {
        let mut command = deploy_shell(&self.root, &self.stubs);
        command
            .arg(script)
            .env("REPO", "example/volto")
            .env("TMPDIR", &self.tmp);
        command
    }

    /// Writes a copy of `script/deploy.sh` whose `RELEASE_SIGNER` is `signer` and returns its path.
    /// Only the key's value differs from the script.
    pub(crate) fn script_trusting(&self, signer: &str) -> PathBuf {
        let script =
            fs::read_to_string(deploy_script()).expect("the deploy script must be readable");
        let assignment = script
            .lines()
            .find(|line| line.starts_with("RELEASE_SIGNER='"))
            .expect("the script must assign RELEASE_SIGNER");
        assert_eq!(
            script.matches(assignment).count(),
            1,
            "the key's assignment must appear once"
        );
        let copy = self.logs.join("deploy-trusting-the-test-key.sh");
        write_executable(
            &copy,
            &script.replace(assignment, &format!("RELEASE_SIGNER='{signer}'")),
        );
        copy
    }

    /// Makes `uname -m` answer `machine`.
    pub(crate) fn report_machine(&self, machine: &str) {
        write_executable(
            &self.stubs.join("uname"),
            &format!(
                "#!/bin/sh
case \"$1\" in -m) echo {machine} ;; *) echo Linux ;; esac\n"
            ),
        );
    }

    /// Runs `script/deploy.sh` on this host with `args`. Every fetch of the run carried
    /// `--connect-timeout` and `--max-time`: the stand-in `curl` refuses and records one that did
    /// not.
    pub(crate) fn run(&self, args: &[&str]) -> Output {
        self.run_command(self.command().args(args))
    }

    /// Runs `command`, one [`Host::command`] with more set, as [`Host::run`] does.
    pub(crate) fn run_command(&self, command: &mut Command) -> Output {
        let output = run_within_deadline(command);
        let unbounded = self.calls("curl-unbounded");
        assert!(
            unbounded.is_empty(),
            "script/deploy.sh fetched without --connect-timeout and --max-time:\n{unbounded}"
        );
        output
    }

    /// Makes `systemctl show -p Environment --value volto` answer `words`.
    pub(crate) fn set_unit_environment(&self, words: &str) {
        fs::write(self.logs.join("unit-environment"), format!("{words}\n"))
            .expect("the unit's environment must be writable");
    }

    /// Makes `systemctl show -p LoadState` answer `state` for every unit.
    pub(crate) fn set_load_state(&self, state: &str) {
        fs::write(self.logs.join("load-state"), format!("{state}\n"))
            .expect("the load state must be writable");
    }

    /// What one stub recorded, one call per line.
    pub(crate) fn calls(&self, stub: &str) -> String {
        fs::read_to_string(self.logs.join(stub)).unwrap_or_default()
    }

    /// Makes `id -u volto` answer `uid`.
    pub(crate) fn set_volto_uid(&self, uid: u32) {
        fs::write(self.logs.join("volto-uid"), format!("{uid}\n"))
            .expect("the uid answer must be writable");
    }
}

/// The permission bits of `path`, without following a final symbolic link.
pub(crate) fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .permissions()
        .mode()
        & 0o7777
}
