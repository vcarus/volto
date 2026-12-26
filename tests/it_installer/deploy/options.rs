//! The first-install options `deploy.sh` passes on to the installer, `--interactive` and the timer
//! question it asks itself, and the refusal of an option the release's installer does not know.

use super::*;

/// The installer's new options, as an operator would pass them to `deploy.sh`.
const NEW_OPTIONS: [&str; 9] = [
    "--ml-dsa",
    "--obfuscation-key",
    "--fec",
    "--session-auth",
    "--sni-gate",
    "--require-ech",
    "--ech-public-name",
    "public.example",
    "--interactive",
];

/// A dry run of a first install names the options the installer would get, in the order given, and
/// asks nothing: it opens no terminal.
#[test]
fn a_dry_run_names_the_options_the_installer_would_get() {
    let root = install_root("dry-run-options");
    let mut args = vec!["--dry-run", "--tag", "v0.2.4", "--sni", "volto.test"];
    args.extend_from_slice(&NEW_OPTIONS);

    let output = run_deploy(&root, &args);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output),
        "dry-run: would install v0.2.4 (missing: config unit)\n\
         dry-run: install-selfsigned.sh would get: --sni volto.test --ml-dsa --obfuscation-key \
         --fec --session-auth --sni-gate --require-ech --ech-public-name public.example --interactive\n"
    );
}

/// On an installed host `--interactive` asks nothing, says so, and the run decides as one without
/// it.
#[test]
fn interactive_on_an_installed_host_asks_nothing() {
    let root = install_root("interactive-installed");
    plant_binary(&root, "0.2.3");
    plant_config(&root);
    plant_unit(&root);

    let output = run_deploy(&root, &["--dry-run", "--tag", "v0.2.4", "--interactive"]);

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        stdout.contains("--interactive asks nothing here")
            && stdout.ends_with("dry-run: would update 0.2.3 -> v0.2.4\n"),
        "{stdout}"
    );
}

/// Runs a first install of [`UNSIGNED_TAG`] on `host` with `args` and the terminal file `answers`,
/// and returns the run and what it wrote to the terminal after the answers.
fn first_install(host: &Host, args: &[&str], answers: &str) -> (Output, String) {
    let terminal = host.logs.join("terminal");
    fs::write(&terminal, answers).expect("the terminal file must be writable");
    let output = host.run_command(
        host.command()
            .args(["--allow-unsigned", "--tag", UNSIGNED_TAG])
            .args(args)
            .env("VOLTO_TTY", &terminal),
    );
    let text = fs::read_to_string(&terminal).expect("the terminal file must be readable");
    let written = text
        .strip_prefix(answers)
        .unwrap_or_else(|| panic!("the answers must stay at the start of the file:\n{text}"))
        .to_owned();
    (output, written)
}

/// The new options and `--interactive` reach the bundled installer as given, and `deploy.sh` asks
/// its own question, the timer, first. Its answer decides the timer: no leaves it off, and Enter
/// takes the default, which is on. With `--enable-timer` the question is not asked.
#[test]
fn the_options_reach_the_installer_and_the_timer_question_is_asked_here() {
    let timer = |host: &Host| {
        host.root
            .join("etc/systemd/system/volto-deploy.timer")
            .exists()
    };
    for (name, args, answers, asked, enabled) in [
        ("options-timer-no", &[][..], "no\n", true, false),
        ("options-timer-enter", &[][..], "\n", true, true),
        (
            "options-timer-given",
            &["--enable-timer"][..],
            "",
            false,
            true,
        ),
    ] {
        let host = Host::new(name, Service::ComesUp);
        host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);
        let mut all = args.to_vec();
        all.extend_from_slice(&NEW_OPTIONS);

        let (output, written) = first_install(&host, &all, answers);

        assert!(
            output.status.success(),
            "{name}: {}{}",
            stdout_of(&output),
            stderr_of(&output)
        );
        let installer = host.calls("installer");
        assert!(
            installer.lines().count() == 1
                && installer.ends_with(&format!(" {}\n", NEW_OPTIONS.join(" "))),
            "{name}: the installer must run once with the options: {installer:?}"
        );
        assert_eq!(
            written.contains("Enable the daily update timer? [yes]: "),
            asked,
            "{name}: {written:?}"
        );
        assert_eq!(timer(&host), enabled, "{name}: {}", stdout_of(&output));
    }
}

/// `deploy.sh` from the repository can meet a release whose installer does not know an option.
/// That installer would refuse it after its whole usage text, so `deploy.sh` reads the installer's
/// `--help` first and refuses the option by name, before the timer question and before anything
/// is installed. An option the installer lists goes through.
#[test]
fn an_option_the_releases_installer_does_not_know_is_refused_before_anything_is_installed() {
    for option in [
        "--ml-dsa",
        "--obfuscation-key",
        "--fec",
        "--session-auth",
        "--sni-gate",
        "--require-ech",
        "--interactive",
    ] {
        let host = Host::new(&format!("old-installer{option}"), Service::ComesUp);
        host.publish_with_installer(
            UNSIGNED_TAG,
            Candidate::LoadsTheConfig,
            0o755,
            "x86_64-unknown-linux-musl",
            Installer::V2_3_1,
        );

        let (output, written) = first_install(&host, &["--sni", "volto.test", option], "");

        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{option}: {}", stdout_of(&output));
        assert!(
            stderr.contains(&format!(
                "the installer in {UNSIGNED_TAG} does not know {option}, so nothing was installed"
            )),
            "{option}: {stderr}"
        );
        assert_eq!(
            host.calls("installer"),
            "",
            "{option}: the installer must not run"
        );
        assert_eq!(written, "", "{option}: nothing may be asked");
        assert!(!host.bin().exists() && !host.unit().exists(), "{option}");
        assert_eq!(host.calls("systemctl"), "", "{option}");
    }

    let host = Host::new("old-installer-known", Service::ComesUp);
    host.publish_with_installer(
        UNSIGNED_TAG,
        Candidate::LoadsTheConfig,
        0o755,
        "x86_64-unknown-linux-musl",
        Installer::V2_3_1,
    );
    let output = host.run(&[
        "--allow-unsigned",
        "--tag",
        UNSIGNED_TAG,
        "-s",
        "volto.test",
        "--ech-public-name",
        "public.example",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        host.calls("installer")
            .ends_with(" -s volto.test --ech-public-name public.example\n"),
        "{}",
        host.calls("installer")
    );
}

/// The installer of v2.7.0 knows `--obfuscation-key` and not `--fec`, and its usage text has
/// descriptions beside the options. `--fec` with `--obfuscation-key` is refused by name, before the
/// installer runs and before anything is installed, and `--obfuscation-key` alone goes through.
#[test]
fn fec_is_refused_with_an_installer_that_knows_the_key_option_only() {
    let host = Host::new("v2.7.0-installer-fec", Service::ComesUp);
    host.publish_with_installer(
        UNSIGNED_TAG,
        Candidate::LoadsTheConfig,
        0o755,
        "x86_64-unknown-linux-musl",
        Installer::V2_7_0,
    );

    let (output, written) = first_install(
        &host,
        &["--sni", "volto.test", "--obfuscation-key", "--fec"],
        "",
    );

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains(&format!(
            "the installer in {UNSIGNED_TAG} does not know --fec, so nothing was installed"
        )),
        "{stderr}"
    );
    assert_eq!(host.calls("installer"), "", "the installer must not run");
    assert_eq!(written, "", "nothing may be asked");
    assert!(!host.bin().exists() && !host.unit().exists());
    assert_eq!(host.calls("systemctl"), "");

    let host = Host::new("v2.7.0-installer-key", Service::ComesUp);
    host.publish_with_installer(
        UNSIGNED_TAG,
        Candidate::LoadsTheConfig,
        0o755,
        "x86_64-unknown-linux-musl",
        Installer::V2_7_0,
    );
    let output = host.run(&[
        "--allow-unsigned",
        "--tag",
        UNSIGNED_TAG,
        "-s",
        "volto.test",
        "--obfuscation-key",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        host.calls("installer")
            .ends_with(" -s volto.test --obfuscation-key\n"),
        "{}",
        host.calls("installer")
    );
}

/// `--interactive` on a first install without a terminal is refused before anything is downloaded.
#[test]
fn interactive_without_a_terminal_is_refused_before_the_download() {
    let host = Host::new("interactive-no-terminal", Service::ComesUp);
    host.publish(UNSIGNED_TAG, Candidate::LoadsTheConfig);

    let output = host.run_command(
        host.command()
            .args(["--allow-unsigned", "--tag", UNSIGNED_TAG, "--interactive"])
            .env("VOLTO_TTY", host.logs.join("no-such-directory/terminal")),
    );

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("--interactive needs a terminal"),
        "{stderr}"
    );
    assert_eq!(host.calls("curl"), "", "nothing may be downloaded");
    assert_eq!(host.calls("installer"), "");
}
