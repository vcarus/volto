//! The decisions a dry run reports, the refusals of arguments, and the `--check-config` question
//! put to a candidate.

use super::*;

/// Arguments the script refuses before anything privileged or networked is attempted, each with the
/// words that name what is wrong.
#[test]
fn arguments_that_cannot_be_acted_on_are_refused() {
    let root = install_root("refused-arguments");
    for (args, refusal) in [
        // Garbage flags, named back.
        (
            &["--definitely-not-a-flag"][..],
            "unknown option: --definitely-not-a-flag",
        ),
        // Caught before any download starts.
        (&["--tag"][..], "--tag needs a value"),
        // The shape check on the tag sits after the preflight, so only the dry run reaches it on a
        // dev host.
        (
            &["--dry-run", "--tag", "0.2.4"][..],
            "--tag expects the tag name as on the releases page",
        ),
        // Resolving "latest" is a network call, which a dry run never makes.
        (&["--dry-run"][..], "--dry-run needs --tag"),
        // `--force` puts a named release's bytes on the host, so it has to be told which release.
        (&["--force"][..], "--force needs --tag"),
        // An unsigned release is installed by name. Without a tag the run would resolve the latest
        // release, the path the timer takes, which must never accept a release without a signature.
        (&["--allow-unsigned"][..], "--allow-unsigned needs --tag"),
    ] {
        let output = run_deploy(&root, args);

        assert!(!output.status.success(), "{args:?} must be refused");
        assert!(
            stderr_of(&output).contains(refusal),
            "{args:?} must be refused with `{refusal}`: {}",
            stderr_of(&output)
        );
    }
}

/// `--tag` takes three numbers after the `v`, as a tag from the network must be, and a pre-release
/// suffix after them. A tag that only starts like one is refused before it reaches a URL.
#[test]
fn a_tag_is_taken_only_in_the_shape_of_a_release() {
    let root = install_root("tag-shape");
    for tag in ["v2.5.0/", "v2.5.0/../v2.4.0", "v2.5", "v2.5.0-", "v2.5.0x"] {
        let output = run_deploy(&root, &["--dry-run", "--tag", tag]);

        assert!(!output.status.success(), "{tag} must be refused");
        assert!(
            stderr_of(&output).contains("--tag expects the tag name as on the releases page"),
            "{tag}: {}",
            stderr_of(&output)
        );
    }
    for tag in ["v2.5.0", "v2.5.0-rc.1"] {
        let output = run_deploy(&root, &["--dry-run", "--tag", tag]);

        assert!(output.status.success(), "{tag}: {}", stderr_of(&output));
        assert!(
            stdout_of(&output).starts_with(&format!("dry-run: would install {tag} ")),
            "{tag}: {}",
            stdout_of(&output)
        );
    }
}

/// The gap `--force` closes: the version string is the whole convergence test, so a host reporting
/// the release's version keeps whatever binary it has.
///
/// A release deleted and published again under the same tag leaves exactly that. Without `--force`
/// the run is the no-op below; with it the same intact install is downloaded, verified and
/// installed again.
#[test]
fn an_intact_install_is_reinstalled_when_the_run_is_forced() {
    let root = install_root("forced-reinstall");
    plant_binary(&root, "0.2.4");
    plant_config(&root);
    plant_unit(&root);

    let output = run_deploy(&root, &["--dry-run", "--tag", "v0.2.4", "--force"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output),
        "dry-run: would reinstall v0.2.4
"
    );
}

/// The no-op that makes the daily timer safe: same version, config and unit in place, so nothing is
/// downloaded, installed or restarted.
#[test]
fn an_intact_install_of_the_release_version_is_left_alone() {
    let root = install_root("intact");
    plant_binary(&root, "0.2.4");
    plant_config(&root);
    plant_unit(&root);

    let output = run_deploy(&root, &["--dry-run", "--tag", "v0.2.4"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output),
        "dry-run: already deployed and intact (v0.2.4)\n"
    );
}

/// A deleted config must pull the run back onto the first-install path even though the version
/// already matches.
#[test]
fn a_missing_config_reinstalls_at_the_matching_version() {
    let root = install_root("missing-config");
    plant_binary(&root, "0.2.4");
    plant_unit(&root);

    let output = run_deploy(&root, &["--dry-run", "--tag", "v0.2.4"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output),
        "dry-run: would install v0.2.4 (missing: config)\n"
    );
}

/// A deleted unit, on the other hand, is the update path: the config is what tells the script an
/// install already exists.
#[test]
fn a_missing_unit_at_the_matching_version_is_an_update() {
    let root = install_root("missing-unit");
    plant_binary(&root, "0.2.4");
    plant_config(&root);

    let output = run_deploy(&root, &["--dry-run", "--tag", "v0.2.4"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output),
        "dry-run: would update 0.2.4 -> v0.2.4 (missing: unit)\n"
    );
}

/// The everyday path of a timered host: a newer release exists. The whole output is the decision,
/// with no downgrade advisory, since a warning printed on every timer tick is a warning nobody
/// reads.
#[test]
fn an_older_installed_version_becomes_an_update() {
    let root = install_root("older");
    plant_binary(&root, "0.2.3");
    plant_config(&root);
    plant_unit(&root);

    let output = run_deploy(&root, &["--dry-run", "--tag", "v0.2.4"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output),
        "dry-run: would update 0.2.3 -> v0.2.4\n"
    );
}

/// A downgrade is the incident path, and two of its hazards are invisible from the outside until
/// they bite.
///
/// The config file is never rewritten by anything here, so it may name keys the older binary
/// refuses outright, and an older volto rejects the whole file rather than the one key, so the
/// service simply does not start. And `--tag` pins nothing: the update timer resolves the latest
/// release, so a rollback left alone is undone on the next tick.
///
/// Both belong in front of the operator running the rollback, not in a document they are not
/// reading at the time.
#[test]
fn a_downgrade_says_what_bites_on_the_way_back() {
    let root = install_root("downgrade");
    plant_binary(&root, "0.5.1");
    plant_config(&root);
    plant_unit(&root);

    let output = run_deploy(&root, &["--dry-run", "--tag", "v0.4.4"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    for expected in [
        "0.5.1 -> 0.4.4 is a downgrade",
        // The config hazard, and the string to grep the journal for.
        "unknown field",
        // The timer hazard, and the command that holds the rollback.
        "volto-deploy.timer",
    ] {
        assert!(
            stdout.contains(expected),
            "a downgrade must warn about {expected}: {stdout}"
        );
    }

    // The advisory goes in front of the decision, which stays the last line and keeps its exact
    // shape.
    assert!(
        stdout.ends_with("dry-run: would update 0.5.1 -> v0.4.4\n"),
        "the decision must still be the last thing printed: {stdout}"
    );
}

/// A downgrade the candidate binary cannot survive is refused at the door rather than announced and
/// then attempted.
///
/// This is the D93 shape end to end, with the real binary as the judge: the config carries a key it
/// does not know, every table is `deny_unknown_fields`, so it refuses the whole file and would not
/// start. Saying so is only useful before the swap: afterwards the service is already down and the
/// automatic rollback restores the release the operator was trying to leave.
#[test]
fn a_candidate_that_cannot_load_this_hosts_config_is_refused_before_anything_moves() {
    let root = install_root("candidate-refuses");
    plant_binary(&root, "0.5.1");
    plant_loadable_config(&root, "\n[limits]\na_key_a_later_release_added = 2\n");
    plant_unit(&root);

    let output =
        run_deploy_with_candidate(&root, &real_binary(), &["--dry-run", "--tag", "v0.4.4"]);

    assert!(
        !output.status.success(),
        "an install that cannot come up must not be attempted: {}",
        stdout_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("unknown field"),
        "the candidate's own account of the refusal must reach the operator: {stderr}"
    );
    assert!(
        stderr.contains("at line "),
        "including the position, which is the only thread back to the key: {stderr}"
    );

    let stdout = stdout_of(&output);
    assert!(
        !stdout.contains("would update"),
        "the run must stop before the decision it would have acted on: {stdout}"
    );
}

/// The config check does not pass the script's `JOURNAL_STREAM` on.
///
/// Under the timer the script's own output goes to the journal, so systemd sets `JOURNAL_STREAM`
/// for it, and volto takes the variable alone as the cue to put a `<N>` priority before each line.
/// The check's output is captured and printed by the script, so the refusal would carry a literal
/// `<3>`. The run here sets the variable as the timer's service does, and the real binary refuses
/// the config.
#[test]
fn the_config_check_does_not_write_for_the_journal() {
    let root = install_root("candidate-journal");
    plant_binary(&root, "0.5.1");
    plant_loadable_config(&root, "\n[limits]\na_key_a_later_release_added = 2\n");
    plant_unit(&root);

    let output = run_within_deadline(
        deploy(&root, &root.join("stubs"))
            .args(["--dry-run", "--tag", "v0.4.4"])
            .env("VOLTO_DEPLOY_CANDIDATE", real_binary())
            .env("JOURNAL_STREAM", "8:12345"),
    );

    let stderr = stderr_of(&output);
    assert!(
        !output.status.success() && stderr.contains("Error: failed to parse config file"),
        "the real binary must refuse the planted config: {stderr}"
    );
    assert!(
        !stderr.contains("<3>"),
        "the captured refusal must carry no journal priority prefix: {stderr}"
    );
}

/// The other verdict: a configuration the candidate loads is not in the way, and the run carries on
/// to the decision it was going to make anyway.
#[test]
fn a_candidate_that_loads_the_config_lets_the_run_continue() {
    let root = install_root("candidate-accepts");
    plant_binary(&root, "0.5.1");
    plant_loadable_config(&root, "");
    plant_unit(&root);

    let output =
        run_deploy_with_candidate(&root, &real_binary(), &["--dry-run", "--tag", "v0.4.4"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("loads on volto 0.4.4"),
        "the run must say the config was checked and by which version: {stdout}"
    );
    assert!(
        stdout.ends_with("dry-run: would update 0.5.1 -> v0.4.4\n"),
        "the decision must still be the last thing printed: {stdout}"
    );
}

/// The branch that decides whether any of this can be trusted: a candidate from before the flag
/// existed.
///
/// Such a binary answers `--check-config` with clap's usage error, and reading that as "your
/// configuration is broken" would refuse every rollback to a release older than this one, the
/// opposite of what the check is for. So the flag is detected by name in the candidate's own
/// `--help` before it is used at all, and a candidate without it falls back to the downgrade
/// advisory. The stand-in fails loudly on an unknown argument, so an implementation that tried the
/// flag first would be caught here rather than on a host.
#[test]
fn a_candidate_that_predates_the_flag_falls_back_to_the_advisory() {
    let root = install_root("candidate-too-old");
    plant_binary(&root, "0.5.1");
    plant_loadable_config(&root, "\n[limits]\na_key_a_later_release_added = 2\n");
    plant_unit(&root);
    let candidate = plant_binary_without_the_flag(&root, "candidate-old");

    let output = run_deploy_with_candidate(&root, &candidate, &["--dry-run", "--tag", "v0.4.4"]);

    assert!(
        output.status.success(),
        "a candidate that cannot be asked must not be treated as a refusal: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        !stderr.contains("unexpected argument"),
        "the flag must never be tried on a binary whose help does not name it: {stderr}"
    );

    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("cannot be asked"),
        "the run must say why the config went unchecked: {stdout}"
    );
    assert!(
        stdout.contains("unknown field"),
        "and fall back to the advisory, which is all it has left: {stdout}"
    );
    assert!(
        stdout.ends_with("dry-run: would update 0.5.1 -> v0.4.4\n"),
        "the decision must still be the last thing printed: {stdout}"
    );
}

/// There is nothing to check before a first install: the file the check would read is the one the
/// installer is about to create.
#[test]
fn there_is_nothing_to_check_before_a_first_install() {
    let root = install_root("candidate-first-install");
    let output =
        run_deploy_with_candidate(&root, &real_binary(), &["--dry-run", "--tag", "v0.4.4"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output),
        "dry-run: would install v0.4.4 (missing: config unit)\n",
        "a first install has no configuration to check"
    );
}

/// `refresh_self` keeps the copy the timer executes in step with the release, and must do so
/// exactly once: a second run has nothing to copy.
#[test]
fn the_timer_copy_is_installed_once_and_then_left_alone() {
    let root = install_root("refresh-self");
    plant_binary(&root, "0.2.3");
    plant_config(&root);
    plant_unit(&root);

    let first = run_deploy(&root, &["--dry-run", "--enable-timer", "--tag", "v0.2.4"]);
    assert!(first.status.success(), "{}", stderr_of(&first));

    let installed = root.join("usr/local/sbin/volto-deploy");
    assert_eq!(
        fs::read(&installed).expect("the timer copy must exist"),
        fs::read(deploy_script()).expect("the script must be readable"),
        "the installed copy must be this script, byte for byte"
    );
    let mode = fs::metadata(&installed)
        .expect("the timer copy must be there")
        .permissions()
        .mode();
    assert_eq!(mode & 0o111, 0o111, "the timer copy must be executable");

    let first_out = stdout_of(&first);
    assert!(
        first_out.contains("installed this script as"),
        "the first run must say it installed itself: {first_out}"
    );
    assert!(
        first_out.ends_with("dry-run: would enable timer\n"),
        "the timer decision must be the last thing printed: {first_out}"
    );

    let second = run_deploy(&root, &["--dry-run", "--enable-timer", "--tag", "v0.2.4"]);
    assert!(second.status.success(), "{}", stderr_of(&second));
    let second_out = stdout_of(&second);
    assert!(
        !second_out.contains("installed this script as"),
        "an unchanged copy must not be reinstalled: {second_out}"
    );

    // And no systemd unit was written anywhere under the root.
    assert!(!root.join("etc/systemd/system/volto-deploy.timer").exists());
    assert!(
        !root
            .join("etc/systemd/system/volto-deploy.service")
            .exists()
    );
}

/// A dry run must not rewrite the root-owned installed copy of this script.
///
/// `refresh_self` installs the running copy over `/usr/local/sbin/volto-deploy`. The help text and
/// docs/deployment.md promise a dry run changes nothing, and that path is a root-owned system file.
///
/// The stubs make the assertion meaningful on any host. `install`, `cp` and `mv` record their
/// arguments and fail, so a regression cannot reach the real `/usr/local/sbin` whichever of them it
/// writes with. `cmp` fails, so the "already equal" early return cannot let the run pass for the
/// wrong reason. `readlink` resolves the script, which is what `refresh_self` needs to see a file.
#[test]
fn a_dry_run_does_not_rewrite_the_installed_script() {
    let dir = scratch_tree("deploy", "dry-run-timer", &["stubs"]);
    let stubs = dir.join("stubs");
    let marker = stubs.join("writes");

    for tool in ["install", "cp", "mv"] {
        write_executable(
            &stubs.join(tool),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"{tool} $*\" >> '{}'\nexit 1\n",
                marker.display()
            ),
        );
    }
    write_executable(&stubs.join("cmp"), "#!/bin/sh\nexit 1\n");
    write_executable(
        &stubs.join("readlink"),
        &format!("#!/bin/sh\necho '{}'\n", deploy_script().display()),
    );

    // No VOLTO_DEPLOY_ROOT: the paths are the host's own, which is the case under test.
    let output = run_within_deadline(deploy(&dir, &stubs).env_remove("VOLTO_DEPLOY_ROOT").args([
        "--dry-run",
        "--enable-timer",
        "--tag",
        "v0.2.4",
    ]));

    assert!(
        output.status.success(),
        "a dry run must succeed: {}",
        stderr_of(&output)
    );
    let stdout = stdout_of(&output);
    assert!(
        stdout.ends_with("dry-run: would enable timer\n"),
        "the timer decision must be the last thing printed: {stdout}"
    );
    assert!(
        !marker.exists() && !stdout.contains("installed this script as"),
        "a dry run tried to write the script over the system path; the stubs recorded:\n{}",
        fs::read_to_string(&marker).unwrap_or_default()
    );
}

/// The bootstrap one-liner from the release notes: piped into `bash`, `$0` is not a file. It must
/// be a quiet no-op.
///
/// `$0` is then the word `bash`. A file of that name in the working directory must not become the
/// copy the timer runs as root, so the run is made from a directory that holds one.
#[test]
fn a_piped_run_installs_nothing_even_beside_a_file_named_bash() {
    let root = install_root("piped-bash");
    let elsewhere = scratch_tree("deploy", "piped-bash-cwd", &[]);
    write_executable(&elsewhere.join("bash"), "#!/bin/sh\necho planted\n");

    // The documented one-liner, `curl ... | bash -s --`, which leaves `$0` as `bash` instead of a
    // path.
    let script = fs::File::open(deploy_script()).expect("the deploy script must be readable");
    let output = run_within_deadline(
        deploy_shell(&root, &root.join("stubs"))
            .args(["-s", "--", "--dry-run", "--enable-timer", "--tag", "v0.2.4"])
            .current_dir(&elsewhere)
            .stdin(Stdio::from(script)),
    );

    assert!(
        output.status.success(),
        "a piped run must not abort: {}",
        stderr_of(&output)
    );
    assert!(
        !root.join("usr/local/sbin/volto-deploy").exists(),
        "a piped run has no file to copy from, and a file named `bash` in the \
         working directory was installed as the timer's script"
    );
    let stdout = stdout_of(&output);
    assert!(
        stdout.ends_with("dry-run: would enable timer\n"),
        "the run must reach the timer decision: {stdout}"
    );
}
