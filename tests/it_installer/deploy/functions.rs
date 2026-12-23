//! Single functions of the script run on their own: the `RUST_LOG` reader and the terminal
//! questions the two scripts share, and the automatic-downgrade rule.

use super::*;

/// The text between the markers of the block `name` that both scripts carry, in `script`, which
/// must open and close the block once each.
fn mirrored_block(script: &str, name: &str) -> String {
    let open = format!("# >>> mirrored {name} (deploy.sh <-> install-selfsigned.sh) >>>\n");
    let close = format!("# <<< mirrored {name} (deploy.sh <-> install-selfsigned.sh) <<<\n");
    let text = fs::read_to_string(repo_root().join(script)).expect("the script must be readable");
    for marker in [&open, &close] {
        assert_eq!(
            text.matches(marker.as_str()).count(),
            1,
            "{script} must carry the marker {marker:?} once"
        );
    }
    let start = text.find(&open).expect("counted above") + open.len();
    let end = text.find(&close).expect("counted above");
    assert!(start < end, "{script} closes the {name} before it opens it");
    text[start..end].to_owned()
}

/// `read_unit_rust_log` and `check_config_as_the_unit` are the same in both scripts, comments
/// included.
///
/// `deploy.sh` runs piped from curl with no file of its own, so it cannot source a shared file, and
/// each script's behaviour tests exercise only its own copy. A change to systemd's quoting rules
/// made in one copy fails here until the other matches.
#[test]
fn both_scripts_carry_the_same_rust_log_reader() {
    let deploy = mirrored_block("script/deploy.sh", "RUST_LOG reader");
    let installer = mirrored_block("script/install-selfsigned.sh", "RUST_LOG reader");
    assert!(
        deploy.contains("\nread_unit_rust_log() {\n")
            && deploy.contains("\ncheck_config_as_the_unit() {\n"),
        "the marked block must hold both functions: {deploy}"
    );
    assert_eq!(
        deploy, installer,
        "the RUST_LOG reader in script/install-selfsigned.sh has drifted from the \
         one in script/deploy.sh"
    );
}

/// The terminal questions of `--interactive` are the same in both scripts, comments included, for
/// the reason the RUST_LOG reader is: `deploy.sh` asks its timer question with the functions the
/// installer asks the rest with, so the two read and write the terminal the same way.
#[test]
fn both_scripts_carry_the_same_terminal_questions() {
    let deploy = mirrored_block("script/deploy.sh", "terminal questions");
    let installer = mirrored_block("script/install-selfsigned.sh", "terminal questions");
    assert!(
        [
            "\nopen_terminal() {\n",
            "\nask() {\n",
            "\nshow_problem() {\n",
            "\ncheck_yes_no() {\n"
        ]
        .iter()
        .all(|function| deploy.contains(function)),
        "the marked block must hold the four functions: {deploy}"
    );
    assert_eq!(
        deploy, installer,
        "the terminal questions in script/install-selfsigned.sh have drifted from the \
         ones in script/deploy.sh"
    );
}

/// Runs the script's `refuse_automatic_downgrade` with its own `is_older_version`, for a run that
/// did or did not look the release up.
fn automatic_downgrade(resolved: bool, release: &str, installed: &str) -> Output {
    let is_older_version = shell_function_body("script/deploy.sh", "is_older_version");
    let prelude = format!(
        "{is_older_version}\n}}\nTAG_WAS_RESOLVED={}\nTAG=v{release}\nVERSION={release}\nINSTALLED={installed}",
        u8::from(resolved)
    );
    run_shell_function(
        "script/deploy.sh",
        "refuse_automatic_downgrade",
        &scratch_tree("deploy", "downgrade-stubs", &[]),
        &prelude,
    )
}

/// The timer installs the release marked latest, and that mark can be moved to an older release,
/// which still carries a valid signature. A run that was not told which release to install
/// therefore never goes back; one that was told, with `--tag`, does.
#[test]
fn a_run_that_looked_up_the_latest_release_never_goes_back() {
    let output = automatic_downgrade(true, "1.4.0", "1.4.1");
    assert!(
        !output.status.success(),
        "an older latest release must be refused"
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("refusing to go back") && stderr.contains("--tag"),
        "the refusal must say how a rollback is done: {stderr}"
    );
    assert!(
        !stderr.contains("--tag v1.4.0"),
        "the refusal must not hand over the command for the release the page points at: {stderr}"
    );

    // Fields compare as numbers: 1.9.0 is older than 1.10.0.
    let output = automatic_downgrade(true, "1.9.0", "1.10.0");
    assert!(
        !output.status.success(),
        "1.10.0 to 1.9.0 is a downgrade and must be refused"
    );

    for (resolved, release, installed, what) in [
        (true, "1.4.1", "1.4.0", "an upgrade"),
        (
            true,
            "1.10.0",
            "1.9.0",
            "an upgrade across a two-digit field",
        ),
        (true, "1.4.0", "1.4.0", "the same version"),
        (true, "1.4.0", "", "a first install"),
        (false, "1.4.0", "1.4.1", "a rollback named with --tag"),
    ] {
        let output = automatic_downgrade(resolved, release, installed);
        assert!(
            output.status.success(),
            "{what} must not be refused: {}",
            stderr_of(&output)
        );
    }
}
