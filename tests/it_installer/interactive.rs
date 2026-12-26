//! `--interactive`: the questions, their defaults and their checks, the summary and its
//! confirmation, and the runs that ask nothing.
//!
//! The terminal is a file named by `VOLTO_TTY`. A test writes the answers into it, one per line,
//! and the installer appends its questions after them, so what follows the answers is what the run
//! wrote to the terminal. A test gives exactly the answers its questions take: past the last one
//! the installer would read its own questions back as answers. A terminal echoes each answer and
//! the Enter after it, and a file does not, so there the reason for a refused answer follows the
//! question's `]: ` on the same line.

use super::*;

/// The question each choice is asked with, in the order they are asked.
const QUESTIONS: [&str; 12] = [
    "Certificate name (SNI) [",
    "UDP port [",
    "Username [",
    "Password [",
    "ECH public name [",
    "Require ECH? [",
    "Turn on the SNI gate? [",
    "Generate an ML-DSA certificate? [",
    "Generate an obfuscation key? [",
    "Turn on forward error correction? [",
    "Turn on session authentication? [",
    "Install with these choices? [",
];

/// The questions a run asks when no ECH and no obfuscation key were chosen: every one but the two
/// that follow from those choices.
fn questions_without_ech_or_key() -> Vec<&'static str> {
    let mut expected = QUESTIONS.to_vec();
    expected.retain(|question| {
        *question != "Require ECH? [" && *question != "Turn on forward error correction? ["
    });
    expected
}

/// Writes `answers` into the file the run takes for its terminal, runs a full install with
/// `--interactive`, `args` and `environment` under `root`, and returns the run and what it wrote to
/// the terminal.
fn run_interactive(
    root: &Path,
    binary: &Path,
    args: &[&str],
    environment: &[(&str, &str)],
    answers: &str,
) -> (Output, String) {
    let stubs = plant_root_stubs(root, 0, "active");
    let terminal = root.join("terminal");
    fs::write(&terminal, answers).expect("the terminal file must be writable");
    let mut command = installer(&installer_script());
    command
        .args([
            "--binary",
            binary.to_str().expect("a UTF-8 path to the binary"),
            "--interactive",
        ])
        .args(args)
        .env("VOLTO_INSTALL_ROOT", root)
        .env("VOLTO_TTY", &terminal)
        .env("PATH", path_with_stubs(&stubs));
    for (name, value) in environment {
        command.env(name, value);
    }
    let output = run_within_deadline(&mut command);
    let text = fs::read_to_string(&terminal).expect("the terminal file must be readable");
    let written = text
        .strip_prefix(answers)
        .unwrap_or_else(|| panic!("the answers must stay at the start of the file:\n{text}"))
        .to_owned();
    (output, written)
}

/// The installed config of `root`.
fn installed_config(root: &Path) -> String {
    fs::read_to_string(root.join("etc/volto/config.toml")).expect("the installed config")
}

/// The questions of [`QUESTIONS`] that `written` asks, in the order it first asks them.
fn questions_asked(written: &str) -> Vec<&'static str> {
    let mut asked: Vec<(usize, &str)> = QUESTIONS
        .iter()
        .filter_map(|question| written.find(question).map(|at| (at, *question)))
        .collect();
    asked.sort_unstable();
    asked.into_iter().map(|(_, question)| question).collect()
}

/// `config` with the password of its user line replaced, so two configs that differ only in a
/// generated password compare equal.
fn without_the_password(config: &str) -> String {
    config
        .lines()
        .map(|line| match line.find(", password = \"") {
            Some(at) if line.starts_with("  { username = ") => {
                format!("{}, password = <>", &line[..at])
            }
            _ => line.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every question answered: each is asked once, in order, and the install is the one the same
/// values given as options make. The password is read without being written back, and the summary
/// does not show it.
#[test]
fn every_answer_is_taken_as_the_option_would_be() {
    let root = host_root("interactive-all");

    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &[],
        &[],
        "volto.test\n4433\nalice\ncorrect-horse-battery\npublic.example\nyes\ny\nYes\nYES\ny\ny\n\n",
    );

    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    assert_eq!(questions_asked(&written), QUESTIONS, "{written}");
    assert!(
        !written.contains("correct-horse-battery"),
        "the password was written to the terminal:\n{written}"
    );
    for line in [
        "  password:         as typed",
        "  ECH public name:  public.example",
        "  require ECH:      yes",
        "  ML-DSA pair:      yes",
        "  FEC:              yes",
        "  session auth:     yes",
    ] {
        assert!(
            written.lines().any(|printed| printed == line),
            "{line:?}:\n{written}"
        );
    }

    let config = installed_config(&root);
    let parsed: Config = toml::from_str(&config).expect("the installed config parses");
    assert_eq!(parsed.server.listen.port(), 4433);
    assert_eq!(parsed.auth.users[0].username, "alice");
    assert_eq!(parsed.auth.users[0].password, "correct-horse-battery");
    assert_eq!(
        parsed.server.ech_key.as_deref(),
        Some(root.join("etc/volto/ech.pem").as_path())
    );
    assert!(parsed.security.require_ech);
    assert_eq!(parsed.security.expected_sni, ["volto.test"]);
    for prefix in [
        "ml_dsa_cert = ",
        "ml_dsa_key = ",
        "obfuscation_key = ",
        "fec = true",
        "session_auth = true",
    ] {
        assert!(
            config.lines().any(|line| line.starts_with(prefix)),
            "no {prefix:?} line:\n{config}"
        );
    }
}

/// Enter on every question installs exactly the config a run with no options installs, apart from
/// the generated password. `Require ECH?` is not asked, because no ECH was chosen, and the FEC
/// question is not asked, because no obfuscation key was.
#[test]
fn enter_on_every_question_is_the_run_without_options() {
    let root = host_root("interactive-enter");
    let (output, written) = run_interactive(&root, &real_binary(), &[], &[], &"\n".repeat(10));
    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    assert_eq!(
        questions_asked(&written),
        questions_without_ech_or_key(),
        "{written}"
    );

    let plain = host_root("interactive-plain");
    let stubs = plant_root_stubs(&plain, 0, "active");
    let output = run_within_deadline(
        installer(&installer_script())
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
            ])
            .env("VOLTO_INSTALL_ROOT", &plain)
            .env("PATH", path_with_stubs(&stubs)),
    );
    assert!(output.status.success(), "{}", stderr_of(&output));

    let answered = installed_config(&root).replace(&root.display().to_string(), "<root>");
    let given = installed_config(&plain).replace(&plain.display().to_string(), "<root>");
    assert_eq!(
        without_the_password(&answered),
        without_the_password(&given)
    );
    assert_ne!(
        answered, given,
        "each run must generate a password of its own"
    );
}

/// A choice given on the command line or in the environment is not asked for again, a 0 in the
/// environment included; only the rest is.
#[test]
fn a_choice_given_is_not_asked_again() {
    let root = host_root("interactive-mix");

    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &["--sni", "volto.test", "-u", "alice", "--ml-dsa"],
        &[("SNI_GATE", "0"), ("SESSION_AUTH", "0")],
        &"\n".repeat(5),
    );

    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    assert_eq!(
        questions_asked(&written),
        [
            "UDP port [",
            "Password [",
            "ECH public name [",
            "Generate an obfuscation key? [",
            "Install with these choices? [",
        ],
        "{written}"
    );
    let config = installed_config(&root);
    assert!(
        config
            .lines()
            .any(|line| line.starts_with("ml_dsa_cert = ")),
        "{config}"
    );
    assert!(
        config.lines().any(|line| line == "#expected_sni = []"),
        "{config}"
    );
    assert!(
        installed_config(&root).contains("{ username = \"alice\", password = "),
        "{config}"
    );
}

/// The reason an option's value is refused with, out of the run's standard error.
fn refusal(args: &[&str]) -> String {
    let (ok, _, stderr) = print_config(args);
    assert!(!ok, "{args:?} must be refused");
    stderr
        .lines()
        .find_map(|line| line.strip_prefix("error: "))
        .unwrap_or_else(|| panic!("{args:?}: no error line: {stderr}"))
        .to_owned()
}

/// An answer the option's check refuses is asked for again, after the reason that check gives an
/// option, and the run goes on with the answer that passes.
#[test]
fn a_refused_answer_is_asked_again_with_the_options_reason() {
    let root = host_root("interactive-again");

    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &[],
        &[],
        "a..b\nvolto.test\n99999\nabc\n99999999999999999999\n4433\na:b\nalice\n\n192.0.2.1\n\nmaybe\nno\n\n\n\n\n",
    );

    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    for (args, again) in [
        (
            &["--sni", "a..b", "--print-config"][..],
            "Certificate name (SNI) [",
        ),
        (&["-p", "99999"][..], "UDP port ["),
        (&["-p", "abc"][..], "UDP port ["),
        (&["-p", "99999999999999999999"][..], "UDP port ["),
        (&["-u", "a:b"][..], "Username ["),
        (&["--ech-public-name", "192.0.2.1"][..], "ECH public name ["),
    ] {
        let reason = refusal(args);
        let at = written
            .find(&format!("]: {reason}\n"))
            .unwrap_or_else(|| panic!("the answer refused as {reason:?} was not:\n{written}"));
        assert!(
            written[at..].contains(again),
            "{again} must be asked again after {reason:?}:\n{written}"
        );
    }
    assert!(written.contains("]: answer yes or no\n"), "{written}");
    assert_eq!(written.matches("UDP port [").count(), 4, "{written}");
    let parsed: Config = toml::from_str(&installed_config(&root)).expect("parses");
    assert_eq!(parsed.server.listen.port(), 4433);
    assert_eq!(parsed.auth.users[0].username, "alice");
}

/// `--require-ech` given beside `--interactive` makes an empty answer to the ECH question one the
/// run refuses, with the reason the option gives without it, and an ML-DSA yes on a binary without
/// `ml-dsa-keygen` is refused with the reason `--ml-dsa` gets there.
#[test]
fn an_answer_that_the_other_choices_rule_out_is_asked_again() {
    let root = host_root("interactive-require-ech");
    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &["--require-ech"],
        &[],
        &format!("\n\n\n\n\n{ECH_PUBLIC_NAME}\n\n\n\n\n\n"),
    );
    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    let reason = refusal(&["--require-ech"]);
    assert!(
        written.contains(&format!("]: {reason}\n")),
        "{reason:?}:\n{written}"
    );
    assert!(!written.contains("Require ECH? ["), "{written}");
    let parsed: Config = toml::from_str(&installed_config(&root)).expect("parses");
    assert!(parsed.security.require_ech && parsed.server.ech_key.is_some());

    let root = host_root("interactive-old-binary");
    let old = plant_binary_without_the_flag(&root, "volto-old");
    let (output, written) = run_interactive(
        &root,
        &old,
        &["--sni", "volto.test", "-u", "alice", "-w", "hunter2"],
        &[],
        "\n\n\nyes\nno\n\n\n\n",
    );
    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    assert!(
        written.contains("no ml-dsa-keygen subcommand")
            && written.contains("needs volto 2.4.0 or newer"),
        "{written}"
    );
    assert_eq!(
        written.matches("Generate an ML-DSA certificate? [").count(),
        2,
        "{written}"
    );
    assert!(
        installed_config(&root).contains("\n#ml_dsa_cert = "),
        "the answer that passed was no"
    );
}

/// `--fec` given beside `--interactive` makes a no to the obfuscation key question one the run
/// refuses, with the reason the option gives without the key, and the FEC question is not asked.
/// With `FEC=0` in the environment a yes to the key does not bring the FEC question either.
#[test]
fn fec_given_rules_out_no_obfuscation_key_and_is_not_asked() {
    let given = ["--sni", "volto.test", "-u", "alice", "-w", "hunter2"];
    let root = host_root("interactive-fec");
    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &[&given[..], &["--fec"]].concat(),
        &[],
        "\n\n\n\nno\nyes\n\n\n",
    );
    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    let reason = refusal(&["--fec"]);
    assert!(
        written.contains(&format!("Generate an obfuscation key? [no]: {reason}\n")),
        "{reason:?}:\n{written}"
    );
    assert!(
        !written.contains("Turn on forward error correction? ["),
        "{written}"
    );
    assert!(
        written
            .lines()
            .any(|line| line == "  FEC:              yes"),
        "{written}"
    );
    let config = installed_config(&root);
    assert!(config.lines().any(|line| line == "fec = true"), "{config}");

    let root = host_root("interactive-fec-off");
    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &given,
        &[("FEC", "0")],
        "\n\n\n\nyes\n\n\n",
    );
    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    assert!(
        !written.contains("Turn on forward error correction? ["),
        "{written}"
    );
    let config = installed_config(&root);
    assert!(
        config.lines().any(|line| line == "#fec = false")
            && config
                .lines()
                .any(|line| line.starts_with("obfuscation_key = ")),
        "{config}"
    );
}

/// `--fec` or `FEC=1` beside `--interactive` with `OBFUSCATION_KEY=0` is a run no answer can make
/// installable, since the key question is not asked. It is refused before the first question, with
/// the reason the options get, and nothing is written.
#[test]
fn fec_with_the_key_turned_off_is_refused_before_any_question() {
    let reason = refusal(&["--fec"]);
    for (name, args, environment) in [
        (
            "interactive-fec-key-off",
            &["--fec"][..],
            &[("OBFUSCATION_KEY", "0")][..],
        ),
        (
            "interactive-fec-env-key-off",
            &[][..],
            &[("FEC", "1"), ("OBFUSCATION_KEY", "0")][..],
        ),
    ] {
        let root = host_root(name);
        let (output, written) = run_interactive(&root, &real_binary(), args, environment, "");

        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{name}: {}", stdout_of(&output));
        assert!(stderr.contains(&reason), "{name}: {reason:?}: {stderr}");
        assert!(
            QUESTIONS.iter().all(|question| !written.contains(question)),
            "{name}: no question may be asked:\n{written}"
        );
        assert_eq!(conf_dir_entries(&root), Vec::<String>::new(), "{name}");
    }
}

/// The word in brackets that names a default and is no value of its own, `generated` for the
/// password and `none` for the ECH public name, is the default when it is typed, as Enter is: the
/// password is generated, not set to the word, and no ECH is set up. With `--require-ech` a typed
/// `none` is then refused as Enter is.
#[test]
fn the_word_shown_as_a_default_means_the_default() {
    let root = host_root("interactive-default-words");

    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &[],
        &[],
        "\n\n\ngenerated\nnone\n\n\n\n\n\n",
    );

    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    assert_eq!(
        questions_asked(&written),
        questions_without_ech_or_key(),
        "{written}"
    );
    for line in ["  password:         generated", "  ECH public name:  none"] {
        assert!(
            written.lines().any(|printed| printed == line),
            "{line:?}:\n{written}"
        );
    }
    let parsed: Config = toml::from_str(&installed_config(&root)).expect("parses");
    assert_ne!(
        parsed.auth.users[0].password, "generated",
        "the word must not become the password"
    );
    assert!(
        parsed.server.ech_key.is_none(),
        "the word must not become an ECH public name"
    );
    assert!(!root.join("etc/volto/ech.pem").exists());

    let root = host_root("interactive-default-words-require-ech");
    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &["--require-ech"],
        &[],
        &format!("\n\n\n\nnone\n{ECH_PUBLIC_NAME}\n\n\n\n\n\n"),
    );
    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    let reason = refusal(&["--require-ech"]);
    assert!(
        written.contains(&format!("ECH public name [none]: {reason}\n")),
        "{reason:?}:\n{written}"
    );
    let parsed: Config = toml::from_str(&installed_config(&root)).expect("parses");
    assert!(parsed.security.require_ech && parsed.server.ech_key.is_some());
}

/// No at the confirmation ends the run before anything is written.
#[test]
fn no_at_the_confirmation_writes_nothing() {
    let root = host_root("interactive-no");

    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &[],
        &[],
        &format!("{}no\n", "\n".repeat(9)),
    );

    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(written.contains("==> the install will use:"), "{written}");
    assert!(
        stderr_of(&output).contains("nothing was installed: the choices were not confirmed"),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(conf_dir_entries(&root), Vec::<String>::new());
    assert!(!root.join("usr/local/bin/volto").exists());
    assert!(!root.join("etc/systemd/system/volto.service").exists());
}

/// Without a terminal `--interactive` is refused before anything is written, with the way out.
#[test]
fn without_a_terminal_interactive_is_refused() {
    let root = host_root("interactive-no-terminal");
    let stubs = plant_root_stubs(&root, 0, "active");

    let output = run_within_deadline(
        installer(&installer_script())
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
                "--interactive",
            ])
            .env("VOLTO_INSTALL_ROOT", &root)
            .env("VOLTO_TTY", root.join("no-such-directory/terminal"))
            .env("PATH", path_with_stubs(&stubs)),
    );

    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{}", stdout_of(&output));
    assert!(
        stderr.contains("--interactive needs a terminal")
            && stderr.contains("give the choices as options instead"),
        "{stderr}"
    );
    assert_eq!(conf_dir_entries(&root), Vec::<String>::new());
}

/// On a host that has a config, `--interactive` asks nothing, says so, and the run goes on as one
/// without it. With `--print-config` it is refused, because that flag takes its choices as options.
#[test]
fn a_configured_host_and_the_print_flag_ask_nothing() {
    let root = configured_root("interactive-configured", "");
    let (output, written) = run_interactive(&root, &real_binary(), &[], &[], "");
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(written, "", "nothing may be asked");
    assert!(
        stdout_of(&output).contains("--interactive asks nothing here"),
        "{}",
        stdout_of(&output)
    );

    let (ok, config, stderr) = print_config(&["--interactive"]);
    assert!(
        !ok && config.is_empty() && stderr.contains("take the choices as options"),
        "{stderr}"
    );
}

/// `args` run with `--interactive` on a configured host whose stdin is a terminal, into which
/// `typed` is typed: the run, and what `--interactive` wrote to its own terminal.
///
/// `VOLTO_TTY` stands in for the terminal of `--interactive` alone, and the prompt for the name
/// reads stdin only when stdin is a terminal, so [`a_configured_host_and_the_print_flag_ask_nothing`]
/// cannot see it. Python's `pty.spawn` gives this run a terminal and copies the typed name into it
/// from a file.
fn run_configured_on_a_terminal(root: &Path, args: &[&str], typed: &str) -> (Output, String) {
    let stubs = plant_root_stubs(root, 0, "active");
    let terminal = root.join("terminal");
    fs::write(&terminal, "").expect("the terminal file must be writable");
    let typed_file = root.join("typed");
    fs::write(&typed_file, typed).expect("the typed name must be writable");
    let output = run_within_deadline(
        install_on_a_terminal(root, &stubs, &[&["--interactive"], args].concat())
            .env("VOLTO_TTY", &terminal)
            .stdin(fs::File::open(&typed_file).expect("the typed name must be readable")),
    );
    let written = fs::read_to_string(&terminal).expect("the terminal file must be readable");
    (output, written)
}

/// On a configured host whose stdin is a terminal, and with no `--sni`, a kept certificate that
/// gives a name the installer accepts is the name of the run: `--interactive` asks none of its
/// questions, nothing asks for the name, and the report says where the name came from. The test
/// is skipped, with the reason printed, only when no `python3` is on `PATH`.
#[test]
fn a_configured_host_on_a_terminal_asks_no_name_when_the_kept_certificate_gives_one() {
    if !python3_on_path(
        "a_configured_host_on_a_terminal_asks_no_name_when_the_kept_certificate_gives_one",
    ) {
        return;
    }
    let root = configured_root("interactive-configured-terminal", "");
    plant_certificate_for(&root.join("etc/volto"), &["host.example"]);

    let (output, written) = run_configured_on_a_terminal(&root, &[], "volto.test\n");

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}\n{}", stderr_of(&output));
    assert_eq!(written, "", "--interactive must ask none of its questions");
    assert!(
        stdout.contains("--interactive asks nothing here")
            && !stdout.contains("Certificate domain/SNI"),
        "a run whose certificate gives the name must ask for none: {stdout}"
    );
    for printed in [
        "==> installing volto (self-signed, sni=host.example,",
        ", sni=host.example, ",
        "name:        host.example  (the first DNS name of ",
    ] {
        assert!(
            stdout.contains(printed),
            "{printed:?} must be printed: {stdout}"
        );
    }
}

/// On a configured host whose stdin is a terminal, and with no `--sni`, a kept certificate whose
/// name the installer cannot read has the name asked, with no default, after `--interactive` said
/// so. The typed name is the one the whole run uses: the installing line, the steps by hand and
/// the report. The test is skipped, with the reason printed, only when no `python3` is on `PATH`.
#[test]
fn a_configured_host_on_a_terminal_takes_the_typed_name_where_the_certificate_gives_none() {
    if !python3_on_path(
        "a_configured_host_on_a_terminal_takes_the_typed_name_where_the_certificate_gives_none",
    ) {
        return;
    }
    let root = configured_root("interactive-configured-typed", "");

    let (output, written) =
        run_configured_on_a_terminal(&root, &["--sni-gate", "--ml-dsa"], "volto.test\n");

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}\n{}", stderr_of(&output));
    assert_eq!(written, "", "--interactive must ask none of its questions");
    let position = |text: &str| {
        stdout
            .find(text)
            .unwrap_or_else(|| panic!("{text:?} must be printed: {stdout}"))
    };
    let prompt = position("Certificate domain/SNI, the name the clients send: ");
    assert!(
        position("--interactive asks none of its questions here") < prompt
            && position("the certificate name is still asked below") < prompt,
        "the run must say that the name is asked before it asks: {stdout}"
    );
    assert!(
        !stdout.contains("--interactive asks nothing here"),
        "a run that asks must not say that it asks nothing: {stdout}"
    );
    assert!(
        !stdout.contains("volto.internal")
            && !stdout.contains("sni=<unknown>")
            && !stdout.contains("<the name on "),
        "the typed name is the only name the run prints: {stdout}"
    );
    for printed in [
        "==> installing volto (self-signed, sni=volto.test,",
        "set expected_sni = [\"volto.test\"]",
        "volto ml-dsa-keygen --name volto.test ",
        ", sni=volto.test, ",
        "\"server_name\": \"volto.test\",",
        "name:        volto.test  (typed at the prompt, since ",
    ] {
        assert!(
            stdout.contains(printed),
            "{printed:?} must be printed: {stdout}"
        );
    }
}

/// On a configured host whose stdin is a terminal, a `--force` run without `--sni` over a
/// certificate whose name the installer cannot read asks for the name of the new certificate, with
/// no default, and the typed name is the one the new certificate and the report carry.
#[test]
fn a_forced_run_on_a_terminal_asks_the_name_the_old_certificate_does_not_give() {
    if !python3_on_path(
        "a_forced_run_on_a_terminal_asks_the_name_the_old_certificate_does_not_give",
    ) {
        return;
    }
    let root = configured_root("interactive-force-typed", "");

    let (output, written) = run_configured_on_a_terminal(&root, &["--force"], "volto.test\n");

    let stdout = stdout_of(&output);
    assert!(output.status.success(), "{stdout}\n{}", stderr_of(&output));
    assert_eq!(written, "", "--interactive must ask none of its questions");
    assert!(
        !stdout.contains("volto.internal") && !stdout.contains("sni=<unknown>"),
        "the typed name is the only name the run prints: {stdout}"
    );
    for printed in [
        "neither --sni, SNI, the certificate nor the config gave one",
        "Certificate domain/SNI for the new certificate, the name the clients send: ",
        "==> installing volto (self-signed, sni=volto.test,",
        ", sni=volto.test, ",
        "name:        volto.test  (typed at the prompt, since ",
    ] {
        assert!(
            stdout.contains(printed),
            "{printed:?} must be printed: {stdout}"
        );
    }
}

/// On a first install beside a certificate it keeps and whose name the installer cannot read,
/// `--interactive` asks for the name the clients send, with no default: the config it writes
/// gates on that name, and the unknown name is no answer the check takes, so Enter is refused and
/// asked again. A first install that replaces such a certificate with `--force` keeps nothing that
/// holds a name, so the question offers the default, as on a host with no certificate.
#[test]
fn the_name_question_offers_no_default_when_the_certificate_gives_none() {
    let root = host_root("interactive-name-kept");
    plant_placeholder_certificates(&root.join("etc/volto"));
    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &[],
        &[],
        &format!("\nvolto.test\n{}", "\n".repeat(9)),
    );
    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    assert!(
        written.contains("The name the clients send as SNI. ")
            && written.contains(
                "cert.pem could not be read, and this run keeps it, so it gives no name."
            )
            && !written.contains("[<unknown>]"),
        "{written}"
    );
    assert_eq!(
        written.matches("Certificate name (SNI): ").count(),
        2,
        "Enter must be refused and the name asked again: {written}"
    );
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("==> installing volto (self-signed, sni=volto.test,"),
        "{stdout}"
    );

    let root = host_root("interactive-name-forced");
    plant_placeholder_certificates(&root.join("etc/volto"));
    let (output, written) = run_interactive(
        &root,
        &real_binary(),
        &["--force"],
        &[],
        &format!("volto.test\n{}", "\n".repeat(9)),
    );
    assert!(output.status.success(), "{written}{}", stderr_of(&output));
    assert_eq!(
        written
            .matches("Certificate name (SNI) [volto.internal]: ")
            .count(),
        1,
        "{written}"
    );
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("==> installing volto (self-signed, sni=volto.test,")
            && stdout.contains("name:        volto.test  (typed at the prompt)"),
        "{stdout}"
    );
}
