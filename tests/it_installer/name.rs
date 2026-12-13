//! The name the installer puts on the certificate, by its one rule, and the invariant a kept
//! config's `expected_sni` sets for it, over the combinations that decide them.
//!
//! The rule, for a run given no `--sni` and no `SNI`: when a kept config's `expected_sni` names a
//! host (one trailing dot taken off), the certificate's name that it holds, else its first such
//! name, since the gate decides which names are answered and the client lines pin the
//! certificate; when it names none, a run that keeps the certificate goes on with the
//! certificate's name and a run that writes one stops.
//! Otherwise a DNS name on the certificate in place, kept or replaced for any reason; else, with a
//! config or a certificate kept, no name, which a terminal is asked for and without which a run
//! that writes a certificate stops; else, on a first install, the default. The invariant: a name
//! given or typed is in a kept config's `expected_sni` when that names hosts, or the run stops
//! before it changes anything.

use std::collections::BTreeMap;

use super::*;

/// What is at `etc/volto/cert.pem` before a run.
#[derive(Clone, Copy, Debug)]
enum Cert {
    /// A certificate whose subjectAltName lists these names.
    Names(&'static [&'static str]),
    /// A file openssl cannot read.
    Unreadable,
    /// No file.
    Absent,
    /// A directory where the file goes.
    Directory,
}

/// What a run leaves at `etc/volto/cert.pem`.
#[derive(Clone, Copy, Debug)]
enum After {
    /// The file as it was.
    Kept,
    /// A new certificate for this DNS name.
    New(&'static str),
}

/// How a run ends.
#[derive(Clone, Copy, Debug)]
enum Outcome {
    /// It installs, leaves the certificate `cert`, and prints each of `printed`. A first install
    /// writes `expected_sni = [gate]`; a kept config is left as it was.
    Installs {
        cert: After,
        gate: Option<&'static str>,
        printed: &'static [&'static str],
    },
    /// It stops with `says` in its output before it changes anything on disk.
    Stops { says: &'static str },
}

/// One combination and the outcome the rule and the invariant give it.
#[derive(Debug)]
struct Row {
    /// The scratch tree's name.
    name: &'static str,
    /// The `[security]` table of a kept config, or `None` for a first install.
    config: Option<&'static str>,
    cert: Cert,
    key: bool,
    args: &'static [&'static str],
    /// `SNI` in the environment.
    sni_env: Option<&'static str>,
    /// What is typed on a terminal, or `None` for a run without one.
    typed: Option<&'static str>,
    outcome: Outcome,
}

const UNSET: &str = "";
const GATE_HOST: &str = "\n[security]\nexpected_sni = [\"host.example\"]\n";
const GATE_OTHER: &str = "\n[security]\nexpected_sni = [\"other.example\"]\n";
/// A list of several lines with a comment, the way a hand edit writes one.
const GATE_HOST_LINES: &str = "\n[security]\nexpected_sni = [\n  \"Host.Example.\", # the relay's name\n  \"two.example\",\n]\n";
/// A literal string: TOML, and a form the installer does not read.
const GATE_UNREADABLE: &str = "\n[security]\nexpected_sni = ['host.example']\n";
/// A name volto takes and the installer's host-name rule does not.
const GATE_UNDERSCORE: &str = "\n[security]\nexpected_sni = [\"under_score.example\"]\n";

const HOST: Cert = Cert::Names(&["host.example"]);

/// The gate's one name with the root dot, which the gate and the server ignore.
const GATE_HOST_DOT: &str = "\n[security]\nexpected_sni = [\"host.example.\"]\n";

/// The report's sentence for a kept certificate that could not be read.
const UNREAD_CERT: &str =
    "cert.pem could not be read, so this run cannot say whether it carries this name.";

/// The report's sentence for a kept certificate that does not carry the run's name.
const OFF_CERT: &str = "cert.pem does not carry this name, so the lines below suit a client that pins the certificate by its fingerprint, and a client that checks the name against the certificate would refuse it.";

const ROWS: &[Row] = &[
    // A kept config, no terminal.
    Row {
        name: "kept-cert",
        config: Some(UNSET),
        cert: HOST,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        host.example  (the first DNS name of ",
                ", which this run kept)",
            ],
        },
    },
    Row {
        name: "kept-cert-gate",
        config: Some(GATE_HOST),
        cert: HOST,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        host.example  (the first DNS name of ",
                ", which this run kept)",
            ],
        },
    },
    Row {
        name: "kept-cert-gate-lines",
        config: Some(GATE_HOST_LINES),
        cert: HOST,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            // Held by "Host.Example.", case and one trailing dot ignored.
            printed: &[
                "name:        host.example  (the first DNS name of ",
                " that expected_sni holds, which this run kept)",
            ],
        },
    },
    Row {
        name: "kept-cert-gate-lines-second",
        config: Some(GATE_HOST_LINES),
        cert: Cert::Names(&["two.example"]),
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        two.example  (the first DNS name of ",
                " that expected_sni holds, which this run kept)",
            ],
        },
    },
    Row {
        name: "kept-cert-gate-other",
        config: Some(GATE_OTHER),
        cert: HOST,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        other.example  (the first name of expected_sni in ",
                "cert.pem, which this run kept, carries none of its names)",
                ", sni=other.example, ",
                OFF_CERT,
            ],
        },
    },
    Row {
        name: "kept-cert-two-names-gate-neither",
        config: Some(GATE_OTHER),
        cert: Cert::Names(&["host.example", "alt.example"]),
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        other.example  (the first name of expected_sni in ",
                OFF_CERT,
            ],
        },
    },
    Row {
        name: "kept-cert-gate-underscore",
        config: Some(GATE_UNDERSCORE),
        cert: HOST,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        host.example  (the first DNS name of ",
                "holds no name this run accepts as a host name, so the name of ",
            ],
        },
    },
    Row {
        name: "sni-held-kept-cert",
        config: Some(GATE_OTHER),
        cert: HOST,
        key: true,
        args: &["--sni", "other.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        other.example  (given with --sni or SNI)",
                OFF_CERT,
            ],
        },
    },
    Row {
        name: "kept-cert-two-names-gate-second",
        config: Some(GATE_OTHER),
        cert: Cert::Names(&["host.example", "other.example"]),
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        other.example  (the first DNS name of ",
                " that expected_sni holds, which this run kept)",
            ],
        },
    },
    Row {
        name: "kept-unreadable-cert",
        config: Some(UNSET),
        cert: Cert::Unreadable,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[", sni=<unknown>, ", "name:        <unknown>  ("],
        },
    },
    Row {
        name: "kept-unreadable-cert-gate",
        config: Some(GATE_HOST),
        cert: Cert::Unreadable,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        host.example  (the first name of expected_sni in ",
                "cert.pem could not be read)",
                UNREAD_CERT,
            ],
        },
    },
    Row {
        name: "kept-cert-gate-unreadable",
        config: Some(GATE_UNREADABLE),
        cert: HOST,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "is in a form this run cannot read, so the name host.example was not checked against it",
            ],
        },
    },
    Row {
        name: "key-missing",
        config: Some(UNSET),
        cert: HOST,
        key: false,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &[
                "name:        host.example  (the first DNS name of ",
                ", which this run replaced)",
            ],
        },
    },
    Row {
        name: "key-missing-gate",
        config: Some(GATE_HOST),
        cert: HOST,
        key: false,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &[", which this run replaced)"],
        },
    },
    Row {
        name: "key-missing-unreadable-cert",
        config: Some(UNSET),
        cert: Cert::Unreadable,
        key: false,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "the new certificate needs a name -- pass the name the clients send as SNI with --sni",
        },
    },
    Row {
        name: "cert-missing-gate",
        config: Some(GATE_HOST),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &[
                "name:        host.example  (the first name of expected_sni in ",
                ", since there is no ",
            ],
        },
    },
    Row {
        name: "cert-missing-gate-lines",
        config: Some(GATE_HOST_LINES),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            // The first entry, its trailing dot taken off.
            cert: After::New("Host.Example"),
            gate: None,
            printed: &["name:        Host.Example  (the first name of expected_sni in "],
        },
    },
    Row {
        name: "cert-missing",
        config: Some(UNSET),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "there is no ",
        },
    },
    Row {
        name: "cert-missing-gate-underscore",
        config: Some(GATE_UNDERSCORE),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "holds no name this run accepts as a host name, so this run has no name for the new certificate that the SNI gate answers",
        },
    },
    Row {
        name: "force",
        config: Some(UNSET),
        cert: HOST,
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &[", which this run replaced)"],
        },
    },
    Row {
        name: "force-ip-only",
        config: Some(UNSET),
        cert: Cert::Names(&["127.0.0.1"]),
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "the new certificate needs a name -- pass the name the clients send as SNI with --sni",
        },
    },
    Row {
        name: "force-unreadable-cert-gate",
        config: Some(GATE_HOST),
        cert: Cert::Unreadable,
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &["name:        host.example  (the first name of expected_sni in "],
        },
    },
    Row {
        name: "force-gate-other",
        config: Some(GATE_OTHER),
        cert: HOST,
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("other.example"),
            gate: None,
            printed: &[
                "name:        other.example  (the first name of expected_sni in ",
                "cert.pem, which this run replaced, carries none of its names)",
            ],
        },
    },
    Row {
        name: "force-gate-underscore",
        config: Some(GATE_UNDERSCORE),
        cert: HOST,
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "holds no name this run accepts as a host name, so this run has no name for the new certificate that the SNI gate answers",
        },
    },
    Row {
        name: "force-gate-unreadable",
        config: Some(GATE_UNREADABLE),
        cert: HOST,
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "is written in a form this run cannot read, so it cannot check the name host.example of the new certificate against it -- write that line in the one form this run reads, expected_sni = [\"name\", ...] at the start of its line under [security], one double-quoted name per entry and nothing after the ], and run again, or run without --force, which keeps the certificate and goes on without this check",
        },
    },
    Row {
        name: "force-sni-held",
        config: Some(GATE_HOST),
        cert: HOST,
        key: true,
        args: &["--force", "--sni", "HOST.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("HOST.example"),
            gate: None,
            printed: &["name:        HOST.example  (given with --sni or SNI)"],
        },
    },
    Row {
        name: "force-sni-new",
        config: Some(GATE_HOST),
        cert: HOST,
        key: true,
        args: &["--force", "--sni", "new.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "the name new.example that this run would put on the new certificate is not in expected_sni = [\"host.example\"]",
        },
    },
    Row {
        name: "force-sni-env-new",
        config: Some(GATE_HOST),
        cert: HOST,
        key: true,
        args: &["--force"],
        sni_env: Some("new.example"),
        typed: None,
        outcome: Outcome::Stops {
            says: "add new.example to expected_sni in ",
        },
    },
    Row {
        name: "sni-new-kept-cert",
        config: Some(GATE_HOST),
        cert: HOST,
        key: true,
        args: &["--sni", "new.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "pass a name the config holds with --sni, or add new.example to expected_sni",
        },
    },
    // Finding 1 of audit 14: only a key counts as the key.
    Row {
        name: "mention-in-comment-force",
        config: Some("\n[security]\nrequire_ech = false # set expected_sni first\n"),
        cert: HOST,
        key: true,
        args: &["--force", "--sni", "new.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("new.example"),
            gate: None,
            printed: &["name:        new.example  (given with --sni or SNI)"],
        },
    },
    Row {
        name: "mention-in-value-force",
        config: Some("\n[notes]\ntext = \"expected_sni = [{x}] comes later\"\n"),
        cert: HOST,
        key: true,
        args: &["--force", "--sni", "new.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("new.example"),
            gate: None,
            printed: &["name:        new.example  (given with --sni or SNI)"],
        },
    },
    Row {
        name: "inline-key-force",
        config: Some("\nsecurity = { expected_sni = [\"other.example\"] }\n"),
        cert: HOST,
        key: true,
        args: &["--force", "--sni", "new.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "is written in a form this run cannot read, so it cannot check the name new.example",
        },
    },
    Row {
        name: "dotted-key-force",
        config: Some("\nsecurity.expected_sni = [\"other.example\"]\n"),
        cert: HOST,
        key: true,
        args: &["--force", "--sni", "new.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "is written in a form this run cannot read, so it cannot check the name new.example of the new certificate against it -- write that line in the one form this run reads, expected_sni = [\"name\", ...] at the start of its line under [security], one double-quoted name per entry and nothing after the ], and run again, or run without --force",
        },
    },
    // Finding 2: a gate entry with the root dot holds the name without it.
    Row {
        name: "gate-dot-cert-missing",
        config: Some(GATE_HOST_DOT),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &[
                "name:        host.example  (the first name of expected_sni in ",
                ", since there is no ",
            ],
        },
    },
    Row {
        name: "gate-dot-kept-cert",
        config: Some(GATE_HOST_DOT),
        cert: HOST,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        host.example  (the first DNS name of ",
                " that expected_sni holds, which this run kept)",
            ],
        },
    },
    Row {
        name: "gate-dot-force",
        config: Some(GATE_HOST_DOT),
        cert: HOST,
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &[
                "name:        host.example  (the first DNS name of ",
                " that expected_sni holds, which this run replaced)",
            ],
        },
    },
    // Finding 4: a wildcard covers exactly one label, as the server's check counts it.
    Row {
        name: "wildcard-covers",
        config: Some("\n[security]\nexpected_sni = [\"b.a.example\"]\n"),
        cert: Cert::Names(&["*.a.example"]),
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &["name:        b.a.example  (the first name of expected_sni in "],
        },
    },
    Row {
        name: "wildcard-two-labels",
        config: Some("\n[security]\nexpected_sni = [\"c.b.a.example\"]\n"),
        cert: Cert::Names(&["*.a.example"]),
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        c.b.a.example  (the first name of expected_sni in ",
                OFF_CERT,
            ],
        },
    },
    Row {
        name: "wildcard-bare-domain",
        config: Some("\n[security]\nexpected_sni = [\"a.example\"]\n"),
        cert: Cert::Names(&["*.a.example"]),
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        a.example  (the first name of expected_sni in ",
                OFF_CERT,
            ],
        },
    },
    Row {
        name: "wildcard-one-label-rest",
        config: Some(GATE_HOST),
        cert: Cert::Names(&["*.example"]),
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        host.example  (the first name of expected_sni in ",
                OFF_CERT,
            ],
        },
    },
    // Finding 5: a directory is not a file, and is not missing.
    Row {
        name: "cert-directory",
        config: Some(UNSET),
        cert: Cert::Directory,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "cert.pem is not a regular file",
        },
    },
    // Finding 3: the rules no row held before.
    Row {
        name: "sni-given-gate-underscore",
        config: Some(GATE_UNDERSCORE),
        cert: HOST,
        key: true,
        args: &["--sni", "other.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "the name other.example of this run is not in expected_sni = [\"under_score.example\"]",
        },
    },
    Row {
        name: "sni-case-kept-cert",
        config: Some(UNSET),
        cert: HOST,
        key: true,
        args: &["--sni", "HOST.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &["name:        HOST.example  (given with --sni or SNI)"],
        },
    },
    Row {
        name: "kept-cert-two-names-both-held",
        config: Some("\n[security]\nexpected_sni = [\"b.example\", \"a.example\"]\n"),
        cert: Cert::Names(&["a.example", "b.example"]),
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        a.example  (the first DNS name of ",
                " that expected_sni holds, which this run kept)",
            ],
        },
    },
    Row {
        name: "gate-backslash-force",
        config: Some("\n[security]\nexpected_sni = [\"host.ex\\u0061mple\"]\n"),
        cert: HOST,
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "is written in a form this run cannot read, so it cannot check the name host.example of the new certificate",
        },
    },
    Row {
        name: "gate-text-after-close",
        config: Some("\n[security]\nexpected_sni = [\"other.example\"] junk\n"),
        cert: HOST,
        key: true,
        args: &[],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: None,
            printed: &[
                "name:        host.example  (the first DNS name of ",
                "is in a form this run cannot read, so the name host.example was not checked against it",
            ],
        },
    },
    // A kept config, on a terminal.
    Row {
        name: "tty-sni-env-held",
        config: Some(GATE_HOST),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: Some("host.example"),
        typed: Some("typed.example"),
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &["name:        host.example  (given with --sni or SNI)"],
        },
    },
    Row {
        name: "tty-cert-missing",
        config: Some(UNSET),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: None,
        typed: Some("typed.example"),
        outcome: Outcome::Installs {
            cert: After::New("typed.example"),
            gate: None,
            printed: &[
                "Certificate domain/SNI for the new certificate, the name the clients send: ",
                "name:        typed.example  (typed at the prompt, since there is no ",
            ],
        },
    },
    Row {
        name: "tty-cert-missing-gate",
        config: Some(GATE_HOST),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: None,
        typed: Some("typed.example"),
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &["name:        host.example  (the first name of expected_sni in "],
        },
    },
    Row {
        name: "tty-cert-missing-gate-underscore",
        config: Some(GATE_UNDERSCORE),
        cert: Cert::Absent,
        key: true,
        args: &[],
        sni_env: None,
        typed: Some("typed.example"),
        outcome: Outcome::Stops {
            says: "the name typed.example that this run would put on the new certificate is not in expected_sni = [\"under_score.example\"]",
        },
    },
    Row {
        name: "tty-force-gate",
        config: Some(GATE_HOST),
        cert: HOST,
        key: true,
        args: &["--force"],
        sni_env: None,
        typed: Some("typed.example"),
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: None,
            printed: &[", which this run replaced)"],
        },
    },
    // A first install, which writes the config; `--sni-gate` shows the name it writes.
    Row {
        name: "first",
        config: None,
        cert: Cert::Absent,
        key: false,
        args: &["--sni-gate"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("volto.internal"),
            gate: Some("volto.internal"),
            printed: &["name:        volto.internal  (the default, since there is no "],
        },
    },
    Row {
        name: "first-kept-cert",
        config: None,
        cert: HOST,
        key: true,
        args: &["--sni-gate"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: Some("host.example"),
            printed: &[", which this run kept)"],
        },
    },
    Row {
        name: "first-key-missing",
        config: None,
        cert: HOST,
        key: false,
        args: &["--sni-gate"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: Some("host.example"),
            printed: &[", which this run replaced)"],
        },
    },
    Row {
        name: "first-kept-unreadable-cert",
        config: None,
        cert: Cert::Unreadable,
        key: true,
        args: &["--sni-gate"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Stops {
            says: "could not be read, and this run keeps it, so the new ",
        },
    },
    Row {
        name: "first-force-unreadable-cert",
        config: None,
        cert: Cert::Unreadable,
        key: true,
        args: &["--sni-gate", "--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("volto.internal"),
            gate: Some("volto.internal"),
            printed: &["name:        volto.internal  (the default, since "],
        },
    },
    Row {
        name: "first-force",
        config: None,
        cert: HOST,
        key: true,
        args: &["--sni-gate", "--force"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::New("host.example"),
            gate: Some("host.example"),
            printed: &[", which this run replaced)"],
        },
    },
    Row {
        name: "first-sni-kept-cert",
        config: None,
        cert: HOST,
        key: true,
        args: &["--sni-gate", "--sni", "new.example"],
        sni_env: None,
        typed: None,
        outcome: Outcome::Installs {
            cert: After::Kept,
            gate: Some("new.example"),
            printed: &[
                "name:        new.example  (given with --sni or SNI)",
                OFF_CERT,
            ],
        },
    },
    Row {
        name: "first-tty",
        config: None,
        cert: Cert::Absent,
        key: false,
        args: &["--sni-gate"],
        sni_env: None,
        typed: Some("typed.example"),
        outcome: Outcome::Installs {
            cert: After::New("typed.example"),
            gate: Some("typed.example"),
            printed: &[
                "Certificate domain/SNI [volto.internal]: ",
                "name:        typed.example  (typed at the prompt)",
            ],
        },
    },
];

/// Every file under `root`'s `etc` and `usr`, by path, with its bytes.
fn files_under(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(dir: &Path, into: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                walk(&path, into);
            } else {
                let bytes = fs::read(&path).expect("a readable file");
                into.insert(path, bytes);
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(&root.join("etc"), &mut files);
    walk(&root.join("usr"), &mut files);
    files
}

/// Plants `row`'s host under a scratch tree of its own.
fn plant(row: &Row) -> Scratch {
    let root = host_root(&format!("name-{}", row.name));
    let dir = root.join("etc/volto");
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    match row.cert {
        Cert::Names(names) => plant_certificate_for(&dir, names),
        Cert::Unreadable => {
            plant_placeholder_certificates(&dir);
        }
        Cert::Absent => {}
        Cert::Directory => {
            fs::create_dir_all(&cert).expect("the directory must be creatable");
        }
    }
    if row.key && !key.exists() {
        plant_certificate_for(&root, &["key.example"]);
        fs::rename(root.join("key.pem"), &key).expect("the key must be movable");
    }
    if !row.key && key.exists() {
        fs::remove_file(&key).expect("the key must be removable");
    }
    if matches!(row.cert, Cert::Absent) && cert.exists() {
        fs::remove_file(&cert).expect("the certificate must be removable");
    }
    if let Some(security) = row.config {
        fs::write(
            dir.join("config.toml"),
            loadable_config_text(&cert, &key, "127.0.0.1:443", "planted", security),
        )
        .expect("config must be writable");
        write_executable(&root.join("usr/local/bin/volto"), OLD_BINARY);
        fs::write(root.join("etc/systemd/system/volto.service"), OLD_UNIT)
            .expect("the unit must be writable");
    }
    root
}

/// Runs the installer on `row`'s host with the stand-ins in `stubs`, as the row says: what it
/// printed to stdout and stderr, which a terminal joins, and whether it succeeded.
fn run(row: &Row, root: &Path, stubs: &Path) -> (bool, String) {
    let credentials = ["-u", "alice", "-w", "correct-horse-battery"];
    let output = if let Some(typed) = row.typed {
        let typed_file = root.join("typed");
        fs::write(&typed_file, format!("{typed}\n")).expect("the typed name must be writable");
        let mut command =
            install_on_a_terminal(root, stubs, &[&credentials[..], row.args].concat());
        command.stdin(fs::File::open(&typed_file).expect("the typed name must be readable"));
        if let Some(sni) = row.sni_env {
            command.env("SNI", sni);
        }
        run_within_deadline(&mut command)
    } else {
        let mut command = installer(&installer_script());
        command
            .args([
                "--binary",
                real_binary().to_str().expect("a UTF-8 path to the binary"),
            ])
            .args(credentials)
            .args(row.args)
            .env("VOLTO_INSTALL_ROOT", root)
            .env("PATH", path_with_stubs(stubs));
        if let Some(sni) = row.sni_env {
            command.env("SNI", sni);
        }
        run_within_deadline(&mut command)
    };
    (
        output.status.success(),
        format!("{}{}", stdout_of(&output), stderr_of(&output)),
    )
}

/// What is wrong with the run of `row` with the stand-ins in `stubs`, or nothing.
fn judge(row: &Row, stubs: &Path) -> Vec<String> {
    let root = plant(row);
    let dir = root.join("etc/volto");
    let before = files_under(&root);
    let (ok, printed) = run(row, &root, stubs);
    let mut wrong = Vec::new();
    match row.outcome {
        Outcome::Stops { says } => {
            if ok {
                wrong.push("it installed and was to stop".to_owned());
            }
            if !printed.contains(says) {
                wrong.push(format!("it did not say {says:?}"));
            }
            if printed.contains("==> installing") {
                wrong.push("it got as far as installing".to_owned());
            }
            if files_under(&root) != before {
                wrong.push("it changed a file".to_owned());
            }
        }
        Outcome::Installs {
            cert,
            gate,
            printed: lines,
        } => {
            if !ok {
                wrong.push("it failed and was to install".to_owned());
            }
            for line in lines {
                if !printed.contains(line) {
                    wrong.push(format!("it did not print {line:?}"));
                }
            }
            if !lines.contains(&OFF_CERT) && printed.contains(OFF_CERT) {
                wrong.push("it said the kept certificate does not carry the name".to_owned());
            }
            if !lines.contains(&UNREAD_CERT) && printed.contains(UNREAD_CERT) {
                wrong.push("it said the kept certificate could not be read".to_owned());
            }
            let path = dir.join("cert.pem");
            match cert {
                After::Kept => {
                    if fs::read(&path).ok() != before.get(&path).cloned() {
                        wrong.push("it replaced the certificate it was to keep".to_owned());
                    }
                }
                After::New(name) => {
                    let text = fs::read(&path)
                        .ok()
                        .filter(|bytes| Some(bytes) != before.get(&path))
                        .map(|_| certificate_text(&path));
                    match text {
                        Some(text) if text.contains(&format!("DNS:{name}")) => {}
                        Some(text) => {
                            let names: Vec<&str> =
                                text.lines().filter(|line| line.contains("DNS:")).collect();
                            wrong.push(format!("the new certificate is for {names:?}, not {name}"));
                        }
                        None => wrong.push(format!("no new certificate for {name}")),
                    }
                }
            }
            let config = dir.join("config.toml");
            match gate {
                None => {
                    if fs::read(&config).ok() != before.get(&config).cloned() {
                        wrong.push("it changed the kept config".to_owned());
                    }
                }
                Some(name) => {
                    let text = fs::read_to_string(&config).unwrap_or_default();
                    let line = format!("expected_sni = [\"{name}\"]");
                    if !text.lines().any(|written| written == line) {
                        wrong.push(format!("the new config has no line {line}"));
                    }
                }
            }
        }
    }
    wrong
        .into_iter()
        .map(|what| format!("{}: {what}\n{printed}", row.name))
        .collect()
}

/// Judges each row of [`ROWS`] whose run has a terminal or has none, as `terminal` says, one
/// row at a time, and fails with every row that went wrong.
///
/// The rows share one set of stand-ins. On a busy macOS host, the first run of a newly written
/// executable took seconds, and later runs of the same file did not, so a set per row would add
/// that wait to every row and to the other tests that start new executables meanwhile. No row
/// reads what the stand-ins log, and the stand-in `systemctl` reports `active` throughout.
fn judge_rows(terminal: bool) {
    let shared = host_root(if terminal {
        "name-stubs-tty"
    } else {
        "name-stubs"
    });
    let stubs = plant_root_stubs(&shared, 0, "active");
    let wrong: Vec<String> = ROWS
        .iter()
        .filter(|row| row.typed.is_some() == terminal)
        .flat_map(|row| judge(row, &stubs))
        .collect();
    let names: Vec<&str> = wrong
        .iter()
        .map(|what| what.split(':').next().unwrap_or_default())
        .collect();
    assert!(
        wrong.is_empty(),
        "rows that went wrong: {names:?}\n\n{}",
        wrong.join("\n\n")
    );
}

/// The rows of [`ROWS`] without a terminal.
#[test]
fn the_name_follows_one_rule_and_a_kept_gate_holds_it() {
    judge_rows(false);
}

/// The rows of [`ROWS`] on a terminal. Skipped, with the reason printed, only when no `python3` is
/// on `PATH`.
#[test]
fn on_a_terminal_the_name_follows_the_same_rule() {
    if !python3_on_path("on_a_terminal_the_name_follows_the_same_rule") {
        return;
    }
    judge_rows(true);
}
