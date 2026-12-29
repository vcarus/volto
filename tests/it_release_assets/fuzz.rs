//! The fuzz workflows: every target is run, the withheld input stays out of the log, and the
//! nightly toolchains agree.

use super::*;

/// The value of `NIGHTLY:` under `env:` in `.github/workflows/<name>`.
fn workflow_nightly(name: &str) -> String {
    workflow_code(name)
        .iter()
        .find_map(|line| line.trim().strip_prefix("NIGHTLY: "))
        .unwrap_or_else(|| panic!(".github/workflows/{name} sets no `NIGHTLY:`"))
        .to_owned()
}

/// fuzz.yml runs the targets its matrix lists, so a target missing from the list is compiled by
/// ci.yml and never run. The list is held equal to the files in `fuzz/fuzz_targets/` and to the
/// `[[bin]]` names in `fuzz/Cargo.toml`, which is where `cargo fuzz run <name>` looks.
#[test]
fn the_fuzz_workflow_runs_every_target() {
    let root = repo_root();

    let listed: BTreeSet<String> = matrix_targets("fuzz.yml").into_iter().collect();

    let files = fuzz_target_files();

    let manifest: toml::Table = read_text(&root.join("fuzz/Cargo.toml"))
        .parse()
        .expect("fuzz/Cargo.toml is TOML");
    let bins: BTreeSet<String> = manifest["bin"]
        .as_array()
        .expect("fuzz/Cargo.toml has `[[bin]]` tables")
        .iter()
        .map(|bin| bin["name"].as_str().expect("a bin has a name").to_owned())
        .collect();

    assert!(
        files.len() >= 17,
        "fuzz/fuzz_targets holds {files:?}; the reader is broken, or targets were removed"
    );
    assert_eq!(
        listed, files,
        "the matrix of .github/workflows/fuzz.yml and the files in fuzz/fuzz_targets differ"
    );
    assert_eq!(
        bins, files,
        "the `[[bin]]` names in fuzz/Cargo.toml and the files in fuzz/fuzz_targets differ"
    );
}

/// The names of the files in `fuzz/fuzz_targets/`, without `.rs`.
fn fuzz_target_files() -> BTreeSet<String> {
    fs::read_dir(repo_root().join("fuzz/fuzz_targets"))
        .expect("fuzz/fuzz_targets is a directory")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .map(|path| {
            path.file_stem()
                .and_then(|stem| stem.to_str())
                .expect("a UTF-8 file name")
                .to_owned()
        })
        .collect()
}

/// A pull request that changes the code the fuzz targets call runs every target.
///
/// fuzz.yml's `fuzz` job runs on a pull request only when `fuzz/` or the workflow changes, and
/// ci.yml only type-checks the targets. The `smoke` job runs on a pull request that changes `src/`,
/// `Cargo.toml` or `Cargo.lock` and not `fuzz/`: it builds every target once and runs each for a
/// fixed number of inputs under the run's limits, the withheld targets through the filter. Its list
/// is held equal to the matrix, which [`the_fuzz_workflow_runs_every_target`] holds equal to the
/// files, and the files are compared here too. It uses the toolchain and the cargo-fuzz install of
/// the `fuzz` job. The two `if:` lines decide which of the two jobs a pull request runs, so they
/// are pinned whole.
#[test]
fn the_fuzz_smoke_job_runs_every_target() {
    let pull_request = trigger_code("fuzz.yml", "pull_request");
    for path in [
        "- fuzz/**",
        "- .github/workflows/fuzz.yml",
        "- src/**",
        "- '!src/**/tests.rs'",
        "- '!src/**/tests/**'",
        "- '!src/formal/**'",
        "- '!src/congestion/line_sim/**'",
        "- '!src/kani/**'",
        "- '!src/bin/**'",
        "- Cargo.toml",
        "- Cargo.lock",
    ] {
        assert!(
            pull_request.iter().any(|line| line == path),
            "fuzz.yml's `pull_request` paths no longer list `{path}`"
        );
    }

    let smoke = job_code("fuzz.yml", "smoke");
    let listed: Vec<String> = smoke
        .iter()
        .find_map(|line| line.strip_prefix("TARGETS: "))
        .expect("the `smoke` job of fuzz.yml sets no `TARGETS:`")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        listed,
        matrix_targets("fuzz.yml"),
        "the `smoke` job of fuzz.yml and its matrix list different targets"
    );
    assert_eq!(
        listed.iter().cloned().collect::<BTreeSet<_>>(),
        fuzz_target_files(),
        "the `smoke` job of fuzz.yml and the files in fuzz/fuzz_targets differ"
    );

    for needle in [
        "if: github.event_name == 'pull_request' && (needs.changes.outputs.targets != 'true' || needs.changes.outputs.workflow == 'true')",
        "run: cargo fuzz build",
        "cargo fuzz run \"$1\" -- -runs=256 $FUZZ_LIMITS",
        "case \" $WITHHELD \" in",
        "*\" $target \"*) run \"$target\" 2>&1 | awk -f fuzz/withhold-input.awk || status=$? ;;",
        "export RUST_BACKTRACE=1",
    ] {
        assert!(
            smoke.iter().any(|line| line == needle),
            "the `smoke` job of fuzz.yml no longer carries `{needle}`"
        );
    }

    let smoke_steps = job_steps("fuzz.yml", "smoke");
    let smoke_run = smoke_steps
        .iter()
        .find(|step| step[0] == "- name: Run every target on 256 inputs")
        .expect("the `smoke` job of fuzz.yml has a `Run every target on 256 inputs` step");
    assert_eq!(
        run_block(smoke_run).first().map(String::as_str),
        Some("set -euo pipefail"),
        "the smoke run step must keep each target's own exit status through the withhold filter:\n{}",
        smoke_run.join("\n")
    );

    let fuzz = job_code("fuzz.yml", "fuzz");
    assert!(
        fuzz.iter().any(|line| line
            == "if: github.event_name != 'pull_request' || needs.changes.outputs.targets == 'true' || needs.changes.outputs.workflow == 'true'"),
        "the `fuzz` job of fuzz.yml no longer runs on the schedule and on a pull \
         request that changes `fuzz/` or the workflow"
    );
    for needle in [
        "toolchain: ${{ env.NIGHTLY }}",
        "run: cargo install cargo-fuzz --locked --version \"$CARGO_FUZZ_VERSION\"",
    ] {
        for (job, code) in [("fuzz", &fuzz), ("smoke", &smoke)] {
            assert!(
                code.iter().any(|line| line == needle),
                "the `{job}` job of fuzz.yml no longer carries `{needle}`"
            );
        }
    }
}

/// `fuzz/withhold-input.awk` is what keeps a failing input of the pre-authentication targets out of
/// a public log. It is run here over the output of a failed run, with the input in every form the
/// tools print it: the oracle's panic message, libFuzzer's hex, text and base64 lines, and
/// cargo-fuzz's `Debug` line after the `artifact_prefix=` line. The text form begins with bytes the
/// input chose, here ones that look like a line the filter prints. The panic location and both
/// stack traces must come through.
#[test]
fn the_fuzz_filter_withholds_the_failing_input_in_every_form() {
    let root = repo_root();

    // The targets that cover code run before authentication, as fuzz/README.md names them, are all
    // withheld, and every withheld name is a target.
    let withheld: Vec<String> = workflow_code("fuzz.yml")
        .iter()
        .filter_map(|line| line.trim().strip_prefix("WITHHELD: "))
        .flat_map(|names| names.split_whitespace().map(str::to_owned))
        .collect();
    let targets = fuzz_target_files();
    for name in ["fec", "gate", "hold", "obfuscation", "tls", "tls_client"] {
        assert!(
            withheld.iter().any(|withheld| withheld == name),
            "fuzz.yml's `WITHHELD` does not name `{name}`, which covers code run \
             before authentication: {withheld:?}"
        );
    }
    for name in &withheld {
        assert!(
            targets.contains(name),
            "fuzz.yml withholds `{name}`, which is not a target: {targets:?}"
        );
    }

    // In the Fuzz step of the `fuzz` job, a withheld target's run goes through the filter, with a
    // trace to keep, and under `pipefail`, so the run's own status decides the step.
    let steps = job_steps("fuzz.yml", "fuzz");
    let step = steps
        .iter()
        .find(|step| step[0] == "- name: Fuzz")
        .expect("the `fuzz` job of fuzz.yml has a `Fuzz` step");
    let run = run_block(step);
    let text = step.join("\n");
    assert_eq!(
        run.first().map(String::as_str),
        Some("set -euo pipefail"),
        "the Fuzz step must keep the run's own exit status:\n{text}"
    );
    let mut from = 0;
    for line in [
        "export RUST_BACKTRACE=1",
        "case \" $WITHHELD \" in",
        "*\" ${{ matrix.target }} \"*)",
        "run 2>&1 | awk -f fuzz/withhold-input.awk ;;",
        "*) run ;;",
        "esac",
    ] {
        let at = run[from..]
            .iter()
            .position(|code| code == line)
            .unwrap_or_else(|| {
                panic!("the Fuzz step of fuzz.yml no longer runs `{line}` in its place:\n{text}")
            });
        from += at + 1;
    }

    // And a withheld target's failing input is not uploaded.
    let upload = steps
        .iter()
        .find(|step| step[0] == "- name: Upload the failing input")
        .expect("the `fuzz` job of fuzz.yml has an upload step");
    assert!(
        upload.iter().any(|line| line
            == "if: failure() && !contains(format(' {0} ', env.WITHHELD), format(' {0} ', matrix.target))"),
        "the upload step of fuzz.yml no longer skips a withheld target: {upload:#?}"
    );

    // Every line that carries input holds one of these.
    let secrets = ["SECRET", "0x53,0x45", "U0VDUkVU", "[83, 69, 67"];
    let transcript = "\x20  Compiling volto-fuzz v0.0.0 (/work/fuzz)
    Finished `release` profile [optimized + debuginfo] target(s) in 1m 02s
     Running `fuzz/target/x86_64-unknown-linux-gnu/release/hold -artifact_prefix=/work/fuzz/artifacts/hold/`
INFO: Seed: 1234
#2\tINITED cov: 10 ft: 11 corp: 1/1b exec/s: 0 rss: 40Mb
#512\tNEW    cov: 12 ft: 13 corp: 2/9b lim: 4 exec/s: 0 rss: 41Mb L: 8/8 MS: 1 InsertByte-

thread '<unnamed>' (4242) panicked at fuzz_targets/hold.rs:149:5:
the released flight names SECRET
stack backtrace:
   0: __rustc::rust_begin_unwind
             at /rustc/abc/library/std/src/panicking.rs:697:5
   1: hold::_::__libfuzzer_sys_run
             at ./fuzz_targets/hold.rs:149:5
==4242== ERROR: libFuzzer: deadly signal
    #0 0x55d0c0a1b2c3 in __sanitizer_print_stack_trace (/work/hold+0x1b2c3)
    #1 0x55d0c0a2b2c3 in fuzzer::PrintStackTrace() (/work/hold+0x2b2c3)
NOTE: libFuzzer has rudimentary signal handlers.
SUMMARY: libFuzzer: deadly signal
MS: 2 ChangeByte-InsertByte-; base unit: adc83b19e793491b1c6ea0fd8b46cd9f32e592fc
0x53,0x45,0x43,0x52,0x45,0x54,
INFO: SECRET
artifact_prefix='/work/fuzz/artifacts/hold/'; Test unit written to /work/fuzz/artifacts/hold/crash-1
Base64: U0VDUkVU

────────────────────────────────────────

Failing input:

\tfuzz/artifacts/hold/crash-1

Output of `std::fmt::Debug`:

\t[83, 69, 67, 82, 69, 84]

Reproduce with:

\tcargo fuzz run hold fuzz/artifacts/hold/crash-1
";

    let mut awk = Command::new("awk")
        .arg("-f")
        .arg(root.join("fuzz/withhold-input.awk"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("awk is installed");
    awk.stdin
        .take()
        .expect("a piped stdin")
        .write_all(transcript.as_bytes())
        .expect("write the transcript");
    let output = awk.wait_with_output().expect("awk ran");
    assert!(output.status.success(), "awk failed");
    let printed = String::from_utf8(output.stdout).expect("UTF-8 output");

    for secret in secrets {
        assert!(
            transcript.contains(secret),
            "the transcript holds {secret:?}"
        );
        assert!(
            !printed.contains(secret),
            "the filter printed the input as {secret:?}:\n{printed}"
        );
    }
    for kept in [
        "thread '<unnamed>' (4242) panicked at fuzz_targets/hold.rs:149:5:",
        "             at ./fuzz_targets/hold.rs:149:5",
        "   1: hold::_::__libfuzzer_sys_run",
        "==4242== ERROR: libFuzzer: deadly signal",
        "    #1 0x55d0c0a2b2c3 in fuzzer::PrintStackTrace() (/work/hold+0x2b2c3)",
        "SUMMARY: libFuzzer: deadly signal",
        "#512\tNEW    cov: 12",
    ] {
        assert!(
            printed.contains(kept),
            "the filter dropped {kept:?}:\n{printed}"
        );
    }
    assert!(
        printed.ends_with(
            "(the failing input is withheld, with every line after this one)\n\
             (2 other lines withheld)\n"
        ),
        "{printed}"
    );
}

/// The ASan job fails when its library filter runs no test.
///
/// `--lib tls::` is a name filter, and a filter that matches no test runs none and exits 0, so a
/// rename of the `tls` module or of its test module would leave the job green with nothing run
/// under the sanitizer. The job keeps the filtered run's output and requires a passing count of one
/// or more, the guard fuzz.yml's seed step puts on its own filter. `pipefail` keeps cargo's exit
/// status through the `tee`. The `--test` half needs no guard, because cargo refuses a test target
/// that does not exist; it is held here so that no target leaves the list unseen.
#[test]
fn the_asan_job_fails_when_its_library_filter_runs_no_test() {
    let code = job_code("asan.yml", "asan");
    assert!(
        code.iter().any(|line| line == "set -euo pipefail"),
        "the asan job's run step no longer sets `pipefail`, so the `tee` hides \
         cargo's exit status"
    );

    let filtered = code
        .iter()
        .position(|line| line.contains("--lib tls::"))
        .expect("the asan job no longer runs the library tests under `--lib tls::`");
    assert!(
        code[filtered].ends_with("| tee asan-lib.log"),
        "the filtered library run of the asan job does not keep its output for \
         the count check: {}",
        code[filtered]
    );
    assert_eq!(
        code.get(filtered + 1).map(String::as_str),
        Some("grep -Eq '^test result: ok\\. [1-9][0-9]* passed' asan-lib.log"),
        "the line after the filtered library run of the asan job is not the \
         check that it ran at least one test"
    );

    let targets = code
        .iter()
        .find(|line| line.contains("--test "))
        .expect("the asan job no longer runs integration tests");
    for target in [
        "it_handshake",
        "it_tls",
        "it_sni_gate",
        "it_reload",
        "it_client_tls",
    ] {
        assert!(
            targets
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|pair| pair == ["--test", target]),
            "the asan job no longer runs `--test {target}`: {targets}"
        );
    }
}

/// The corpus minimisation runs a target under the limits of the run that grew the corpus, and its
/// output goes through the same filter.
///
/// `cargo fuzz cmin` runs the target over every input in the corpus. With libFuzzer's default
/// limits, an input the run admitted under its own limits could fail there, and for a withheld
/// target its bytes would then reach the public log unfiltered. The limits are one value in the
/// workflow's `env`, so the commands cannot drift apart, and both steps choose the filter from the
/// same `WITHHELD` list.
#[test]
fn the_corpus_minimisation_runs_with_the_runs_limits_and_filter() {
    let workflow = workflow_code("fuzz.yml");
    let limits: Vec<&str> = workflow
        .iter()
        .map(|line| line.trim())
        .filter(|line| line.starts_with("FUZZ_LIMITS:"))
        .collect();
    assert_eq!(
        limits,
        ["FUZZ_LIMITS: -rss_limit_mb=4096 -timeout=60"],
        "fuzz.yml must set libFuzzer's limits once, in `FUZZ_LIMITS`"
    );

    let code = job_code("fuzz.yml", "fuzz");
    for command in ["cargo fuzz run ", "cargo fuzz cmin "] {
        let line = code
            .iter()
            .find(|line| line.starts_with(command))
            .unwrap_or_else(|| panic!("the `fuzz` job of fuzz.yml no longer runs `{command}`"));
        assert!(
            line.contains(" -- ") && line.split_whitespace().last() == Some("$FUZZ_LIMITS"),
            "`{}` in fuzz.yml does not pass $FUZZ_LIMITS to libFuzzer: {line}",
            command.trim()
        );
    }
    assert!(
        code.iter().any(|line| line
            == "*\" ${{ matrix.target }} \"*) minimize 2>&1 | awk -f fuzz/withhold-input.awk ;;"),
        "the corpus minimisation of a withheld target does not go through the filter"
    );
    assert_eq!(
        code.iter()
            .filter(|line| *line == "case \" $WITHHELD \" in")
            .count(),
        2,
        "the run and the minimisation must each choose the filter from `WITHHELD`"
    );
}

/// Both workflows that need nightly name the same dated one.
#[test]
fn the_nightly_workflows_name_the_same_toolchain() {
    let asan = workflow_nightly("asan.yml");
    let fuzz = workflow_nightly("fuzz.yml");

    assert!(
        asan.starts_with("nightly-20"),
        "asan.yml's NIGHTLY is {asan:?}; the reader is broken, or the date was dropped"
    );
    assert_eq!(
        asan, fuzz,
        "asan.yml builds with {asan} and fuzz.yml with {fuzz}"
    );
}
