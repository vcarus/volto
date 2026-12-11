//! The CI workflows: concurrency, the pages group, the shellcheck floor, the macOS jobs and why
//! they are not in ci.yml, where the cmake-libclang action runs, the interop log check and the
//! parity of `run-local.sh` with the interop job.

use super::*;

// ---------------------------------------------------------------------------
// Concurrency groups: every push to main in ci.yml, cross.yml and macos.yml,
// and the deployment group of docs.yml
// ---------------------------------------------------------------------------

/// A push to main keys its concurrency group on the commit, not on the branch.
///
/// `release.yml` requires a successful `ci.yml` run for the exact commit a tag names, and the
/// release checklist waits for green `cross.yml` and `macos.yml` runs on that commit as well. With
/// one group for `refs/heads/main` and `cancel-in-progress: false`, GitHub keeps one pending run
/// per group, so a newer push cancels the pending one and an earlier commit can end with only a
/// cancelled run. A pull request keeps one group per ref, because cancelling its superseded run is
/// the point there.
#[test]
fn every_push_to_main_keys_its_concurrency_group_on_the_commit() {
    for (file, prefix) in [
        ("ci.yml", "group: ci-"),
        ("cross.yml", "group: cross-"),
        (MACOS_WORKFLOW, "group: macos-"),
    ] {
        let path = repo_root().join(".github/workflows").join(file);
        let code = workflow_code(file);

        let group = code
            .iter()
            .map(|line| line.trim())
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| {
                panic!(
                    "{} carries no `{prefix}` line under `concurrency:`; has the \
                     block moved or been renamed?",
                    path.display()
                )
            });

        // The whole expression, because which operand follows the `pull_request` test is the
        // property: swapped, the same two names key every push on the branch again.
        let expected = format!(
            "{prefix}${{{{ github.event_name == 'pull_request' && github.ref || github.sha }}}}"
        );
        assert_eq!(
            group,
            expected,
            "{} keys the concurrency group as {group:?}. A pull request must key \
             on its ref and a push on the commit. A release needs a successful run \
             of this workflow for the exact tagged commit, and with \
             `cancel-in-progress: false` a newer push cancels the one pending run \
             of its group, so a push keyed on the branch can leave a commit with \
             only a cancelled run",
            path.display()
        );
    }
}

/// Only runs of `main` share docs.yml's deployment group.
///
/// docs.yml deploys from `main` alone, and its group for `main` keeps a running deployment and one
/// pending run. GitHub cancels the older pending run of a group when a newer one arrives, so a run
/// from any other ref in that group, such as a manual run from a branch, would replace a pending
/// run of `main`, then build without deploying and leave the site on an older commit. Every other
/// ref keys a group of its own and cancels its own superseded run.
#[test]
fn only_runs_of_main_share_the_pages_deployment_group() {
    let path = repo_root().join(".github/workflows/docs.yml");
    let code = workflow_code("docs.yml");
    let line = |key: &str| {
        code.iter()
            .map(|line| line.trim())
            .find(|line| line.starts_with(key))
            .unwrap_or_else(|| panic!("{} carries no `{key}` line", path.display()))
            .to_owned()
    };

    assert_eq!(
        line("group: "),
        "group: ${{ github.ref == 'refs/heads/main' && 'pages' || format('docs-{0}', github.ref) }}",
        "{} must put runs of main, and nothing else, in the `pages` group",
        path.display()
    );
    assert_eq!(
        line("cancel-in-progress: "),
        "cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}",
        "{} must never cancel a deployment of main, and must cancel a superseded \
         run of any other ref",
        path.display()
    );
}

/// The floor of ci.yml's shellcheck step is the number of shell scripts the tree tracks.
///
/// The floor is there so that a `git ls-files` that comes back short fails the step instead of
/// linting what it found. One below the tree, it let a listing that lost a script pass. A new
/// script raises the count, and the floor has to follow. Skipped when git cannot list the tree.
#[test]
fn the_shellcheck_floor_is_the_number_of_tracked_scripts() {
    let listed = Command::new("git")
        .args(["ls-files", "*.sh"])
        .current_dir(repo_root())
        .output();
    let scripts = match listed {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| !line.is_empty())
            .count(),
        _ => {
            eprintln!("skipping: git ls-files did not answer");
            return;
        }
    };

    let floor: usize = workflow_code("ci.yml")
        .iter()
        .find_map(|line| line.trim().strip_prefix("[ \"$count\" -ge "))
        .and_then(|rest| rest.split_whitespace().next())
        .expect("ci.yml's shellcheck step carries a `[ \"$count\" -ge N ]` floor")
        .parse()
        .expect("the floor is a number");
    assert_eq!(
        floor, scripts,
        "ci.yml's shellcheck floor is {floor} and the tree tracks {scripts} scripts: \
         the floor must be the count, so a listing one short fails"
    );
}

// ---------------------------------------------------------------------------
// The macOS jobs, and the runners the cmake-libclang action runs on
// ---------------------------------------------------------------------------

/// The workflow that holds the macOS jobs.
const MACOS_WORKFLOW: &str = "macos.yml";

/// The id of the job in [`MACOS_WORKFLOW`] that runs the suite on macOS.
const MACOS_TEST: &str = "test-macos";

/// How a step calls the composite action that installs cmake and libclang with apt.
const CMAKE_LIBCLANG_USES: &str = "uses: ./.github/actions/cmake-libclang";

/// The ids of the jobs of `.github/workflows/<name>`, in order.
fn job_ids(name: &str) -> Vec<String> {
    let code = workflow_code(name);
    let at = code
        .iter()
        .position(|line| line == "jobs:")
        .unwrap_or_else(|| panic!(".github/workflows/{name} has no `jobs:`"));
    nested(&code, at)
        .iter()
        .filter(|line| indentation(line) == 2)
        .filter_map(|line| line.trim().strip_suffix(':'))
        .map(str::to_owned)
        .collect()
}

/// The keys directly under `job` in `.github/workflows/<name>`, each trimmed.
fn job_keys(name: &str, job: &str) -> Vec<String> {
    job_lines(name, job)
        .iter()
        .filter(|line| indentation(line) == 4)
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The commands of the one-line `- run:` steps of `job` in `.github/workflows/<name>`, in order.
fn one_line_runs(name: &str, job: &str) -> Vec<String> {
    job_steps(name, job)
        .iter()
        .filter_map(|step| step[0].strip_prefix("- run: "))
        .filter(|command| *command != "|")
        .map(str::to_owned)
        .collect()
}

/// The actions the steps of `job` in `.github/workflows/<name>` call, with their pins, in order,
/// without the cmake-libclang action.
fn actions_besides_cmake_libclang(name: &str, job: &str) -> Vec<String> {
    job_steps(name, job)
        .iter()
        .filter_map(|step| step_uses(step))
        .filter(|uses| !uses.starts_with("./.github/actions/cmake-libclang"))
        .map(str::to_owned)
        .collect()
}

/// The one install a macOS job runs. The hosted image's only bash is the 3.2 of macOS, and
/// `it_installer` needs one that runs `command_not_found_handle`, which bash does from 4.0 on.
const MACOS_BASH: &str = "brew install bash";

/// No job of ci.yml runs on a macOS runner, and release.yml does not read [`MACOS_WORKFLOW`].
///
/// The release gate reads ci.yml: release.yml publishes a tag only when the push run of ci.yml on
/// the tagged commit concluded `success`. A hosted macOS job that is never started fails its run,
/// and on 2026-12-10 and 2026-12-11 GitHub started no runner for three of nine. In ci.yml such a
/// job turns the run red, and the gate then refuses a tag for a reason that is not a defect. The
/// macOS jobs run in [`MACOS_WORKFLOW`] instead, and the release checklist reads its run by hand.
/// A job line that names macOS in any case is refused, so a runner label in a list or a matrix is
/// caught as well as one after `runs-on:`.
#[test]
fn no_macos_job_holds_the_release_gate() {
    for job in job_ids("ci.yml") {
        let named: Vec<String> = job_code("ci.yml", &job)
            .into_iter()
            .filter(|line| line.to_lowercase().contains("macos"))
            .collect();
        assert!(
            named.is_empty(),
            "the `{job}` job of ci.yml runs on macOS, and a hosted macOS job that is never \
             started fails the run the release gate reads; it belongs in {MACOS_WORKFLOW}: \
             {named:?}"
        );
    }
    let read: Vec<String> = workflow_code("release.yml")
        .into_iter()
        .filter(|line| line.to_lowercase().contains("macos"))
        .collect();
    assert!(
        read.is_empty(),
        "release.yml names macOS or {MACOS_WORKFLOW}, and the supply of hosted macOS runners \
         must not hold a release: {read:?}"
    );
}

/// The hosted macOS job runs what the development host runs before a push.
///
/// The code under `cfg(target_os = "macos")` compiles on no Linux runner, so [`MACOS_TEST`] is the
/// one CI job that runs it. It runs the crate's suite, with the scrub list the `test` job of ci.yml
/// gets, the tests and clippy of `nwflow/`, which is no workspace member, so the root `cargo test`
/// does not reach them, and the crate's clippy, which the `clippy` job runs only on Linux. Before
/// them it installs a bash ([`MACOS_BASH`]). It calls the actions `test` calls, at the same pins,
/// except the cmake-libclang action, and nothing in it skips a step or lets a failure through.
#[test]
fn the_macos_job_runs_what_the_development_host_runs() {
    let keys = job_keys(MACOS_WORKFLOW, MACOS_TEST);
    for key in [
        "name: test (macos-latest)",
        "runs-on: macos-latest",
        "timeout-minutes: 15",
    ] {
        assert!(
            keys.iter().any(|line| line == key),
            "the `{MACOS_TEST}` job of {MACOS_WORKFLOW} no longer carries `{key}`: {keys:?}"
        );
    }

    assert_eq!(
        one_line_runs(MACOS_WORKFLOW, MACOS_TEST),
        [
            MACOS_BASH,
            "cargo test --locked",
            "cargo test --manifest-path nwflow/Cargo.toml",
            "cargo clippy --manifest-path nwflow/Cargo.toml --all-targets -- -D warnings",
            "cargo clippy --all-targets --all-features --locked -- -D warnings",
        ],
        "the `{MACOS_TEST}` job of {MACOS_WORKFLOW} no longer runs the suite of the development \
         host"
    );

    let steps = job_steps(MACOS_WORKFLOW, MACOS_TEST);
    let suite = steps
        .iter()
        .find(|step| step[0] == "- run: cargo test --locked")
        .expect("the run was found above");
    assert!(
        suite
            .iter()
            .any(|line| line == "VOLTO_SCRUB_PATTERNS: ${{ secrets.VOLTO_SCRUB_PATTERNS }}"),
        "the suite of the `{MACOS_TEST}` job runs without the scrub list, so its scrub gate \
         fails on every push: {suite:#?}"
    );

    assert_eq!(
        actions_besides_cmake_libclang(MACOS_WORKFLOW, MACOS_TEST),
        actions_besides_cmake_libclang("ci.yml", "test"),
        "the `{MACOS_TEST}` job of {MACOS_WORKFLOW} and the `test` job of ci.yml call different \
         actions or pins"
    );

    let loose: Vec<String> = job_code(MACOS_WORKFLOW, MACOS_TEST)
        .into_iter()
        .filter(|line| line.starts_with("if:") || line.starts_with("continue-on-error"))
        .collect();
    assert!(
        loose.is_empty(),
        "the `{MACOS_TEST}` job of {MACOS_WORKFLOW} can skip a step or let a failure through: \
         {loose:?}"
    );
}

/// Every Ubuntu job of ci.yml and [`MACOS_WORKFLOW`] that compiles the crate calls the
/// cmake-libclang action, and no job on another runner calls it.
///
/// AWS-LC's libssl builds through cmake and bindgen loads libclang, and the Ubuntu image has
/// neither. The action installs both with apt and keeps the packages in the Actions cache, so a job
/// with an apt line of its own bypasses the cache. On macOS the action cannot run, and the image
/// carries cmake and Xcode's libclang, so a macOS job installs nothing to build. No job of either
/// file runs `apt-get` or `brew install` itself, except the one bash of [`MACOS_TEST`]
/// ([`MACOS_BASH`]).
#[test]
fn the_cmake_libclang_action_runs_on_every_ubuntu_build_and_nowhere_else() {
    const COMPILES: [&str; 5] = [
        "cargo build",
        "cargo check",
        "cargo clippy",
        "cargo doc",
        "cargo test",
    ];
    for (name, known) in [("ci.yml", "test"), (MACOS_WORKFLOW, MACOS_TEST)] {
        let jobs = job_ids(name);
        assert!(
            jobs.iter().any(|id| id == known),
            "{name} has no `{known}` job, or the job reader is broken: {jobs:?}"
        );
        for job in &jobs {
            let code = job_code(name, job);
            let runner = code
                .iter()
                .find_map(|line| line.strip_prefix("runs-on: "))
                .unwrap_or_else(|| panic!("the `{job}` job of {name} has no `runs-on:`"));
            let calls = code.iter().any(|line| line.ends_with(CMAKE_LIBCLANG_USES));
            let compiles = code
                .iter()
                .any(|line| COMPILES.iter().any(|command| line.contains(command)));
            let installs: Vec<&String> = code
                .iter()
                .filter(|line| line.contains("apt-get") || line.contains("brew install"))
                .filter(|line| {
                    !(name == MACOS_WORKFLOW && job == MACOS_TEST && line.ends_with(MACOS_BASH))
                })
                .collect();
            assert!(
                installs.is_empty(),
                "the `{job}` job of {name} installs packages itself: {installs:?}"
            );
            if runner.starts_with("ubuntu-") {
                assert_eq!(
                    calls, compiles,
                    "the `{job}` job of {name} runs on {runner}; it must call the \
                     cmake-libclang action exactly when it compiles the crate"
                );
            } else {
                assert!(
                    !calls,
                    "the `{job}` job of {name} runs on {runner} and calls the cmake-libclang \
                     action, which installs with apt"
                );
            }
        }
    }
}

/// The id of the job in [`MACOS_WORKFLOW`] that builds the universal `bauta`.
const BAUTA_MACOS: &str = "bauta-macos";

/// The composite action that builds, joins, signs and checks the universal `bauta`.
const BAUTA_UNIVERSAL: &str = "bauta-universal";

/// The `uses:` reference of a step that calls [`BAUTA_UNIVERSAL`].
const BAUTA_UNIVERSAL_USES: &str = "./.github/actions/bauta-universal";

/// The workflows and jobs that call [`BAUTA_UNIVERSAL`].
const BAUTA_UNIVERSAL_CALLERS: [(&str, &str); 1] = [(MACOS_WORKFLOW, BAUTA_MACOS)];

/// The universal `bauta` is built in one place, [`BAUTA_UNIVERSAL`], and [`BAUTA_MACOS`] keeps it
/// as an artifact of the run.
///
/// The action builds the release profile for both Mac architectures, joins the two, checks that
/// both slices are in the join, signs the join ad hoc, verifies the signature, and runs the binary.
/// The check is `lipo -archs`, because a slice missing from the join is invisible to the run of
/// `--version`, which starts the runner's own slice. An arm64 Mac starts no unsigned code, and the
/// linker signs the arm64 slice alone, so the join is signed again and `codesign --verify` checks
/// every slice. Every slice is compiled for the one `MACOSX_DEPLOYMENT_TARGET` both builds set.
/// Without it, cc and cmake compile the C code for the build host's SDK while rustc declares an
/// older floor. Each caller installs both targets, calls the action once, and has no `cargo build`
/// or `lipo` of its own, so a green run of [`MACOS_WORKFLOW`] is evidence about the build every
/// caller ships. The `bauta` of [`MACOS_WORKFLOW`] is an artifact of the run and no release asset,
/// and release.yml, which releases the server, never names `bauta`: `script/deploy.sh` refuses a
/// `SHA256SUMS` that lists an archive not named `volto-`.
#[test]
fn the_universal_bauta_is_built_checked_and_kept() {
    let action = format!(".github/actions/{BAUTA_UNIVERSAL}/action.yml");
    let steps = composite_steps(BAUTA_UNIVERSAL);
    let action_code: Vec<String> = yaml_code(&action)
        .iter()
        .map(|line| line.trim().to_owned())
        .collect();

    // The two builds, each a one-line run in bash with the deployment target of its own step.
    let builds: Vec<&Vec<String>> = steps
        .iter()
        .filter(|step| {
            step.iter()
                .any(|line| line.starts_with("run: ") && line != "run: |")
        })
        .collect();
    let commands: Vec<&str> = builds
        .iter()
        .filter_map(|step| step.iter().find_map(|line| line.strip_prefix("run: ")))
        .collect();
    assert_eq!(
        commands,
        [
            "cargo build --release --locked --bin bauta --target aarch64-apple-darwin",
            "cargo build --release --locked --bin bauta --target x86_64-apple-darwin",
        ],
        "{action} no longer builds both Mac targets in the release profile"
    );
    for step in &builds {
        for line in ["shell: bash", "MACOSX_DEPLOYMENT_TARGET: \"11.0\""] {
            assert!(
                step.iter().any(|code| code == line),
                "a build step of {action} no longer carries `{line}`: {step:#?}"
            );
        }
    }

    // The join and its checks, after the builds, in this order, as whole lines of a block in bash
    // that stops on the first failure.
    let join_at = steps
        .iter()
        .position(|step| step.iter().any(|line| line.starts_with("lipo -create")))
        .unwrap_or_else(|| panic!("{action} no longer runs `lipo -create`"));
    assert_eq!(
        join_at,
        steps.len() - 1,
        "the join step of {action} is not the last step, after both builds"
    );
    let join = &steps[join_at];
    let text = join.join("\n");
    assert!(
        join.iter().any(|line| line == "shell: bash"),
        "the join step of {action} no longer runs in bash:\n{text}"
    );
    let run = run_block(join);
    assert_eq!(
        run.first().map(String::as_str),
        Some("set -euo pipefail"),
        "the join step of {action} must stop on the first failure:\n{text}"
    );
    let mut from = 0;
    for line in [
        "lipo -create target/aarch64-apple-darwin/release/bauta \
         target/x86_64-apple-darwin/release/bauta -output dist/bauta",
        "archs=\"$(lipo -archs dist/bauta)\"",
        "case \"$archs\" in",
        "\"x86_64 arm64\" | \"arm64 x86_64\") ;;",
        "*) echo \"::error::the universal bauta carries ${archs}, not x86_64 and arm64\" >&2; \
         exit 1 ;;",
        "esac",
        "codesign --force --sign - dist/bauta",
        "codesign --verify --strict dist/bauta",
        "file dist/bauta",
        "dist/bauta --version",
    ] {
        // A command folded from continuation lines keeps their indentation, so words are compared.
        let at = run[from..]
            .iter()
            .map(|code| code.split_whitespace().collect::<Vec<_>>().join(" "))
            .position(|code| code == line)
            .unwrap_or_else(|| {
                panic!("the join step of {action} no longer runs `{line}` in its place:\n{text}")
            });
        from += at + 1;
    }
    assert!(
        !run.iter().any(|line| line.contains("||")),
        "the join step of {action} lets a failure through:\n{text}"
    );

    // The action calls no other action, and nothing in it skips a step or lets a failure through.
    let loose: Vec<&String> = action_code
        .iter()
        .filter(|line| {
            line.starts_with("uses:")
                || line.starts_with("- uses:")
                || line.starts_with("if:")
                || line.starts_with("continue-on-error")
        })
        .collect();
    assert!(
        loose.is_empty(),
        "{action} calls an action, skips a step or lets a failure through: {loose:?}"
    );

    for (workflow, job) in BAUTA_UNIVERSAL_CALLERS {
        let code = job_code(workflow, job);
        assert!(
            code.iter()
                .any(|line| line == "targets: aarch64-apple-darwin, x86_64-apple-darwin"),
            "the `{job}` job of {workflow} no longer installs both Mac targets before it calls \
             {action}"
        );
        let caller_steps = job_steps(workflow, job);
        let calls: Vec<usize> = caller_steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step_uses(step) == Some(BAUTA_UNIVERSAL_USES))
            .map(|(at, _)| at)
            .collect();
        let [call] = calls[..] else {
            panic!(
                "the `{job}` job of {workflow} calls {action} {} times where once is expected",
                calls.len()
            );
        };
        assert_eq!(
            caller_steps[call].len(),
            1,
            "the step of the `{job}` job of {workflow} that calls {action} carries more than its \
             call: {:#?}",
            caller_steps[call]
        );
        let toolchain = caller_steps
            .iter()
            .position(|step| {
                step_uses(step).is_some_and(|uses| uses.starts_with("dtolnay/rust-toolchain@"))
            })
            .unwrap_or_else(|| panic!("the `{job}` job of {workflow} installs no toolchain"));
        assert!(
            toolchain < call,
            "the `{job}` job of {workflow} calls {action} before it installs the toolchain"
        );
        let own: Vec<String> = workflow_code(workflow)
            .into_iter()
            .filter(|line| line.contains("cargo build") || line.contains("lipo"))
            .collect();
        assert!(
            own.is_empty(),
            "{workflow} builds or joins `bauta` itself; the build is the one in {action}: {own:?}"
        );
        let loose: Vec<&String> = code
            .iter()
            .filter(|line| line.starts_with("if:") || line.starts_with("continue-on-error"))
            .collect();
        assert!(
            loose.is_empty(),
            "the `{job}` job of {workflow} can skip a step or let a failure through: {loose:?}"
        );
    }

    let keys = job_keys(MACOS_WORKFLOW, BAUTA_MACOS);
    for key in ["runs-on: macos-latest", "timeout-minutes: 30"] {
        assert!(
            keys.iter().any(|line| line == key),
            "the `{BAUTA_MACOS}` job of {MACOS_WORKFLOW} no longer carries `{key}`: {keys:?}"
        );
    }

    // The pack comes after the call, and the upload after the pack fails when the archive is
    // missing.
    let steps = job_steps(MACOS_WORKFLOW, BAUTA_MACOS);
    let call = steps
        .iter()
        .position(|step| step_uses(step) == Some(BAUTA_UNIVERSAL_USES))
        .expect("the call was found above");
    let pack = steps
        .iter()
        .position(|step| {
            step.iter()
                .any(|line| line == "tar -C dist -czf bauta-universal-apple-darwin.tar.gz bauta")
        })
        .unwrap_or_else(|| {
            panic!("the `{BAUTA_MACOS}` job of {MACOS_WORKFLOW} no longer packs dist/bauta")
        });
    let upload = steps
        .iter()
        .position(|step| {
            step_uses(step).is_some_and(|uses| uses.starts_with("actions/upload-artifact@"))
        })
        .unwrap_or_else(|| {
            panic!("the `{BAUTA_MACOS}` job of {MACOS_WORKFLOW} uploads no artifact")
        });
    assert!(
        call < pack && pack < upload,
        "the `{BAUTA_MACOS}` job of {MACOS_WORKFLOW} does not build, pack and upload in that order"
    );
    for line in [
        "path: bauta-universal-apple-darwin.tar.gz",
        "if-no-files-found: error",
    ] {
        assert!(
            steps[upload].iter().any(|code| code == line),
            "the upload of the `{BAUTA_MACOS}` job no longer carries `{line}`: {:#?}",
            steps[upload]
        );
    }

    assert!(
        !workflow_code("release.yml")
            .iter()
            .any(|line| line.contains("bauta")),
        "release.yml names bauta; it releases the server, whose SHA256SUMS deploy.sh refuses when \
         a line names an archive not named `volto-`"
    );
}

// ---------------------------------------------------------------------------
// The interop fixture's log check
// ---------------------------------------------------------------------------

/// The line the interop configuration always draws, which `serve.sh check` requires before it
/// judges anything else.
const INTEROP_FLOOR_LINE: &str = "2026-12-05T00:00:00.000000Z  WARN volto: \
     security.allow_private_networks is on: clients can reach loopback log_id=\"f9be058r\"";

/// Runs `bash tests/interop/serve.sh check` on a log holding `lines`, with `pid` as the second
/// argument when it is given.
fn interop_log_check(name: &str, lines: &[&str], pid: Option<u32>) -> std::process::Output {
    let dir = scripts::scratch_tree("interop-check", name, &[]);
    let log = dir.join("server.log");
    fs::write(&log, lines.join("\n") + "\n").expect("the log must be writable");
    let mut command = Command::new("bash");
    command
        .arg(repo_root().join("tests/interop/serve.sh"))
        .arg("check")
        .arg(&log)
        .stdin(Stdio::null());
    if let Some(pid) = pid {
        command.arg(pid.to_string());
    }
    scripts::run_within_deadline(&mut command)
}

/// `serve.sh check` fails on a log in which a task panicked.
///
/// A panic in a task the server spawns ends that task and not the process, and Rust's default hook
/// writes it to stderr with no level token, so the WARN and ERROR filter alone does not select it.
/// The clean log beside it shows the failure comes from the panic line and not from the floor.
#[test]
fn the_interop_log_check_fails_on_a_panic() {
    let clean = interop_log_check("clean", &[INTEROP_FLOOR_LINE], None);
    assert!(
        clean.status.success(),
        "a log with the floor line alone must pass: {}",
        scripts::stderr_of(&clean)
    );

    let panicked = interop_log_check(
        "panicked",
        &[
            INTEROP_FLOOR_LINE,
            "thread 'tokio-runtime-worker' panicked at src/x.rs:1:1:",
        ],
        None,
    );
    let stderr = scripts::stderr_of(&panicked);
    assert!(
        !panicked.status.success(),
        "a log with a panic line must fail the check: {stderr}"
    );
    assert!(stderr.contains("panicked"), "{stderr}");
}

/// `serve.sh check` with a pid fails when no process has that pid, and passes when one does.
#[test]
fn the_interop_log_check_fails_when_the_server_is_gone() {
    let alive = interop_log_check("alive", &[INTEROP_FLOOR_LINE], Some(std::process::id()));
    assert!(
        alive.status.success(),
        "the check must pass while the process runs: {}",
        scripts::stderr_of(&alive)
    );

    let mut exited = Command::new("true").spawn().expect("`true` must run");
    let pid = exited.id();
    exited.wait().expect("`true` must exit");
    let gone = interop_log_check("gone", &[INTEROP_FLOOR_LINE], Some(pid));
    let stderr = scripts::stderr_of(&gone);
    assert!(
        !gone.status.success(),
        "the check must fail once the server has exited: {stderr}"
    );
    assert!(stderr.contains("no longer running"), "{stderr}");
}

/// The interop suites a list of code lines runs, in order: each `go test` as
/// `go test <dir> <flags and package>`, and each Python suite as `python
/// <script>`, both with paths from the repository root.
///
/// `dir_of` gives the directory a line runs in. The words of a `go test` end at the end of its
/// command (`)`, `&&` or `;`).
fn interop_suite_runs(lines: &[String], dir_of: impl Fn(usize) -> String) -> Vec<String> {
    let mut runs = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if let Some((_, rest)) = line.split_once("go test ") {
            let words: Vec<&str> = rest
                .split_whitespace()
                .take_while(|word| !matches!(*word, ")" | "&&" | ";"))
                .map(|word| word.trim_end_matches(')'))
                .collect();
            runs.push(format!("go test {} {}", dir_of(index), words.join(" ")));
        }
        for word in line.split_whitespace() {
            let word = word.trim_matches('"').trim_start_matches("$ROOT/");
            if word.starts_with("tests/interop/") && word.ends_with("/interop_test.py") {
                runs.push(format!("python {word}"));
            }
        }
    }
    runs
}

/// `run-local.sh` runs the same suites as the `interop` job of ci.yml, in the same order, with the
/// same `go test` flags, timeouts and packages.
///
/// Its header says a local pass predicts a CI pass. The certificate, the configuration and the log
/// check are shared through `serve.sh`; this test holds the suite invocations, which each file
/// writes for itself.
#[test]
fn run_local_runs_the_suites_of_the_interop_job() {
    let ci = job_code("ci.yml", "interop");
    let ci_runs = interop_suite_runs(&ci, |at| {
        // The `working-directory` of the step the line is in, or the root.
        ci[..at]
            .iter()
            .rev()
            .take_while(|line| !line.starts_with("- "))
            .find_map(|line| line.strip_prefix("working-directory: "))
            .map_or_else(|| ".".to_owned(), str::to_owned)
    });

    let script = read_text(&repo_root().join("tests/interop/run-local.sh")).replace("\\\n", " ");
    let local: Vec<String> = script
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    let local_runs = interop_suite_runs(&local, |at| {
        local[at]
            .split_once("cd \"$ROOT/")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map_or_else(|| ".".to_owned(), |(dir, _)| dir.to_owned())
    });

    for kind in ["go test ", "python "] {
        assert!(
            ci_runs.iter().any(|run| run.starts_with(kind)),
            "no `{kind}` run found in the interop job: {ci_runs:#?}"
        );
    }
    assert_eq!(
        local_runs, ci_runs,
        "run-local.sh and the interop job of ci.yml run different suites"
    );
}
