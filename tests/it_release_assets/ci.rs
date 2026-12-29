//! The CI workflows: concurrency, the pages group, the shellcheck floor, the macOS checks of
//! `bauta` and why they are not in ci.yml, where the cmake-libclang action runs, the runners of the
//! systemd check, the interop log check and the parity of `run-local.sh` with the interop job.

use super::*;

// ---------------------------------------------------------------------------
// Concurrency groups: every push to main in ci.yml, cross.yml and bauta.yml,
// and the deployment group of docs.yml
// ---------------------------------------------------------------------------

/// A push to main keys its concurrency group on the commit, not on the branch.
///
/// `release.yml` requires a successful `ci.yml` run for the exact commit a tag names, and the
/// release checklist waits for a green `cross.yml` run on that commit as well. A run of
/// `bauta.yml` on a commit is the evidence about the `bauta` built from it. With one group for
/// `refs/heads/main` and `cancel-in-progress: false`, GitHub keeps one pending run per group, so a
/// newer push cancels the pending one and an earlier commit can end with only a cancelled run. A
/// pull request keeps one group per ref, because cancelling its superseded run is the point there.
#[test]
fn every_push_to_main_keys_its_concurrency_group_on_the_commit() {
    for (file, prefix) in [
        ("ci.yml", "group: ci-"),
        ("cross.yml", "group: cross-"),
        (BAUTA_WORKFLOW, "group: bauta-"),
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
    let root = repo_root();
    let listed = Command::new("git")
        .args(["ls-files", "*.sh"])
        .current_dir(&root)
        .output();
    let scripts = match listed {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| !line.is_empty())
            .count(),
        other => {
            assert!(
                std::env::var_os("CI").is_none() && !root.join("dev_docs").is_dir(),
                "git ls-files failed on CI or the dev host: {other:?}"
            );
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
// The macOS checks of `bauta`, and the runners the cmake-libclang action runs on
// ---------------------------------------------------------------------------

/// The workflow that holds the macOS checks of `bauta`.
const BAUTA_WORKFLOW: &str = "bauta.yml";

/// The one job of [`BAUTA_WORKFLOW`].
const BAUTA_JOB: &str = "bauta";

/// How a step calls the composite action that installs cmake and libclang with apt.
const CMAKE_LIBCLANG_USES: &str = "uses: ./.github/actions/cmake-libclang";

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

/// No job of ci.yml runs on a macOS runner, and neither release workflow reads
/// [`BAUTA_WORKFLOW`].
///
/// The release gate reads ci.yml: release.yml publishes a tag only when the push run of ci.yml on
/// the tagged commit concluded `success`. A hosted macOS job that is never started fails its run,
/// and on 2026-12-10 and 2026-12-11 GitHub started no runner for three of nine. In ci.yml such a
/// job turns the run red, and the gate then refuses a tag for a reason that is not a defect. The
/// macOS checks run in [`BAUTA_WORKFLOW`] instead. A job line that names macOS in any case is
/// refused, so a runner label in a list or a matrix is caught as well as one after `runs-on:`.
/// release.yml names no macOS at all. bauta-release.yml builds on macOS by design, and neither
/// release workflow names [`BAUTA_WORKFLOW`], so no run of it holds a release.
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
             started fails the run the release gate reads; it belongs in {BAUTA_WORKFLOW}: \
             {named:?}"
        );
    }
    let named: Vec<String> = workflow_code("release.yml")
        .into_iter()
        .filter(|line| line.to_lowercase().contains("macos"))
        .collect();
    assert!(
        named.is_empty(),
        "release.yml names macOS, and the supply of hosted macOS runners must not hold a release \
         of the server: {named:?}"
    );
    for name in ["release.yml", super::bauta_release::BAUTA_RELEASE] {
        let read: Vec<String> = workflow_code(name)
            .into_iter()
            .filter(|line| line.contains(BAUTA_WORKFLOW))
            .collect();
        assert!(
            read.is_empty(),
            "{name} names {BAUTA_WORKFLOW}, and the supply of hosted macOS runners must not hold \
             a release: {read:?}"
        );
    }
}

/// The command of [`BAUTA_JOB`] that runs the unit tests and the client's test files, without its
/// `--test` arguments.
const CLIENT_TESTS: &str = "cargo test --locked --lib";

/// The one run of [`CLIENT_TESTS`] in [`BAUTA_JOB`], whole.
fn client_tests_run() -> String {
    let runs: Vec<String> = one_line_runs(BAUTA_WORKFLOW, BAUTA_JOB)
        .into_iter()
        .filter(|run| run.starts_with(CLIENT_TESTS))
        .collect();
    let [run] = &runs[..] else {
        panic!(
            "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} has {} runs of `{CLIENT_TESTS}` where one \
             is expected: {runs:?}",
            runs.len()
        );
    };
    run.clone()
}

/// The test targets [`client_tests_run`] names, in order. Every word after [`CLIENT_TESTS`] is a
/// `--test` or the name that follows one.
fn client_test_targets() -> Vec<String> {
    let run = client_tests_run();
    let words: Vec<&str> = run[CLIENT_TESTS.len()..].split_whitespace().collect();
    let targets: Vec<String> = words
        .chunks(2)
        .map(|pair| match pair {
            ["--test", name] => (*name).to_owned(),
            _ => panic!(
                "`{run}` in the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} carries {pair:?} where \
                 `--test <name>` is expected"
            ),
        })
        .collect();
    assert!(
        !targets.is_empty(),
        "`{run}` in the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} names no test file"
    );
    targets
}

/// [`BAUTA_JOB`] is the one job of [`BAUTA_WORKFLOW`], and it runs what only a Mac can check.
///
/// The code under `cfg(target_os = "macos")` compiles on no Linux runner, so the crate's clippy
/// here is its only lint. `nwflow/` is no workspace member, so the root `cargo test` does not reach
/// its tests, and the job runs them and its clippy by that crate's manifest. Then it runs the unit
/// tests and the test files that drive the client
/// ([`every_test_file_that_drives_the_client_runs_in_the_bauta_job`]), and only then the two
/// release builds of [`the_universal_bauta_is_built_checked_and_kept`]. The whole suite does not
/// run here: the server is deployed on Linux only, the `test` job of ci.yml runs the suite there,
/// and the local run on the development host judges it on macOS. One job, so a pull request asks
/// for one hosted macOS runner. It installs clippy and both Mac targets, calls the actions `test`
/// calls at the same pins, except the cmake-libclang action, and uploads with the pin of
/// bauta-release.yml.
#[test]
fn the_bauta_job_runs_what_only_a_mac_checks() {
    assert_eq!(
        job_ids(BAUTA_WORKFLOW),
        [BAUTA_JOB],
        "{BAUTA_WORKFLOW} has other jobs than `{BAUTA_JOB}`, and each asks for a hosted macOS \
         runner of its own"
    );

    let keys = job_keys(BAUTA_WORKFLOW, BAUTA_JOB);
    for key in [
        "name: bauta (macOS)",
        "runs-on: macos-15",
        "timeout-minutes: 30",
    ] {
        assert!(
            keys.iter().any(|line| line == key),
            "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} no longer carries `{key}`: {keys:?}"
        );
    }
    let code = job_code(BAUTA_WORKFLOW, BAUTA_JOB);
    for line in [
        "components: clippy",
        "targets: aarch64-apple-darwin, x86_64-apple-darwin",
    ] {
        assert!(
            code.iter().any(|code| code == line),
            "the toolchain of the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} no longer carries \
             `{line}`"
        );
    }

    let client = client_tests_run();
    assert_eq!(
        one_line_runs(BAUTA_WORKFLOW, BAUTA_JOB),
        [
            "cargo clippy --all-targets --all-features --locked -- -D warnings",
            "cargo clippy --manifest-path nwflow/Cargo.toml --all-targets -- -D warnings",
            "cargo test --manifest-path nwflow/Cargo.toml",
            client.as_str(),
        ],
        "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} no longer runs the crate's clippy, the clippy \
         and the tests of nwflow/ and the client's tests, in that order and nothing else"
    );

    let steps = job_steps(BAUTA_WORKFLOW, BAUTA_JOB);
    let last_run = steps
        .iter()
        .rposition(|step| step[0].starts_with("- run: "))
        .expect("the runs were found above");
    let build = steps
        .iter()
        .position(|step| step_uses(step) == Some(BAUTA_UNIVERSAL_USES))
        .unwrap_or_else(|| {
            panic!("the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} no longer calls {BAUTA_UNIVERSAL}")
        });
    assert!(
        last_run < build,
        "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} builds the universal `bauta` before its lints \
         and tests, so a failing lint waits for two release builds"
    );

    let actions = actions_besides_cmake_libclang(BAUTA_WORKFLOW, BAUTA_JOB);
    let upload_of = |actions: &[String]| -> Option<String> {
        actions
            .iter()
            .find(|uses| uses.starts_with("actions/upload-artifact@"))
            .cloned()
    };
    let shared: Vec<String> = actions
        .iter()
        .filter(|uses| !uses.starts_with("./") && !uses.starts_with("actions/upload-artifact@"))
        .cloned()
        .collect();
    assert_eq!(
        shared,
        actions_besides_cmake_libclang("ci.yml", "test"),
        "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} and the `test` job of ci.yml call different \
         actions or pins"
    );
    let upload = upload_of(&actions);
    assert!(
        upload.is_some(),
        "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} uploads no artifact"
    );
    assert_eq!(
        upload,
        upload_of(&actions_besides_cmake_libclang(
            super::bauta_release::BAUTA_RELEASE,
            "build"
        )),
        "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} and the `build` job of bauta-release.yml pin \
         the artifact upload differently"
    );
}

/// What a test file names when it drives the client: the client's module, the harness under
/// tests/common/ that starts a `bauta`, the path cargo gives a test to the `bauta` binary, and the
/// crate `nwflow/`. Each is written in two halves, so this file does not name them.
const CLIENT_MARKERS: [&str; 4] = [
    concat!("volto::", "client"),
    concat!("common::", "bauta"),
    concat!("CARGO_BIN_EXE_", "bauta"),
    concat!("volto_", "nwflow"),
];

/// The integration test targets cargo finds under tests/, by name, each with its root file: a
/// `tests/<name>.rs`, or a `tests/<name>/main.rs`.
fn test_targets() -> Vec<(String, PathBuf)> {
    let tests = repo_root().join("tests");
    let mut targets = Vec::new();
    for entry in fs::read_dir(&tests).expect("tests/ must be readable") {
        let path = entry.expect("an entry of tests/").path();
        let root = if path.is_dir() {
            path.join("main.rs")
        } else {
            path.clone()
        };
        if root.is_file() && root.extension().is_some_and(|kind| kind == "rs") {
            let name = path
                .file_stem()
                .expect("an entry has a name")
                .to_string_lossy()
                .into_owned();
            targets.push((name, root));
        }
    }
    targets.sort();
    targets
}

/// `path` with each `..` taken out together with the part before it, so that a `#[path]` into
/// tests/common/ from a directory beside it is seen to start with tests/common/.
fn lexically_normal(path: &Path) -> PathBuf {
    let mut normal = PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::ParentDir => {
                normal.pop();
            }
            std::path::Component::CurDir => {}
            other => normal.push(other),
        }
    }
    normal
}

/// The files of the test target whose root file is `root`: the root, and each file a `mod` item
/// without a body reaches from it, found as rustc finds them. A `#[path]` is read from the
/// directory of the file that holds it. The files under tests/common/ are left out: nearly every
/// target declares that module, and only the targets that use the `bauta` harness in it name it.
fn target_files(root: &Path) -> Vec<PathBuf> {
    let common = repo_root().join("tests/common");
    let mut files: Vec<PathBuf> = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(file) = pending.pop() {
        let parent = file.parent().expect("a file has a directory").to_path_buf();
        // A crate root and a `mod.rs` hold their modules beside them, any other file in a
        // directory of its own name.
        let modules = if file == root || file.file_name().is_some_and(|name| name == "mod.rs") {
            parent.clone()
        } else {
            parent.join(file.file_stem().expect("a file has a name"))
        };
        let mut path_attribute: Option<String> = None;
        for line in read_text(&file).lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("#[path = \"") {
                path_attribute = rest.split_once('"').map(|(path, _)| path.to_owned());
                continue;
            }
            if line.starts_with("#[") {
                continue;
            }
            let declared = ["mod ", "pub mod ", "pub(crate) mod ", "pub(super) mod "]
                .iter()
                .find_map(|item| line.strip_prefix(item))
                .and_then(|rest| rest.strip_suffix(';'));
            let found = match (declared, path_attribute.take()) {
                (Some(_), Some(path)) => lexically_normal(&parent.join(path)),
                (Some(name), None) => {
                    let flat = modules.join(format!("{name}.rs"));
                    if flat.is_file() {
                        flat
                    } else {
                        modules.join(name).join("mod.rs")
                    }
                }
                (None, _) => continue,
            };
            if found.starts_with(&common) {
                continue;
            }
            assert!(
                found.is_file(),
                "{} declares a module at {}, which is no file",
                file.display(),
                found.display()
            );
            if !files.contains(&found) && !pending.contains(&found) {
                pending.push(found);
            }
        }
        files.push(file);
    }
    files.sort();
    files
}

/// The test targets Cargo.toml declares with `required-features`.
fn feature_gated_tests() -> BTreeSet<String> {
    let manifest = read_text(&repo_root().join("Cargo.toml"));
    let mut gated = BTreeSet::new();
    let mut in_test = false;
    let mut name: Option<String> = None;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_test = line == "[[test]]";
            name = None;
            continue;
        }
        if !in_test {
            continue;
        }
        if let Some(value) = line.strip_prefix("name = ") {
            name = Some(value.trim_matches('"').to_owned());
        }
        if line.starts_with("required-features") {
            gated.insert(
                name.clone()
                    .expect("a [[test]] of Cargo.toml names itself before its features"),
            );
        }
    }
    gated
}

/// The path of `path` from the root of the checkout, with `/` between its parts.
fn from_root(path: &Path) -> String {
    path.strip_prefix(repo_root())
        .expect("under the checkout")
        .to_string_lossy()
        .into_owned()
}

/// Every test file under tests/ that drives the client runs in [`BAUTA_JOB`], and the job names no
/// other.
///
/// The rule: a test target drives the client when one of its own files ([`target_files`]: the root
/// and each file a `mod` item reaches from it, outside tests/common/) names one of
/// [`CLIENT_MARKERS`]. tests/common/ is left out, because it holds the harness itself and nearly
/// every target declares it. A target that Cargo.toml declares with `required-features` is left
/// out too: `cargo test` refuses it without the feature, and the crate's clippy in the job, which
/// runs with `--all-features`, compiles it. On macOS each `bauta` such a test starts runs on
/// Network.framework, which no Linux job reaches.
#[test]
fn every_test_file_that_drives_the_client_runs_in_the_bauta_job() {
    let listed = client_test_targets();
    let gated = feature_gated_tests();
    let driving: Vec<(String, PathBuf)> = test_targets()
        .into_iter()
        // `it_docs` parses `bauta` TOML with `datapath = "socket"` to verify `docs/bauta.md`; it
        // runs in Linux `ci.yml` and never drives the client over Network.framework.
        .filter(|(name, _)| !gated.contains(name) && name != "it_docs")
        .filter(|(_, root)| {
            target_files(root).iter().any(|file| {
                let text = read_text(file);
                CLIENT_MARKERS.iter().any(|marker| text.contains(marker))
            })
        })
        .collect();

    for (name, root) in &driving {
        assert!(
            listed.contains(name),
            "{} drives the client and is not in `{CLIENT_TESTS}` of the `{BAUTA_JOB}` job of \
             {BAUTA_WORKFLOW}; add `--test {name}` there and its path to the workflow's `paths`",
            from_root(root)
        );
    }
    for name in &listed {
        assert!(
            driving.iter().any(|(found, _)| found == name),
            "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} runs `--test {name}`, which is no test \
             target under tests/ or does not drive the client"
        );
    }
}

/// Every file under `directory`, at any depth, without a `target/` directory a build left there.
fn files_under(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", directory.display()))
        {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name != "target") {
                    pending.push(path);
                }
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// `push` on `main` in [`BAUTA_WORKFLOW`] holds every path that can change what [`BAUTA_JOB`]
/// checks, while `pull_request` narrows to the client, `nwflow/`, manifests, client test suites,
/// the macOS build files and every `src/` file carrying a `target_os` platform branch.
///
/// A change outside a trigger's list starts no hosted macOS runner. `push` must hold the root
/// crate's sources, its manifest and lock file and its build script if it has one, `nwflow/`, the
/// shared test code under tests/common/, each file of each test target the job runs, the
/// bauta-universal action and the workflow itself. `pull_request` must be covered by `push` and
/// hold every `src/` file whose code names `target_os` so no new macOS conditional branch escapes
/// pre-merge checking. An entry is a path, or a directory followed by `/**`.
#[test]
fn the_bauta_workflow_runs_on_every_path_that_can_change_bauta() {
    let paths = |key: &str| -> Vec<String> {
        let code = trigger_code(BAUTA_WORKFLOW, key);
        let at = code
            .iter()
            .position(|line| line == "paths:")
            .unwrap_or_else(|| panic!("the `{key}` trigger of {BAUTA_WORKFLOW} has no `paths:`"));
        code[at + 1..]
            .iter()
            .map_while(|line| line.strip_prefix("- "))
            .map(str::to_owned)
            .collect()
    };
    let push_filter = paths("push");
    let pr_filter = paths("pull_request");
    for (trigger, list) in [("push", &push_filter), ("pull_request", &pr_filter)] {
        for entry in list {
            let plain = entry.strip_suffix("/**").unwrap_or(entry);
            assert!(
                !plain.contains(['*', '?', '[', '!', '"', '\'']),
                "`{entry}` in the `{trigger}` `paths` of {BAUTA_WORKFLOW} is neither a path nor a \
                 directory followed by `/**`"
            );
        }
    }
    let covered_by = |list: &[String], path: &str| {
        list.iter().any(|entry| match entry.strip_suffix("/**") {
            Some(directory) => path.starts_with(&format!("{directory}/")),
            None => entry == path,
        })
    };

    let root = repo_root();
    let mut required_push: Vec<String> = vec![
        "Cargo.toml".to_owned(),
        "Cargo.lock".to_owned(),
        format!(".github/actions/{BAUTA_UNIVERSAL}/action.yml"),
        format!(".github/workflows/{BAUTA_WORKFLOW}"),
    ];
    let build_script = read_text(&root.join("Cargo.toml"))
        .lines()
        .find_map(|line| line.strip_prefix("build = "))
        .map(|value| value.trim_matches('"').to_owned());
    required_push.extend(build_script.filter(|value| value != "false"));
    if root.join("build.rs").is_file() {
        required_push.push("build.rs".to_owned());
    }
    for directory in ["src", "nwflow", "tests/common", "tests/fixtures"] {
        required_push.extend(
            files_under(&root.join(directory))
                .iter()
                .map(|file| from_root(file)),
        );
    }
    let targets = test_targets();
    for name in client_test_targets() {
        let (_, target_root) = targets
            .iter()
            .find(|(found, _)| *found == name)
            .unwrap_or_else(|| panic!("`--test {name}` names no test target under tests/"));
        required_push.extend(target_files(target_root).iter().map(|file| from_root(file)));
    }

    let missing_push: Vec<&String> = required_push
        .iter()
        .filter(|path| !covered_by(&push_filter, path))
        .collect();
    assert!(
        missing_push.is_empty(),
        "the `push` `paths` of {BAUTA_WORKFLOW} do not hold {missing_push:?}, so a change to them \
         starts no `main` run of the `{BAUTA_JOB}` job"
    );

    let mut required_pr: Vec<String> = vec![
        "Cargo.toml".to_owned(),
        "Cargo.lock".to_owned(),
        "tests/it_bauta_udp.rs".to_owned(),
        format!(".github/actions/{BAUTA_UNIVERSAL}/action.yml"),
        format!(".github/workflows/{BAUTA_WORKFLOW}"),
    ];
    for directory in [
        "nwflow",
        "src/bin/bauta",
        "src/client",
        "tests/common",
        "tests/fixtures",
        "tests/it_bauta_tcp",
    ] {
        required_pr.extend(
            files_under(&root.join(directory))
                .iter()
                .map(|file| from_root(file)),
        );
    }
    for file in files_under(&root.join("src")) {
        if file.extension().is_some_and(|ext| ext == "rs") {
            let mentions_target_os = read_text(&file)
                .lines()
                .map(str::trim)
                .filter(|line| !line.starts_with("//"))
                .any(|line| line.contains("target_os"));
            if mentions_target_os {
                required_pr.push(from_root(&file));
            }
        }
    }
    let missing_pr: Vec<&String> = required_pr
        .iter()
        .filter(|path| !covered_by(&pr_filter, path))
        .collect();
    assert!(
        missing_pr.is_empty(),
        "the `pull_request` `paths` of {BAUTA_WORKFLOW} do not hold {missing_pr:?}, so a PR \
         changing client or `target_os`-gated code skips pre-merge macOS verification"
    );
    for path in &required_pr {
        assert!(
            covered_by(&push_filter, path),
            "`pull_request` covers {path} while `push` on `main` does not"
        );
    }
}

/// The `runs-on:` value of `job` in `.github/workflows/<name>`.
fn job_runner(name: &str, job: &str) -> String {
    job_code(name, job)
        .iter()
        .find_map(|line| line.strip_prefix("runs-on: "))
        .unwrap_or_else(|| panic!("the `{job}` job of {name} has no `runs-on:`"))
        .to_owned()
}

/// The update timer's checks in `tests/systemd-check.sh` run on systemd 255 as well as on the
/// systemd of ubuntu-latest.
///
/// 2.5.0 and 2.6.0 wrote a timer service that systemd 255 and older refuse, and the check passed on
/// the systemd 259 of ubuntu-latest alone. The `interop` job runs the check there, and the `systemd`
/// job runs it on ubuntu-24.04, whose systemd is 255.
#[test]
fn the_systemd_check_runs_on_systemd_255_as_well() {
    const CHECK: &str = "tests/systemd-check.sh target/debug/volto";
    for job in ["interop", "systemd"] {
        assert!(
            job_code("ci.yml", job)
                .iter()
                .any(|line| line.ends_with(CHECK)),
            "the `{job}` job of ci.yml no longer runs `{CHECK}`"
        );
    }
    for (job, runner) in [("interop", "ubuntu-latest"), ("systemd", "ubuntu-24.04")] {
        assert_eq!(
            job_runner("ci.yml", job),
            runner,
            "the `{job}` job of ci.yml no longer runs on {runner}"
        );
    }
}

/// Every Ubuntu job of ci.yml and [`BAUTA_WORKFLOW`] that compiles the crate calls the
/// cmake-libclang action, and no job on another runner calls it.
///
/// AWS-LC's libssl builds through cmake and bindgen loads libclang, and the Ubuntu image has
/// neither. The action installs both with apt and keeps the packages in the Actions cache, so a job
/// with an apt line of its own bypasses the cache. On macOS the action cannot run, and the image
/// carries cmake and Xcode's libclang, so a macOS job installs nothing to build. No job of either
/// file runs `apt-get` or `brew install` itself.
#[test]
fn the_cmake_libclang_action_runs_on_every_ubuntu_build_and_nowhere_else() {
    const COMPILES: [&str; 7] = [
        "cargo build",
        "cargo check",
        "cargo clippy",
        "cargo doc",
        "cargo test",
        "cargo fuzz",
        "cargo kani",
    ];
    for (name, known) in [
        ("ci.yml", "test"),
        (BAUTA_WORKFLOW, BAUTA_JOB),
        ("asan.yml", "asan"),
        ("fuzz.yml", "fuzz"),
        ("kani.yml", "kani"),
    ] {
        let jobs = job_ids(name);
        assert!(
            jobs.iter().any(|id| id == known),
            "{name} has no `{known}` job, or the job reader is broken: {jobs:?}"
        );
        for job in &jobs {
            let code = job_code(name, job);
            let runner = job_runner(name, job);
            let calls = code.iter().any(|line| line.ends_with(CMAKE_LIBCLANG_USES));
            let compiles = code
                .iter()
                .any(|line| COMPILES.iter().any(|command| line.contains(command)));
            let installs: Vec<&String> = code
                .iter()
                .filter(|line| line.contains("apt-get") || line.contains("brew install"))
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

/// The composite action that builds, joins, signs and checks the universal `bauta`.
const BAUTA_UNIVERSAL: &str = "bauta-universal";

/// The `uses:` reference of a step that calls [`BAUTA_UNIVERSAL`].
pub(super) const BAUTA_UNIVERSAL_USES: &str = "./.github/actions/bauta-universal";

/// The workflows and jobs that call [`BAUTA_UNIVERSAL`].
const BAUTA_UNIVERSAL_CALLERS: [(&str, &str); 2] = [
    (BAUTA_WORKFLOW, BAUTA_JOB),
    (super::bauta_release::BAUTA_RELEASE, "build"),
];

/// The universal `bauta` is built in one place, [`BAUTA_UNIVERSAL`], and [`BAUTA_JOB`] keeps it as
/// an artifact of the run.
///
/// The action builds the release profile for both Mac architectures, joins the two, checks that
/// both slices are in the join, signs the join ad hoc, verifies the signature, and runs the binary.
/// The check is `lipo -archs`, because a slice missing from the join is invisible to the run of
/// `--version`, which starts the runner's own slice. An arm64 Mac starts no unsigned code, and the
/// linker signs the arm64 slice alone, so the join is signed again and `codesign --verify` checks
/// every slice. Every slice is compiled for the one `MACOSX_DEPLOYMENT_TARGET` both builds set.
/// Without it, cc and cmake compile the C code for the build host's SDK while rustc declares an
/// older floor. Each caller installs both targets, calls the action once, and has no `cargo build`
/// or `lipo` of its own, so a green run of [`BAUTA_WORKFLOW`] is evidence about the build every
/// caller ships. The `bauta` of [`BAUTA_WORKFLOW`] is an artifact of the run and no release asset.
/// `bauta` is released by bauta-release.yml on tags of its own, and release.yml, which releases the
/// server, never names it: `script/deploy.sh` refuses a `SHA256SUMS` that lists an archive not
/// named `volto-`.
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

    // The pack comes after the call, and the upload after the pack fails when the archive is
    // missing. The runner and the time limit are held in
    // `the_bauta_job_runs_what_only_a_mac_checks`.
    let steps = job_steps(BAUTA_WORKFLOW, BAUTA_JOB);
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
            panic!("the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} no longer packs dist/bauta")
        });
    let upload = steps
        .iter()
        .position(|step| {
            step_uses(step).is_some_and(|uses| uses.starts_with("actions/upload-artifact@"))
        })
        .unwrap_or_else(|| panic!("the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} uploads no artifact"));
    assert!(
        call < pack && pack < upload,
        "the `{BAUTA_JOB}` job of {BAUTA_WORKFLOW} does not build, pack and upload in that order"
    );
    for line in [
        "path: bauta-universal-apple-darwin.tar.gz",
        "if-no-files-found: error",
    ] {
        assert!(
            steps[upload].iter().any(|code| code == line),
            "the upload of the `{BAUTA_JOB}` job no longer carries `{line}`: {:#?}",
            steps[upload]
        );
    }

    assert!(
        !workflow_code("release.yml")
            .iter()
            .any(|line| line.contains("bauta")),
        "release.yml names bauta; bauta is released by bauta-release.yml on tags of its own, and \
         deploy.sh refuses a SHA256SUMS of the server that names an archive not named `volto-`"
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

/// Every negated `src/` exclusion in `kani.yml` and `docs.yml` is strictly outside the target that
/// workflow compiles, and `kani.yml` caches its digest-pinned bundle immediately after install.
#[test]
fn lossless_workflow_exclusions_and_kani_cache_hold() {
    let root = repo_root();

    // Every `mod tests;` outside `src/congestion/line_sim/` (which is itself `#[cfg(test)]`) must
    // carry a `#[cfg(...test...)]` gate, and `formal`, `kani` and `line_sim` must stay cfg-gated.
    let lib_rs = read_text(&root.join("src/lib.rs"));
    assert!(
        lib_rs.contains("#[cfg(test)]\nmod formal;") && lib_rs.contains("#[cfg(kani)]\nmod kani;"),
        "src/lib.rs no longer gates `mod formal` on `cfg(test)` and `mod kani` on `cfg(kani)`"
    );
    let congestion_rs = read_text(&root.join("src/congestion/mod.rs"));
    assert!(
        congestion_rs.contains("#[cfg(test)]\nmod line_sim;"),
        "src/congestion/mod.rs no longer gates `mod line_sim` on `cfg(test)`"
    );

    for file in files_under(&root.join("src")) {
        if !file.extension().is_some_and(|ext| ext == "rs") {
            continue;
        }
        let rel = from_root(&file);
        let text = read_text(&file);
        if !rel.starts_with("src/congestion/line_sim/") {
            let lines: Vec<&str> = text.lines().map(str::trim).collect();
            for (idx, line) in lines.iter().enumerate() {
                if line.ends_with("mod tests;") {
                    let prev = lines[idx.saturating_sub(3)..idx].join(" ");
                    assert!(
                        prev.contains("#[cfg") && prev.contains("test"),
                        "{rel}:{} declares `{line}` without a `#[cfg(...test...)]` gate",
                        idx + 1
                    );
                }
            }
        }
        let kani_excluded = rel.ends_with("/tests.rs")
            || rel.contains("/tests/")
            || rel.starts_with("src/formal/")
            || rel.starts_with("src/congestion/line_sim/")
            || rel.starts_with("src/bin/");
        if kani_excluded {
            assert!(
                !text.contains("#[kani::")
                    && !text.contains("cfg(kani")
                    && !text.contains("any(test, kani)"),
                "{rel} is excluded from kani.yml triggers but contains Kani items or cfg gates"
            );
        }
    }

    for key in ["push", "pull_request"] {
        let kani_trigger = trigger_code("kani.yml", key);
        for entry in [
            "- src/**",
            "- '!src/**/tests.rs'",
            "- '!src/**/tests/**'",
            "- '!src/formal/**'",
            "- '!src/congestion/line_sim/**'",
            "- '!src/bin/**'",
        ] {
            assert!(
                kani_trigger.iter().any(|line| line == entry),
                "kani.yml `{key}` trigger is missing `{entry}`"
            );
        }
    }

    let kani_steps = job_steps("kani.yml", "kani");
    let pos = |needle: &str| {
        kani_steps
            .iter()
            .position(|step| step.iter().any(|line| line.contains(needle)))
            .unwrap_or_else(|| panic!("kani.yml is missing step containing `{needle}`"))
    };
    let restore = pos("actions/cache/restore@");
    let install = pos("sha256sum --check --strict -");
    let save = pos("actions/cache/save@");
    let verify = pos("cargo kani ");
    assert!(
        restore < install && save == install + 1 && save < verify,
        "kani.yml must restore, verify/install, immediately save, and only then run cargo kani"
    );

    // docs.yml keeps `push` on `main` unfiltered so Pages always deploys, while narrowing PRs.
    assert!(
        !trigger_code("docs.yml", "push")
            .iter()
            .any(|line| line == "paths:"),
        "docs.yml `push` trigger must stay unfiltered so GitHub Pages always deploys on main"
    );
    let docs_pr = trigger_code("docs.yml", "pull_request");
    for entry in [
        "- docs/**",
        "- book.toml",
        "- Cargo.toml",
        "- Cargo.lock",
        "- src/**",
        "- '!src/**/tests.rs'",
        "- '!src/**/tests/**'",
        "- '!src/formal/**'",
        "- '!src/congestion/line_sim/**'",
        "- '!src/kani/**'",
        "- .github/actions/cmake-libclang/**",
        "- .github/workflows/docs.yml",
    ] {
        assert!(
            docs_pr.iter().any(|line| line == entry),
            "docs.yml `pull_request` trigger is missing `{entry}`"
        );
    }
    assert!(
        !docs_pr.iter().any(|line| line.contains("src/bin")),
        "docs.yml must not exclude `src/bin/**`, which `cargo doc --no-deps` documents"
    );
}
