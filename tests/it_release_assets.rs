//! The release plumbing, which otherwise only fails at tag time.
//!
//! Each test reads tracked files as text and pins a relationship between two of
//! them.

#[path = "common/scripts.rs"]
mod scripts;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use scripts::{read_text, repo_root, rust_files, source_root};

/// The indentation of `line`, in spaces.
fn indentation(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

// ---------------------------------------------------------------------------
// The one reader of the YAML files under .github/
// ---------------------------------------------------------------------------

/// The code lines of the YAML file at `relative` in the checkout, in order.
///
/// A blank line and a comment line are dropped, and so is a shell comment
/// inside a `run:` block, which reads the same. A command spread over lines
/// with trailing backslashes is folded into one line first. Each line keeps
/// its indentation, which is how [`nested`] finds a job or a step. Every test
/// that reads a workflow, a composite action or `.github/dependabot.yml` reads
/// it through this, so text in a comment never satisfies a check. The one
/// exception is [`every_copy_of_the_msrv_is_the_one_cargo_toml_declares`],
/// which holds the prose copies of the MSRV as well, and one of them is a
/// comment in `ci.yml`.
fn yaml_code(relative: &str) -> Vec<String> {
    read_text(&repo_root().join(relative))
        .replace("\\\n", " ")
        .lines()
        .filter(|line| {
            let code = line.trim();
            !code.is_empty() && !code.starts_with('#')
        })
        .map(|line| line.trim_end().to_owned())
        .collect()
}

/// [`yaml_code`] of `.github/dependabot.yml`, each line trimmed.
fn dependabot_code() -> Vec<String> {
    yaml_code(".github/dependabot.yml")
        .iter()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// [`yaml_code`] of `.github/workflows/<name>`.
fn workflow_code(name: &str) -> Vec<String> {
    yaml_code(&format!(".github/workflows/{name}"))
}

/// The lines nested under `lines[at]`: the lines after it, up to the first
/// one indented no deeper.
fn nested(lines: &[String], at: usize) -> &[String] {
    let depth = indentation(&lines[at]);
    let end = lines[at + 1..]
        .iter()
        .position(|line| indentation(line) <= depth)
        .map_or(lines.len(), |end| at + 1 + end);
    &lines[at + 1..end]
}

/// The lines of `job` in `.github/workflows/<name>`, with their indentation.
fn job_lines(name: &str, job: &str) -> Vec<String> {
    let code = workflow_code(name);
    let header = format!("  {job}:");
    let at = code
        .iter()
        .position(|line| *line == header)
        .unwrap_or_else(|| panic!(".github/workflows/{name} has no `{job}` job"));
    nested(&code, at).to_vec()
}

/// The code lines of `job` in `.github/workflows/<name>`, each trimmed.
fn job_code(name: &str, job: &str) -> Vec<String> {
    job_lines(name, job)
        .iter()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The steps under the first `steps:` key of `lines`, each as its lines
/// trimmed. `what` names the file or job in a failure.
fn steps_in(lines: &[String], what: &str) -> Vec<Vec<String>> {
    let start = lines
        .iter()
        .position(|line| line.trim() == "steps:")
        .unwrap_or_else(|| panic!("{what} has no `steps:`"));
    let body = nested(lines, start);
    let depth = body
        .first()
        .filter(|line| line.trim_start().starts_with("- "))
        .map(|line| indentation(line))
        .unwrap_or_else(|| panic!("the steps of {what} are empty"));

    let mut steps: Vec<Vec<String>> = Vec::new();
    for line in body {
        if indentation(line) == depth && line.trim_start().starts_with("- ") {
            steps.push(Vec::new());
        }
        if let Some(step) = steps.last_mut() {
            step.push(line.trim().to_owned());
        }
    }
    steps
}

/// The steps of the composite action in `.github/actions/<name>/action.yml`.
fn composite_steps(name: &str) -> Vec<Vec<String>> {
    let relative = format!(".github/actions/{name}/action.yml");
    steps_in(&yaml_code(&relative), &relative)
}

/// The steps of `job` in `.github/workflows/<name>`.
fn job_steps(name: &str, job: &str) -> Vec<Vec<String>> {
    steps_in(
        &job_lines(name, job),
        &format!("the `{job}` job of .github/workflows/{name}"),
    )
}

/// The `uses:` reference of `step`, if it has one.
fn step_uses(step: &[String]) -> Option<&str> {
    step.iter().find_map(|line| {
        line.strip_prefix("- uses: ")
            .or_else(|| line.strip_prefix("uses: "))
    })
}

/// The `cp` commands of the `Package` step of the `build` job in
/// `release.yml`, each as its list of words with quotes removed.
///
/// A `cp` in any other step or job is not read. A `cp` invocation may be
/// spread over several lines with trailing backslashes, which [`yaml_code`]
/// folds into one.
fn package_copies() -> Vec<Vec<String>> {
    let workflow = repo_root().join(".github/workflows/release.yml");
    let steps = job_steps("release.yml", "build");
    let step = steps
        .iter()
        .find(|step| step[0] == "- name: Package")
        .unwrap_or_else(|| {
            panic!(
                "the `build` job of {} has no `Package` step",
                workflow.display()
            )
        });

    let copies: Vec<Vec<String>> = step
        .iter()
        .map(|line| line.trim())
        .filter(|line| line.starts_with("cp "))
        .map(|line| {
            line.split_whitespace()
                .map(|word| word.trim_matches(|c| c == '"' || c == '\'').to_owned())
                .collect()
        })
        .collect();
    assert!(
        !copies.is_empty(),
        "the `Package` step of {} copies nothing; the reader is broken, or the \
         step moved",
        workflow.display()
    );
    copies
}

/// Where the `Package` step puts the deployment assets, relative to the
/// archive's directory: `deploy.sh` runs them from `$SRC/script/`.
const SCRIPT_DESTINATION: &str = "dist/${name}/script/";

/// Every `script/…` path the release workflow copies into the tarball.
///
/// Each `cp` line that names one must copy into [`SCRIPT_DESTINATION`], so a
/// path counts only where it lands in the archive's `script/` directory.
fn packaged_paths() -> BTreeSet<String> {
    let mut packaged = BTreeSet::new();
    for copy in package_copies() {
        let sources: Vec<&String> = copy[1..copy.len() - 1]
            .iter()
            .filter(|word| word.starts_with("script/"))
            .collect();
        if sources.is_empty() {
            continue;
        }
        let destination = copy.last().expect("a cp line has words");
        assert_eq!(
            destination, SCRIPT_DESTINATION,
            "release.yml copies {sources:?} to {destination}, but deploy.sh runs the \
             deployment assets from the archive's script/ directory"
        );
        packaged.extend(sources.into_iter().cloned());
    }

    assert!(
        !packaged.is_empty(),
        "no `cp script/… ` line was found in the Package step of release.yml; \
         has the packaging step moved?"
    );
    packaged
}

/// The files under `script/` that git ignores, such as the `.DS_Store` Finder
/// writes on the dev host. None of them can reach a commit or the tarball.
///
/// Empty when git cannot answer, which leaves the directory listing below as
/// strict as it is without this.
fn ignored_in_script_dir() -> BTreeSet<String> {
    let output = Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--",
            "script/",
        ])
        .current_dir(repo_root())
        .output();
    match output {
        Ok(output) if output.status.success() => output
            .stdout
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .map(|path| String::from_utf8_lossy(path).into_owned())
            .collect(),
        _ => BTreeSet::new(),
    }
}

/// Every file under `script/`, subdirectories included, apart from the ones
/// git ignores.
///
/// The directory is listed rather than `git ls-files`, so a new asset fails
/// this test before it is ever added to the index.
fn assets_on_disk() -> BTreeSet<String> {
    let root = repo_root();
    let ignored = ignored_in_script_dir();
    let mut assets = BTreeSet::new();
    let mut pending = vec![root.join("script")];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).expect("script/ must be readable") {
            let path = entry.expect("script/ must be readable").path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let path = path
                .strip_prefix(&root)
                .expect("under the repository")
                .to_str()
                .expect("asset names are UTF-8")
                .to_owned();
            if !ignored.contains(&path) {
                assets.insert(path);
            }
        }
    }
    assets
}

/// A deployment asset that is not packaged never reaches a host.
#[test]
fn every_deployment_asset_is_packaged_into_the_release() {
    let packaged = packaged_paths();
    let on_disk = assets_on_disk();

    let unpackaged: Vec<_> = on_disk.difference(&packaged).collect();
    assert!(
        unpackaged.is_empty(),
        "these files live in script/ but are not copied into the release tarball \
         by .github/workflows/release.yml: {unpackaged:?}"
    );
}

/// And a packaged path that no longer exists breaks the packaging step itself.
#[test]
fn every_packaged_path_still_exists() {
    let root = repo_root();
    let missing: Vec<_> = packaged_paths()
        .into_iter()
        .filter(|path| !root.join(path).is_file())
        .collect();

    assert!(
        missing.is_empty(),
        ".github/workflows/release.yml packages paths that do not exist: {missing:?}"
    );
}

/// The `docs/` directory has to reach the host as well.
///
/// Not by name, because `release.yml` copies the directory whole and a new page
/// needs no change there — but the copy itself is one line, and deleting it
/// would put every `docs/…` pointer both scripts print back to naming a file
/// that is not on the host.
#[test]
fn the_documentation_the_scripts_point_at_is_packaged() {
    let workflow = repo_root().join(".github/workflows/release.yml");

    // The directory must land at the top of the archive, beside `script/`, which
    // is where the scripts' relative `docs/…` pointers resolve.
    let packages_docs = package_copies().iter().any(|copy| {
        copy[1..copy.len() - 1].iter().any(|word| word == "docs")
            && copy
                .last()
                .is_some_and(|destination| destination == "dist/${name}/")
    });

    assert!(
        packages_docs,
        "the Package step of {} no longer copies `docs` to the top of the \
         tarball, but script/deploy.sh and script/install-selfsigned.sh still send \
         the operator to docs/configuration.md and docs/deployment.md when they \
         refuse to install",
        workflow.display()
    );

    // Each page is asserted in the script that prints it. `deploy.sh` names the
    // configuration page when it refuses a config from the future, and
    // `install-selfsigned.sh` names the deployment page when it refuses the
    // host it was run on. Comment lines are skipped, because both scripts also
    // name pages in their header comments, which no operator sees.
    for (script, page) in [
        ("script/deploy.sh", "docs/configuration.md"),
        ("script/install-selfsigned.sh", "docs/deployment.md"),
    ] {
        let path = repo_root().join(script);
        assert!(
            read_text(&path)
                .lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .any(|line| line.contains(page)),
            "{script} no longer sends the operator to {page}, which is half the \
             reason {} has to package `docs`",
            workflow.display()
        );
    }
}

// ---------------------------------------------------------------------------
// release.yml and cross.yml run one release build
// ---------------------------------------------------------------------------

/// The composite action that builds, runs and checks the release binary.
const RELEASE_BUILD: &str = "release-build";

/// How a workflow step calls [`RELEASE_BUILD`].
const RELEASE_BUILD_USES: &str = "uses: ./.github/actions/release-build";

/// The `target:` list under `matrix:` in `.github/workflows/<name>`, in order.
fn matrix_targets(name: &str) -> Vec<String> {
    let path = repo_root().join(".github/workflows").join(name);
    let lines = workflow_code(name);

    let matrix = lines
        .iter()
        .position(|line| line.trim() == "matrix:")
        .unwrap_or_else(|| panic!("{} has no `matrix:`", path.display()));
    let target = lines[matrix + 1..]
        .iter()
        .position(|line| line.trim() == "target:")
        .map(|at| matrix + 1 + at)
        .unwrap_or_else(|| panic!("the matrix of {} has no `target:` list", path.display()));
    let targets: Vec<String> = lines[target + 1..]
        .iter()
        .map(|line| line.trim())
        .map_while(|line| line.strip_prefix("- "))
        .map(str::to_owned)
        .collect();

    assert!(
        targets.len() >= 2,
        "{} lists {targets:?} under `matrix.target`; the reader is broken, or a \
         target was dropped",
        path.display()
    );
    targets
}

/// A green cross build is only evidence about the release build if it *is* the
/// release build.
///
/// The `build` jobs of release.yml and cross.yml each call [`RELEASE_BUILD`]
/// once, with their matrix target, and neither workflow names the cross-build
/// action itself, so neither can build the binary another way. In release.yml
/// the call comes before the `Package` step, and in cross.yml before the upload
/// the `installed` job installs from. The build is the same for every target,
/// so it is evidence about a target only while cross.yml builds that target
/// too. cross.yml runs when the action changes, and Dependabot watches the
/// action it pins.
#[test]
fn release_yml_and_cross_yml_run_the_same_release_build() {
    for (name, after) in [
        ("release.yml", "- name: Package"),
        ("cross.yml", "- uses: actions/upload-artifact@"),
    ] {
        let path = repo_root().join(".github/workflows").join(name);
        let code = job_code(name, "build");
        let calls: Vec<usize> = code
            .iter()
            .enumerate()
            .filter(|(_, line)| line.ends_with(RELEASE_BUILD_USES))
            .map(|(at, _)| at)
            .collect();
        let [call] = calls[..] else {
            panic!(
                "the `build` job of {} calls .github/actions/{RELEASE_BUILD} {} times \
                 where once is expected",
                path.display(),
                calls.len()
            );
        };
        assert_eq!(
            code.get(call + 1..call + 3),
            Some(
                &[
                    "with:".to_owned(),
                    "target: ${{ matrix.target }}".to_owned()
                ][..]
            ),
            "the `build` job of {} does not pass its matrix target to the release \
             build",
            path.display()
        );
        let next = code
            .iter()
            .position(|line| line.starts_with(after))
            .unwrap_or_else(|| {
                panic!(
                    "the `build` job of {} has no `{after}` line",
                    path.display()
                )
            });
        assert!(
            call < next,
            "the `build` job of {} reaches `{after}` before it builds",
            path.display()
        );

        // The calling step is its name, the call and the target, and nothing
        // else: an `if:` would skip the build, and `continue-on-error` would
        // let the job go on past a failed strip check or smoke run.
        let steps = job_steps(name, "build");
        let calling = steps
            .iter()
            .find(|step| step.iter().any(|line| line.ends_with(RELEASE_BUILD_USES)))
            .expect("the call was found above");
        assert_eq!(
            calling[1..],
            [
                RELEASE_BUILD_USES.to_owned(),
                "with:".to_owned(),
                "target: ${{ matrix.target }}".to_owned()
            ],
            "the step of {} that calls the release build carries more than its \
             call: {calling:#?}",
            path.display()
        );
        assert!(
            calling[0].starts_with("- name: "),
            "the step of {} that calls the release build must open with its name: \
             {calling:#?}",
            path.display()
        );

        assert!(
            !workflow_code(name)
                .iter()
                .any(|line| line.contains("houseabsolute/actions-rust-cross")),
            "{} names the cross-build action itself; the release build is the \
             one in .github/actions/{RELEASE_BUILD}",
            path.display()
        );
    }

    let release_targets = matrix_targets("release.yml");
    let cross_targets = matrix_targets("cross.yml");
    assert_eq!(
        release_targets, cross_targets,
        "cross.yml builds {cross_targets:?} and release.yml builds \
         {release_targets:?}; a target only release.yml builds breaks at tag time"
    );

    let entry = format!("- .github/actions/{RELEASE_BUILD}/**");
    let (under_push, under_pull_request) = cross_trigger_halves();
    for (key, half) in [("push", &under_push), ("pull_request", &under_pull_request)] {
        assert_eq!(
            half.iter().filter(|line| **line == entry).count(),
            1,
            "cross.yml must list `{entry}` once in its `{key}` paths filter, or a \
             change to the release build runs nothing"
        );
    }

    let dependabot = dependabot_code();
    assert!(
        dependabot.contains(&format!("- \"/.github/actions/{RELEASE_BUILD}\"")),
        ".github/dependabot.yml does not watch /.github/actions/{RELEASE_BUILD}, so \
         the action it pins would never be updated"
    );
}

/// No failure in the release build, or in the two workflows that call it, is
/// let through.
///
/// `continue-on-error: true` on a step lets the job go on past that step's
/// failure, and on a job lets the jobs that need it run as if it had passed.
/// Anywhere in [`RELEASE_BUILD`] it turns the strip check or the smoke run into
/// a log line, and in release.yml it lets a red gate or a failed build reach
/// the draft.
#[test]
fn no_failure_in_the_release_build_is_let_through() {
    for relative in [
        ".github/actions/release-build/action.yml",
        ".github/workflows/release.yml",
        ".github/workflows/cross.yml",
    ] {
        let found: Vec<String> = yaml_code(relative)
            .into_iter()
            .filter(|line| line.trim().starts_with("continue-on-error"))
            .collect();
        assert!(
            found.is_empty(),
            "{relative} lets a failure through: {found:?}"
        );
    }
}

/// The lines of the `run: |` block of `step`, in order.
fn run_block(step: &[String]) -> &[String] {
    let at = step
        .iter()
        .position(|line| line == "run: |")
        .unwrap_or_else(|| panic!("the step has no `run: |` block: {step:#?}"));
    &step[at + 1..]
}

/// A green cross build is not evidence that the released binary runs.
///
/// [`RELEASE_BUILD`] runs the built binary, after the build, with `--version`
/// and with `--check-config` on a minimal planted configuration. The build
/// step cross-builds the committed lockfile in release mode for the target it
/// is given, from an action pinned to a commit.
///
/// The run is gated to `x86_64-unknown-linux-musl` because the aarch64 artifact
/// cannot execute on the x86_64 runner. The aarch64 artifact is still covered by
/// the strip assertion and by the packaging assertion in release.yml. Both
/// workflows call the action, and release.yml before it packages
/// ([`release_yml_and_cross_yml_run_the_same_release_build`]).
#[test]
fn the_released_binary_is_executed_before_publishing() {
    let steps = composite_steps(RELEASE_BUILD);
    let build = steps
        .iter()
        .position(|step| {
            step_uses(step)
                .is_some_and(|uses| uses.starts_with("houseabsolute/actions-rust-cross@"))
        })
        .unwrap_or_else(|| panic!("the {RELEASE_BUILD} action no longer runs actions-rust-cross"));
    let pin = step_uses(&steps[build])
        .and_then(|uses| uses.split_once('@'))
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or_default();
    assert!(
        pin.len() == 40 && pin.chars().all(|c| c.is_ascii_hexdigit()),
        "the {RELEASE_BUILD} action pins actions-rust-cross to {pin:?}, not to a commit"
    );
    for needle in [
        "command: build",
        "target: ${{ inputs.target }}",
        "args: \"--locked --release\"",
        "force-use-cross: true",
        // The `cross` program that drives the pinned image, by version.
        "cross-version: v0.2.5",
    ] {
        assert!(
            steps[build].iter().any(|line| line == needle),
            "the build step of the {RELEASE_BUILD} action no longer carries `{needle}`"
        );
    }

    let smoke = steps
        .iter()
        .position(|step| step.iter().any(|line| line.contains("--check-config")))
        .unwrap_or_else(|| panic!("the {RELEASE_BUILD} action no longer runs the binary"));
    assert!(
        build < smoke,
        "the {RELEASE_BUILD} action runs the binary before it builds it"
    );
    let step = &steps[smoke];
    let text = step.join("\n");
    for needle in [
        "if: inputs.target == 'x86_64-unknown-linux-musl'",
        "shell: bash",
    ] {
        assert!(
            step.iter().any(|line| line == needle),
            "the smoke step of the {RELEASE_BUILD} action no longer carries \
             `{needle}`:\n{text}"
        );
    }
    // The two runs are whole lines of the block, under `set -euo pipefail`,
    // and nothing in the step lets a failure of either through.
    let run = run_block(step);
    assert_eq!(
        run.first().map(String::as_str),
        Some("set -euo pipefail"),
        "the smoke step of the {RELEASE_BUILD} action must stop on the first \
         failure:\n{text}"
    );
    for needle in [
        "binary=\"target/${{ inputs.target }}/release/volto\"",
        "\"$binary\" --version",
        "\"$binary\" --check-config --config \"$work/config.toml\"",
    ] {
        assert!(
            run.iter().any(|line| line == needle),
            "the smoke step of the {RELEASE_BUILD} action no longer runs \
             `{needle}`:\n{text}"
        );
    }
    assert!(
        !run.iter().any(|line| line.contains("||")),
        "the smoke step of the {RELEASE_BUILD} action lets a failure through:\n{text}"
    );
}

/// The release build proves the binary is stripped, for every target.
///
/// `strip = true` in Cargo.toml is what strips the binary
/// ([`the_package_table_repeats_the_strip_setting`]), and nothing but this
/// check sees a release binary that keeps its symbols. It runs in
/// [`RELEASE_BUILD`] after the build, on the binary where the build left it,
/// with no condition, so both targets are checked on every cross.yml run and
/// before release.yml packages. Its floor fails a reader that found no
/// `.text` section. It is written once: neither workflow runs readelf itself.
///
/// The same step reads the machine field of the ELF header with `readelf -h`
/// and fails unless it is the target's: `Advanced Micro Devices X86-64` for an
/// `x86_64-` target and `AArch64` for an `aarch64-` one, the names GNU
/// readelf prints after `Machine:`. The aarch64 binary is never executed, so
/// nothing else would see an archive that carries a binary of the other
/// machine. Every target of the release matrix has its arm.
#[test]
fn the_release_build_checks_that_the_binary_is_stripped() {
    let steps = composite_steps(RELEASE_BUILD);
    let build = steps
        .iter()
        .position(|step| {
            step_uses(step)
                .is_some_and(|uses| uses.starts_with("houseabsolute/actions-rust-cross@"))
        })
        .unwrap_or_else(|| panic!("the {RELEASE_BUILD} action no longer runs actions-rust-cross"));
    let strip = steps
        .iter()
        .position(|step| step.iter().any(|line| line.contains("readelf -S")))
        .unwrap_or_else(|| panic!("the {RELEASE_BUILD} action no longer runs readelf"));
    assert!(
        build < strip,
        "the {RELEASE_BUILD} action checks the binary before it builds it"
    );
    let step = &steps[strip];
    assert!(
        !step.iter().any(|line| line.starts_with("if:")),
        "the strip check of the {RELEASE_BUILD} action runs under a condition, so a \
         target can skip it"
    );
    for needle in [
        "binary=\"target/${{ inputs.target }}/release/volto\"",
        "sections=\"$(readelf -S --wide \"$binary\")\"",
        "printf '%s\\n' \"$sections\" | grep -q '[[:space:]]\\.text[[:space:]]' ||",
        "awk '{ for (i = 1; i <= NF; i++) if ($i == \".symtab\" || $i == \".debug_info\") print $i }' |",
        "[ -z \"$carried\" ] ||",
    ] {
        assert!(
            step.iter().any(|line| line == needle),
            "the strip check of the {RELEASE_BUILD} action no longer carries \
             `{needle}`:\n{}",
            step.join("\n")
        );
    }

    // What makes each check fail the step: bash, `set -euo pipefail` first,
    // and after each `||` an error that ends in `exit 1`.
    assert!(
        step.iter().any(|line| line == "shell: bash"),
        "the strip check of the {RELEASE_BUILD} action no longer runs in bash:\n{}",
        step.join("\n")
    );
    let run = run_block(step);
    assert_eq!(
        run.first().map(String::as_str),
        Some("set -euo pipefail"),
        "the strip check of the {RELEASE_BUILD} action must stop on the first \
         failure:\n{}",
        step.join("\n")
    );
    let decisions: Vec<usize> = run
        .iter()
        .enumerate()
        .filter(|(_, line)| line.ends_with(" ||") && !line.starts_with("command -v"))
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        decisions.len(),
        3,
        "the strip check of the {RELEASE_BUILD} action decides three times, the \
         floor, the symbols and the machine:\n{}",
        step.join("\n")
    );
    for at in decisions {
        let failure = run.get(at + 1).map_or("", String::as_str);
        assert!(
            failure.starts_with("{ echo \"::error::") && failure.ends_with("; exit 1; }"),
            "the strip check of the {RELEASE_BUILD} action no longer fails after \
             `{}`: {failure:?}",
            run[at]
        );
    }

    // The machine check: one arm per architecture and a failure for any other
    // target, then the `Machine:` field of the header compared whole.
    let mut from = 0;
    for line in [
        "case \"${{ inputs.target }}\" in",
        "x86_64-*) machine=\"Advanced Micro Devices X86-64\" ;;",
        "aarch64-*) machine=\"AArch64\" ;;",
        "*) echo \"::error::no ELF machine is known for ${{ inputs.target }}\" >&2; exit 1 ;;",
        "esac",
        "found=\"$(readelf -h \"$binary\" | sed -n 's/^[[:space:]]*Machine:[[:space:]]*//p')\"",
        "[ \"$found\" = \"$machine\" ] ||",
    ] {
        let at = run[from..]
            .iter()
            .position(|code| code == line)
            .unwrap_or_else(|| {
                panic!(
                    "the strip check of the {RELEASE_BUILD} action no longer runs `{line}` \
                     in its place:\n{}",
                    step.join("\n")
                )
            });
        from += at + 1;
    }
    for target in matrix_targets("release.yml") {
        assert!(
            target.starts_with("x86_64-") || target.starts_with("aarch64-"),
            "release.yml builds {target}, for which the machine check has no arm"
        );
    }

    // Nothing passes cargo another strip setting than Cargo.toml's: not the
    // environment of the action or of a workflow that calls it, and not cross,
    // which hands the build only the variables Cross.toml passes through.
    for relative in [
        ".github/actions/release-build/action.yml",
        ".github/workflows/release.yml",
        ".github/workflows/cross.yml",
    ] {
        assert!(
            !yaml_code(relative)
                .iter()
                .any(|line| line.contains("CARGO_PROFILE_")),
            "{relative} sets a cargo profile variable, which can override `strip = true`"
        );
    }
    assert!(
        !read_text(&repo_root().join("Cross.toml"))
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .any(|line| line.contains("CARGO_PROFILE_")),
        "Cross.toml passes a cargo profile variable into the build, which can \
         override `strip = true`"
    );

    for name in ["release.yml", "cross.yml"] {
        let path = repo_root().join(".github/workflows").join(name);
        assert!(
            !workflow_code(name)
                .iter()
                .any(|line| line.contains("readelf")),
            "{} runs readelf itself; the strip check is the one in \
             .github/actions/{RELEASE_BUILD}",
            path.display()
        );
    }
}

/// The workflow must not publish. A published release without `SHA256SUMS.sig`
/// is one every host refuses and the README's one-line install fails on, and
/// the signature is made off GitHub, after the provenance of the tarballs has
/// been checked. So the release step leaves a draft, and the job attests the
/// tarballs it uploads.
#[test]
fn the_release_workflow_attests_its_tarballs_and_leaves_a_draft() {
    let code: Vec<String> = workflow_code("release.yml")
        .iter()
        .map(|line| line.trim().to_owned())
        .collect();
    let code: Vec<&str> = code.iter().map(String::as_str).collect();

    for needle in [
        "draft: true",
        "id-token: write",
        "attestations: write",
        "subject-path: artifacts/*.tar.gz",
    ] {
        assert!(
            code.contains(&needle),
            "release.yml no longer carries `{needle}`"
        );
    }
    assert!(
        code.iter()
            .any(|line| line.starts_with("- uses: actions/attest-build-provenance@")),
        "release.yml no longer attests the provenance of the tarballs"
    );

    // `draft: true` has to belong to the step that creates the release, which
    // is the last step of the file.
    let release_step = code
        .iter()
        .position(|line| line.starts_with("- uses: softprops/action-gh-release@"))
        .expect("release.yml creates the release with softprops/action-gh-release");
    assert!(
        code[release_step..].contains(&"draft: true"),
        "the step that creates the release no longer leaves a draft"
    );
    assert!(
        !code[release_step + 1..]
            .iter()
            .any(|line| line.starts_with("- ")),
        "a step now follows the one that creates the release; check that it cannot publish"
    );

    // That step is the only thing in the file that writes a release, and the
    // only `draft:` line is its `draft: true`.
    for writer in ["gh release", "gh api", "--draft=false", "softprops/"] {
        let found: Vec<&&str> = code.iter().filter(|line| line.contains(writer)).collect();
        let allowed = usize::from(writer == "softprops/");
        assert_eq!(
            found.len(),
            allowed,
            "release.yml can write a release outside the step that leaves a draft: \
             {found:?}"
        );
    }
    let drafts: Vec<&&str> = code
        .iter()
        .filter(|line| line.starts_with("draft:"))
        .collect();
    assert_eq!(
        drafts,
        [&"draft: true"],
        "release.yml sets `draft:` other than once to true"
    );

    // The attestation runs on every release, before the release is created.
    let steps = job_steps("release.yml", "release");
    let attest = steps
        .iter()
        .position(|step| {
            step_uses(step).is_some_and(|uses| uses.starts_with("actions/attest-build-provenance@"))
        })
        .expect("the `release` job attests the tarballs");
    let create = steps
        .iter()
        .position(|step| {
            step_uses(step).is_some_and(|uses| uses.starts_with("softprops/action-gh-release@"))
        })
        .expect("the `release` job creates the release");
    assert!(
        attest < create,
        "the `release` job creates the release before it attests the tarballs"
    );
    assert!(
        !steps[attest].iter().any(|line| line.starts_with("if:")),
        "the attestation step runs under a condition: {:#?}",
        steps[attest]
    );
}

/// And it is only evidence at all if editing release.yml runs it.
///
/// One occurrence on each side of the `pull_request:` key rather than two
/// anywhere in the file. The property is "one under `push` and one under
/// `pull_request`", and a count of two is also what moving both entries under
/// `push:` produces, which is precisely the failure the reasoning below
/// describes: a pull request that only the `push` filter named would run the
/// check after the merge that needed it. Exact counts rather than minima here,
/// because "one on each side" is the whole property.
#[test]
fn editing_release_yml_triggers_the_cross_workflow() {
    let entry = "- .github/workflows/release.yml";
    let (under_push, under_pull_request) = cross_trigger_halves();

    for (half, key, lines) in [
        ("push", "push", under_push),
        ("pull request", "pull_request", under_pull_request),
    ] {
        assert_eq!(
            lines.iter().filter(|line| *line == entry).count(),
            1,
            "cross.yml must list `.github/workflows/release.yml` in its `{key}` paths \
             filter exactly once, and the {half} half does not. Without it, the \
             one change this workflow most needs to react to, an edit to the \
             build step it mirrors, is the one change that runs nothing."
        );
    }
}

/// The code lines of `.github/workflows/<name>` nested under its trigger
/// `key` (`push`, `pull_request`), each trimmed.
fn trigger_code(name: &str, key: &str) -> Vec<String> {
    let code = workflow_code(name);
    let header = format!("  {key}:");
    let at = code
        .iter()
        .position(|line| *line == header)
        .unwrap_or_else(|| panic!("{name} carries no `{key}:` trigger"));
    nested(&code, at)
        .iter()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The `push` and the `pull_request` triggers of `.github/workflows/cross.yml`.
fn cross_trigger_halves() -> (Vec<String>, Vec<String>) {
    (
        trigger_code("cross.yml", "push"),
        trigger_code("cross.yml", "pull_request"),
    )
}

/// The release gate counts only a push run on `main`.
///
/// A `pull_request` run reports the pull request's head commit as its SHA, so
/// a query by commit alone also finds it. That run tested the merge with the
/// base rather than the commit, and its scrub gate does not fail when the
/// secret is missing, as it is on a pull request from a fork or from
/// Dependabot. The query asks GitHub for push runs on `main`, and the `jq`
/// filter that counts green runs checks the same two fields again, so neither
/// half alone decides.
#[test]
fn the_release_gate_counts_only_a_push_run_on_main() {
    let code = job_code("release.yml", "ci-passed");

    let query = code
        .iter()
        .find(|line| line.contains("gh run list"))
        .expect("the `ci-passed` job of release.yml no longer runs `gh run list`");
    for flag in [
        "--commit \"${{ github.sha }}\"",
        "--workflow ci.yml",
        "--event push",
        "--branch main",
    ] {
        assert!(
            query.contains(flag),
            "the release gate's query no longer passes `{flag}`: {query}"
        );
    }

    let green = code
        .iter()
        .find(|line| line.contains("select(") && line.contains(".conclusion == \"success\""))
        .expect("the `ci-passed` job of release.yml no longer counts successful runs");
    for condition in [
        ".event == \"push\"",
        ".headBranch == \"main\"",
        ".headSha == $sha",
        ".status == \"completed\"",
    ] {
        assert!(
            green.contains(condition),
            "the release gate counts a run as green without `{condition}`: {green}"
        );
    }

    // The count decides: no green run fails the job.
    assert_eq!(
        code.iter()
            .skip_while(|line| *line != "run: |")
            .nth(1)
            .map(String::as_str),
        Some("set -euo pipefail"),
        "the release gate must stop on the first failure: {code:#?}"
    );
    let decision = code
        .iter()
        .position(|line| line == "if [ \"$green\" -eq 0 ]; then")
        .unwrap_or_else(|| panic!("the release gate no longer fails on no green run: {code:#?}"));
    assert!(
        code[decision + 1..]
            .iter()
            .take(2)
            .any(|line| line == "exit 1"),
        "the release gate finds no green run and does not exit 1: {code:#?}"
    );

    // And the jobs after it wait for it: `build` needs the gate and `release`
    // needs `build`, and neither runs under a condition of its own, which
    // `if: always()` would turn into a run past a failed gate.
    for (job, needs) in [("build", "needs: ci-passed"), ("release", "needs: build")] {
        let lines = job_lines("release.yml", job);
        let keys: Vec<&str> = lines
            .iter()
            .filter(|line| indentation(line) == 4)
            .map(|line| line.trim())
            .collect();
        assert!(
            keys.contains(&needs),
            "the `{job}` job of release.yml no longer carries `{needs}`: {keys:?}"
        );
        assert!(
            !keys.iter().any(|key| key.starts_with("if:")),
            "the `{job}` job of release.yml runs under a condition: {keys:?}"
        );
    }
}

/// The Package step packages the binary the release build checked, under the
/// crate's own version.
///
/// deploy.sh decides "already deployed" by comparing `volto --version` with
/// the release tag, so a tag that is not the crate's version makes every
/// timered host reinstall every day; the step refuses one. The binary it
/// copies is the one [`RELEASE_BUILD`] left for the matrix target, and the
/// tarball is the directory it filled.
#[test]
fn the_package_step_packages_the_checked_binary_under_the_crates_version() {
    let steps = job_steps("release.yml", "build");
    let step = steps
        .iter()
        .find(|step| step[0] == "- name: Package")
        .expect("the `build` job of release.yml has a `Package` step");
    let text = step.join("\n");
    assert!(
        !step.iter().any(|line| line.starts_with("if:")),
        "the Package step runs under a condition:\n{text}"
    );
    let run = run_block(step);
    assert_eq!(
        run.first().map(String::as_str),
        Some("set -euo pipefail"),
        "the Package step must stop on the first failure:\n{text}"
    );
    for (check, failure) in [
        (
            "grep -q \"^version = \\\"${version}\\\"\\$\" Cargo.toml ||",
            "{ echo \"tag ${GITHUB_REF_NAME} does not match the version in Cargo.toml\" >&2; exit 1; }",
        ),
        (
            "grep -qE \"^version=${version}([[:space:]]|\\$)\" docs/deployment.md ||",
            "{ echo \"docs/deployment.md's tarball example does not name ${version}\" >&2; exit 1; }",
        ),
    ] {
        let at = run
            .iter()
            .position(|line| line == check)
            .unwrap_or_else(|| panic!("the Package step no longer runs `{check}`:\n{text}"));
        assert_eq!(
            run.get(at + 1).map(String::as_str),
            Some(failure),
            "the Package step no longer fails after `{check}`:\n{text}"
        );
    }
    for needle in [
        "version=\"${GITHUB_REF_NAME#v}\"",
        "name=\"volto-${version}-${{ matrix.target }}\"",
        "cp \"target/${{ matrix.target }}/release/volto\" \"dist/${name}/\"",
        "tar -C dist -czf \"${name}.tar.gz\" \"${name}\"",
    ] {
        assert!(
            run.iter().any(|line| line == needle),
            "the Package step no longer runs `{needle}`:\n{text}"
        );
    }
    assert_eq!(
        run.iter().filter(|line| line.contains("||")).count(),
        2,
        "the Package step lets a failure through:\n{text}"
    );
}

/// The cached packages are saved straight after apt wrote them.
///
/// A later job installs what the cache restores with `sudo dpkg -i`, with no
/// signature or hash check. `actions/cache` saves in its post step, at the end
/// of the job, so every step after the install (build scripts, `pip install`,
/// Go modules) could change the files that are saved. The split actions save
/// in the step right after the install, before the job runs anything else.
#[test]
fn the_cached_packages_are_saved_before_the_job_runs_anything_else() {
    let steps = composite_steps("cmake-libclang");

    assert!(
        !steps
            .iter()
            .filter_map(|step| step_uses(step))
            .any(|uses| uses.starts_with("actions/cache@")),
        "the cmake-libclang action uses the combined `actions/cache`, which saves \
         at the end of the job"
    );

    let position = |prefix: &str| {
        steps
            .iter()
            .position(|step| step_uses(step).is_some_and(|uses| uses.starts_with(prefix)))
            .unwrap_or_else(|| panic!("the cmake-libclang action has no `{prefix}` step"))
    };
    let restore = position("actions/cache/restore@");
    let save = position("actions/cache/save@");
    let install = steps
        .iter()
        .position(|step| step.iter().any(|line| line.contains("apt-get install")))
        .expect("the cmake-libclang action no longer runs `apt-get install`");

    assert!(
        restore < install,
        "the cmake-libclang action restores the cache after the install step"
    );
    assert_eq!(
        save,
        install + 1,
        "the cmake-libclang action must save the cache in the step right after \
         the install, so nothing but apt writes what is saved"
    );

    let pin = |at: usize| {
        step_uses(&steps[at])
            .and_then(|uses| uses.split_once('@'))
            .map(|(_, pin)| pin.to_owned())
            .unwrap_or_default()
    };
    assert_eq!(
        pin(restore),
        pin(save),
        "the restore and save halves of actions/cache are pinned to different commits"
    );
}

/// The release binaries are built in images pinned by digest.
///
/// Without `Cross.toml`, cross runs its default image for each target by tag,
/// and a tag can be moved. Each target's image is named by tag and digest in a
/// Dockerfile of its own, which Dependabot's `docker` entry watches, so an
/// update arrives as a pull request that runs cross.yml. The digest is not
/// checked here, only its form: a test that ran offline could not look it up.
#[test]
fn every_release_target_is_built_in_an_image_pinned_by_digest() {
    let root = repo_root();
    let cross_toml = read_text(&root.join("Cross.toml"));
    let cross_toml: toml::Table = cross_toml
        .parse()
        .unwrap_or_else(|error| panic!("Cross.toml does not parse: {error}"));

    for target in matrix_targets("release.yml") {
        // Where the Dockerfile that pins the build image of `target` lives.
        let dockerfile = format!(".github/cross/{target}.Dockerfile");
        let table = cross_toml
            .get("target")
            .and_then(|targets| targets.get(&target))
            .and_then(|table| table.get("dockerfile"))
            .unwrap_or_else(|| {
                panic!(
                    "Cross.toml sets no `dockerfile` for {target}, so cross runs its image by tag"
                )
            });
        assert_eq!(
            table.get("file").and_then(toml::Value::as_str),
            Some(dockerfile.as_str()),
            "Cross.toml builds {target} from another Dockerfile than {dockerfile}"
        );
        assert_eq!(
            table.get("context").and_then(toml::Value::as_str),
            Some(".github/cross"),
            "Cross.toml sends another build context than .github/cross for {target}"
        );
        assert!(
            cross_toml
                .get("target")
                .and_then(|targets| targets.get(&target))
                .and_then(|table| table.get("image"))
                .is_none(),
            "Cross.toml sets an `image` for {target}, which Dependabot does not watch"
        );

        let text = read_text(&root.join(&dockerfile));
        let froms: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("FROM "))
            .collect();
        assert_eq!(
            froms.len(),
            1,
            "{dockerfile} carries {} `FROM` lines where one is expected",
            froms.len()
        );
        let image = froms[0].trim_start_matches("FROM ").trim();
        let (name, digest) = image
            .split_once("@sha256:")
            .unwrap_or_else(|| panic!("{dockerfile} names its image without a digest: {image}"));
        let prefix = format!("ghcr.io/cross-rs/{target}:");
        let tag = name.strip_prefix(&prefix).unwrap_or_else(|| {
            panic!("{dockerfile} builds from {name}, which is not cross's image for {target}")
        });
        assert!(
            !tag.is_empty() && tag.chars().all(|c| c.is_ascii_digit() || c == '.'),
            "{dockerfile} names the tag {tag:?}; Dependabot moves a version tag, not a \
             name like `main` or `latest`"
        );
        assert!(
            digest.len() == 64
                && digest
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "{dockerfile} carries a malformed digest: {digest}"
        );
    }

    const WATCH_CROSS_IMAGES: [&str; 2] = [
        "- package-ecosystem: docker",
        "directory: \"/.github/cross\"",
    ];
    let dependabot = dependabot_code();
    assert!(
        dependabot.windows(2).any(|pair| pair == WATCH_CROSS_IMAGES),
        ".github/dependabot.yml does not watch /.github/cross, so the pinned images \
         would never be updated"
    );

    // An image bump changes only these two paths, so cross.yml has to run on
    // them to build the release targets in the new image.
    let (under_push, under_pull_request) = cross_trigger_halves();
    for entry in ["- Cross.toml", "- .github/cross/**"] {
        for (key, half) in [("push", &under_push), ("pull_request", &under_pull_request)] {
            assert_eq!(
                half.iter().filter(|line| *line == entry).count(),
                1,
                "cross.yml must list `{entry}` once in its `{key}` paths filter"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Auto-merge reaches the interop manifests and nothing else
// ---------------------------------------------------------------------------

/// The files a Dependabot pull request may change and still be merged without
/// a person: the manifests of the three interop clients Dependabot watches.
const AUTO_MERGED_MANIFESTS: [&str; 5] = [
    "tests/interop/go.mod",
    "tests/interop/go.sum",
    "tests/interop/singbox/go.mod",
    "tests/interop/singbox/go.sum",
    "tests/interop/aioquic/requirements.txt",
];

/// `dependabot-auto-merge.yml` holds a token that can merge, so what it may
/// merge and what it may run are both pinned here.
///
/// It names the manifests twice, as the trigger's `paths` and as the allow
/// list its step compares the changed files with. The trigger starts the run
/// when one changed file matches; the allow list refuses the pull request when
/// one changed file does not. Each list alone would let a manifest be added in
/// one place only. The workflow uses no action, so it checks out nothing and
/// runs no code of the pull request, and every merge call it makes is one that
/// waits for branch protection.
#[test]
fn auto_merge_reaches_only_the_interop_manifests() {
    let root = repo_root();
    let name = "dependabot-auto-merge.yml";
    let code: Vec<String> = workflow_code(name)
        .iter()
        .map(|line| line.trim().to_owned())
        .collect();

    let trigger: Vec<&str> = code
        .iter()
        .filter_map(|line| line.strip_prefix("- "))
        .filter(|entry| entry.starts_with("tests/"))
        .collect();
    assert_eq!(
        trigger, AUTO_MERGED_MANIFESTS,
        "the `paths` filter of {name} is not the list of interop manifests"
    );

    let job = job_code(name, "enable");
    let first = job
        .iter()
        .position(|line| line.starts_with("allowed='"))
        .unwrap_or_else(|| panic!("the step of {name} no longer sets `allowed=`"));
    let last = job[first..]
        .iter()
        .position(|line| line.ends_with('\''))
        .map(|offset| first + offset)
        .unwrap_or_else(|| panic!("the `allowed=` list of {name} is never closed"));
    let allowed: Vec<&str> = job[first..=last]
        .iter()
        .map(|line| line.trim_start_matches("allowed=").trim_matches('\''))
        .collect();
    assert_eq!(
        allowed, AUTO_MERGED_MANIFESTS,
        "the allow list in the step of {name} is not the list of interop manifests"
    );

    let dependabot = dependabot_code();
    for manifest in AUTO_MERGED_MANIFESTS {
        assert!(
            root.join(manifest).is_file(),
            "{name} lists {manifest}, which does not exist"
        );
        let directory = manifest
            .rsplit_once('/')
            .map_or("", |(directory, _)| directory);
        assert!(
            dependabot.contains(&format!("directory: \"/{directory}\"")),
            "{name} lists {manifest}, and .github/dependabot.yml does not watch /{directory}"
        );
    }

    assert!(
        !code.iter().any(|line| line.contains("uses:")),
        "{name} uses an action; it holds a write token and is to run nothing but `gh`"
    );
    assert!(
        !code.iter().any(|line| line.contains("pull_request_target")),
        "{name} must run on `pull_request`, where a fork gets a read-only token"
    );
    assert!(
        job.iter()
            .any(|line| line.contains("github.event.pull_request.user.login == 'dependabot[bot]'")),
        "the `enable` job of {name} no longer requires Dependabot as the author"
    );

    let merges: Vec<&String> = job
        .iter()
        .filter(|line| line.contains("gh pr merge"))
        .collect();
    assert!(
        merges.iter().any(|line| line.contains("--auto")),
        "the `enable` job of {name} no longer turns auto-merge on"
    );
    for merge in merges {
        assert!(
            merge.contains("--auto") || merge.contains("--disable-auto"),
            "{name} merges without waiting for the required checks: {merge}"
        );
    }
}

// ---------------------------------------------------------------------------
// Concurrency groups: every push to main in ci.yml and cross.yml, and the
// deployment group of docs.yml
// ---------------------------------------------------------------------------

/// A push to main keys its concurrency group on the commit, not on the branch.
///
/// `release.yml` requires a successful `ci.yml` run for the exact commit a tag
/// names, and the release checklist waits for a green `cross.yml` run on that
/// commit as well. With one group for `refs/heads/main` and
/// `cancel-in-progress: false`, GitHub keeps one pending run per group, so a
/// newer push cancels the pending one and an earlier commit can end with only a
/// cancelled run. A pull request keeps one group per ref, because cancelling
/// its superseded run is the point there.
#[test]
fn every_push_to_main_keys_its_concurrency_group_on_the_commit() {
    for (file, prefix) in [("ci.yml", "group: ci-"), ("cross.yml", "group: cross-")] {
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

        // The whole expression, because which operand follows the
        // `pull_request` test is the property: swapped, the same two names key
        // every push on the branch again.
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
/// docs.yml deploys from `main` alone, and its group for `main` keeps a running
/// deployment and one pending run. GitHub cancels the older pending run of a
/// group when a newer one arrives, so a run from any other ref in that group,
/// such as a manual run from a branch, would replace a pending run of `main`,
/// then build without deploying and leave the site on an older commit. Every
/// other ref keys a group of its own and cancels its own superseded run.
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

/// The floor of ci.yml's shellcheck step is the number of shell scripts the
/// tree tracks.
///
/// The floor is there so that a `git ls-files` that comes back short fails the
/// step instead of linting what it found. One below the tree, it let a listing
/// that lost a script pass. A new script raises the count, and the floor has
/// to follow. Skipped when git cannot list the tree.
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
// The interop fixture's log check
// ---------------------------------------------------------------------------

/// The line the interop configuration always draws, which `serve.sh check`
/// requires before it judges anything else.
const INTEROP_FLOOR_LINE: &str = "2026-12-05T00:00:00.000000Z  WARN volto: \
     security.allow_private_networks is on: clients can reach loopback log_id=\"f9be058r\"";

/// Runs `bash tests/interop/serve.sh check` on a log holding `lines`, with
/// `pid` as the second argument when it is given.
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
/// A panic in a task the server spawns ends that task and not the process,
/// and Rust's default hook writes it to stderr with no level token, so the
/// WARN and ERROR filter alone does not select it. The clean log beside it
/// shows the failure comes from the panic line and not from the floor.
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

/// `serve.sh check` with a pid fails when no process has that pid, and passes
/// when one does.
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
/// `dir_of` gives the directory a line runs in. The words of a `go test` end
/// at the end of its command (`)`, `&&` or `;`).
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

/// `run-local.sh` runs the same suites as the `interop` job of ci.yml, in the
/// same order, with the same `go test` flags, timeouts and packages.
///
/// Its header says a local pass predicts a CI pass. The certificate, the
/// configuration and the log check are shared through `serve.sh`; this test
/// holds the suite invocations, which each file writes for itself.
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

// ---------------------------------------------------------------------------
// quinn-proto comes from the registry
// ---------------------------------------------------------------------------

/// The `[[package]]` block a lockfile records for `package`, its header line
/// excluded.
fn locked_package(lockfile: &Path, package: &str) -> String {
    let text = read_text(lockfile);
    let needle = format!("name = \"{package}\"\n");
    let start = text
        .find(&needle)
        .unwrap_or_else(|| panic!("{} records no package named {package}", lockfile.display()));
    text[start..]
        .lines()
        .take_while(|line| !line.starts_with("[[package]]"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether a line of TOML opens a `patch` table or sets a dotted `patch.` key,
/// in any of the spellings TOML allows: `[patch.crates-io]`,
/// `[patch.crates-io.<crate>]`, `[ patch."crates-io" ]`, `patch.crates-io.x = …`.
fn opens_a_patch_table(line: &str) -> bool {
    let bare: String = line
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
        .collect();
    bare.starts_with("[patch") || bare.starts_with("patch.")
}

/// Whether a line of a cargo configuration file replaces where crates come
/// from: a `[source]` table or dotted `source.` key (which `replace-with`
/// belongs to), or `paths = [...]`, which overrides a dependency with a local
/// checkout.
fn replaces_a_source(line: &str) -> bool {
    let bare: String = line
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
        .collect();
    bare.starts_with("[source")
        || bare.starts_with("source.")
        || bare.starts_with("replace-with=")
        || bare.starts_with("paths=")
}

/// The words of a shell or YAML code line that passes `--config` to cargo:
/// a line that runs `cargo` (the word, or a path ending in `/cargo`) or sets
/// an action's `args:`, and carries a word that starts with `--config`. Such a
/// flag can carry a `patch` or a `source` table on the command line.
fn cargo_config_flag(line: &str) -> bool {
    let words: Vec<String> = line
        .split_whitespace()
        .map(|word| word.chars().filter(|c| *c != '"' && *c != '\'').collect())
        .collect();
    let runs_cargo = words
        .iter()
        .any(|word| word == "cargo" || word.ends_with("/cargo"))
        || line.trim_start().starts_with("args:");
    runs_cargo && words.iter().any(|word| word.starts_with("--config"))
}

#[test]
fn the_source_and_config_readers_read_every_spelling() {
    for line in [
        "[source.crates-io]",
        "[ source.vendored ]",
        "replace-with = \"vendored\"",
        "source.crates-io.replace-with = 'vendored'",
        "paths = [\"../quinn\"]",
    ] {
        assert!(
            replaces_a_source(line),
            "a source replacement was missed: {line}"
        );
    }
    for line in [
        "[registry]",
        "global-min-publish-age = \"3 days\"",
        "sources = 1",
    ] {
        assert!(!replaces_a_source(line), "not a source replacement: {line}");
    }

    for line in [
        "cargo build --config 'patch.crates-io.x.path=\"../x\"'",
        "run: cargo test --locked --config=build.rustflags=[]",
        "~/.cargo/bin/cargo +nightly fuzz build --config x",
        "args: \"--locked --release --config patch.crates-io.x.git='u'\"",
    ] {
        assert!(cargo_config_flag(line), "a --config was missed: {line}");
    }
    for line in [
        "\"$binary\" --check-config --config \"$work/config.toml\"",
        "nohup ./target/debug/volto --config interop/config.toml",
        "cargo build --locked --release",
    ] {
        assert!(!cargo_config_flag(line), "not a --config to cargo: {line}");
    }
}

/// The code lines of every workflow, every composite action and every
/// tracked shell script, the scripts with comment lines dropped and
/// continuation lines folded as [`yaml_code`] does.
fn command_lines() -> Vec<(String, String)> {
    let root = repo_root();
    let mut lines = Vec::new();
    for (directory, file) in [
        (".github/workflows", None),
        (".github/actions", Some("action.yml")),
    ] {
        let mut entries: Vec<PathBuf> = fs::read_dir(root.join(directory))
            .unwrap_or_else(|error| panic!("failed to read {directory}: {error}"))
            .map(|entry| entry.expect("a directory entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let path = match file {
                Some(file) => path.join(file),
                None => path,
            };
            if !path.is_file() {
                continue;
            }
            let relative = path
                .strip_prefix(&root)
                .expect("under the checkout")
                .to_string_lossy()
                .into_owned();
            for line in yaml_code(&relative) {
                lines.push((relative.clone(), line));
            }
        }
    }
    let output = Command::new("git")
        .args(["ls-files", "*.sh"])
        .current_dir(&root)
        .output()
        .expect("git runs");
    assert!(output.status.success(), "git ls-files failed");
    let scripts = String::from_utf8(output.stdout).expect("UTF-8 paths");
    assert!(
        !scripts.trim().is_empty(),
        "git ls-files finds no shell script, so the scan reads nothing"
    );
    for relative in scripts.lines() {
        for line in read_text(&root.join(relative)).replace("\\\n", " ").lines() {
            let code = line.trim();
            if !code.is_empty() && !code.starts_with('#') {
                lines.push((relative.to_owned(), line.to_owned()));
            }
        }
    }
    lines
}

/// quinn-proto is an ordinary registry dependency in both workspaces.
///
/// Asserted: no `patch` table, in any spelling [`opens_a_patch_table`] reads,
/// in `Cargo.toml`, `fuzz/Cargo.toml` or a cargo configuration file either
/// workspace reads (`config.toml` or the older `config`); no source
/// replacement or `paths` override in such a file ([`replaces_a_source`]); no
/// `--config` on a cargo command line in a workflow, a composite action or a
/// tracked shell script ([`cargo_config_flag`]); no lockfile entry in either
/// workspace comes from git; and
/// the `quinn-proto` entry in each lockfile names the crates.io registry as its
/// source and carries a `checksum`. D60 records why the stanza went.
///
/// Without this, a patch put back in either manifest costs two things and
/// announces neither. Dependabot proposes no bump for a git revision, so
/// quinn-proto stops being watched; and the advisory check (cargo-deny) skips a
/// lockfile entry whose source is not the default registry, so an advisory
/// filed against the version that entry records is never reported. Both are
/// absences, and a green CI run looks exactly the same either way.
#[test]
fn quinn_proto_is_an_unpatched_registry_dependency() {
    const REGISTRY: &str = "source = \"registry+https://github.com/rust-lang/crates.io-index\"";

    let root = repo_root();

    // Cargo reads `[patch]` from a configuration file as well as from a
    // manifest, under either of its two names. The two manifests must exist;
    // a configuration file is read when it is there.
    let configs: Vec<&str> = [
        ".cargo/config.toml",
        ".cargo/config",
        "fuzz/.cargo/config.toml",
        "fuzz/.cargo/config",
    ]
    .into_iter()
    .filter(|config| root.join(config).is_file())
    .collect();
    for file in ["Cargo.toml", "fuzz/Cargo.toml"]
        .into_iter()
        .chain(configs.iter().copied())
    {
        let path = root.join(file);
        let patches: Vec<String> = read_text(&path)
            .lines()
            .filter(|line| opens_a_patch_table(line))
            .map(str::to_owned)
            .collect();
        assert!(
            patches.is_empty(),
            "{} carries a patch table: {patches:?}. D60 removed the quinn-proto \
             patch when 0.11.18 shipped its fixes; a patch here puts a crate \
             outside Dependabot and outside the advisory check, and nothing \
             else in this tree says so.",
            path.display()
        );
    }

    // A configuration file can also swap the registry for another source, or
    // put a local checkout in place of a dependency, and the lockfile still
    // names crates.io.
    for file in &configs {
        let path = root.join(file);
        let replacements: Vec<String> = read_text(&path)
            .lines()
            .filter(|line| replaces_a_source(line))
            .map(str::to_owned)
            .collect();
        assert!(
            replacements.is_empty(),
            "{} replaces where crates come from: {replacements:?}",
            path.display()
        );
    }

    // And a cargo command line can carry the same tables with `--config`.
    let flags: Vec<String> = command_lines()
        .into_iter()
        .filter(|(_, line)| cargo_config_flag(line))
        .map(|(file, line)| format!("{file}: {}", line.trim()))
        .collect();
    assert!(
        flags.is_empty(),
        "these lines pass `--config` to cargo, which can patch or replace a crate \
         on the command line:\n{}",
        flags.join("\n")
    );

    for lockfile in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let path = root.join(lockfile);
        let from_git: Vec<String> = read_text(&path)
            .lines()
            .filter(|line| line.starts_with("source = \"git+"))
            .map(str::to_owned)
            .collect();
        assert!(
            from_git.is_empty(),
            "{} takes crates from git, which the advisory check skips and \
             Dependabot does not bump: {from_git:?}",
            path.display()
        );

        let entry = locked_package(&path, "quinn-proto");

        assert!(
            entry.contains(REGISTRY),
            "{}: quinn-proto does not come from the crates.io registry, so \
             the advisory check skips it:\n{entry}",
            path.display()
        );
        assert!(
            entry.lines().any(|line| line.starts_with("checksum = \"")),
            "{}: the quinn-proto entry has no checksum line, which a registry \
             entry always has:\n{entry}",
            path.display()
        );
    }
}

/// The quinn-proto source paths this crate's comments cite.
///
/// A path alone marks a line as a citation, because a citation often names the
/// crate on the line before. A path can also carry its line number after a
/// colon, as in `src/connection/mod.rs:42`, so the colon form is checked
/// against these paths rather than against the crate name.
const QUINN_PROTO_SOURCE_PATHS: [&str; 4] = [
    "src/congestion/",
    "src/connection/",
    "src/config/mod.rs",
    "src/endpoint.rs",
];

/// Paths and names that mark a line of `src/` as a citation of quinn-proto.
///
/// The crate name, then every source path above. A marker is matched against
/// the text of a line, not against the path of the file being scanned, so
/// `src/config/mod.rs` above is quinn-proto's file. This crate's own
/// `src/config/` files are not marked by their path, and their comments speak of
/// "line 7" in a TOML document.
const QUINN_PROTO_MARKERS: [&str; 5] = [
    "quinn-proto",
    QUINN_PROTO_SOURCE_PATHS[0],
    QUINN_PROTO_SOURCE_PATHS[1],
    QUINN_PROTO_SOURCE_PATHS[2],
    QUINN_PROTO_SOURCE_PATHS[3],
];

/// Whether `line` carries a line number.
///
/// Three spellings: `line N` or `lines N to M`, where the word starts at a word
/// boundary and is followed by a digit; a source path followed by a colon and
/// digits, as in `src/connection/mod.rs:42`, where for a directory prefix the
/// text before the colon is the file name and must contain no whitespace and a
/// full file path may be followed by the colon directly; and a permalink's
/// `#L` anchor followed by a digit.
fn carries_a_line_number(line: &str) -> bool {
    let bytes = line.as_bytes();
    let word_form = line.match_indices("line").any(|(at, _)| {
        let starts_a_word = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        let rest = &line[at + "line".len()..];
        let rest = rest.trim_prefix('s');
        starts_a_word
            && rest
                .strip_prefix(' ')
                .is_some_and(|after| after.starts_with(|c: char| c.is_ascii_digit()))
    });

    let colon_form = QUINN_PROTO_SOURCE_PATHS.iter().any(|path| {
        line.match_indices(path).any(|(at, _)| {
            let rest = &line[at + path.len()..];
            rest.find(':').is_some_and(|colon| {
                let file_name = &rest[..colon];
                !file_name.chars().any(|c: char| c.is_whitespace())
                    && rest[colon + 1..]
                        .trim_start()
                        .starts_with(|c: char| c.is_ascii_digit())
            })
        })
    });

    let anchor_form = line
        .match_indices("#L")
        .any(|(at, _)| line[at + "#L".len()..].starts_with(|c: char| c.is_ascii_digit()));

    word_form || colon_form || anchor_form
}

#[test]
fn carries_a_line_number_recognizes_each_spelling() {
    // The word form.
    assert!(carries_a_line_number("see line 42"));
    assert!(carries_a_line_number("see lines 42 to 44"));

    // The colon form, with a file name after a directory prefix and with a
    // full file path.
    assert!(carries_a_line_number(
        "quinn-proto src/connection/mod.rs:42"
    ));
    assert!(carries_a_line_number(
        "quinn-proto src/congestion/bbr.rs:42"
    ));
    assert!(carries_a_line_number("quinn-proto src/config/mod.rs:42"));
    assert!(carries_a_line_number("quinn-proto src/endpoint.rs:42"));
    assert!(carries_a_line_number(
        "quinn-proto src/connection/mod.rs: 42"
    ));

    // The anchor form of a permalink.
    assert!(carries_a_line_number(
        "https://github.com/quinn-rs/quinn/blob/main/quinn-proto/src/connection/mod.rs#L42"
    ));

    // Not a line-number citation.
    assert!(!carries_a_line_number("quinn-proto src/connection/mod.rs"));
    assert!(!carries_a_line_number(
        "quinn-proto src/connection/mod.rs: see the function"
    ));
    assert!(!carries_a_line_number(
        "quinn-proto src/connection/ has no file name"
    ));
    assert!(!carries_a_line_number(
        "quinn-proto src/connection/mod.rs#Lost"
    ));
}

/// No comment in `src/` cites quinn-proto by line number.
///
/// Asserted: no line of any `.rs` file under `src/` both names quinn-proto or
/// one of the source paths in [`QUINN_PROTO_MARKERS`] and carries a line number,
/// in any of the spellings [`carries_a_line_number`] recognizes. A citation
/// names the file and the symbol instead: the function, method, constant or
/// field.
///
/// The check scans a three-line window, because a citation may be split over
/// two comment lines: for every line that carries a marker it looks ahead for a
/// line number, and for every line that carries a line number it looks back for
/// a marker. The window is deliberately small so an unrelated comment within a
/// few lines does not trip it; if a real source file has such an adjacent pair,
/// name the symbol instead and do not weaken the lint.
///
/// A line number goes stale on every quinn-proto bump and a symbol does not.
#[test]
fn no_source_comment_cites_quinn_proto_by_line_number() {
    let root = source_root();
    let mut offenders = Vec::new();

    for path in rust_files(&root) {
        let relative = path
            .strip_prefix(&root)
            .expect("under src/")
            .display()
            .to_string();
        let text = read_text(&path);
        let lines: Vec<&str> = text.lines().collect();
        let mut reported = BTreeSet::new();

        for (index, line) in lines.iter().enumerate() {
            let cites_quinn_proto = QUINN_PROTO_MARKERS
                .iter()
                .any(|marker| line.contains(marker));
            let carries_number = carries_a_line_number(line);

            // The fast path: both on the same line. The insert guards against a
            // pair already reported as a split from an earlier marker line.
            if cites_quinn_proto && carries_number {
                if reported.insert(index) {
                    offenders.push(format!("src/{relative}:{}: {}", index + 1, line.trim()));
                }
                continue;
            }

            // A split citation: the marker here, the number within three lines.
            if cites_quinn_proto {
                let end = (index + 4).min(lines.len());
                if let Some(number) = (index + 1..end).find(|at| carries_a_line_number(lines[*at]))
                {
                    if reported.insert(number) {
                        offenders.push(format!(
                            "src/{relative}:{}: {} (the line number is on line {}: {})",
                            index + 1,
                            line.trim(),
                            number + 1,
                            lines[number].trim()
                        ));
                    }
                    continue;
                }
            }

            // The same split seen from the other end: the number here, the
            // marker within the previous three lines.
            if carries_number {
                let start = index.saturating_sub(3);
                if let Some(marker) = (start..index)
                    .rev()
                    .find(|at| QUINN_PROTO_MARKERS.iter().any(|m| lines[*at].contains(m)))
                    .filter(|_| reported.insert(index))
                {
                    offenders.push(format!(
                        "src/{relative}:{}: {} (the marker is on line {}: {})",
                        index + 1,
                        line.trim(),
                        marker + 1,
                        lines[marker].trim()
                    ));
                }
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "these lines cite quinn-proto by line number; name the file and the symbol \
         instead, because a line number goes stale on every quinn-proto bump:\n{}",
        offenders.join("\n")
    );
}

/// The crates whose paths only the quinn facade writes.
const QUINN_CRATES: [&str; 3] = ["quinn", "quinn_proto", "quinn_udp"];

/// Whether a line of code names one of [`QUINN_CRATES`]: as the first segment
/// of a path (`quinn::X`, `::quinn::X`), after `use` (`use quinn;`,
/// `use ::quinn as q;`), after `extern crate`, or inside a `use` group
/// (`use ::{quinn, ...}`).
///
/// A name counts only as a whole identifier, so `myquinn::X` and
/// `"volto=debug,quinn=info"` do not. The needles are built from the bare
/// crate names when the function runs. This file is in the scan too, and so
/// it holds none of them as a literal.
fn names_quinn(code: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    // Whether `text` ends with the word `word`.
    let ends_with_word = |text: &str, word: &str| {
        text.strip_suffix(word)
            .is_some_and(|before| !before.chars().next_back().is_some_and(ident))
    };
    QUINN_CRATES.iter().any(|name| {
        code.match_indices(name).any(|(at, _)| {
            let before = &code[..at];
            let after = &code[at + name.len()..];
            if before.chars().next_back().is_some_and(ident)
                || after.chars().next().is_some_and(ident)
            {
                return false;
            }
            let before = before.trim_end();
            let before = before.strip_suffix("::").unwrap_or(before).trim_end();
            after.trim_start().starts_with("::")
                || ends_with_word(before, "use")
                || ends_with_word(before, "crate")
                || ((before.ends_with('{') || before.ends_with(',')) && is_use(code))
        })
    })
}

/// Whether `code` is a `use` declaration, `pub` or not.
fn is_use(code: &str) -> bool {
    let code = code.trim_start();
    let code = match code.strip_prefix("pub") {
        Some(rest) if rest.starts_with('(') => rest.split_once(')').map_or("", |(_, rest)| rest),
        Some(rest) => rest,
        None => code,
    };
    code.trim_start().starts_with("use ")
}

/// The manifests whose dependencies the code of this checkout can name.
const MANIFESTS: [&str; 3] = ["Cargo.toml", "fuzz/Cargo.toml", "nwflow/Cargo.toml"];

/// The dependency lines of `manifest` (the TOML text) that take one of
/// [`QUINN_CRATES`] under another name, with `package = "..."`. Code then
/// names the crate by that other name, which [`names_quinn`] cannot see.
fn renamed_quinn(manifest: &str) -> Vec<String> {
    manifest
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| {
            let bare: String = line
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
                .collect();
            bare.match_indices("package=").any(|(at, key)| {
                let value = bare[at + key.len()..]
                    .split([',', '}'])
                    .next()
                    .unwrap_or_default();
                QUINN_CRATES
                    .iter()
                    .any(|name| value == name.replace('_', "-"))
            })
        })
        .map(str::to_owned)
        .collect()
}

/// Every file named `build.rs` under `root`, outside `target/` and `.git/`.
fn build_scripts(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", directory.display()));
        for entry in entries {
            let path = entry.expect("directory entry").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if path.is_dir() {
                if name != "target" && name != ".git" {
                    pending.push(path);
                }
            } else if name == "build.rs" {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn names_quinn_reads_each_spelling() {
    let q = "quinn";
    assert!(names_quinn(&format!("let _ = {q}::VarInt::from_u32(0);")));
    assert!(names_quinn(&format!(
        "use {q}_proto::crypto::Session as _;"
    )));
    assert!(names_quinn(&format!("use {q}::{{Connection, VarInt}};")));
    assert!(names_quinn(&format!(
        "fn f(_: Vec<{q}_udp::RecvMeta>) {{}}"
    )));
    assert!(names_quinn(&format!("let _ = ::{q}::default_runtime();")));
    assert!(names_quinn(&format!("use ::{q};")));
    assert!(names_quinn(&format!("pub use ::{q}_proto as proto;")));
    assert!(names_quinn(&format!("extern crate {q}_udp;")));
    assert!(names_quinn(&format!("extern crate {q} as q;")));
    assert!(names_quinn(&format!("use ::{{{q}, std}};")));
    assert!(names_quinn(&format!("let _ = {q} :: VarInt::MAX;")));
    assert!(!names_quinn("let _ = volto::quicapi::VarInt::from_u32(0);"));
    assert!(!names_quinn(&format!("let _ = my{q}::VarInt::MAX;")));
    assert!(!names_quinn(&format!(
        "let filter = \"volto=debug,{q}=info\";"
    )));
    assert!(!names_quinn(&format!("let {q}_like = 1;")));
    assert!(!names_quinn(&format!("let fields = [a, {q}];")));
    assert!(!names_quinn(&format!("let users = [a, {q}];")));
    assert!(!names_quinn(&format!(
        "\"specific use a filter directive such as volto=debug,{q}=info\""
    )));
    assert!(names_quinn(&format!("pub(crate) use {{std, {q}}};")));
}

#[test]
fn renamed_quinn_reads_each_spelling() {
    let q = "quinn";
    for line in [
        format!("q = {{ package = \"{q}\", version = \"0.11\" }}"),
        format!("proto = {{ version = \"0.11\", package = \"{q}-proto\" }}"),
        format!("package='{q}-udp'"),
    ] {
        assert_eq!(
            renamed_quinn(&line),
            std::slice::from_ref(&line),
            "missed: {line}"
        );
    }
    for line in [
        format!("{q} = \"0.11\""),
        format!("# q = {{ package = \"{q}\" }}"),
        "x = { package = \"volto-nwflow\" }".to_owned(),
        format!("x = {{ package = \"{q}-like\" }}"),
    ] {
        assert!(renamed_quinn(&line).is_empty(), "not a rename: {line}");
    }
}

/// Only `src/quicapi.rs` names quinn in code, and in the tests only
/// `tests/common/` does (D129).
///
/// The facade is the inventory of what the crate takes from quinn. It is only
/// that if nothing else names quinn, so every `.rs` file under `src/`,
/// `tests/`, `fuzz/fuzz_targets/` and `nwflow/`, and every `build.rs` in the
/// checkout, is read here, its comments removed, and any remaining name of
/// `quinn`, `quinn_proto` or `quinn_udp` in the forms [`names_quinn`] reads
/// fails the test with its file and line. A `use` whose path starts on the
/// next line is read as one line with it. No manifest takes one of the crates
/// under another name, which code would then name unseen. Not held: a path a
/// macro builds from pieces, such as `concat_idents!` or a `macro_rules!` that
/// pastes `$krate::`; no reader of text can see that name.
///
/// `tests/common/` is exempt because quinn's rustls provider, which the test
/// clients and the raw test servers run on, is a dev-dependency feature that
/// the facade cannot re-export outside `cfg(test)`. The other test files take
/// quinn's types from `volto::quicapi` and the rustls side from helpers in
/// `tests/common/`.
#[test]
fn only_the_facade_names_quinn() {
    const FACADE: &str = "src/quicapi.rs";
    let root = repo_root();
    let mut offenders = Vec::new();
    let mut facade_lines = 0;

    for manifest in MANIFESTS {
        for line in renamed_quinn(&read_text(&root.join(manifest))) {
            offenders.push(format!("{manifest}: {}", line.trim()));
        }
    }

    let files: BTreeSet<PathBuf> = ["src", "tests", "fuzz/fuzz_targets", "nwflow"]
        .into_iter()
        .flat_map(|tree| rust_files(&root.join(tree)))
        .chain(build_scripts(&root))
        .collect();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under the checkout")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.split('/').any(|part| part == "target") {
            continue;
        }
        let exempt = relative == FACADE || relative.starts_with("tests/common/");
        let mut previous = String::new();
        for (index, line) in scripts::code_lines(&read_text(&path)).iter().enumerate() {
            let Some(line) = line.as_deref().filter(|line| !line.trim().is_empty()) else {
                continue;
            };
            // A `use` spread over lines: the line that completes the name is
            // the one reported.
            let named = names_quinn(line)
                || (!names_quinn(&previous) && names_quinn(&format!("{previous} {line}")));
            previous = line.trim().to_owned();
            if !named {
                continue;
            }
            if relative == FACADE {
                facade_lines += 1;
            }
            if !exempt {
                offenders.push(format!("{relative}:{}: {}", index + 1, line.trim()));
            }
        }
    }

    assert!(
        facade_lines > 0,
        "{FACADE} names no quinn path, so the scan has stopped reading code"
    );
    assert!(
        offenders.is_empty(),
        "only {FACADE} and tests/common/ may name quinn; take the item from \
         `quicapi` (`volto::quicapi` in a test) instead:\n{}",
        offenders.join("\n")
    );
}

/// The `version` a `[[package]]` block records in a lockfile, by package name.
fn locked_version(lockfile: &Path, package: &str) -> String {
    locked_package(lockfile, package)
        .lines()
        .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("{} has no version line for {package}", lockfile.display()))
}

/// The `version` under `[package]` in a manifest.
fn package_version(manifest: &Path) -> String {
    let text = format!("\n{}", read_text(manifest));
    let package = text
        .split("\n[")
        .find(|section| section.starts_with("package]"))
        .unwrap_or_else(|| panic!("{} has no [package] table", manifest.display()));
    package
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_else(|| panic!("{} has no version under [package]", manifest.display()))
        .to_owned()
}

/// `fuzz/Cargo.lock` names the root crate as a path dependency, version
/// included, and the `fuzz` job in ci.yml checks that workspace with
/// `--locked`. A release bump that touches only the root manifest therefore
/// fails CI on the fuzz job with "cannot update the lock file"; this pins the
/// two together where a bump is made.
#[test]
fn the_fuzz_lockfile_records_the_current_crate_version() {
    let root = repo_root();
    let manifest = package_version(&root.join("Cargo.toml"));
    let locked = locked_version(&root.join("fuzz/Cargo.lock"), "volto");

    assert_eq!(
        manifest, locked,
        "Cargo.toml says volto is {manifest} but fuzz/Cargo.lock records {locked}; run \
         `cargo update -p volto --manifest-path fuzz/Cargo.toml` alongside the version bump"
    );
}

/// The value of `NIGHTLY:` under `env:` in `.github/workflows/<name>`.
fn workflow_nightly(name: &str) -> String {
    workflow_code(name)
        .iter()
        .find_map(|line| line.trim().strip_prefix("NIGHTLY: "))
        .unwrap_or_else(|| panic!(".github/workflows/{name} sets no `NIGHTLY:`"))
        .to_owned()
}

/// fuzz.yml runs the targets its matrix lists, so a target missing from the
/// list is compiled by ci.yml and never run. The list is held equal to the
/// files in `fuzz/fuzz_targets/` and to the `[[bin]]` names in
/// `fuzz/Cargo.toml`, which is where `cargo fuzz run <name>` looks.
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
        files.len() >= 13,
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

/// A pull request that changes the code the fuzz targets call runs every
/// target.
///
/// fuzz.yml's `fuzz` job runs on a pull request only when `fuzz/` or the
/// workflow changes, and ci.yml only type-checks the targets. The `smoke` job
/// runs on a pull request that changes `src/`, `Cargo.toml` or `Cargo.lock`
/// and not `fuzz/`: it builds every target once and runs each for a fixed
/// number of inputs under the run's limits, the withheld targets through the
/// filter. Its list is held equal to the matrix, which
/// [`the_fuzz_workflow_runs_every_target`] holds equal to the files, and the
/// files are compared here too. It uses the toolchain and the cargo-fuzz
/// install of the `fuzz` job. The two `if:` lines decide which of the two
/// jobs a pull request runs, so they are pinned whole.
#[test]
fn the_fuzz_smoke_job_runs_every_target() {
    let pull_request = trigger_code("fuzz.yml", "pull_request");
    for path in [
        "- fuzz/**",
        "- .github/workflows/fuzz.yml",
        "- src/**",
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

/// `fuzz/withhold-input.awk` is what keeps a failing input of the
/// pre-authentication targets out of a public log. It is run here over the
/// output of a failed run, with the input in every form the tools print it:
/// the oracle's panic message, libFuzzer's hex, text and base64 lines, and
/// cargo-fuzz's `Debug` line after the `artifact_prefix=` line. The text form
/// begins with bytes the input chose, here ones that look like a line the
/// filter prints. The panic location and both stack traces must come through.
#[test]
fn the_fuzz_filter_withholds_the_failing_input_in_every_form() {
    let root = repo_root();

    // The targets that cover code run before authentication, as
    // fuzz/README.md names them, are all withheld, and every withheld name is
    // a target.
    let withheld: Vec<String> = workflow_code("fuzz.yml")
        .iter()
        .filter_map(|line| line.trim().strip_prefix("WITHHELD: "))
        .flat_map(|names| names.split_whitespace().map(str::to_owned))
        .collect();
    let targets = fuzz_target_files();
    for name in ["gate", "hold", "obfuscation", "tls"] {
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

    // In the Fuzz step of the `fuzz` job, a withheld target's run goes through
    // the filter, with a trace to keep, and under `pipefail`, so the run's own
    // status decides the step.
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
/// `--lib tls::` is a name filter, and a filter that matches no test runs none
/// and exits 0, so a rename of the `tls` module or of its test module would
/// leave the job green with nothing run under the sanitizer. The job keeps the
/// filtered run's output and requires a passing count of one or more, the guard
/// fuzz.yml's seed step puts on its own filter. `pipefail` keeps cargo's exit
/// status through the `tee`. The `--test` half needs no guard, because cargo
/// refuses a test target that does not exist; it is held here so that no
/// target leaves the list unseen.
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

/// The corpus minimisation runs a target under the limits of the run that
/// grew the corpus, and its output goes through the same filter.
///
/// `cargo fuzz cmin` runs the target over every input in the corpus. With
/// libFuzzer's default limits, an input the run admitted under its own limits
/// could fail there, and for a withheld target its bytes would then reach the
/// public log unfiltered. The limits are one value in the workflow's `env`, so
/// the commands cannot drift apart, and both steps choose the filter from the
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

// ---------------------------------------------------------------------------
// The release build compiles one TLS implementation
// ---------------------------------------------------------------------------

/// The dependency tables of `manifest` that a release build compiles:
/// `[dependencies]`, `[build-dependencies]` and their `[target.<cfg>.…]`
/// forms, each with the name it is reported under.
fn compiled_dependency_tables(manifest: &toml::Table) -> Vec<(String, &toml::Table)> {
    const KINDS: [&str; 2] = ["dependencies", "build-dependencies"];
    let mut tables: Vec<(String, &toml::Table)> = KINDS
        .into_iter()
        .filter_map(|kind| {
            let table = manifest.get(kind)?.as_table()?;
            Some((kind.to_owned(), table))
        })
        .collect();
    let targets = manifest.get("target").and_then(toml::Value::as_table);
    for (cfg, target) in targets.into_iter().flatten() {
        for kind in KINDS {
            if let Some(table) = target.get(kind).and_then(toml::Value::as_table) {
                tables.push((format!("target.{cfg}.{kind}"), table));
            }
        }
    }
    tables
}

/// The release binary is built from one TLS implementation, AWS-LC's libssl
/// through volto's own provider in `src/tls/awslc/` (D115). rustls is a
/// dev-dependency, for the test clients alone.
///
/// Every test build compiles rustls, so no other test notices when a release
/// build starts to compile it again. Three manifest changes would do that: an
/// entry for rustls in a table a release build compiles, under its own name or
/// renamed; a quinn or quinn-proto entry that turns on a rustls feature, which
/// is any `rustls-*` feature, `platform-verifier`, or quinn's default features;
/// and a package feature that names rustls. This reads the root manifest for
/// each of the three. A rustls reached through some other new dependency is not
/// seen here; `cargo tree -e normal -i rustls --target all` prints nothing
/// while none is.
#[test]
fn the_release_build_compiles_no_rustls() {
    let path = repo_root().join("Cargo.toml");
    let manifest: toml::Table = read_text(&path)
        .parse()
        .unwrap_or_else(|error| panic!("{} does not parse: {error}", path.display()));
    let names_rustls =
        |feature: &str| feature.contains("rustls") || feature.contains("platform-verifier");

    let tables = compiled_dependency_tables(&manifest);
    assert!(
        tables.iter().any(|(name, table)| name == "dependencies"
            && table.contains_key("quinn")
            && table.contains_key("quinn-proto")),
        "the reader found no [dependencies] table with quinn and quinn-proto in {}",
        path.display()
    );
    for (table_name, table) in tables {
        for (name, entry) in table {
            let package = entry
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(name);
            assert_ne!(
                package, "rustls",
                "[{table_name}] names rustls (as `{name}`), so a release build compiles a \
                 second TLS implementation; the tests take rustls from [dev-dependencies]"
            );
            if !matches!(package, "quinn" | "quinn-proto") {
                continue;
            }
            assert_eq!(
                entry.get("default-features").and_then(toml::Value::as_bool),
                Some(false),
                "[{table_name}] {name} keeps its default features, which turn on rustls"
            );
            let rustls_features: Vec<&str> = entry
                .get("features")
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_str)
                .filter(|feature| names_rustls(feature))
                .collect();
            assert!(
                rustls_features.is_empty(),
                "[{table_name}] {name} turns on {rustls_features:?}, so a release build \
                 compiles rustls; the tests turn on quinn's rustls provider from \
                 [dev-dependencies]"
            );
        }
    }

    let features = manifest.get("features").and_then(toml::Value::as_table);
    for (feature, enables) in features.into_iter().flatten() {
        let rustls: Vec<&str> = enables
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .filter(|enabled| names_rustls(enabled))
            .collect();
        assert!(
            rustls.is_empty(),
            "the package feature `{feature}` turns on {rustls:?}, so a build with it \
             compiles rustls"
        );
    }
}

// ---------------------------------------------------------------------------
// The unit allows the address families libc name resolution needs
// ---------------------------------------------------------------------------

/// The unit must let libc resolution open every address family it may need.
///
/// `RestrictAddressFamilies=AF_INET AF_INET6` covered the sockets volto opens
/// itself and nothing else. The own-address check is one of those: it binds an
/// AF_INET or AF_INET6 socket and needs neither extra family. Every build also
/// sends READY=1 and WATCHDOG=1 on an AF_UNIX datagram socket, so a unit
/// without AF_UNIX fails every start at `TimeoutStartSec`. In a glibc build
/// getaddrinfo resolves through NSS modules, and on a host whose nsswitch.conf
/// names `resolve` or `myhostname` those modules open AF_UNIX and AF_NETLINK
/// sockets. A denied family can fail the lookup and the tunnel with it. The
/// static musl release binary has no NSS, but one unit serves both builds. The
/// unit is the only place that restriction is expressed.
#[test]
fn the_unit_allows_the_address_families_name_resolution_needs() {
    // systemd applies a later `RestrictAddressFamilies=` line on top of the
    // first, so there is exactly one.
    let directives = unit_directives();
    let lines: Vec<&str> = directives
        .iter()
        .filter_map(|line| line.strip_prefix("RestrictAddressFamilies="))
        .collect();
    let [line] = lines[..] else {
        panic!("script/masque.service must restrict address families on one line: {lines:?}");
    };

    let families: Vec<&str> = line.split_whitespace().collect();
    for family in ["AF_INET", "AF_INET6", "AF_UNIX", "AF_NETLINK"] {
        assert!(
            families.contains(&family),
            "the unit must allow {family}, or readiness or name resolution can fail; it \
             allows {families:?}"
        );
    }
    // And nothing else: each further family is one more kind of socket the
    // sandbox lets a compromised server open.
    let mut allowed = families.clone();
    allowed.sort_unstable();
    assert_eq!(
        allowed,
        ["AF_INET", "AF_INET6", "AF_NETLINK", "AF_UNIX"],
        "the unit allows an address family that neither volto nor name resolution \
         needs: {families:?}"
    );
}

/// The directives `script/masque.service` sets, one `Key=value` per entry, from
/// the lines that are not comments.
fn unit_directives() -> Vec<String> {
    read_text(&repo_root().join("script/masque.service"))
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('['))
        .map(str::to_owned)
        .collect()
}

/// The unit carries the hardening the binary tolerates and none of the
/// directives that break it; the reason for each directive is beside it in
/// `script/masque.service`.
#[test]
fn the_unit_carries_the_safe_hardening_and_nothing_that_breaks_the_binary() {
    let directives = unit_directives();

    // systemd keeps the last assignment of a single-valued key, so each of
    // these is judged by its last line. The table is every single-valued
    // directive of the unit's [Service] section that limits the server or
    // decides how it is stopped; the sandbox lines are here one by one
    // because nothing at run time fails when one of them goes.
    for (key, expected) in [
        // Not `notify-reload`: it changes how `systemctl reload` reaches the
        // server, and the server implements none of it (D124).
        ("Type", "notify"),
        ("TimeoutStartSec", "15"),
        ("WatchdogSec", "60"),
        ("Restart", "on-failure"),
        // The signal the server drains on.
        ("KillSignal", "SIGTERM"),
        ("UMask", "0077"),
        ("ProcSubset", "pid"),
        ("RemoveIPC", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectProc", "invisible"),
        ("User", "volto"),
        ("Group", "volto"),
        ("SystemCallErrorNumber", "EPERM"),
        ("NoNewPrivileges", "yes"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectKernelLogs", "yes"),
        ("ProtectControlGroups", "yes"),
        ("ProtectClock", "yes"),
        ("ProtectHostname", "yes"),
        ("RestrictNamespaces", "yes"),
        ("RestrictRealtime", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("LockPersonality", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("SystemCallArchitectures", "native"),
    ] {
        let last = directives
            .iter()
            .rev()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='));
        assert_eq!(
            last,
            Some(expected),
            "the last {key}= in script/masque.service must be {expected}: {directives:#?}"
        );
    }

    // A list-valued key accumulates its lines, and an empty assignment resets
    // it, so each expected line is there and no reset is.
    for expected in [
        "AmbientCapabilities=CAP_NET_BIND_SERVICE",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
        "RestartForceExitStatus=SIGHUP",
        "ExecReload=/bin/kill -HUP $MAINPID",
        "SystemCallFilter=@system-service",
        "SystemCallFilter=~@resources",
    ] {
        assert!(
            directives.iter().any(|line| line == expected),
            "script/masque.service must set {expected}: {directives:#?}"
        );
        let reset = &expected[..=expected.find('=').expect("a key")];
        assert!(
            !directives.iter().any(|line| line == reset),
            "script/masque.service must not reset {reset}: {directives:#?}"
        );
    }

    for absent in [
        "ReadOnlyPaths=",
        "ReadWritePaths=",
        "DynamicUser=",
        "PrivateUsers=",
        "PrivateNetwork=",
        "IPAddressDeny=",
        "SocketBindDeny=",
        // `Type=notify` makes it `main`; `all` would let any process of the
        // unit report readiness for the server.
        "NotifyAccess=",
        // A watchdog timeout is systemd's default SIGABRT, and whether it
        // leaves a core file is the host's setting, not the unit's (D124).
        "WatchdogSignal=",
        "LimitCORE=",
    ] {
        assert!(
            !directives.iter().any(|line| line.starts_with(absent)),
            "script/masque.service must not set {absent}: {directives:#?}"
        );
    }

    // systemd takes the default action from the first `SystemCallFilter=`
    // line. If that line is a `~` list, every call it does not name is
    // allowed, and the `@system-service` line after it only removes names from
    // the deny list: the filter is gone.
    let filters: Vec<&String> = directives
        .iter()
        .filter(|line| line.starts_with("SystemCallFilter="))
        .collect();
    assert_eq!(
        filters.first().map(|line| line.as_str()),
        Some("SystemCallFilter=@system-service"),
        "the first SystemCallFilter= line must be the allow list, or the unit allows \
         every call: {filters:?}"
    );
}

// ---------------------------------------------------------------------------
// One MSRV
// ---------------------------------------------------------------------------

/// The files that state the MSRV besides `Cargo.toml`, each with the number of
/// statements of it this test finds there today.
const MSRV_COPIES: [(&str, usize); 4] = [
    ("fuzz/Cargo.toml", 1),
    ("README.md", 1),
    ("docs/deployment.md", 1),
    (".github/workflows/ci.yml", 3),
];

/// What precedes a toolchain version where these files state the MSRV: the
/// manifest key, the workflow's pin, the prose, and the README badge.
const MSRV_MARKERS: [&str; 4] = ["rust-version = \"", "MSRV: \"", "Rust ", "rust-"];

/// Every version `text` states after one of [`MSRV_MARKERS`].
fn stated_versions(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for marker in MSRV_MARKERS {
        for (offset, _) in text.match_indices(marker) {
            let rest = &text[offset + marker.len()..];
            let version: String = rest
                .chars()
                .take_while(|ch| ch.is_ascii_digit() || *ch == '.')
                .collect();
            let version = version.trim_end_matches('.');
            if version.starts_with(|ch: char| ch.is_ascii_digit()) {
                found.push(version.to_owned());
            }
        }
    }
    found
}

/// The manifests, the MSRV job and the prose state the same MSRV as
/// `Cargo.toml`'s `rust-version`.
///
/// The `msrv` job in `ci.yml` compares its own pin with `Cargo.toml` and
/// nothing else, so the fuzz manifest and the prose are held here.
#[test]
fn every_copy_of_the_msrv_is_the_one_cargo_toml_declares() {
    let root = repo_root();
    let declared = stated_versions(&read_text(&root.join("Cargo.toml")));
    let [declared] = declared.as_slice() else {
        panic!("Cargo.toml must state exactly one rust-version, and states {declared:?}");
    };

    for (file, expected) in MSRV_COPIES {
        let stated = stated_versions(&read_text(&root.join(file)));
        assert!(
            stated.len() >= expected,
            "{file} states the MSRV {} time(s), and this test expects {expected}; \
             the reader is broken or a statement was removed: {stated:?}",
            stated.len()
        );
        let wrong: Vec<&String> = stated
            .iter()
            .filter(|version| *version != declared)
            .collect();
        assert!(
            wrong.is_empty(),
            "Cargo.toml declares rust-version {declared}, and {file} states {wrong:?}"
        );
    }
}

#[test]
fn opens_a_patch_table_reads_every_spelling() {
    for line in [
        "[patch.crates-io]",
        "[patch.crates-io.rustls]",
        "[ patch.\"crates-io\" ]",
        "[patch.'https://github.com/example/crate']",
        "patch.crates-io.rustls = { git = \"https://example.com/rustls\" }",
    ] {
        assert!(
            opens_a_patch_table(line),
            "a patch table was missed: {line}"
        );
    }
    for line in [
        "# [patch.crates-io] was removed by D60",
        "[profile.release]",
        "dispatch = 1",
    ] {
        assert!(!opens_a_patch_table(line), "not a patch table: {line}");
    }
}

/// The value `key` is set to inside the TOML table `header` of `manifest`, with
/// whitespace and quotes removed, or `None` when the table or the key is absent.
///
/// The table runs from its header line to the next line that opens a table.
/// Comment lines are skipped, so a commented-out setting does not count.
fn table_setting(manifest: &str, header: &str, key: &str) -> Option<String> {
    let bare = |line: &str| -> String {
        line.chars()
            .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
            .collect()
    };
    let mut lines = manifest.lines().map(bare);
    lines.find(|line| *line == header)?;
    lines
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            line.strip_prefix(key)?
                .strip_prefix('=')
                .map(|value| value.split('#').next().unwrap_or_default().to_owned())
        })
}

/// The released binary panics on integer overflow in volto's own code.
///
/// Debug builds check overflow already, so every test run passes whether or not
/// the release profile does; only this assertion notices the setting going
/// away. Without it, an unsigned subtraction that underflows in a release build
/// wraps silently, and a bound computed from it turns into a very large number
/// that lets its check pass. The reasoning is in the comment above the table in
/// `Cargo.toml`.
#[test]
fn the_release_profile_checks_overflow_in_this_crate() {
    let manifest = read_text(&repo_root().join("Cargo.toml"));
    assert_eq!(
        table_setting(
            &manifest,
            "[profile.release.package.volto]",
            "overflow-checks"
        )
        .as_deref(),
        Some("true"),
        "Cargo.toml no longer sets `overflow-checks = true` under \
         `[profile.release.package.volto]`, so an integer overflow in a release \
         build wraps silently instead of panicking"
    );
}

/// The package table that turns overflow checks on also says `strip = true`.
///
/// With a `[profile.release.package.volto]` table, cargo passes volto's own
/// units `-C strip=debuginfo` unless the table repeats the setting, and the
/// binary is linked as one of those units, so it keeps its symbol table. No
/// test run links a release binary; the strip check of the release build
/// ([`the_release_build_checks_that_the_binary_is_stripped`]) is the only other
/// thing that notices, and only on a pull request that runs cross.yml.
#[test]
fn the_package_table_repeats_the_strip_setting() {
    let manifest = read_text(&repo_root().join("Cargo.toml"));
    for table in ["[profile.release]", "[profile.release.package.volto]"] {
        assert_eq!(
            table_setting(&manifest, table, "strip").as_deref(),
            Some("true"),
            "Cargo.toml no longer sets `strip = true` under `{table}`, so the \
             released binary would carry its symbol table"
        );
    }
}

#[test]
fn table_setting_reads_only_the_named_table() {
    let manifest = "\
[profile.release]
overflow-checks = false

[ profile.release.package.\"volto\" ]
# overflow-checks = false
overflow-checks = true # checked

[profile.release.package.other]
lto = true
";
    let read = |header, key| table_setting(manifest, header, key);
    assert_eq!(
        read("[profile.release.package.volto]", "overflow-checks").as_deref(),
        Some("true")
    );
    assert_eq!(
        read("[profile.release]", "overflow-checks").as_deref(),
        Some("false")
    );
    assert_eq!(
        read("[profile.release.package.other]", "overflow-checks"),
        None
    );
    assert_eq!(read("[profile.bench]", "overflow-checks"), None);
}

/// Whether `code` holds the keyword `unsafe` rather than `unsafe_code`.
fn has_unsafe_keyword(code: &str) -> bool {
    code.match_indices("unsafe").any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + "unsafe".len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

/// `unsafe` in `src/` is confined to the libssl binding, and each use of it
/// says why it is sound.
///
/// `src/lib.rs` carries `#![deny(unsafe_code)]` rather than `forbid`, because
/// the server's TLS (D115) is a binding to AWS-LC's libssl that needs `unsafe`,
/// and `forbid` cannot be lifted for one module. What `forbid` gave by itself is
/// asserted here instead: `bin/volto/main.rs`, the binary's root, still forbids
/// it, `lib.rs` denies it, the one `allow(unsafe_code)` in `src/` is the one on
/// `mod awslc` in `src/tls.rs`, and no file outside `src/tls/awslc/` writes the
/// keyword. Inside that directory every `unsafe` block and `unsafe impl` has a
/// `SAFETY:` comment above it, among the lines of the same statement, and every
/// `unsafe fn` a `# Safety` section in its doc comment.
#[test]
fn unsafe_code_in_src_is_confined_to_the_libssl_binding() {
    let root = source_root();
    let mut allows = Vec::new();
    let mut outside = Vec::new();
    let mut unexplained = Vec::new();
    for path in rust_files(&root) {
        let relative = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        let text = read_text(&path);
        let raw: Vec<&str> = text.lines().collect();
        let code = scripts::code_lines(&text);
        let in_binding = relative.starts_with("tls/awslc/");
        for (index, line) in code.iter().enumerate() {
            let Some(line) = line else { continue };
            if line.contains("allow(unsafe_code)") {
                allows.push(format!("src/{relative}"));
            }
            if !has_unsafe_keyword(line) {
                continue;
            }
            if !in_binding {
                outside.push(format!("src/{relative}:{}: {}", index + 1, line.trim()));
                continue;
            }
            let explained = if line.contains("unsafe fn") || line.contains("unsafe extern") {
                raw[..index]
                    .iter()
                    .rev()
                    .take_while(|l| {
                        l.trim_start().starts_with("///") || l.trim_start().starts_with("#[")
                    })
                    .any(|l| l.contains("# Safety"))
            } else {
                // Up through the lines of the same statement to the comment
                // above it: stop at a line whose code ends one.
                let mut found = false;
                for back in (0..index).rev().take(20) {
                    if raw[back].trim_start().starts_with("//") {
                        if raw[back].contains("SAFETY") {
                            found = true;
                            break;
                        }
                        continue;
                    }
                    match &code[back] {
                        Some(previous)
                            if previous.trim_end().ends_with(';')
                                || previous.trim_end().ends_with('}') =>
                        {
                            break;
                        }
                        _ => {}
                    }
                }
                found
            };
            if !explained {
                unexplained.push(format!("src/{relative}:{}: {}", index + 1, line.trim()));
            }
        }
    }
    assert_eq!(
        allows,
        ["src/tls.rs"],
        "allow(unsafe_code) outside the one argued place"
    );
    assert!(
        outside.is_empty(),
        "`unsafe` outside src/tls/awslc/:\n{}",
        outside.join("\n")
    );
    assert!(
        unexplained.is_empty(),
        "`unsafe` without a SAFETY comment or a # Safety section:\n{}",
        unexplained.join("\n")
    );

    let code_of = |file: &str| {
        scripts::code_lines(&read_text(&root.join(file)))
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
    };
    assert!(
        code_of("bin/volto/main.rs")
            .iter()
            .any(|l| l.trim() == "#![forbid(unsafe_code)]")
    );
    assert!(
        code_of("lib.rs")
            .iter()
            .any(|l| l.trim() == "#![deny(unsafe_code)]")
    );
}

#[test]
fn has_unsafe_keyword_tells_the_keyword_from_the_lint() {
    assert!(has_unsafe_keyword("let x = unsafe { f() };"));
    assert!(has_unsafe_keyword("unsafe impl Send for X {}"));
    assert!(!has_unsafe_keyword("#![deny(unsafe_code)]"));
    assert!(!has_unsafe_keyword("not_unsafe()"));
}
