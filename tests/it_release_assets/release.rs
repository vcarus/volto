//! The release build and its workflows: the shared build action, the smoke run, the strip and
//! machine checks, the gate, the attestation, the cross trigger, the pinned images and the
//! auto-merge list.

use super::*;

// ---------------------------------------------------------------------------
// release.yml and cross.yml run one release build
// ---------------------------------------------------------------------------

/// The composite action that builds, runs and checks the release binary.
const RELEASE_BUILD: &str = "release-build";

/// How a workflow step calls [`RELEASE_BUILD`].
const RELEASE_BUILD_USES: &str = "uses: ./.github/actions/release-build";

/// A green cross build is only evidence about the release build if it *is* the release build.
///
/// The `build` jobs of release.yml and cross.yml each call [`RELEASE_BUILD`] once, with their
/// matrix target, and neither workflow runs a build command or a cross-build action itself, so
/// neither can build the binary another way. In release.yml the call comes before the `Package`
/// step, and in cross.yml before the upload the `installed` job installs from. The build is the
/// same for every target, so it is evidence about a target only while cross.yml builds that target
/// too. cross.yml runs when the action changes. The action names no other action
/// ([`the_release_build_restores_no_cache_and_fetches_cross_by_digest`]), so Dependabot has nothing
/// to watch in its directory, and .github/dependabot.yml does not list it.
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

        // The calling step is its name, the call and the target, and nothing else: an `if:` would
        // skip the build, and `continue-on-error` would let the job go on past a failed strip check
        // or smoke run.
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

        let own_builds: Vec<String> = workflow_code(name)
            .into_iter()
            .filter(|line| {
                ["cross build", "cargo build", "actions-rust-cross"]
                    .iter()
                    .any(|needle| line.contains(needle))
            })
            .collect();
        assert!(
            own_builds.is_empty(),
            "{} builds the binary itself, and the release build is the one in \
             .github/actions/{RELEASE_BUILD}: {own_builds:?}",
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
        !dependabot.contains(&format!("- \"/.github/actions/{RELEASE_BUILD}\"")),
        ".github/dependabot.yml watches /.github/actions/{RELEASE_BUILD}, which names \
         no action"
    );
}

/// The steps of [`RELEASE_BUILD`], by name, in order. A step added anywhere, for instance one between
/// the check of the `cross` download and the build that runs it, fails
/// [`the_release_build_restores_no_cache_and_fetches_cross_by_digest`] until it is named here.
const RELEASE_BUILD_STEPS: [&str; 5] = [
    "Install the stable Rust toolchain",
    "Install cross",
    "Build with cross",
    "The built binary runs",
    "The built binary is stripped",
];

/// The step of [`RELEASE_BUILD`] that runs the build, by its one command line.
fn cross_build_step(steps: &[Vec<String>]) -> usize {
    steps
        .iter()
        .position(|step| step.iter().any(|line| line.contains("cross\" build ")))
        .unwrap_or_else(|| panic!("the {RELEASE_BUILD} action no longer runs `cross build`"))
}

/// No failure in the release build, or in the two workflows that call it, is let through.
///
/// `continue-on-error: true` on a step lets the job go on past that step's failure, and on a job
/// lets the jobs that need it run as if it had passed. Anywhere in [`RELEASE_BUILD`] it turns the
/// strip check or the smoke run into a log line, and in release.yml it lets a red gate or a failed
/// build reach the draft.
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

/// A green cross build is not evidence that the released binary runs.
///
/// [`RELEASE_BUILD`] runs the built binary, after the build, with `--version` and with
/// `--check-config` on a minimal planted configuration. The build step runs `cross` on the committed
/// lockfile in release mode for the target it is given, and nothing else: no `if:` and no failure
/// let through.
///
/// The run is gated to `x86_64-unknown-linux-musl` because the aarch64 artifact cannot execute on
/// the x86_64 runner. The aarch64 artifact is still covered by the strip assertion and by the
/// packaging assertion in release.yml. Both workflows call the action, and release.yml before it
/// packages ([`release_yml_and_cross_yml_run_the_same_release_build`]).
#[test]
fn the_released_binary_is_executed_before_publishing() {
    let steps = composite_steps(RELEASE_BUILD);
    let build = cross_build_step(&steps);
    let text = steps[build].join("\n");
    for needle in ["shell: bash", "TARGET: ${{ inputs.target }}"] {
        assert!(
            steps[build].iter().any(|line| line == needle),
            "the build step of the {RELEASE_BUILD} action no longer carries \
             `{needle}`:\n{text}"
        );
    }
    assert!(
        !steps[build].iter().any(|line| line.starts_with("if:")),
        "the build step of the {RELEASE_BUILD} action runs under a condition:\n{text}"
    );
    assert_eq!(
        run_block(&steps[build]),
        [
            "set -euo pipefail".to_owned(),
            // The `cross` that the install step checked against its digest.
            "\"$RUNNER_TEMP/cross-bin/cross\" build --locked --release --target \"$TARGET\""
                .to_owned()
        ],
        "the build step of the {RELEASE_BUILD} action runs more or other than the \
         release build:\n{text}"
    );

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
    // The two runs are whole lines of the block, under `set -euo pipefail`, and nothing in the step
    // lets a failure of either through.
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
/// ([`the_package_table_repeats_the_strip_setting`]), and nothing but this check sees a release
/// binary that keeps its symbols. It runs in [`RELEASE_BUILD`] after the build, on the binary where
/// the build left it, with no condition, so both targets are checked on every cross.yml run and
/// before release.yml packages. Its floor fails a reader that found no `.text` section. It is
/// written once: neither workflow runs readelf itself.
///
/// The same step reads the machine field of the ELF header with `readelf -h` and fails unless it is
/// the target's: `Advanced Micro Devices X86-64` for an `x86_64-` target and `AArch64` for an
/// `aarch64-` one, the names GNU readelf prints after `Machine:`. The aarch64 binary is never
/// executed, so nothing else would see an archive that carries a binary of the other machine. Every
/// target of the release matrix has its arm.
#[test]
fn the_release_build_checks_that_the_binary_is_stripped() {
    let steps = composite_steps(RELEASE_BUILD);
    let build = cross_build_step(&steps);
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

    // What makes each check fail the step: bash, `set -euo pipefail` first, and after each `||` an
    // error that ends in `exit 1`.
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

    // The machine check: one arm per architecture and a failure for any other target, then the
    // `Machine:` field of the header compared whole.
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

    // Nothing passes cargo another strip setting than Cargo.toml's: not the environment of the
    // action or of a workflow that calls it, and not cross, which hands the build only the
    // variables Cross.toml passes through.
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

/// The release build restores no cache and fetches nothing by a reference that can move.
///
/// An Actions cache entry can be written by any job that runs in the scope a release reads, so a
/// build that restored one would carry bytes that no step of the tagged run produced, and neither
/// the attestation nor the signature would show it. So [`RELEASE_BUILD`] names no cache, and
/// neither does release.yml or the `build` job of cross.yml. The action names no other action, since
/// an action pinned to a commit can still restore a cache of its own, and every `uses:` of
/// release.yml and of the `build` job of cross.yml is pinned to a full commit SHA. The action's
/// steps are the ones [`RELEASE_BUILD_STEPS`] names, in that order. `cross` comes from its release
/// by version and is checked against a digest written in the action before it is unpacked, and the
/// build runs that copy. No line pipes a download into a shell, with or without `sudo` or a line
/// break after the pipe, or runs one with `sh -c "$(curl ...)"`. The version of `cross` is the tag of
/// the build images in `.github/cross/`, since a cross version goes with the images of the same
/// version.
#[test]
fn the_release_build_restores_no_cache_and_fetches_cross_by_digest() {
    let relative = format!(".github/actions/{RELEASE_BUILD}/action.yml");
    let code = yaml_code(&relative);
    let uses_of = |line: &str| {
        let line = line.trim();
        line.strip_prefix("- uses: ")
            .or_else(|| line.strip_prefix("uses: "))
            .map(str::to_owned)
    };

    let named: Vec<String> = code
        .iter()
        .filter_map(|line| uses_of(line.as_str()))
        .collect();
    assert!(
        named.is_empty(),
        "{relative} names an action, which can restore a cache or fetch by a ref of its own: \
         {named:?}"
    );

    let callers = workflow_code("release.yml")
        .into_iter()
        .map(|line| ("release.yml", line))
        .chain(
            job_lines("cross.yml", "build")
                .into_iter()
                .map(|line| ("the `build` job of cross.yml", line)),
        );
    for (file, line) in callers {
        let Some(uses) = uses_of(line.as_str()) else {
            continue;
        };
        if uses.starts_with("./") {
            continue;
        }
        let pin = uses
            .split_once('@')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .unwrap_or_default();
        assert!(
            pin.len() == 40 && pin.chars().all(|c| c.is_ascii_hexdigit()),
            "{file} names `{uses}`, which is not pinned to a full commit SHA"
        );
    }

    let names: Vec<String> = composite_steps(RELEASE_BUILD)
        .iter()
        .map(|step| {
            step[0]
                .strip_prefix("- name: ")
                .unwrap_or_else(|| panic!("a step of {relative} opens without its name: {step:#?}"))
                .to_owned()
        })
        .collect();
    assert_eq!(
        names, RELEASE_BUILD_STEPS,
        "the steps of {relative} are not the ones RELEASE_BUILD_STEPS names, in that order"
    );

    let cached: Vec<String> = code
        .iter()
        .chain(workflow_code("release.yml").iter())
        .chain(job_lines("cross.yml", "build").iter())
        .filter(|line| line.to_ascii_lowercase().contains("cache"))
        .map(|line| line.trim().to_owned())
        .collect();
    assert!(
        cached.is_empty(),
        "the release build names a cache, in {relative}, release.yml or the `build` job \
         of cross.yml: {cached:?}"
    );

    // A line that ends in a pipe is read together with the next one, so a shell on the next line
    // is seen. `sudo` before the shell is skipped.
    let mut joined: Vec<String> = Vec::new();
    for line in &code {
        let line = line.trim();
        match joined.last_mut() {
            Some(last) if last.ends_with('|') => {
                last.push(' ');
                last.push_str(line);
            }
            _ => joined.push(line.to_owned()),
        }
    }
    let piped: Vec<&String> = joined
        .iter()
        .filter(|line| {
            let into_a_shell = line.split('|').skip(1).any(|command| {
                let mut words = command
                    .split_whitespace()
                    .skip_while(|word| *word == "sudo");
                matches!(words.next(), Some("sh" | "bash"))
            });
            let as_an_argument = ["sh -c \"$(curl", "sh -c \"$(wget", "<(curl", "<(wget"]
                .iter()
                .any(|form| line.contains(form));
            into_a_shell || as_an_argument
        })
        .collect();
    assert!(
        piped.is_empty(),
        "{relative} runs a download as a script: {piped:?}"
    );

    let steps = composite_steps(RELEASE_BUILD);
    let install = steps
        .iter()
        .position(|step| step.iter().any(|line| line.starts_with("CROSS_SHA256: ")))
        .unwrap_or_else(|| panic!("{relative} no longer pins `cross` by digest"));
    let step = &steps[install];
    let text = step.join("\n");
    let value = |key: &str| {
        step.iter()
            .find_map(|line| line.strip_prefix(&format!("{key}: ")))
            .unwrap_or_else(|| panic!("the install step of {relative} sets no {key}:\n{text}"))
            .to_owned()
    };
    let version = value("CROSS_VERSION");
    let digest = value("CROSS_SHA256");
    assert!(
        version.strip_prefix('v').is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
        }),
        "{relative} names the cross version {version:?}, which is not a release tag"
    );
    assert!(
        digest.len() == 64
            && digest
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "{relative} carries a malformed digest for cross: {digest:?}"
    );

    // Download, check, unpack, in this order, under `set -euo pipefail`, into the directory the
    // build step runs `cross` from.
    let run = run_block(step);
    assert_eq!(
        run.first().map(String::as_str),
        Some("set -euo pipefail"),
        "the install step of {relative} must stop on the first failure:\n{text}"
    );
    let at = |what: &str, matches: &dyn Fn(&str) -> bool| {
        run.iter()
            .position(|line| matches(line.as_str()))
            .unwrap_or_else(|| panic!("the install step of {relative} no longer {what}:\n{text}"))
    };
    let directory = at("unpacks into $RUNNER_TEMP/cross-bin", &|line| {
        line == "dir=\"$RUNNER_TEMP/cross-bin\""
    });
    let download = at(
        "downloads cross from its release, five retries at most",
        &|line| {
            line.starts_with(
                "curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o \"$tarball\" ",
            ) && line.ends_with(
                "\"https://github.com/cross-rs/cross/releases/download/${CROSS_VERSION}/\
                 cross-x86_64-unknown-linux-musl.tar.gz\"",
            )
        },
    );
    let check = at("checks the download against CROSS_SHA256", &|line| {
        line == "echo \"${CROSS_SHA256}  ${tarball}\" | sha256sum --check --strict -"
    });
    let unpack = at("unpacks cross", &|line| {
        line == "tar xzf \"$tarball\" -C \"$dir\" cross"
    });
    assert!(
        directory < unpack && download < check && check < unpack,
        "the install step of {relative} does not download, check and unpack cross in that \
         order:\n{text}"
    );
    assert!(
        install < cross_build_step(&steps),
        "{relative} builds before it installs cross"
    );

    for target in matrix_targets("release.yml") {
        let dockerfile = format!(".github/cross/{target}.Dockerfile");
        let prefix = format!("FROM ghcr.io/cross-rs/{target}:");
        let tag = read_text(&repo_root().join(&dockerfile))
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix(&prefix)
                    .and_then(|rest| rest.split_once('@'))
                    .map(|(tag, _)| tag.to_owned())
            })
            .unwrap_or_else(|| panic!("{dockerfile} names no tagged image of cross"));
        assert_eq!(
            format!("v{tag}"),
            version,
            "{dockerfile} builds from cross's image {tag} and {relative} installs cross \
             {version}; move the two together"
        );
    }
}

/// The workflow must not publish. A published release without `SHA256SUMS.sig` is one every host
/// refuses and the README's one-line install fails on, and the signature is made off GitHub, after
/// the provenance of the tarballs has been checked. So the release step leaves a draft, and the job
/// attests the tarballs it uploads.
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

    // `draft: true` has to belong to the step that creates the release, which is the last step of
    // the file.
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

    // That step is the only thing in the file that writes a release, and the only `draft:` line is
    // its `draft: true`.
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
/// One occurrence on each side of the `pull_request:` key rather than two anywhere in the file. The
/// property is "one under `push` and one under `pull_request`", and a count of two is also what
/// moving both entries under `push:` produces, which is precisely the failure the reasoning below
/// describes: a pull request that only the `push` filter named would run the check after the merge
/// that needed it. Exact counts rather than minima here, because "one on each side" is the whole
/// property.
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
        for excluded in [
            "- '!src/**/tests.rs'",
            "- '!src/**/tests/**'",
            "- '!src/formal/**'",
            "- '!src/congestion/line_sim/**'",
            "- '!src/kani/**'",
        ] {
            assert_eq!(
                lines.iter().filter(|line| *line == excluded).count(),
                1,
                "cross.yml `{key}` paths must list `{excluded}` once"
            );
        }
        assert!(
            !lines
                .iter()
                .any(|line| line.contains("src/bin") || line.contains("src/client")),
            "cross.yml `{key}` paths must not exclude `src/bin/**` or `src/client/**`, which \
             `cross build --release` compiles"
        );
    }

    // `deployed` builds nothing from `src/` and is gated on `script/` or `cross.yml` changes via
    // `changes`, while `build` and `installed` never carry an `if:` condition.
    for job in ["build", "installed"] {
        assert!(
            !job_keys("cross.yml", job)
                .iter()
                .any(|key| key.starts_with("if:")),
            "the `{job}` job of cross.yml must not carry a job-level `if:` condition"
        );
    }
    let deployed_keys = job_keys("cross.yml", "deployed");
    for required in [
        "needs: changes",
        "if: needs.changes.outputs.deploy == 'true'",
    ] {
        assert!(
            deployed_keys.iter().any(|key| key == required),
            "the `deployed` job of cross.yml is missing `{required}`: {deployed_keys:?}"
        );
    }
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
/// A `pull_request` run reports the pull request's head commit as its SHA, so a query by commit
/// alone also finds it. That run tested the merge with the base rather than the commit, and its
/// scrub gate does not fail when the secret is missing, as it is on a pull request from a fork or
/// from Dependabot. The query asks GitHub for push runs on `main`, and the `jq` filter that counts
/// green runs checks the same two fields again, so neither half alone decides.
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

    // And the jobs after it wait for it: `build` needs the gate and `release` needs `build`, and
    // neither runs under a condition of its own, which `if: always()` would turn into a run past a
    // failed gate.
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

/// The Package step packages the binary the release build checked, under the crate's own version.
///
/// deploy.sh decides "already deployed" by comparing `volto --version` with the release tag, so a
/// tag that is not the crate's version makes every timered host reinstall every day; the step
/// refuses one. The binary it copies is the one [`RELEASE_BUILD`] left for the matrix target, and
/// the tarball is the directory it filled.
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
/// A later job installs what the cache restores only when each file matches the signed apt index
/// ([`a_restored_package_is_installed_only_after_the_signed_index_named_its_hash`]), so a changed
/// file costs every later job a refusal until the image version moves the key. `actions/cache`
/// saves in its post step, at the end of the job, so every step after the install (build scripts,
/// `pip install`, Go modules) could change the files that are saved. The split actions save in the
/// step right after the install, before the job runs anything else.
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

/// A restored package is installed only after the signed apt index named its hash.
///
/// Any job that can write a `main`-scope cache entry could plant a package that `dpkg -i` runs as
/// root in every job that calls the cmake-libclang action. So the install step runs `apt-get
/// update`, asks `apt-get install --print-uris` for the files of the same packages, each with the
/// SHA256 of the index that update verified, and compares every restored file with its
/// line. A hash of another kind, a missing file, a symlink, a different file or an extra entry
/// refuses the entry. `dpkg -i` runs once, on the matched files by name and never by glob, and only
/// when nothing refused. A refusal says so on one line and installs from apt.
#[test]
fn a_restored_package_is_installed_only_after_the_signed_index_named_its_hash() {
    let steps = composite_steps("cmake-libclang");
    let install = steps
        .iter()
        .find(|step| step.iter().any(|line| line.contains("dpkg")))
        .expect("the cmake-libclang action no longer installs a restored package with `dpkg`");
    let text = install.join("\n");
    let at = |needle: &str| {
        install
            .iter()
            .position(|line| line == needle)
            .unwrap_or_else(|| panic!("the install step no longer runs `{needle}`:\n{text}"))
    };

    let update = at("sudo apt-get update -qq");
    let hit = at("if [ \"$CACHE_HIT\" = true ]; then");
    let listing =
        at("listing=(-qq --print-uris --no-install-recommends -o Acquire::ForceHash=SHA256)");
    let uris = at("uris=\"$(sudo apt-get install \"${listing[@]}\" \"${packages[@]}\")\"");
    assert_eq!(
        uris,
        listing + 1,
        "the install step no longer asks apt for the SHA256 of the index on the line before it \
         lists the files; without ForceHash apt lists the index's MD5:\n{text}"
    );
    let read = at("while read -r _ name _ hash; do");
    let listed = at("done < <(printf '%s\\n' \"$uris\" | grep \"^'\")");
    let case = at("case \"$hash\" in");
    let missing = at("if [ ! -f \"$file\" ] || [ -L \"$file\" ]; then");
    let compare = at("if [ \"${actual%% *}\" != \"${hash#*:}\" ]; then");
    let matched = at("verified+=(\"$file\")");
    let extra = at("if [ \"$entries\" -ne \"${#verified[@]}\" ]; then");
    let dpkg = at("if [ -z \"$refusal\" ] && sudo dpkg -i \"${verified[@]}\" >/dev/null; then");
    let clean = at("sudo apt-get clean");
    let fallback = install
        .iter()
        .position(|line| line.starts_with("sudo apt-get install -f -y "))
        .unwrap_or_else(|| panic!("the install step no longer installs from apt:\n{text}"));

    let order = [
        update, hit, uris, read, case, missing, compare, matched, listed, extra, dpkg, clean,
        fallback,
    ];
    assert!(
        order.windows(2).all(|pair| pair[0] < pair[1]),
        "the install step no longer compares every restored file with the signed index before \
         `dpkg -i`, in this order: update, cache hit, print-uris, read, hash kind, missing, \
         compare, keep, end of list, extra, dpkg, apt:\n{text}"
    );
    assert_eq!(
        install[case + 1..case + 4],
        [
            "SHA256:*) ;;",
            "*) refusal=\"apt lists $name with no SHA256 hash\"; break ;;",
            "esac",
        ],
        "the install step accepts a hash other than the index's SHA256:\n{text}"
    );
    for check in [missing, compare, extra] {
        assert!(
            install
                .get(check + 1)
                .is_some_and(|line| line.starts_with("refusal=\"")),
            "the install step no longer refuses after `{}`:\n{text}",
            install[check]
        );
    }
    assert_eq!(
        install.iter().filter(|line| line.contains("dpkg")).count(),
        1,
        "the install step runs `dpkg` on another line than the checked one:\n{text}"
    );
    assert!(
        install[dpkg + 1..fallback]
            .iter()
            .any(|line| line.starts_with("echo \"::warning::refused the Actions cache")),
        "the install step no longer says when it refused the Actions cache:\n{text}"
    );
}

/// The release binaries are built in images pinned by digest.
///
/// Without `Cross.toml`, cross runs its default image for each target by tag, and a tag can be
/// moved. Each target's image is named by tag and digest in a Dockerfile of its own, which
/// Dependabot's `docker` entry watches, so an update arrives as a pull request that runs cross.yml.
/// The digest is not checked here, only its form: a test that ran offline could not look it up.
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

    // An image bump changes only these two paths, so cross.yml has to run on them to build the
    // release targets in the new image.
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

/// The files a Dependabot pull request may change and still be merged without a person: the
/// manifests of the three interop clients Dependabot watches.
const AUTO_MERGED_MANIFESTS: [&str; 5] = [
    "tests/interop/go.mod",
    "tests/interop/go.sum",
    "tests/interop/singbox/go.mod",
    "tests/interop/singbox/go.sum",
    "tests/interop/aioquic/requirements.txt",
];

/// `dependabot-auto-merge.yml` holds a token that can merge, so what it may merge and what it may
/// run are both pinned here.
///
/// It names the manifests twice, as the trigger's `paths` and as the allow list its step compares
/// the changed files with. The trigger starts the run when one changed file matches; the allow list
/// refuses the pull request when one changed file does not. Each list alone would let a manifest be
/// added in one place only. The workflow uses no action, so it checks out nothing and runs no code
/// of the pull request, and every merge call it makes is one that waits for branch protection.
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
