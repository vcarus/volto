//! The release of `bauta` on tags of its own: the copied gate, the triggers, the order of the jobs,
//! the version check of the package step, the attested draft that is never the latest release, and
//! the one job that can write.

use super::*;

/// The workflow that releases `bauta`.
pub(super) const BAUTA_RELEASE: &str = "bauta-release.yml";

/// The jobs of [`BAUTA_RELEASE`], in order.
const JOBS: [&str; 3] = ["ci-passed", "build", "release"];

/// The code lines of `.github/workflows/<name>` nested under `on:`, each trimmed.
fn triggers(name: &str) -> Vec<String> {
    let code = workflow_code(name);
    let at = code
        .iter()
        .position(|line| line == "on:")
        .unwrap_or_else(|| panic!(".github/workflows/{name} has no `on:`"));
    nested(&code, at)
        .iter()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The gate of [`BAUTA_RELEASE`] is the gate of release.yml, line for line.
///
/// A tag publishes only a commit whose push run of ci.yml on `main` is green, and the comment on
/// the `ci-passed` job of release.yml gives the reasons for each part of that query. The client's
/// release has a copy of the job, so that release.yml is not changed for the client's sake. A copy
/// that drifts from the original would let a client release through on a weaker gate, so every
/// code line of the job is held equal, steps and run block included.
#[test]
fn the_bauta_release_gate_is_the_gate_of_release_yml() {
    let original = job_steps("release.yml", "ci-passed");
    let copy = job_steps(BAUTA_RELEASE, "ci-passed");
    assert!(
        !original.is_empty(),
        "the `ci-passed` job of release.yml has no steps, or the step reader is broken"
    );
    assert_eq!(
        copy, original,
        "the steps of the `ci-passed` job of {BAUTA_RELEASE} and of release.yml differ"
    );
    assert_eq!(
        job_code(BAUTA_RELEASE, "ci-passed"),
        job_code("release.yml", "ci-passed"),
        "the `ci-passed` job of {BAUTA_RELEASE} and the one of release.yml differ outside their \
         steps"
    );
}

/// release.yml runs on `v*` tags alone and [`BAUTA_RELEASE`] on `bauta-v*` tags alone.
///
/// The two releases are told apart by the tag. A `bauta-v*` tag that started release.yml would
/// build a server release under a name `script/deploy.sh` does not accept, and a `v*` tag that
/// started [`BAUTA_RELEASE`] would fail its version check after the gate. A second trigger, such
/// as a branch push or a manual run, would start a release without a tag to name it.
#[test]
fn each_release_workflow_runs_on_its_own_tags_alone() {
    for (name, tags) in [
        ("release.yml", "tags: [\"v*\"]"),
        (BAUTA_RELEASE, "tags: [\"bauta-v*\"]"),
    ] {
        assert_eq!(
            triggers(name),
            ["push:", tags],
            "{name} runs on something other than a push of `{tags}`"
        );
    }
}

/// In [`BAUTA_RELEASE`], `build` needs the gate and `release` needs `build`, and no job runs under
/// a condition or lets a failure through.
///
/// Every job after the gate waits for it, so nothing is built or drafted for a commit whose CI is
/// not green. An `if:` on a job or a step can make it run past a failed job before it, as
/// `if: always()` does, or skip a check. `continue-on-error` lets a job go on past a failed step,
/// such as the version check, and lets the jobs that need it run as if it had passed.
#[test]
fn the_bauta_release_jobs_wait_for_the_gate_and_let_no_failure_through() {
    assert_eq!(
        job_ids(BAUTA_RELEASE),
        JOBS,
        "the jobs of {BAUTA_RELEASE} are not the gate, the build and the release, in that order"
    );
    for (job, needs) in [("build", "needs: ci-passed"), ("release", "needs: build")] {
        let keys = job_keys(BAUTA_RELEASE, job);
        assert!(
            keys.iter().any(|key| key == needs),
            "the `{job}` job of {BAUTA_RELEASE} no longer carries `{needs}`: {keys:?}"
        );
    }
    let build_keys = job_keys(BAUTA_RELEASE, "build");
    for key in ["runs-on: macos-26-intel", "timeout-minutes: 45"] {
        assert!(
            build_keys.iter().any(|line| line == key),
            "the `build` job of {BAUTA_RELEASE} must match bauta.yml on `{key}`: {build_keys:?}"
        );
    }
    for job in JOBS {
        let loose: Vec<String> = job_code(BAUTA_RELEASE, job)
            .into_iter()
            .filter(|line| {
                let key = line.trim_start_matches("- ");
                key.starts_with("if:") || key.starts_with("continue-on-error")
            })
            .collect();
        assert!(
            loose.is_empty(),
            "the `{job}` job of {BAUTA_RELEASE} can skip a step or let a failure through: \
             {loose:?}"
        );
    }
}

/// The package step refuses a tag that is not the client's version, and names the archive
/// `bauta-<version>-universal-apple-darwin`.
///
/// The tag is the only place the version of the release is written, and the archive is named
/// after it. A tag that is not `VERSION` of `src/client/mod.rs` would publish an archive whose name
/// says one version while the binary in it reports another. The step compares the tag with what
/// the built binary prints, `bauta <version>`, before it makes the archive. It packs the binary the
/// shared action left in `dist/`, and the upload fails when no archive was made.
#[test]
fn the_bauta_package_step_refuses_a_tag_that_is_not_the_clients_version() {
    let steps = job_steps(BAUTA_RELEASE, "build");
    let call = steps
        .iter()
        .position(|step| step_uses(step) == Some(super::ci::BAUTA_UNIVERSAL_USES))
        .unwrap_or_else(|| {
            panic!("the `build` job of {BAUTA_RELEASE} no longer calls the bauta-universal action")
        });
    let package = steps
        .iter()
        .position(|step| step[0] == "- name: Package")
        .unwrap_or_else(|| panic!("the `build` job of {BAUTA_RELEASE} has no `Package` step"));
    let upload = steps
        .iter()
        .position(|step| {
            step_uses(step).is_some_and(|uses| uses.starts_with("actions/upload-artifact@"))
        })
        .unwrap_or_else(|| panic!("the `build` job of {BAUTA_RELEASE} uploads no artifact"));
    assert!(
        call < package && package < upload,
        "the `build` job of {BAUTA_RELEASE} does not build, package and upload in that order"
    );

    let step = &steps[package];
    let text = step.join("\n");
    let run = run_block(step);
    assert_eq!(
        run.first().map(String::as_str),
        Some("set -euo pipefail"),
        "the Package step of the `build` job of {BAUTA_RELEASE} must stop on the first \
         failure:\n{text}"
    );
    // The check, whole lines in this order, then the archive.
    let mut from = 0;
    for line in [
        "version=\"${GITHUB_REF_NAME#bauta-v}\"",
        "printed=\"$(dist/bauta --version)\"",
        "[ \"$printed\" = \"bauta ${version}\" ] ||",
        "{ echo \"::error::tag ${GITHUB_REF_NAME} does not match the version of bauta, which \
         prints ${printed}\" >&2; exit 1; }",
        "name=\"bauta-${version}-universal-apple-darwin\"",
        "mkdir \"dist/${name}\"",
        "cp dist/bauta LICENSE \"dist/${name}/\"",
        "cp -R docs \"dist/${name}/\"",
        "tar -C dist -czf \"${name}.tar.gz\" \"${name}\"",
    ] {
        let at = run[from..]
            .iter()
            .position(|code| code == line)
            .unwrap_or_else(|| {
                panic!(
                    "the Package step of the `build` job of {BAUTA_RELEASE} no longer runs \
                     `{line}` in its place:\n{text}"
                )
            });
        from += at + 1;
    }
    assert_eq!(
        run.iter().filter(|line| line.contains("||")).count(),
        1,
        "the Package step of the `build` job of {BAUTA_RELEASE} lets a failure through:\n{text}"
    );

    for line in [
        "path: bauta-*-universal-apple-darwin.tar.gz",
        "if-no-files-found: error",
    ] {
        assert!(
            steps[upload].iter().any(|code| code == line),
            "the upload of the `build` job of {BAUTA_RELEASE} no longer carries `{line}`: {:#?}",
            steps[upload]
        );
    }
}

/// The `release` job attests the archive before it creates the release, leaves a draft, and never
/// makes the release the latest one.
///
/// The maintainer checks the attestation before signing `SHA256SUMS` off GitHub, so the archive is
/// attested on every run, before the release that carries it exists, and the step that creates the
/// release is the last one. The release must not be the latest: `script/deploy.sh` follows the
/// `releases/latest` redirect and accepts only a `vX.Y.Z` tag there, so a client release marked
/// latest would stop the hosts' updates until the next server release. No `generate_release_notes`
/// either, because GitHub would compare the tag with the tag before it, which can be a server tag.
#[test]
fn the_bauta_release_is_an_attested_draft_that_is_never_the_latest() {
    let steps = job_steps(BAUTA_RELEASE, "release");
    let attest = steps
        .iter()
        .position(|step| {
            step_uses(step).is_some_and(|uses| uses.starts_with("actions/attest-build-provenance@"))
        })
        .unwrap_or_else(|| {
            panic!("the `release` job of {BAUTA_RELEASE} no longer attests the archive")
        });
    let create = steps
        .iter()
        .position(|step| {
            step_uses(step).is_some_and(|uses| uses.starts_with("softprops/action-gh-release@"))
        })
        .unwrap_or_else(|| {
            panic!("the `release` job of {BAUTA_RELEASE} no longer creates the release")
        });
    assert!(
        attest < create,
        "the `release` job of {BAUTA_RELEASE} creates the release before it attests the archive"
    );
    assert_eq!(
        create,
        steps.len() - 1,
        "a step follows the one that creates the release in the `release` job of \
         {BAUTA_RELEASE}; check that it cannot publish"
    );
    assert!(
        steps[attest]
            .iter()
            .any(|line| line == "subject-path: artifacts/*.tar.gz"),
        "the `release` job of {BAUTA_RELEASE} attests something other than the archive: {:#?}",
        steps[attest]
    );
    for line in ["draft: true", "make_latest: false", "body_path: notes.md"] {
        assert!(
            steps[create].iter().any(|code| code == line),
            "the step that creates the release in the `release` job of {BAUTA_RELEASE} no \
             longer carries `{line}`: {:#?}",
            steps[create]
        );
    }

    // That step is the only thing in the file that writes a release, and the only `draft:` and
    // `make_latest:` lines are its own.
    let code: Vec<String> = workflow_code(BAUTA_RELEASE)
        .iter()
        .map(|line| line.trim().to_owned())
        .collect();
    for (needle, allowed) in [
        ("gh release", 0),
        ("gh api", 0),
        ("generate_release_notes", 0),
        ("softprops/", 1),
        ("draft:", 1),
        ("make_latest:", 1),
    ] {
        let found: Vec<&String> = code.iter().filter(|line| line.contains(needle)).collect();
        assert_eq!(
            found.len(),
            allowed,
            "{BAUTA_RELEASE} carries `{needle}` {} times where {allowed} is expected: {found:?}",
            found.len()
        );
    }
}

/// Only the `release` job of [`BAUTA_RELEASE`] holds a write permission, and it holds the three of
/// the `release` job of release.yml.
///
/// The workflow's own permission is `contents: read`. The gate adds `actions: read` to list
/// workflow runs, and the build needs nothing more. The `release` job needs `contents: write` to
/// create the draft, and `id-token: write` and `attestations: write` to sign the provenance
/// attestation and store it. A write permission anywhere else would hand a token that can replace
/// a release asset to a job that runs the build.
#[test]
fn only_the_bauta_release_job_can_write() {
    let code = workflow_code(BAUTA_RELEASE);
    let at = code
        .iter()
        .position(|line| line == "permissions:")
        .unwrap_or_else(|| panic!("{BAUTA_RELEASE} sets no permission for the workflow"));
    assert_eq!(
        nested(&code, at),
        ["  contents: read".to_owned()],
        "the permission of {BAUTA_RELEASE} as a whole is not `contents: read` alone"
    );

    let writes = |name: &str, job: &str| -> Vec<String> {
        job_code(name, job)
            .into_iter()
            .filter(|line| line.ends_with(": write"))
            .collect()
    };
    for job in JOBS {
        let found = writes(BAUTA_RELEASE, job);
        if job == "release" {
            assert_eq!(
                found,
                writes("release.yml", "release"),
                "the `release` job of {BAUTA_RELEASE} and the one of release.yml hold different \
                 write permissions"
            );
            assert_eq!(
                found,
                ["contents: write", "id-token: write", "attestations: write"],
                "the `release` job of {BAUTA_RELEASE} holds other write permissions than the \
                 three it needs"
            );
        } else {
            assert!(
                found.is_empty(),
                "the `{job}` job of {BAUTA_RELEASE} holds a write permission: {found:?}"
            );
        }
    }
    let all: usize = code.iter().filter(|line| line.ends_with(": write")).count();
    assert_eq!(
        all, 3,
        "{BAUTA_RELEASE} grants a write permission outside its jobs' permission blocks"
    );
}

/// The `bauta` release workflow and its composite action restore no Actions cache and pin every
/// external action to a 40-character commit SHA, mirroring `release.yml`.
#[test]
fn the_bauta_release_build_restores_no_cache_and_pins_every_action() {
    let action_rel = ".github/actions/bauta-universal/action.yml";
    let action_code = yaml_code(action_rel);
    let workflow = workflow_code(BAUTA_RELEASE);
    let uses_of = |line: &str| {
        let line = line.trim();
        line.strip_prefix("- uses: ")
            .or_else(|| line.strip_prefix("uses: "))
            .map(str::to_owned)
    };

    let action_uses: Vec<String> = action_code
        .iter()
        .filter_map(|line| uses_of(line.as_str()))
        .collect();
    assert!(
        action_uses.is_empty(),
        "{action_rel} names an action, which can restore a cache or fetch by a ref of its own: \
         {action_uses:?}"
    );

    for line in &workflow {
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
            "{BAUTA_RELEASE} names `{uses}`, which is not pinned to a full commit SHA"
        );
    }

    let cached: Vec<String> = action_code
        .iter()
        .chain(workflow.iter())
        .filter(|line| line.to_ascii_lowercase().contains("cache"))
        .map(|line| line.trim().to_owned())
        .collect();
    assert!(
        cached.is_empty(),
        "the bauta release build names a cache in {action_rel} or {BAUTA_RELEASE}: {cached:?}"
    );
}
