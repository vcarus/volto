//! The release plumbing, which otherwise only fails at tag time.
//!
//! Each test reads tracked files as text and pins a relationship between two of them.

#[path = "../common/scripts.rs"]
mod scripts;

mod bauta_release;
mod ci;
mod fuzz;
mod manifests;
mod packaging;
mod release;
mod source;
mod unit;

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
/// A blank line and a comment line are dropped, and so is a shell comment inside a `run:` block,
/// which reads the same. A command spread over lines with trailing backslashes is folded into one
/// line first. Each line keeps its indentation, which is how [`nested`] finds a job or a step.
/// Every test that reads a workflow, a composite action or `.github/dependabot.yml` reads it
/// through this, so text in a comment never satisfies a check. The one exception is
/// [`every_copy_of_the_msrv_is_the_one_cargo_toml_declares`], which holds the prose copies of the
/// MSRV as well, and one of them is a comment in `ci.yml`.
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

/// The lines nested under `lines[at]`: the lines after it, up to the first one indented no deeper.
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

/// The code lines of `job` in `.github/workflows/<name>`, each trimmed.
fn job_code(name: &str, job: &str) -> Vec<String> {
    job_lines(name, job)
        .iter()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The steps under the first `steps:` key of `lines`, each as its lines trimmed. `what` names the
/// file or job in a failure.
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

/// The lines of the `run: |` block of `step`, in order.
fn run_block(step: &[String]) -> &[String] {
    let at = step
        .iter()
        .position(|line| line == "run: |")
        .unwrap_or_else(|| panic!("the step has no `run: |` block: {step:#?}"));
    &step[at + 1..]
}

/// The code lines of `.github/workflows/<name>` nested under its trigger `key` (`push`,
/// `pull_request`), each trimmed.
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
