//! What the release archive carries: every deployment asset, and only paths that
//! exist.

use super::*;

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
