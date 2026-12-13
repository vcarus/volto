//! The manifests and cargo configuration: no patch of quinn-proto, the lockfiles, the MSRV, the
//! release profile and the dependencies the release compiles.

use super::*;

// ---------------------------------------------------------------------------
// quinn-proto comes from the registry
// ---------------------------------------------------------------------------

/// The `[[package]]` block a lockfile records for `package`, its header line excluded.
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

/// Whether a line of TOML opens a `patch` table or sets a dotted `patch.` key, in any of the
/// spellings TOML allows: `[patch.crates-io]`, `[patch.crates-io.<crate>]`,
/// `[ patch."crates-io" ]`, `patch.crates-io.x = …`.
fn opens_a_patch_table(line: &str) -> bool {
    let bare: String = line
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
        .collect();
    bare.starts_with("[patch") || bare.starts_with("patch.")
}

/// Whether a line of a cargo configuration file replaces where crates come from: a `[source]` table
/// or dotted `source.` key (which `replace-with` belongs to), or `paths = [...]`, which overrides a
/// dependency with a local checkout.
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

/// The words of a shell or YAML code line that passes `--config` to cargo: a line that runs `cargo`
/// (the word, or a path ending in `/cargo`) or sets an action's `args:`, and carries a word that
/// starts with `--config`. Such a flag can carry a `patch` or a `source` table on the command line.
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

/// The code lines of every workflow, every composite action and every tracked shell script, the
/// scripts with comment lines dropped and continuation lines folded as [`yaml_code`] does.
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
/// Asserted: no `patch` table, in any spelling [`opens_a_patch_table`] reads, in `Cargo.toml`,
/// `fuzz/Cargo.toml` or a cargo configuration file either workspace reads (`config.toml` or the
/// older `config`); no source replacement or `paths` override in such a file
/// ([`replaces_a_source`]); no `--config` on a cargo command line in a workflow, a composite action
/// or a tracked shell script ([`cargo_config_flag`]); no lockfile entry in either workspace comes
/// from git; and the `quinn-proto` entry in each lockfile names the crates.io registry as its
/// source and carries a `checksum`. D60 records why the stanza went.
///
/// Without this, a patch put back in either manifest costs two things and announces neither.
/// Dependabot proposes no bump for a git revision, so quinn-proto stops being watched; and the
/// advisory check (cargo-deny) skips a lockfile entry whose source is not the default registry, so
/// an advisory filed against the version that entry records is never reported. Both are absences,
/// and a green CI run looks exactly the same either way.
#[test]
fn quinn_proto_is_an_unpatched_registry_dependency() {
    const REGISTRY: &str = "source = \"registry+https://github.com/rust-lang/crates.io-index\"";

    let root = repo_root();

    // Cargo reads `[patch]` from a configuration file as well as from a manifest, under either of
    // its two names. The two manifests must exist; a configuration file is read when it is there.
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

    // A configuration file can also swap the registry for another source, or put a local checkout
    // in place of a dependency, and the lockfile still names crates.io.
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

/// `fuzz/Cargo.lock` names the root crate as a path dependency, version included, and the `fuzz`
/// job in ci.yml checks that workspace with `--locked`. A release bump that touches only the root
/// manifest therefore fails CI on the fuzz job with "cannot update the lock file"; this pins the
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

/// The README's Release badge is a static shields.io badge that states the crate's version. The
/// dynamic form, which asks the GitHub API for the latest release, often took longer than GitHub's
/// image proxy waits, and the README then showed a broken image. A static badge is moved by the
/// version bump, and this test makes the bump move it. Shields.io writes a `-` in a badge's text as
/// `--`.
#[test]
fn the_readme_release_badge_states_the_current_crate_version() {
    let root = repo_root();
    let version = package_version(&root.join("Cargo.toml"));
    let badge = format!(
        "[![Release](https://img.shields.io/badge/release-v{}-blue)]",
        version.replace('-', "--")
    );

    assert!(
        read_text(&root.join("README.md")).contains(&badge),
        "README.md has no Release badge for {version}; write `{badge}` with the version bump"
    );
}

/// The tarball example of `docs/deployment.md` names the crate's version on a line of its own, as
/// release.yml's Package step greps for it: `version=<version>` at the start of a line, then
/// whitespace or the line's end. That step runs only after the tag is pushed, and a tag that fails
/// it spends its version number, so the bump is checked here, where it is made.
#[test]
fn the_deployment_page_names_the_current_crate_version() {
    let root = repo_root();
    let version = package_version(&root.join("Cargo.toml"));
    let named = read_text(&root.join("docs/deployment.md"))
        .lines()
        .any(|line| {
            line.strip_prefix("version=")
                .and_then(|rest| rest.strip_prefix(version.as_str()))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        });

    assert!(
        named,
        "docs/deployment.md has no line `version={version}`; move its tarball example with the \
         version bump"
    );
}

// ---------------------------------------------------------------------------
// The release build compiles one TLS implementation
// ---------------------------------------------------------------------------

/// The dependency tables of `manifest` that a release build compiles: `[dependencies]`,
/// `[build-dependencies]` and their `[target.<cfg>.…]` forms, each with the name it is reported
/// under.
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

/// The release binary is built from one TLS implementation, AWS-LC's libssl through volto's own
/// provider in `src/tls/awslc/` (D115). rustls is a dev-dependency, for the test clients alone.
///
/// Every test build compiles rustls, so no other test notices when a release build starts to
/// compile it again. Three manifest changes would do that: an entry for rustls in a table a release
/// build compiles, under its own name or renamed; a quinn or quinn-proto entry that turns on a
/// rustls feature, which is any `rustls-*` feature, `platform-verifier`, or quinn's default
/// features; and a package feature that names rustls. This reads the root manifest for each of the
/// three. A rustls reached through some other new dependency is not seen here;
/// `cargo tree -e normal -i rustls --target all` prints nothing while none is.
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
// One MSRV
// ---------------------------------------------------------------------------

/// The files that state the MSRV besides `Cargo.toml`, each with the number of statements of it
/// this test finds there today.
const MSRV_COPIES: [(&str, usize); 4] = [
    ("fuzz/Cargo.toml", 1),
    ("README.md", 1),
    ("docs/deployment.md", 1),
    (".github/workflows/ci.yml", 3),
];

/// What precedes a toolchain version where these files state the MSRV: the manifest key, the
/// workflow's pin, the prose, and the README badge.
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

/// The manifests, the MSRV job and the prose state the same MSRV as `Cargo.toml`'s `rust-version`.
///
/// The `msrv` job in `ci.yml` compares its own pin with `Cargo.toml` and nothing else, so the fuzz
/// manifest and the prose are held here.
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

/// The value `key` is set to inside the TOML table `header` of `manifest`, with whitespace and
/// quotes removed, or `None` when the table or the key is absent.
///
/// The table runs from its header line to the next line that opens a table. Comment lines are
/// skipped, so a commented-out setting does not count.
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
/// Debug builds check overflow already, so every test run passes whether or not the release profile
/// does; only this assertion notices the setting going away. Without it, an unsigned subtraction
/// that underflows in a release build wraps silently, and a bound computed from it turns into a
/// very large number that lets its check pass. The reasoning is in the comment above the table in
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
/// With a `[profile.release.package.volto]` table, cargo passes volto's own units
/// `-C strip=debuginfo` unless the table repeats the setting, and the binary is linked as one of
/// those units, so it keeps its symbol table. No test run links a release binary; the strip check
/// of the release build ([`the_release_build_checks_that_the_binary_is_stripped`]) is the only
/// other thing that notices, and only on a pull request that runs cross.yml.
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
