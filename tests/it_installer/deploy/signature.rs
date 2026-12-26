//! The release signature: the embedded key, `--verify-signature`, and `verify_release` over a
//! download.

use super::*;

/// Runs `--verify-signature` on `root`, with the trusted key replaced when one is given.
fn verify_signature(root: &Path, signer: Option<&str>, sums: &Path, signature: &Path) -> Output {
    let mut command = deploy(root, &root.join("stubs"));
    command.arg("--verify-signature").arg(sums).arg(signature);
    if let Some(signer) = signer {
        command.env("VOLTO_DEPLOY_SIGNER", signer);
    }
    run_within_deadline(&mut command)
}

/// The key the script carries is the key that signs releases.
///
/// The fixture is a file signed with the real release key, the ECDSA P-384 key that has signed
/// releases since 2.1.0, whose private half no test can reach. Changing `RELEASE_SIGNER` to any
/// other key turns this red, which is the point: an edit to that line decides what every host will
/// install.
#[test]
fn the_embedded_key_accepts_a_signature_made_with_the_release_key() {
    let fixture = repo_root().join("tests/fixtures/release-signature");
    let output = verify_signature(
        &install_root("embedded-key"),
        None,
        &fixture.join("SHA256SUMS"),
        &fixture.join("SHA256SUMS.sig"),
    );

    assert!(
        output.status.success(),
        "the key in script/deploy.sh no longer verifies the fixture signed by \
         the release key: {}",
        stderr_of(&output)
    );
    assert!(stdout_of(&output).contains("signature verified"));
}

/// The key that signed releases 1.4.0 to 2.0.1 is trusted no more.
///
/// The fixture is the same list signed with that retired Ed25519 key. Release 2.1.0 is the second
/// step of the change to the P-384 key, and this refusal is what that step exists for: a script
/// that still accepted this signature would trust a key that has left use.
#[test]
fn the_embedded_key_refuses_a_signature_made_with_the_retired_release_key() {
    let fixture = repo_root().join("tests/fixtures/release-signature");
    let output = verify_signature(
        &install_root("retired-key"),
        None,
        &fixture.join("SHA256SUMS"),
        &fixture.join("SHA256SUMS.retired.sig"),
    );

    assert!(
        !output.status.success(),
        "script/deploy.sh still trusts the retired Ed25519 release key: {}",
        stdout_of(&output)
    );
    assert!(
        stderr_of(&output).contains("is not the release key's signature"),
        "the refusal must say what failed: {}",
        stderr_of(&output)
    );
}

/// `VOLTO_DEPLOY_SIGNER` replaces the embedded keys in `--verify-signature`: with another key named
/// there, the release key's own signature does not count.
#[test]
fn a_signer_named_in_the_environment_replaces_the_embedded_key() {
    let fixture = repo_root().join("tests/fixtures/release-signature");
    let dir = scratch_tree("deploy", "embedded-key-replaced", &[]);
    let other = generate_key(&dir, "other");
    let output = verify_signature(
        &dir,
        Some(&other),
        &fixture.join("SHA256SUMS"),
        &fixture.join("SHA256SUMS.sig"),
    );
    assert!(
        !output.status.success(),
        "VOLTO_DEPLOY_SIGNER must replace the embedded keys: {}",
        stdout_of(&output)
    );
}

/// The four ways a signature can be wrong, each refused, beside the one way it is right. Run
/// through `--verify-signature`, which calls the function the install path calls.
#[test]
fn a_signature_is_accepted_only_from_the_trusted_key_over_the_same_bytes() {
    let dir = scratch_tree("deploy", "signature", &[]);
    let trusted = generate_key(&dir, "trusted");
    generate_key(&dir, "stranger");

    let sums = dir.join("SHA256SUMS");
    fs::write(
        &sums,
        "0123abcd  volto-9.9.9-x86_64-unknown-linux-musl.tar.gz\n",
    )
    .unwrap();
    let signature = sign(&dir, "trusted", SIGN_NAMESPACE, &sums);

    let good = verify_signature(&dir, Some(&trusted), &sums, &signature);
    assert!(
        good.status.success(),
        "a signature by the trusted key over the same bytes must verify: {}",
        stderr_of(&good)
    );

    // The same signature over a list that names a different checksum.
    let tampered = dir.join("SHA256SUMS.tampered");
    fs::write(
        &tampered,
        "0123abce  volto-9.9.9-x86_64-unknown-linux-musl.tar.gz\n",
    )
    .unwrap();
    let output = verify_signature(&dir, Some(&trusted), &tampered, &signature);
    assert!(!output.status.success(), "a changed list must be refused");
    assert!(
        stderr_of(&output).contains("is not the release key's signature"),
        "the refusal must say what failed: {}",
        stderr_of(&output)
    );

    // A valid signature by a key the script does not trust.
    let by_stranger = dir.join("by-stranger");
    fs::copy(&sums, &by_stranger).unwrap();
    let stranger_signature = sign(&dir, "stranger", SIGN_NAMESPACE, &by_stranger);
    let output = verify_signature(&dir, Some(&trusted), &by_stranger, &stranger_signature);
    assert!(
        !output.status.success(),
        "a signature by another key must be refused"
    );

    // The trusted key's signature made for another purpose.
    let other_purpose = dir.join("other-purpose");
    fs::copy(&sums, &other_purpose).unwrap();
    let git_signature = sign(&dir, "trusted", "git", &other_purpose);
    let output = verify_signature(&dir, Some(&trusted), &other_purpose, &git_signature);
    assert!(
        !output.status.success(),
        "a signature under another namespace must be refused"
    );

    // No signature at all.
    let output = verify_signature(&dir, Some(&trusted), &sums, &dir.join("absent.sig"));
    assert!(
        !output.status.success(),
        "a missing signature must be refused"
    );

    // And the key the script carries does not accept the test key's signature, so the override
    // above is what made the first case pass.
    let output = verify_signature(&dir, None, &sums, &signature);
    assert!(
        !output.status.success(),
        "the embedded key accepted a signature made by a test key"
    );
}

/// A release directory as the download step leaves it, with the key that signs it, for
/// [`verify_release`].
struct Download {
    dir: Scratch,
    /// The public key the function under test is told to trust.
    trusted: String,
}

const ARCHIVE: &str = "volto-9.9.9-x86_64-unknown-linux-musl";

/// Lays out an archive and a key pair. `sums` receives the archive's real digest and returns the
/// text of `SHA256SUMS`; `signer` names the key that signs it, or `None` for a release without a
/// signature.
fn download(name: &str, sums: impl Fn(&str) -> String, signer: Option<&str>) -> Download {
    let dir = scratch_tree("deploy", name, &["stubs"]);
    let trusted = generate_key(&dir, "trusted");
    generate_key(&dir, "stranger");

    let archive = dir.join(format!("{ARCHIVE}.tar.gz"));
    fs::write(&archive, b"the bytes of a release archive\n").unwrap();
    let list = dir.join("SHA256SUMS");
    fs::write(&list, sums(&sha256_hex(&archive))).unwrap();
    if let Some(signer) = signer {
        sign(&dir, signer, SIGN_NAMESPACE, &list);
    }

    // The script asks for `sha256sum`, which a macOS host does not always have.
    write_shared_executable(
        &dir.join("stubs/sha256sum"),
        "#!/bin/sh\nexec shasum -a 256 \"$@\"\n",
    );
    Download { dir, trusted }
}

/// Runs the script's own `verify_release` over a [`Download`], with the script's own
/// `signature_is_valid` beside it. The last line of standard output reports whether the function
/// recorded a verified signature.
fn verify_release(download: &Download, allow_unsigned: bool) -> Output {
    verify_release_naming_next(download, "", allow_unsigned)
}

/// [`verify_release`] with `next` as `RELEASE_SIGNER_NEXT`, the key that is replacing the trusted
/// one; empty is no change of key under way.
fn verify_release_naming_next(download: &Download, next: &str, allow_unsigned: bool) -> Output {
    let signature_is_valid = shell_function_body("script/deploy.sh", "signature_is_valid");
    let release_signature_is_valid =
        shell_function_body("script/deploy.sh", "release_signature_is_valid");
    let prelude = format!(
        "{signature_is_valid}\n}}\n{release_signature_is_valid}\n}}\n\
         RELEASE_SIGNER='{}'\nRELEASE_SIGNER_NEXT='{next}'\nSIGN_NAMESPACE={SIGN_NAMESPACE}\n\
         TMP='{}'\nNAME={ARCHIVE}\nTAG=v9.9.9\n\
         ALLOW_UNSIGNED={}\nRELEASE_IS_SIGNED=0\n\
         trap 'echo \"signed=$RELEASE_IS_SIGNED\"' EXIT",
        download.trusted,
        download.dir.display(),
        u8::from(allow_unsigned),
    );
    run_shell_function(
        "script/deploy.sh",
        "verify_release",
        &download.dir.join("stubs"),
        &prelude,
    )
}

/// The install path's verification, run as the script runs it: a signed list that names the archive
/// once, with the archive's digest, is accepted.
#[test]
fn a_signed_release_whose_archive_matches_its_list_is_accepted() {
    let download = download(
        "verify-good",
        |digest| {
            format!(
                "{digest}  {ARCHIVE}.tar.gz\n{}  volto-9.9.9-aarch64-unknown-linux-musl.tar.gz\n",
                "0".repeat(64)
            )
        },
        Some("trusted"),
    );
    let output = verify_release(&download, false);

    assert!(
        output.status.success(),
        "a correctly signed release must verify: {}",
        stderr_of(&output)
    );
    let stdout = stdout_of(&output);
    assert!(stdout.contains("SHA256SUMS is signed by the release key"));
    assert!(stdout.contains("checksum verified against SHA256SUMS"));
    assert!(
        stdout.ends_with("signed=1\n"),
        "a verified signature must be recorded: {stdout}"
    );
}

/// While a change of key is under way the script names a second key, and a release signed with
/// either is installed.
///
/// The release here is signed by `stranger`. Named as `RELEASE_SIGNER_NEXT` it is accepted, and the
/// run says which key signed. Not named, the same release is refused, and so is a release signed by
/// a third key while `stranger` is named: the second line adds one key and nothing else.
#[test]
fn a_release_signed_with_the_next_key_is_accepted_only_while_that_key_is_named() {
    let honest = |digest: &str| format!("{digest}  {ARCHIVE}.tar.gz\n");
    let by_next = download("verify-next", honest, Some("stranger"));
    let next = fs::read_to_string(by_next.dir.join("stranger.pub")).unwrap();
    let next = next.trim();

    let output = verify_release_naming_next(&by_next, next, false);
    assert!(
        output.status.success(),
        "a release signed with the key named as next must verify: {}",
        stderr_of(&output)
    );
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("SHA256SUMS is signed by the release key")
            && stdout.contains("the signature is by RELEASE_SIGNER_NEXT")
            && stdout.ends_with("signed=1\n"),
        "the run must record the signature and say which key made it: {stdout}"
    );

    let output = verify_release(&by_next, false);
    assert!(
        !output.status.success(),
        "the same release must be refused once no next key is named"
    );

    // The release key's own signature says nothing about a next key.
    let by_current = download("verify-current-beside-next", honest, Some("trusted"));
    let output = verify_release_naming_next(&by_current, next, false);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(!stdout_of(&output).contains("RELEASE_SIGNER_NEXT"));

    // A third key, with a next key named.
    let third = generate_key(&by_next.dir, "third");
    let by_third = download("verify-third", honest, Some("stranger"));
    let output = verify_release_naming_next(&by_third, &third, false);
    assert!(
        !output.status.success(),
        "naming a next key must not admit a key that is neither"
    );
    assert!(
        stderr_of(&output).contains("is not signed by the release key"),
        "{}",
        stderr_of(&output)
    );
}

/// A list signed by somebody else is refused, and so is a list with no signature. With
/// `--allow-unsigned` the unsigned one passes on its checksum and is recorded as unsigned, which is
/// what keeps the script from replacing itself out of such a release.
#[test]
fn a_release_is_refused_without_the_release_keys_signature() {
    let honest = |digest: &str| format!("{digest}  {ARCHIVE}.tar.gz\n");

    let by_stranger = download("verify-stranger", honest, Some("stranger"));
    let output = verify_release(&by_stranger, false);
    assert!(
        !output.status.success(),
        "another key's signature must be refused"
    );
    assert!(
        stderr_of(&output).contains("is not signed by the release key"),
        "{}",
        stderr_of(&output)
    );
    // The flag covers a signature that is absent, never one that is wrong.
    let output = verify_release(&by_stranger, true);
    assert!(
        !output.status.success(),
        "--allow-unsigned must not excuse a signature that does not verify"
    );

    let unsigned = download("verify-unsigned", honest, None);
    let output = verify_release(&unsigned, false);
    assert!(
        !output.status.success(),
        "an unsigned release must be refused"
    );
    assert!(
        stderr_of(&output).contains("carries no SHA256SUMS.sig"),
        "{}",
        stderr_of(&output)
    );

    let output = verify_release(&unsigned, true);
    assert!(
        output.status.success(),
        "--allow-unsigned must let an unsigned release through on its checksum: {}",
        stderr_of(&output)
    );
    assert!(
        stdout_of(&output).ends_with("signed=0\n"),
        "an unsigned release must not be recorded as signed: {}",
        stdout_of(&output)
    );
}

/// The lists a checksum tool can be made to disagree about, each signed by the release key and each
/// refused.
///
/// One `sha256sum` skips a line that starts with a space or a backslash and reports success, while
/// GNU's accepts it. A list checked by the first when it was signed and read by the second on a
/// host could name an archive nobody checked. `verify_release` therefore reads the list itself and
/// refuses any line that is not exactly a digest, two spaces and an archive name.
#[test]
fn a_signed_list_with_a_line_that_tools_read_differently_is_refused() {
    // `{D}` stands for the archive's real digest and `{A}` for its name.
    let cases = [
        ("leading-space", " {D}  {A}\n", "has a line that is not"),
        (
            "leading-backslash",
            "\\{D}  {A}\n",
            "has a line that is not",
        ),
        ("binary-marker", "{D} *{A}\n", "has a line that is not"),
        ("carriage-return", "{D}  {A}\r\n", "has a line that is not"),
        ("nul-byte", "{D}  {A}\n\0", "contains a NUL byte"),
        (
            "listed-twice",
            "{D}  {A}\nffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  {A}\n",
            "more than once",
        ),
        (
            "not-listed",
            "{D}  volto-9.9.9-other.tar.gz\n",
            "does not list",
        ),
    ];
    let archive = format!("{ARCHIVE}.tar.gz");

    for (name, template, refusal) in cases {
        let download = download(
            &format!("verify-{name}"),
            |digest| template.replace("{D}", digest).replace("{A}", &archive),
            Some("trusted"),
        );
        let output = verify_release(&download, false);
        assert!(
            !output.status.success(),
            "{name}: the list must be refused: {}",
            stdout_of(&output)
        );
        assert!(
            stderr_of(&output).contains(refusal),
            "{name}: the refusal must say `{refusal}`: {}",
            stderr_of(&output)
        );
    }
}

/// A signed list whose digest is not the archive's.
#[test]
fn an_archive_that_does_not_match_its_signed_digest_is_refused() {
    let download = download(
        "verify-mismatch",
        |_| format!("{}  {ARCHIVE}.tar.gz\n", "a".repeat(64)),
        Some("trusted"),
    );
    let output = verify_release(&download, false);

    assert!(!output.status.success(), "a wrong digest must be refused");
    assert!(
        stderr_of(&output).contains("checksum mismatch"),
        "{}",
        stderr_of(&output)
    );
}

/// The script sets the trusted key once, to a literal, and takes its own replacement from a release
/// only under a verified signature.
///
/// These are text checks because no run can reach them: a literal key is tested only by a signature
/// that the release key made, which a test cannot make, and the replacement is taken only from a
/// release signed by that key. What a run can show is in
/// `the_install_path_trusts_only_its_own_key_and_verifies_before_it_unpacks`.
#[test]
fn the_trusted_key_is_a_literal_and_only_a_signed_release_replaces_the_script() {
    let text = fs::read_to_string(deploy_script()).expect("the deploy script must be readable");
    let code: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .collect();

    let assignments: Vec<&&str> = code
        .iter()
        .filter(|line| line.contains("RELEASE_SIGNER="))
        .collect();
    assert_eq!(
        assignments.len(),
        1,
        "RELEASE_SIGNER is assigned once: {assignments:?}"
    );
    assert!(
        assignments[0].starts_with("RELEASE_SIGNER='ecdsa-sha2-nistp384 ")
            && !assignments[0].contains('$'),
        "RELEASE_SIGNER is a literal key, not an expansion: {}",
        assignments[0]
    );
    let next: Vec<&&str> = code
        .iter()
        .filter(|line| line.contains("RELEASE_SIGNER_NEXT="))
        .collect();
    assert_eq!(
        next.len(),
        1,
        "RELEASE_SIGNER_NEXT is assigned once: {next:?}"
    );
    assert!(
        (next[0] == &"RELEASE_SIGNER_NEXT=''"
            || next[0].starts_with("RELEASE_SIGNER_NEXT='ecdsa-sha2-nistp384 "))
            && !next[0].contains('$'),
        "RELEASE_SIGNER_NEXT is empty or a literal key, not an expansion: {}",
        next[0]
    );

    // The installed copy of the script is replaced from the release in one place, and only under a
    // verified signature. A release from before signing carries a script that verifies nothing.
    assert_eq!(
        code.iter()
            .filter(|line| line.contains("SELF_SOURCE="))
            .count(),
        2,
        "SELF_SOURCE is set in two places: from this script's own file, and from a signed release"
    );
    assert!(
        code.contains(&"SELF_SOURCE=\"${BASH_SOURCE[0]:-}\""),
        "the script's own file comes from BASH_SOURCE, which is empty on a piped run"
    );

    let takes: Vec<usize> = code
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == "SELF_SOURCE=\"$SRC/script/deploy.sh\"")
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        takes.len(),
        1,
        "the script takes its own replacement from the release in one place"
    );
    assert_eq!(
        code[takes[0] - 1],
        "if [ \"$RELEASE_IS_SIGNED\" -eq 1 ] && [ -f \"$SRC/script/deploy.sh\" ]; then",
        "the replacement must be conditional on a verified signature"
    );
}

/// `--allow-unsigned` is for the releases from before signing. Naming it for a later one is refused
/// before anything is downloaded, so removing a signature from the release page does not turn a
/// signed release into an installable unsigned one.
#[test]
fn allowing_an_unsigned_release_is_refused_from_the_first_signed_version_on() {
    let root = install_root("allow-unsigned-range");

    let output = run_deploy(&root, &["--dry-run", "--tag", "v1.4.0", "--allow-unsigned"]);
    assert!(
        !output.status.success(),
        "--allow-unsigned must not apply to the first signed release"
    );
    assert!(
        stderr_of(&output).contains("--allow-unsigned applies to releases before 1.4.0"),
        "{}",
        stderr_of(&output)
    );

    // Fields compare as numbers, so 1.10.0 is not before 1.4.0.
    let output = run_deploy(
        &root,
        &["--dry-run", "--tag", "v1.10.0", "--allow-unsigned"],
    );
    assert!(
        !output.status.success(),
        "--allow-unsigned must not apply to 1.10.0"
    );

    let output = run_deploy(&root, &["--dry-run", "--tag", "v1.3.7", "--allow-unsigned"]);
    assert!(
        output.status.success(),
        "--allow-unsigned must apply to a release from before signing: {}",
        stderr_of(&output)
    );
}

/// `--verify-signature` is a mode of its own. An empty file name must not fall through to an
/// ordinary run, which would exit 0 having verified nothing.
#[test]
fn verifying_a_signature_with_an_empty_file_name_fails() {
    let output = run_deploy(
        &install_root("verify-empty-name"),
        &["--verify-signature", "", "x"],
    );

    assert!(
        !output.status.success(),
        "an empty file name must not be taken for no request: {}",
        stdout_of(&output)
    );
    assert!(stderr_of(&output).contains("no such file"));
}

/// The mode deploys nothing, so an option that asks for a deploy beside it is refused instead of
/// being dropped without a word.
#[test]
fn verifying_a_signature_takes_no_other_option() {
    let fixture = repo_root().join("tests/fixtures/release-signature");
    let sums = fixture.join("SHA256SUMS");
    let signature = fixture.join("SHA256SUMS.sig");
    let output = run_deploy(
        &install_root("verify-other-option"),
        &[
            "--verify-signature",
            sums.to_str().unwrap(),
            signature.to_str().unwrap(),
            "--tag",
            "v1.4.0",
        ],
    );

    assert!(
        !output.status.success(),
        "another option beside --verify-signature must be refused"
    );
    assert!(
        stderr_of(&output).contains("no other option"),
        "{}",
        stderr_of(&output)
    );
}

/// `signature_is_valid` places its temporary `allowed-signers` file inside `$TMP` when `$TMP` is
/// set so the `EXIT` `cleanup` trap reaps it on signals or `ERR`, and falls back to `mktemp` in
/// `TMPDIR` without touching the working directory when `$TMP` is unset.
#[test]
fn signature_is_valid_scopes_allowed_signers_under_tmp_when_set() {
    let dir = scratch_tree("deploy", "allowed-signers-scope", &[]);
    let stubs = dir.join("stubs");
    let work_tmp = dir.join("work-tmp");
    let fallback_tmp = dir.join("fallback-tmp");
    let cwd = dir.join("cwd");
    for path in [&stubs, &work_tmp, &fallback_tmp, &cwd] {
        fs::create_dir_all(path).unwrap();
    }
    let seen = dir.join("seen-allowed-path");
    let sums = dir.join("SHA256SUMS");
    let sig = dir.join("SHA256SUMS.sig");
    fs::write(&sums, "0123abcd  volto.tar.gz\n").unwrap();
    fs::write(&sig, "stub-sig\n").unwrap();

    // Stub `ssh-keygen` to record the `-f <allowed>` argument it receives.
    write_executable(
        &stubs.join("ssh-keygen"),
        &format!(
            "#!/bin/sh\n\
             while [ \"$#\" -gt 0 ]; do\n\
                 if [ \"$1\" = -f ]; then\n\
                     printf '%s\\n' \"$2\" >\"{}\"\n\
                     exit 0\n\
                 fi\n\
                 shift\n\
             done\n\
             exit 1\n",
            seen.display()
        ),
    );

    let func = shell_function_body("script/deploy.sh", "signature_is_valid");
    let script = format!(
        "set -euo pipefail\nSIGN_NAMESPACE=volto-release\n{func}\n}}\n\
         signature_is_valid 'ssh-ed25519 AAAA' \"$1\" \"$2\"\n"
    );

    // With TMP set, the temporary file must be created inside $TMP and cleaned up on return.
    let mut cmd = Command::new(real_tool("bash"));
    cmd.current_dir(&cwd)
        .stdin(Stdio::null())
        .env("PATH", path_with_stubs(&stubs))
        .env("TMP", &work_tmp)
        .env("TMPDIR", &fallback_tmp)
        .args(["-c", &script, "deploy-test"])
        .arg(&sums)
        .arg(&sig);
    let output = run_within_deadline(&mut cmd);
    assert!(
        output.status.success(),
        "signature_is_valid with TMP set failed: {}",
        stderr_of(&output)
    );
    let scoped = fs::read_to_string(&seen).unwrap();
    let scoped = scoped.trim();
    assert!(
        scoped.starts_with(&format!("{}/allowed-signers.", work_tmp.display())),
        "expected allowed-signers inside $TMP, got {scoped}"
    );
    assert!(
        !Path::new(scoped).exists(),
        "temporary allowed-signers file must be removed after verify: {scoped}"
    );

    // With TMP unset, `mktemp` must still succeed in TMPDIR and leave `cwd` empty.
    let mut cmd = Command::new(real_tool("bash"));
    cmd.current_dir(&cwd)
        .stdin(Stdio::null())
        .env("PATH", path_with_stubs(&stubs))
        .env_remove("TMP")
        .env("TMPDIR", &fallback_tmp)
        .args(["-c", &script, "deploy-test"])
        .arg(&sums)
        .arg(&sig);
    let output = run_within_deadline(&mut cmd);
    assert!(
        output.status.success(),
        "signature_is_valid with TMP unset failed: {}",
        stderr_of(&output)
    );
    let fallback = fs::read_to_string(&seen).unwrap();
    let fallback = fallback.trim();
    assert!(
        fallback.starts_with(&fallback_tmp.display().to_string()),
        "expected fallback mktemp inside TMPDIR, got {fallback}"
    );
    assert!(
        !Path::new(fallback).exists(),
        "fallback temporary allowed-signers file must be removed after verify: {fallback}"
    );
    assert_eq!(
        fs::read_dir(&cwd).unwrap().count(),
        0,
        "signature_is_valid must never create files in the working directory"
    );
}
