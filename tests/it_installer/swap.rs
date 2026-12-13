//! The certificate swap and its rollback, on a failure, a signal or a failed ownership change, and
//! the names the swap refuses.

use super::*;

/// A failed rename in the certificate swap must leave the configured paths holding the pair they
/// held before the run.
///
/// The swap is four renames: the old certificate and the old key to their backups, then the new
/// certificate and the new key into place. Each call of the loop forces one of them to fail.
/// Without the rollback, a failure at the second leaves the old key with no certificate, and a
/// failure at the third or fourth leaves the new certificate or no certificate beside the old key's
/// backup. The service keeps the pair it loaded, so the next restart is the one that fails.
///
/// The stand-in's own failure line is asserted because a run that stopped before the swap would
/// leave the old pair in place too, and would pass for the wrong reason.
#[test]
fn a_certificate_swap_that_fails_partway_puts_the_previous_pair_back() {
    let script = installer_script();

    for fail_at in 1..=4 {
        let root = scratch_tree(
            "install",
            &format!("swap-fails-at-{fail_at}"),
            &["etc/volto", "usr/local/bin"],
        );
        let conf_dir = root.join("etc/volto");
        let (cert, key) = plant_placeholder_certificates(&conf_dir);
        let old_cert = fs::read(&cert).expect("the old certificate must be readable");
        let old_key = fs::read(&key).expect("the old key must be readable");

        let binary = plant_binary_without_the_flag(&root, "volto-stub");
        let stubs = plant_root_stubs(&root, fail_at, "active");

        let output = run_within_deadline(
            installer(&script)
                .args([
                    "--force",
                    "--sni",
                    "volto.test",
                    "--binary",
                    binary.to_str().expect("a UTF-8 path to the binary"),
                    "-u",
                    "alice",
                    "-w",
                    "correct-horse-battery",
                ])
                .env("VOLTO_INSTALL_ROOT", &root)
                .env("PATH", path_with_stubs(&stubs)),
        );
        let stderr = stderr_of(&output);

        assert!(
            !output.status.success(),
            "rename {fail_at} failed, so the run must fail: {stderr}"
        );
        fs::read_to_string(stubs.join("mv-calls"))
            .unwrap_or_else(|error| panic!("the run never reached the swap: {error}\n{stderr}"));
        assert!(
            stderr.contains(&format!("mv stub: forced failure on call {fail_at}")),
            "the forced failure must be the one at rename {fail_at}: {stderr}"
        );

        assert_eq!(
            fs::read(&cert).ok(),
            Some(old_cert),
            "after a failure at rename {fail_at} the old certificate must be back at {}: {stderr}",
            cert.display()
        );
        assert_eq!(
            fs::read(&key).ok(),
            Some(old_key),
            "after a failure at rename {fail_at} the old key must be back at {}: {stderr}",
            key.display()
        );

        let leftovers = backup_leftovers(&conf_dir);
        assert!(
            leftovers.is_empty(),
            "after a failure at rename {fail_at} no new or backup file may stay behind, found {leftovers:?}: {stderr}"
        );
        assert!(
            stderr.contains("installing the new certificate failed"),
            "the run must say the swap failed: {stderr}"
        );
    }
}

/// The new and backup files of a certificate swap left in `dir`, sorted.
fn backup_leftovers(dir: &Path) -> Vec<String> {
    let mut leftovers: Vec<String> = fs::read_dir(dir)
        .expect("the configuration directory must be readable")
        .map(|entry| entry.expect("directory entry").file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".new") || name.ends_with(".bak"))
        .collect();
    leftovers.sort();
    leftovers
}

/// A signal during the certificate swap puts the previous pair back, as a failed rename does.
///
/// The stand-in `mv` makes its rename and then sends the signal to the script, on the call each
/// case names. A Ctrl-C, the SIGHUP of a dropped session and a SIGTERM would otherwise end the run
/// there with the pair split. The rollback's own renames come later and are not signalled. The exit
/// status is the rollback's, not a death by the signal.
#[test]
fn a_signal_during_the_certificate_swap_puts_the_previous_pair_back() {
    let script = installer_script();

    for (signal_at, signal) in [(1, "TERM"), (2, "HUP"), (3, "INT"), (4, "TERM")] {
        let root = scratch_tree(
            "install",
            &format!("swap-signal-at-{signal_at}"),
            &["etc/volto", "usr/local/bin"],
        );
        let conf_dir = root.join("etc/volto");
        let (cert, key) = plant_placeholder_certificates(&conf_dir);
        let old_cert = fs::read(&cert).expect("the old certificate must be readable");
        let old_key = fs::read(&key).expect("the old key must be readable");

        let binary = plant_binary_without_the_flag(&root, "volto-stub");
        let stubs = plant_root_stubs(&root, 0, "active");
        write_executable(
            &stubs.join("mv"),
            &format!(
                "#!/bin/sh\n\
                 count_file='{count}'\n\
                 n=$(( $(cat \"$count_file\" 2>/dev/null || echo 0) + 1 ))\n\
                 echo \"$n\" >\"$count_file\"\n\
                 '{real}' \"$@\"\n\
                 status=$?\n\
                 [ \"$n\" -ne {signal_at} ] || kill -{signal} \"$PPID\"\n\
                 exit \"$status\"\n",
                count = stubs.join("mv-calls").display(),
                real = real_tool("mv").display(),
            ),
        );

        let output = run_within_deadline(
            installer(&script)
                .args([
                    "--force",
                    "--sni",
                    "volto.test",
                    "--binary",
                    binary.to_str().expect("a UTF-8 path to the binary"),
                    "-u",
                    "alice",
                    "-w",
                    "correct-horse-battery",
                ])
                .env("VOLTO_INSTALL_ROOT", &root)
                .env("PATH", path_with_stubs(&stubs)),
        );
        let stderr = stderr_of(&output);

        assert_eq!(
            output.status.code(),
            Some(1),
            "SIG{signal} after rename {signal_at} must end the run through the rollback: {stderr}"
        );
        assert_eq!(
            fs::read(&cert).ok(),
            Some(old_cert),
            "after SIG{signal} at rename {signal_at} the old certificate must be back: {stderr}"
        );
        assert_eq!(
            fs::read(&key).ok(),
            Some(old_key),
            "after SIG{signal} at rename {signal_at} the old key must be back: {stderr}"
        );
        let leftovers = backup_leftovers(&conf_dir);
        assert!(
            leftovers.is_empty(),
            "after SIG{signal} at rename {signal_at} no new or backup file may stay, found {leftovers:?}: {stderr}"
        );
        assert!(
            stderr
                .contains("installing the new certificate was interrupted; restored the previous"),
            "the run must say the swap was interrupted: {stderr}"
        );
    }
}

/// A `chown` that fails when it is given the certificate pair, and succeeds on the directory before
/// it, so the run reaches the certificate transaction.
const CHOWN_FAILS_ON_THE_PAIR: &str =
    "#!/bin/sh\ncase \"$*\" in *cert.pem*) exit 1 ;; esac\nexit 0\n";

/// A failure at the ownership change must also put the previous pair back.
///
/// A failure at `chown` or `chmod` would otherwise leave the new pair in place with the key still
/// root's at mode 0600, which the service user cannot read, so the next restart fails.
#[test]
fn a_failed_ownership_change_restores_the_previous_certificate_pair() {
    let root = host_root("chown-fails");
    let conf_dir = root.join("etc/volto");
    let (cert, key) = plant_placeholder_certificates(&conf_dir);
    let old_cert = fs::read(&cert).expect("the old certificate must be readable");
    let old_key = fs::read(&key).expect("the old key must be readable");

    let stubs = plant_root_stubs(&root, 0, "active");
    write_executable(&stubs.join("chown"), CHOWN_FAILS_ON_THE_PAIR);

    let output = run_full_install_with_stubs(&root, &stubs, &["--force", "--sni", "volto.test"]);
    let stderr = stderr_of(&output);

    assert!(
        !output.status.success(),
        "a failed chown must fail the install: {stderr}"
    );
    assert!(
        stderr.contains("installing the new certificate failed"),
        "the run must say the certificate install failed: {stderr}"
    );
    assert_eq!(
        fs::read(&cert).ok(),
        Some(old_cert),
        "the old certificate must be back at {}: {stderr}",
        cert.display()
    );
    assert_eq!(
        fs::read(&key).ok(),
        Some(old_key),
        "the old key must be back at {}: {stderr}",
        key.display()
    );

    let leftovers = backup_leftovers(&conf_dir);
    assert!(
        leftovers.is_empty(),
        "after a failed chown no new or backup file may stay behind, found {leftovers:?}: {stderr}"
    );
}

/// A failed ownership change removes every new file it cannot replace with an old one, and says
/// only what it did.
///
/// On a first install there is no previous pair, so the rollback must remove both the new
/// certificate and the new key. On a host that had a certificate but no key, the old certificate
/// goes back and the new key must go, or the old certificate is left beside a key that does not
/// match it. In both cases the message must name what was restored and what was removed.
#[test]
fn a_failed_ownership_change_removes_a_new_key_with_no_previous_one() {
    for (name, plant_cert) in [("chown-fails-first", false), ("chown-fails-no-key", true)] {
        let root = host_root(name);
        let conf_dir = root.join("etc/volto");
        let cert = conf_dir.join("cert.pem");
        let key = conf_dir.join("key.pem");
        if plant_cert {
            fs::write(&cert, "the old certificate\n").expect("cert must be writable");
        }

        let stubs = plant_root_stubs(&root, 0, "active");
        write_executable(&stubs.join("chown"), CHOWN_FAILS_ON_THE_PAIR);

        let output = run_full_install_with_stubs(&root, &stubs, &[]);
        let stderr = stderr_of(&output);

        assert!(
            !output.status.success(),
            "{name}: a failed chown must fail the install: {stderr}"
        );
        assert!(
            !key.exists(),
            "{name}: the new key must be removed, it has no previous key to give way to: {stderr}"
        );
        if plant_cert {
            assert_eq!(
                fs::read_to_string(&cert).ok().as_deref(),
                Some("the old certificate\n"),
                "{name}: the old certificate must be back: {stderr}"
            );
            assert!(
                stderr.contains(&format!("restored the previous {}", cert.display()))
                    && stderr.contains(&format!("removed the new {}", key.display())),
                "{name}: the message must say the certificate was restored and the new key removed: {stderr}"
            );
        } else {
            assert!(
                !cert.exists(),
                "{name}: the new certificate must be removed on a first install: {stderr}"
            );
            assert!(
                stderr.contains(&format!(
                    "removed the new {} and {}",
                    cert.display(),
                    key.display()
                )) && !stderr.contains("restored"),
                "{name}: the message must say both new files were removed and nothing restored: {stderr}"
            );
        }
    }
}

/// A configured name that is a hard link, or not a regular file, is refused before the installer
/// changes its owner or mode.
///
/// `chown` and `chmod` act on the inode, so on a name with a second link they would change a file
/// elsewhere on the host as well. Here the key is a second name of a file outside the config
/// directory, or a directory. The run must stop with the refusal, before any `chown` names the key,
/// and leave the other file as it was.
#[test]
fn a_key_that_is_a_hard_link_or_not_a_file_is_refused() {
    for (name, refusal) in [
        (
            "key-hard-link",
            "has more than one hard link; refusing to use it",
        ),
        ("key-directory", "is not a regular file; refusing to use it"),
    ] {
        let root = configured_root(name, "");
        let stubs = plant_root_stubs(&root, 0, "active");
        let key = root.join("etc/volto/key.pem");
        let outside = root.join("outside-key");
        fs::remove_file(&key).expect("the planted key must be removable");
        if name == "key-hard-link" {
            fs::write(&outside, "a file of root's\n").expect("the outside file must be writable");
            fs::set_permissions(&outside, fs::Permissions::from_mode(0o600))
                .expect("the outside file's mode must be settable");
            fs::hard_link(&outside, &key).expect("the hard link must be creatable");
        } else {
            fs::create_dir(&key).expect("the directory must be creatable");
        }

        // The placeholder certificate has no DNS name and the config sets no `expected_sni`, so a
        // run that would write a certificate stops for want of a name before it looks at the key.
        // A name given here lets the run reach the key.
        let output = run_full_install_with_stubs(&root, &stubs, &["--sni", "volto.test"]);

        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{name}: {}", stdout_of(&output));
        assert!(
            stderr.contains(&format!("{} {refusal}", key.display())),
            "{name}: the run must refuse the key by name: {stderr}"
        );
        let chowns = fs::read_to_string(stubs.join("chown.log")).unwrap_or_default();
        assert!(
            !chowns.contains(&key.display().to_string()),
            "{name}: the key must not be chowned: {chowns}"
        );
        if name == "key-hard-link" {
            assert_eq!(
                fs::read_to_string(&outside).ok().as_deref(),
                Some("a file of root's\n"),
                "{name}: the other name's file must be unchanged"
            );
            assert_eq!(
                fs::metadata(&outside)
                    .expect("the outside file must be there")
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600,
                "{name}: the other name's mode must be unchanged"
            );
        }
        assert_eq!(
            systemctl_calls(&stubs),
            "",
            "{name}: nothing may reach the service: {stderr}"
        );
    }
}

/// The certificate swap refuses to overwrite a backup a previous run left under the name this run
/// would use.
///
/// Both backups take one timestamp, to the second, so two runs in one second would name the same
/// pair. The stand-in `date` answers a fixed time, and a backup of the certificate or of the key is
/// planted under it first.
#[test]
fn a_backup_name_that_is_taken_is_refused() {
    const STAMP: &str = "20260102030405";
    for file in ["cert.pem", "key.pem"] {
        let root = configured_root(&format!("backup-taken-{file}"), "");
        let stubs = plant_root_stubs(&root, 0, "active");
        write_executable(
            &stubs.join("date"),
            &format!(
                "#!/bin/sh\n\
                 [ \"$*\" = +%Y%m%d%H%M%S ] && {{ echo {STAMP}; exit 0; }}\n\
                 exec '{}' \"$@\"\n",
                real_tool("date").display()
            ),
        );
        let dir = root.join("etc/volto");
        let taken = dir.join(format!("{file}.{STAMP}.bak"));
        fs::write(&taken, "a backup from an earlier run\n").expect("the backup must be writable");
        let cert = fs::read(dir.join("cert.pem")).expect("the planted certificate");
        let key = fs::read(dir.join("key.pem")).expect("the planted key");

        let output =
            run_full_install_with_stubs(&root, &stubs, &["--force", "--sni", "volto.test"]);

        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{file}: {}", stdout_of(&output));
        assert!(
            stderr.contains(&format!(
                "{} already exists; refusing to overwrite it",
                taken.display()
            )),
            "{file}: the run must refuse the taken name: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(&taken).ok().as_deref(),
            Some("a backup from an earlier run\n"),
            "{file}: the earlier backup must be unchanged"
        );
        assert_eq!(
            fs::read(dir.join("cert.pem")).ok(),
            Some(cert),
            "{file}: the certificate must be unchanged"
        );
        assert_eq!(
            fs::read(dir.join("key.pem")).ok(),
            Some(key),
            "{file}: the key must be unchanged"
        );
    }
}

/// On a host that has a key and no certificate, the rollback of a swap puts the old key back and
/// removes nothing that was there before the run.
///
/// The key is backed up whenever it exists, not only beside a certificate. Without that backup, a
/// failed rename of the new key into place, or a signal after the rename, left the rollback a file
/// at the key path with no backup to restore. It removed that file and reported it as the new key,
/// which on a failed rename was the operator's old one. The stand-in `mv` acts on the rename of the
/// new key alone, whatever its position among the renames.
#[test]
fn a_rollback_on_a_host_with_a_key_and_no_certificate_puts_the_old_key_back() {
    let script = installer_script();

    for (name, action) in [
        ("key-only-mv-fails", "exit 1"),
        (
            "key-only-signal",
            "'{real}' \"$@\"; kill -TERM \"$PPID\"; exit 0",
        ),
    ] {
        let root = scratch_tree("install", name, &["etc/volto", "usr/local/bin"]);
        let conf_dir = root.join("etc/volto");
        let cert = conf_dir.join("cert.pem");
        let key = conf_dir.join("key.pem");
        fs::write(&key, "the old key\n").expect("the key must be writable");

        let binary = plant_binary_without_the_flag(&root, "volto-stub");
        let stubs = plant_root_stubs(&root, 0, "active");
        let real = real_tool("mv");
        write_executable(
            &stubs.join("mv"),
            &format!(
                "#!/bin/sh\n\
                 case \"$1\" in *key.pem.new) {action} ;; esac\n\
                 exec '{real}' \"$@\"\n",
                action = action.replace("{real}", &real.display().to_string()),
                real = real.display(),
            ),
        );

        let output = run_within_deadline(
            installer(&script)
                .args([
                    "--sni",
                    "volto.test",
                    "--binary",
                    binary.to_str().expect("a UTF-8 path to the binary"),
                    "-u",
                    "alice",
                    "-w",
                    "correct-horse-battery",
                ])
                .env("VOLTO_INSTALL_ROOT", &root)
                .env("PATH", path_with_stubs(&stubs)),
        );
        let stderr = stderr_of(&output);

        assert_eq!(output.status.code(), Some(1), "{name}: {stderr}");
        assert_eq!(
            fs::read_to_string(&key).ok().as_deref(),
            Some("the old key\n"),
            "{name}: the old key must be back at {}: {stderr}",
            key.display()
        );
        assert!(
            !cert.exists(),
            "{name}: the new certificate must be removed, it has no previous one: {stderr}"
        );
        assert!(
            stderr.contains(&format!("restored the previous {}", key.display()))
                && stderr.contains(&format!("removed the new {}", cert.display()))
                && !stderr.contains(&format!("removed the new {} and", cert.display())),
            "{name}: the message must say the key was restored and only the new certificate removed: {stderr}"
        );
        let leftovers = backup_leftovers(&conf_dir);
        assert!(
            leftovers.is_empty(),
            "{name}: no new or backup file may stay behind, found {leftovers:?}: {stderr}"
        );
    }
}
