//! Offline key-management subcommands for `volto` (`ech-keygen`, `ech-config`, and
//! `ml-dsa-keygen`), which read or write key files without starting the server.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail, ensure};
use clap::Subcommand;

use crate::diagnostics::{to_stderr, to_stdout};

/// The subcommands, which make or read key files instead of serving.
#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Generate a new ECH key file and print its ECHConfigList.
    ///
    /// The file holds the X25519 private key and the one ECHConfig made from it, which fixes the
    /// config_id, the public name and the HPKE suites. Point `server.ech_key` at it. The
    /// ECHConfigList printed on stdout, in base64, is the value a client's `ech-config` takes. An
    /// existing file is never overwritten.
    EchKeygen {
        /// The ECHConfig's public name: the name an ECH client sends in the clear, and checks the
        /// certificate against when ECH is rejected. With `--replaces` it may be left out, and is
        /// then that key's.
        #[arg(long, value_name = "NAME", required_unless_present = "replaces")]
        public_name: Option<String>,
        /// Where to write the key file. Created with mode 0600, or 0640 with the directory's group
        /// when root writes it into a directory closed to other users, such as /etc/volto.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// The ECHConfig's config_id. Random when left out.
        #[arg(long, value_name = "ID")]
        config_id: Option<u8>,
        /// The key file this key replaces in a rotation, the one `server.ech_key` names now. The
        /// new key gets a config_id other than that key's, which the server needs to hold the two
        /// side by side, and that key's public name and maximum_name_length unless `--public-name`
        /// and `--max-name-length` give others. The file is only read.
        #[arg(long, value_name = "FILE")]
        replaces: Option<PathBuf>,
        /// The ECHConfig's maximum_name_length, which only steers how much a client pads its
        /// encrypted ClientHello. When left out it is 0, or with `--replaces` that key's value, so
        /// that a rotation does not change the length of what a client sends.
        #[arg(long, value_name = "N")]
        max_name_length: Option<u8>,
    },
    /// Print the ECHConfigList of an existing ECH key file.
    ///
    /// The same base64 value `ech-keygen` printed when it wrote the file.
    EchConfig {
        /// The key file, as `server.ech_key` names it.
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Also write the decoded config_id, KEM, public name, and maximum_name_length to stderr.
        #[arg(long)]
        details: bool,
    },
    /// Generate a self-signed ML-DSA certificate and its private key, and print the certificate's
    /// SHA-256 fingerprint.
    ///
    /// Point `server.ml_dsa_cert` and `server.ml_dsa_key` at the two files. The fingerprint printed
    /// on stdout is the value `bauta`'s `server.ml_dsa_certificate_sha256` takes, and the expiry
    /// goes to stderr. An existing file is never overwritten.
    MlDsaKeygen {
        /// The certificate's subject common name and its one DNS subjectAltName.
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Where to write the certificate, in PEM, with mode 0644.
        #[arg(long, value_name = "FILE")]
        cert: PathBuf,
        /// Where to write the private key, in PEM PKCS#8. Created with mode 0600, or 0640 with the
        /// directory's group when root writes it into a directory closed to other users, such as
        /// /etc/volto.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// How many days from now the certificate is valid for.
        #[arg(
            long,
            value_name = "N",
            default_value_t = 3650,
            value_parser = clap::value_parser!(u16).range(1..)
        )]
        days: u16,
        /// The ML-DSA parameter set of the key (`ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`).
        #[arg(long, value_name = "ALGORITHM", default_value = "ml-dsa-87")]
        algorithm: volto::tls::MlDsaAlgorithm,
    },
}

/// Runs one of the subcommands.
///
/// Like `--check-config`, these come before any runtime or subscriber exists and print to stdout,
/// so nothing goes through `tracing`. A private key is written once, to its file, and never
/// printed.
pub(super) fn run_command(command: &Command) -> Result<()> {
    match command {
        Command::EchKeygen {
            public_name,
            out,
            config_id,
            replaces,
            max_name_length,
        } => {
            if let Some(replaces_path) = replaces.as_deref() {
                ensure!(
                    !same_key_path(out, replaces_path),
                    "--out and --replaces name the same file ({}); give --out a new path \
                     distinct from --replaces so dual-key ECH rotation preserves the retiring key",
                    out.display()
                );
            }
            let replaced = replaces
                .as_deref()
                .map(|path| volto::tls::EchKey::load_as("--replaces", path))
                .transpose()?;
            let taken = replaced.as_ref().map(volto::tls::EchKey::config_id);
            let config_id = match *config_id {
                Some(id) => {
                    ensure!(
                        Some(id) != taken,
                        "--config-id {id} is the config_id of the key --replaces names, and the \
                         server picks between the two keys by their config_id: give another \
                         one, or leave --config-id out"
                    );
                    id
                }
                None => loop {
                    let mut byte = [0u8; 1];
                    volto::tls::random_bytes(&mut byte)?;
                    if Some(byte[0]) != taken {
                        break byte[0];
                    }
                },
            };
            // clap requires one of the two, so a missing name is a key to take it from.
            let public_name = match (public_name, &replaced) {
                (Some(name), _) => name.as_str(),
                (None, Some(key)) => key.public_name(),
                (None, None) => bail!("ech-keygen needs --public-name or --replaces"),
            };
            let max_name_length = max_name_length
                .or(replaced.as_ref().map(volto::tls::EchKey::max_name_length))
                .unwrap_or(0);
            let key = volto::tls::EchKey::generate(public_name, config_id, max_name_length)?;
            volto::tls::write_new_key_file(out, &key)?;
            to_stderr(|err| {
                writeln!(
                    err,
                    "wrote {}: config_id {config_id}, public name {public_name}",
                    out.display()
                )
            });
            to_stdout(|stdout| writeln!(stdout, "{}", key.config_list_base64()));
        }
        Command::EchConfig { file, details } => {
            let key = volto::tls::EchKey::load(file)?;
            if *details {
                let entries = volto::tls::summarize_ech_config_list(&key.config_list())?;
                let summary = volto::logfmt::format_ech_entries(&entries);
                to_stderr(|err| writeln!(err, "ech_config: {summary}"));
            }
            to_stdout(|stdout| writeln!(stdout, "{}", key.config_list_base64()));
        }
        Command::MlDsaKeygen {
            name,
            cert,
            key,
            days,
            algorithm,
        } => {
            ensure!(
                !same_key_path(cert, key),
                "--cert and --key name the same file"
            );
            let identity = volto::tls::MlDsaIdentity::generate_with(*algorithm, name, *days)?;
            volto::tls::write_new_ml_dsa_files(cert, key, &identity)?;
            to_stderr(|err| {
                writeln!(
                    err,
                    "wrote {} and {}: {}, DNS name {name}, valid until {}",
                    cert.display(),
                    key.display(),
                    identity.algorithm(),
                    identity.not_after()
                )
            });
            to_stdout(|stdout| writeln!(stdout, "{}", identity.fingerprint()));
        }
    }
    Ok(())
}

/// Canonicalizes `path`, falling back to canonicalizing its parent directory when the leaf file
/// does not exist yet so aliased or symlinked-parent output paths resolve to the same target.
fn resolve_key_path(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let file_name = path.file_name()?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Some(std::fs::canonicalize(parent).ok()?.join(file_name))
}

/// Returns true when `a` and `b` refer to the same key file path or inode, so `ech-keygen` and
/// `ml-dsa-keygen` refuse colliding paths before reading or generating key material (D115).
fn same_key_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if std::path::absolute(a)
        .ok()
        .zip(std::path::absolute(b).ok())
        .is_some_and(|(abs_a, abs_b)| abs_a == abs_b)
    {
        return true;
    }
    if resolve_key_path(a)
        .zip(resolve_key_path(b))
        .is_some_and(|(canon_a, canon_b)| canon_a == canon_b)
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if std::fs::metadata(a)
            .ok()
            .zip(std::fs::metadata(b).ok())
            .is_some_and(|(meta_a, meta_b)| {
                meta_a.dev() == meta_b.dev() && meta_a.ino() == meta_b.ino()
            })
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{Command, run_command, same_key_path};

    /// Temporary directory removed on drop so CLI unit tests leave no scratch files behind.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "volto-cmd-test-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp test directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn ech_keygen_rejects_identical_out_and_replaces_before_reading() {
        let dir = TempDir::new("identical");
        let missing = dir.path().join("missing-ech.key");
        let err = run_command(&Command::EchKeygen {
            public_name: Some("public.example".into()),
            out: missing.clone(),
            config_id: Some(7),
            replaces: Some(missing),
            max_name_length: None,
        })
        .expect_err("identical --out and --replaces must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("--out and --replaces name the same file"),
            "{msg}"
        );
        assert!(msg.contains("dual-key ECH rotation"), "{msg}");
    }

    #[test]
    fn ech_keygen_rejects_dot_relative_symlink_and_hardlink_collisions() {
        let dir = TempDir::new("aliases");
        let existing = dir.path().join("ech.key");
        fs::write(&existing, b"not a valid pem").expect("write placeholder file");

        let dot_relative = dir.path().join(".").join("ech.key");
        assert!(same_key_path(&dot_relative, &existing));
        let err = run_command(&Command::EchKeygen {
            public_name: Some("public.example".into()),
            out: dot_relative,
            config_id: Some(9),
            replaces: Some(existing.clone()),
            max_name_length: None,
        })
        .expect_err("./ech.key vs ech.key must fail before reading invalid PEM");
        assert!(
            err.to_string()
                .contains("--out and --replaces name the same file"),
            "{err}"
        );

        #[cfg(unix)]
        {
            let symlink = dir.path().join("ech-link.key");
            std::os::unix::fs::symlink(&existing, &symlink).expect("create symlink");
            assert!(same_key_path(&symlink, &existing));

            let hardlink = dir.path().join("ech-hard.key");
            fs::hard_link(&existing, &hardlink).expect("create hardlink");
            assert!(same_key_path(&hardlink, &existing));
        }
    }

    #[test]
    fn ech_keygen_succeeds_with_distinct_out_and_replaces() {
        let dir = TempDir::new("distinct");
        let first = dir.path().join("ech-old.key");
        let second = dir.path().join("ech-new.key");
        assert!(!same_key_path(&second, &first));

        run_command(&Command::EchKeygen {
            public_name: Some("public.example".into()),
            out: first.clone(),
            config_id: Some(11),
            replaces: None,
            max_name_length: Some(32),
        })
        .expect("generate initial ECH key");

        run_command(&Command::EchKeygen {
            public_name: None,
            out: second.clone(),
            config_id: Some(12),
            replaces: Some(first.clone()),
            max_name_length: None,
        })
        .expect("rotate to distinct --out path");

        assert!(first.exists());
        assert!(second.exists());
        assert_ne!(
            fs::read(&first).expect("read first key"),
            fs::read(&second).expect("read second key")
        );
    }

    #[test]
    fn ml_dsa_keygen_rejects_aliased_and_symlinked_parent_paths_before_writing() {
        // Bare dot-relative paths resolve empty parent "" to "." even when the leaf is absent.
        assert!(same_key_path(Path::new("./ml.pem"), Path::new("ml.pem")));

        let dir = TempDir::new("ml-dsa-aliases");
        let plain = dir.path().join("ml.pem");
        let dot_relative = dir.path().join(".").join("ml.pem");
        assert!(same_key_path(&dot_relative, &plain));

        let err = run_command(&Command::MlDsaKeygen {
            name: "volto.internal".into(),
            cert: dot_relative,
            key: plain.clone(),
            days: 30,
            algorithm: volto::tls::MlDsaAlgorithm::MlDsa44,
        })
        .expect_err("./ml.pem vs ml.pem must fail before creating --cert");
        assert_eq!(err.to_string(), "--cert and --key name the same file");
        assert!(
            !plain.exists(),
            "colliding ml-dsa-keygen must write nothing"
        );

        #[cfg(unix)]
        {
            let real_dir = dir.path().join("real");
            fs::create_dir(&real_dir).expect("create real parent dir");
            let link_dir = dir.path().join("link");
            std::os::unix::fs::symlink(&real_dir, &link_dir).expect("create parent symlink");

            let via_link = link_dir.join("ml.pem");
            let via_real = real_dir.join("ml.pem");
            assert!(same_key_path(&via_link, &via_real));
            assert!(!same_key_path(&link_dir.join("cert.pem"), &via_real));

            let err = run_command(&Command::MlDsaKeygen {
                name: "volto.internal".into(),
                cert: via_link,
                key: via_real.clone(),
                days: 30,
                algorithm: volto::tls::MlDsaAlgorithm::MlDsa44,
            })
            .expect_err("symlinked-parent collision must fail before creating --cert");
            assert_eq!(err.to_string(), "--cert and --key name the same file");
            assert!(
                !via_real.exists(),
                "symlinked-parent collision must write nothing"
            );
        }
    }
}
