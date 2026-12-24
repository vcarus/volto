//! `ml-dsa-keygen`, and `--check-config` on the pair it writes.

use std::os::unix::fs::PermissionsExt as _;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;

use super::*;

/// `ml-dsa-keygen --name volto.internal`, writing to `cert` and `key`, with optional extra args.
fn ml_dsa_keygen_args(cert: &Path, key: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "ml-dsa-keygen",
        "--name",
        "volto.internal",
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    run(&args)
}

/// `ml-dsa-keygen --name volto.internal`, writing to `cert` and `key`.
fn ml_dsa_keygen(cert: &Path, key: &Path) -> Output {
    ml_dsa_keygen_args(cert, key, &[])
}

/// The permission bits of the file at `path`.
fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

/// `ml-dsa-keygen` writes the certificate 0644 and the PKCS#8 key 0600, prints on stdout only the
/// SHA-256 fingerprint of the certificate it wrote, upper case with colons, and the expiry on
/// stderr. `--check-config` accepts a configuration that names the two files.
#[test]
fn ml_dsa_keygen_writes_the_pair_and_prints_its_fingerprint() {
    let dir = config_dir("ml-dsa-keygen");
    let (cert, key) = (dir.join("ml-dsa-cert.pem"), dir.join("ml-dsa-key.pem"));
    let written = ml_dsa_keygen(&cert, &key);
    assert_eq!(written.status.code(), Some(0), "{}", stderr_of(&written));

    let der = CertificateDer::from_pem_file(&cert).expect("one PEM certificate");
    let sha256 = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
    let expected: Vec<String> = sha256.as_ref().iter().map(|b| format!("{b:02X}")).collect();
    assert_eq!(stdout_of(&written), format!("{}\n", expected.join(":")));
    let stderr = stderr_of(&written);
    assert!(stderr.contains("ML-DSA-87"), "{stderr}");
    assert!(stderr.contains("valid until "), "{stderr}");

    let text = fs::read_to_string(&key).expect("the key file");
    assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{text}");
    assert!(
        !stderr.contains(text.lines().nth(1).unwrap()),
        "the key is never printed"
    );
    assert_eq!(mode(&cert), 0o644);
    assert_eq!(
        mode(&key),
        0o600,
        "the key file is readable by its owner only"
    );

    let path = write_config(&dir, "127.0.0.1:4433", "");
    let config = fs::read_to_string(&path).expect("the config");
    let with = config.replacen(
        "\n\n[auth]",
        &format!(
            "\nml_dsa_cert = \"{}\"\nml_dsa_key = \"{}\"\n\n[auth]",
            cert.display(),
            key.display()
        ),
        1,
    );
    assert_ne!(
        config, with,
        "the config has an [auth] table to put the pair ahead of"
    );
    fs::write(&path, with).expect("rewrite the config");
    let checked = run(&["--check-config", "--config", path.to_str().unwrap()]);
    assert_eq!(checked.status.code(), Some(0), "{}", stderr_of(&checked));
}

/// When either file exists, `ml-dsa-keygen` fails, leaves that file as it was and writes nothing.
#[test]
fn ml_dsa_keygen_never_replaces_a_file_and_then_writes_nothing() {
    let dir = config_dir("ml-dsa-keygen-exists");
    let (cert, key) = (dir.join("ml-dsa-cert.pem"), dir.join("ml-dsa-key.pem"));
    for (existing, other) in [(&cert, &key), (&key, &cert)] {
        fs::write(existing, "kept").expect("plant the file");
        let refused = ml_dsa_keygen(&cert, &key);
        assert_eq!(refused.status.code(), Some(1), "{}", stdout_of(&refused));
        let stderr = stderr_of(&refused);
        // Refused before any file is created, not by a failed create after the key was written.
        assert!(
            stderr.contains(&format!("{} exists", existing.display())),
            "{stderr}"
        );
        assert!(stdout_of(&refused).is_empty(), "no fingerprint");
        assert_eq!(fs::read_to_string(existing).expect("the file"), "kept");
        assert!(!other.exists(), "{} was written", other.display());
        fs::remove_file(existing).expect("clear the file");
    }
}

/// `--algorithm` selects ML-DSA-44 or ML-DSA-65, names that level on stderr, writes a pair
/// `--check-config` accepts, and refuses an unknown algorithm name.
#[test]
fn ml_dsa_keygen_accepts_algorithm_flag_and_refuses_unknown() {
    for (flag, label) in [("ml-dsa-44", "ML-DSA-44"), ("ml-dsa-65", "ML-DSA-65")] {
        let dir = config_dir(&format!("ml-dsa-keygen-{flag}"));
        let (cert, key) = (dir.join("ml-dsa-cert.pem"), dir.join("ml-dsa-key.pem"));
        let written = ml_dsa_keygen_args(&cert, &key, &["--algorithm", flag]);
        assert_eq!(written.status.code(), Some(0), "{}", stderr_of(&written));

        let der = CertificateDer::from_pem_file(&cert).expect("one PEM certificate");
        let sha256 = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
        let expected: Vec<String> = sha256.as_ref().iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(stdout_of(&written), format!("{}\n", expected.join(":")));

        let stderr = stderr_of(&written);
        assert!(stderr.contains(label), "{flag}: {stderr}");
        assert!(stderr.contains("valid until "), "{flag}: {stderr}");

        let path = write_config(&dir, "127.0.0.1:4433", "");
        let config = fs::read_to_string(&path).expect("the config");
        let with = config.replacen(
            "\n\n[auth]",
            &format!(
                "\nml_dsa_cert = \"{}\"\nml_dsa_key = \"{}\"\n\n[auth]",
                cert.display(),
                key.display()
            ),
            1,
        );
        fs::write(&path, with).expect("rewrite the config");
        let checked = run(&["--check-config", "--config", path.to_str().unwrap()]);
        assert_eq!(checked.status.code(), Some(0), "{}", stderr_of(&checked));
    }

    let dir = config_dir("ml-dsa-keygen-unknown");
    let (cert, key) = (dir.join("ml-dsa-cert.pem"), dir.join("ml-dsa-key.pem"));
    let refused = ml_dsa_keygen_args(&cert, &key, &["--algorithm", "ml-dsa-99"]);
    assert_ne!(refused.status.code(), Some(0), "unknown algorithm refused");
    assert!(!cert.exists() && !key.exists());
}
