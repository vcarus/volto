//! TLS identity, and the TLS of the server and of the client.
//!
//! The handshake runs on AWS-LC's libssl through volto's own quinn crypto provider in `tls/awslc/`
//! (D115), which also carries the ECH keys. The server's configuration comes from `server_config`,
//! and a client's from [`client_config`], which checks the server's certificate by its SHA-256
//! fingerprint alone (D139).
//!
//! This module holds what the provider and the configuration checks share: reading the certificate
//! chain and the private key, and judging which names the certificate covers. Those call
//! rustls-pki-types for the PEM parser and rustls-webpki for the certificate parse and the name
//! check. rustls calls the same two crates for the same judgements, so a rustls client verifying
//! the certificate applies this code.

use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};
use rustls_pki_types::pem::{self, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zeroize::{Zeroize as _, Zeroizing};

use crate::config::refused;

// The crate's one exception to `deny(unsafe_code)`; `crate` says why.
#[allow(unsafe_code)]
mod awslc;

#[cfg(test)]
pub(crate) use awslc::panic_error;
pub(crate) use awslc::server_config;
#[doc(hidden)]
pub use awslc::{
    ClientConfig, PROBE_HELD_LIMIT, ProbeSession, ServerConfig, probe_client_config,
    probe_server_config, probe_server_config_gated,
};
pub(crate) use awslc::{ClientInitialKeys, HandshakeData, client_initial_keys, ended_on_panic};
pub use awslc::{
    ClientSettings, EchConfigEntry, EchKey, EchKeySet, KeyMatch, MlDsaAlgorithm, MlDsaIdentity,
    client_config, summarize_ech_config_list,
};

/// What an operator is told when `server.cert` and `server.key` do not pair up.
///
/// Kept word for word: it is the text of the startup, reload and `--check-config` error.
pub(crate) const UNUSABLE_PAIR: &str =
    "server.cert and server.key do not form a usable certificate/key pair";

/// One configured certificate chain and its private key, which every error about them names by
/// their two configuration keys (D146).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pair {
    /// `server.cert` and `server.key`, whose leaf must not have an ML-DSA key.
    Classical,
    /// `server.ml_dsa_cert` and `server.ml_dsa_key`, whose leaf must have an ML-DSA key.
    MlDsa,
}

impl Pair {
    /// The key that names the certificate chain's file.
    pub(crate) fn cert(self) -> &'static str {
        match self {
            Self::Classical => "server.cert",
            Self::MlDsa => "server.ml_dsa_cert",
        }
    }

    /// The key that names the private key's file.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Classical => "server.key",
            Self::MlDsa => "server.ml_dsa_key",
        }
    }

    /// What an operator is told when the two files do not pair up.
    pub(crate) fn unusable(self) -> &'static str {
        match self {
            Self::Classical => UNUSABLE_PAIR,
            Self::MlDsa => {
                "server.ml_dsa_cert and server.ml_dsa_key do not form a usable certificate/key pair"
            }
        }
    }
}

/// Refuses a leaf certificate webpki cannot parse, and a leaf whose key type is not the one `pair`
/// takes.
///
/// AWS-LC's `d2i_X509` reads certificates webpki refuses, an X.509 version 1 certificate for one,
/// so without this such a certificate would bind, [`names_not_covered`] would report nothing for
/// it, and a client that verifies it would refuse every handshake. Called where the provider is
/// built and where the configuration is checked, so startup, a reload and `--check-config` refuse
/// the same leaf with the same words. Every refusal is one of what the file holds
/// (`config::refused`).
pub(crate) fn check_leaf(pair: Pair, leaf: &CertificateDer<'_>) -> Result<()> {
    judge_leaf(pair, leaf).map_err(refused)
}

/// The judgement [`check_leaf`] makes, before its errors are marked.
fn judge_leaf(pair: Pair, leaf: &CertificateDer<'_>) -> Result<()> {
    webpki::EndEntityCert::try_from(leaf)
        .map(drop)
        .context("invalid leaf certificate")
        .context(pair.unusable())?;
    match (pair, awslc::has_ml_dsa_key(leaf).context(pair.unusable())?) {
        (Pair::Classical, true) => bail!(
            "the leaf certificate in server.cert has an ML-DSA key: an ML-DSA chain goes in \
             server.ml_dsa_cert, and server.cert holds the chain every other client is served"
        ),
        (Pair::MlDsa, false) => bail!(
            "the leaf certificate in server.ml_dsa_cert does not have an ML-DSA key: \
             server.ml_dsa_cert takes an ML-DSA chain, and any other goes in server.cert"
        ),
        _ => Ok(()),
    }
}

/// The names in `names` that the leaf certificate `cert` is not valid for.
///
/// Judged the way a client judges it, with webpki's name check over the certificate's Subject
/// Alternative Names, which is the check a rustls client runs (`rustls::client::verify_server_name`
/// calls it). So what is reported here is what a client verifying the certificate by that name
/// would refuse. A certificate webpki cannot parse reports nothing: [`check_leaf`] refuses that one
/// at startup and on reload, with the reason, and a second complaint would only bury it.
pub(crate) fn names_not_covered(cert: &CertificateDer<'_>, names: &[String]) -> Vec<String> {
    let Ok(parsed) = webpki::EndEntityCert::try_from(cert) else {
        return Vec::new();
    };
    names
        .iter()
        .filter(|name| {
            // The gate ignores a trailing root dot (`Names::new`); the name check does not take
            // one. The same helper, so the two cannot judge the same string differently; see
            // `names::root_relative`.
            let bare = crate::names::root_relative(name);
            !ServerName::try_from(bare).is_ok_and(|server_name| {
                parsed
                    .verify_is_valid_for_subject_name(&server_name)
                    .is_ok()
            })
        })
        .cloned()
        .collect()
}

/// Loads the PEM certificate chain of `pair`, leaf first.
///
/// A file that does not read as a chain is refused with an error marked as a refusal of what it
/// holds (`config::refused`). One that cannot be opened or read is not marked.
pub(crate) fn load_certs(pair: Pair, path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let name = pair.cert();
    let file =
        File::open(path).with_context(|| format!("failed to open {name} = {}", path.display()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(file)
        .collect::<std::result::Result<_, _>>()
        .map_err(|error| match error {
            // A read that failed after the open, which says nothing of what the file holds.
            pem::Error::Io(_) => anyhow::Error::new(error),
            _ => refused(error),
        })
        .with_context(|| format!("failed to parse {name} = {}", path.display()))?;

    if certs.is_empty() {
        return Err(refused(anyhow::anyhow!(
            "{name} = {} contains no CERTIFICATE block",
            path.display()
        )));
    }

    Ok(certs)
}

/// Loads the first private key in the PEM file of `pair` (PKCS#8, PKCS#1 or SEC1), as DER.
///
/// The file's text and the parsed key are cleared before they are freed. One copy is not: the PEM
/// parser's base64 buffer, which rustls-pki-types drops without clearing and gives no way to reach.
///
/// A file that holds no key it can parse is refused with an error marked as a refusal of what it
/// holds (`config::refused`). One that cannot be read is not marked.
fn load_key(pair: Pair, path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let name = pair.key();
    let text = Zeroizing::new(
        std::fs::read(path)
            .with_context(|| format!("failed to open {name} = {}", path.display()))?,
    );
    // `PrivateKeyDer` accepts PKCS#8, PKCS#1 and SEC1 sections and skips any other PEM object on
    // the way, so a bundle file works too.
    match PrivateKeyDer::from_pem_slice(&text) {
        Ok(mut key) => {
            let der = Zeroizing::new(key.secret_der().to_vec());
            // `PrivateKeyDer` implements `Zeroize` but not `Drop`.
            key.zeroize();
            Ok(der)
        }
        Err(pem::Error::NoItemsFound) => Err(refused(anyhow::anyhow!(
            "{name} = {} contains no PRIVATE KEY block",
            path.display()
        ))),
        // The text is already in memory, so no error here is a failed read.
        Err(error) => Err(refused(error))
            .with_context(|| format!("failed to parse {name} = {}", path.display())),
    }
}

/// Static metadata read from a configured certificate chain and its private key without consulting
/// the wall clock.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityInspection {
    /// Number of PEM `CERTIFICATE` blocks in the chain.
    pub chain_len: usize,
    /// Upper-case colon-separated SHA-256 fingerprint of the leaf DER.
    pub leaf_sha256: String,
    /// Human-readable public-key algorithm of the leaf certificate.
    pub leaf_algorithm: String,
    /// Leaf `notBefore` formatted as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
    pub not_before: String,
    /// Leaf `notAfter` formatted as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
    pub not_after: String,
    /// Whether `not_before < not_after` according to `ASN1_TIME_to_posix`.
    pub window_ordered: bool,
    /// Expected SNI names not covered by the leaf (populated for `Pair::Classical` when
    /// `expected_sni` is non-empty).
    pub uncovered_sni: Vec<String>,
    /// Whether the configured private key matches the leaf certificate.
    pub key_match: KeyMatch,
}

/// Inspects `server.cert` and `server.key` without consulting the wall clock, reporting SNI
/// coverage against `expected_sni` and private-key pairing.
#[doc(hidden)]
pub fn inspect_classical_identity(
    cert_path: &Path,
    key_path: &Path,
    expected_sni: &[String],
) -> Result<IdentityInspection> {
    inspect_identity(Pair::Classical, cert_path, key_path, expected_sni)
}

/// Inspects `server.ml_dsa_cert` and `server.ml_dsa_key` without consulting the wall clock.
#[doc(hidden)]
pub fn inspect_ml_dsa_identity(cert_path: &Path, key_path: &Path) -> Result<IdentityInspection> {
    inspect_identity(Pair::MlDsa, cert_path, key_path, &[])
}

/// Shared implementation of [`inspect_classical_identity`] and [`inspect_ml_dsa_identity`].
fn inspect_identity(
    pair: Pair,
    cert_path: &Path,
    key_path: &Path,
    expected_sni: &[String],
) -> Result<IdentityInspection> {
    let certs = load_certs(pair, cert_path)?;
    let leaf = &certs[0];
    let key_der = load_key(pair, key_path).map_err(|error| format!("{error:#}"));
    let (metadata, key_match) = awslc::inspect_leaf_and_key(
        leaf.as_ref(),
        key_der
            .as_ref()
            .map(|bytes| bytes.as_slice())
            .map_err(Clone::clone),
    )?;
    let uncovered_sni = if pair == Pair::Classical && !expected_sni.is_empty() {
        names_not_covered(leaf, expected_sni)
    } else {
        Vec::new()
    };
    Ok(IdentityInspection {
        chain_len: certs.len(),
        leaf_sha256: metadata.sha256,
        leaf_algorithm: metadata.algorithm,
        not_before: metadata.not_before,
        not_after: metadata.not_after,
        window_ordered: metadata.window_ordered,
        uncovered_sni,
        key_match,
    })
}

/// Extracts static metadata from a DER-encoded leaf certificate without touching any private key.
pub(crate) fn inspect_leaf(leaf: &CertificateDer<'_>) -> Result<awslc::LeafMetadata> {
    awslc::inspect_leaf_der(leaf.as_ref())
}

/// Fills `out` from AWS-LC's random number generator.
pub fn random_bytes(out: &mut [u8]) -> Result<()> {
    aws_lc_rs::rand::fill(out).map_err(|_| anyhow::anyhow!("the random number generator failed"))
}

/// Writes `key` to a new file at `path`, readable by its owner only, or by its owner and the
/// directory's group at mode 0640 when root writes it into a directory closed to other users and
/// traversable by its group.
///
/// Refuses a path that exists: the file is a credential a client was given, and overwriting it
/// would lock every such client out without a word.
pub fn write_new_key_file(path: &Path, key: &EchKey) -> Result<()> {
    write_new_file(path, key_readers(path), |file| {
        file.write_all(key.to_pem().as_bytes())
    })
}

/// Writes the certificate of `identity` to a new file at `cert`, mode 0644, and its private key to
/// a new file at `key`, under the rule [`write_new_key_file`] follows.
///
/// Refuses before it writes anything when either path exists. When the certificate cannot be
/// written, the key file written just before is removed, so that no half of a pair is left behind.
pub fn write_new_ml_dsa_files(cert: &Path, key: &Path, identity: &MlDsaIdentity) -> Result<()> {
    if let Some(existing) = [cert, key]
        .into_iter()
        .find(|path| path.symlink_metadata().is_ok())
    {
        bail!(
            "{} exists, and an existing file is never replaced",
            existing.display()
        );
    }
    write_new_file(key, key_readers(key), |file| {
        file.write_all(identity.key_pem().as_bytes())
    })?;
    let Err(error) = write_new_file(cert, Readers::Everyone, |file| {
        file.write_all(identity.certificate_pem().as_bytes())
    }) else {
        return Ok(());
    };
    Err(match std::fs::remove_file(key) {
        Ok(()) => error.context(format!(
            "removed {} again, because the certificate could not be written",
            key.display()
        )),
        Err(cause) => error.context(format!(
            "failed to remove {} after the certificate could not be written: {cause}",
            key.display()
        )),
    })
}

/// Who may read a new private key file at `path`: its owner, or its owner and the group
/// [`shared_group`] names.
fn key_readers(path: &Path) -> Readers {
    use std::os::unix::fs::MetadataExt as _;

    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    // A directory that cannot be read is no reason to refuse: the file is then created for its
    // owner only, and `create_new` reports the real error.
    std::fs::metadata(directory)
        .ok()
        .and_then(|directory| {
            shared_group(
                rustix::process::geteuid().is_root(),
                directory.mode(),
                directory.gid(),
            )
        })
        .map_or(Readers::Owner, Readers::Group)
}

/// Who besides its owner may read a file [`write_new_file`] creates.
#[derive(Debug, Clone, Copy)]
enum Readers {
    /// Nobody: mode 0600.
    Owner,
    /// The group with this id: mode 0640.
    Group(u32),
    /// Every user: mode 0644, for a certificate, which holds nothing secret.
    Everyone,
}

/// The group a new key file is given read access to, or `None` to leave it readable by its owner
/// only.
///
/// Our own rule, for the layout the installer writes: `/etc/volto` is `root:volto` 0750, only root
/// can create a file in it, and the service reads each file there through the group. A key written
/// there by root for its owner only is one the service cannot open. So when root writes the file
/// into a directory closed to other users (no `o` bits) whose group can traverse it, the file takes
/// the directory's group at mode 0640, the mode of `key.pem` and `config.toml` beside it. Anything
/// else (a run as another user, `/tmp`, `/etc`) stays 0600: the group of a directory open to every
/// user says nothing about who may read a private key.
fn shared_group(root: bool, directory_mode: u32, directory_gid: u32) -> Option<u32> {
    (root && directory_mode & 0o007 == 0 && directory_mode & 0o010 != 0).then_some(directory_gid)
}

/// Creates `path`, which must not exist yet, readable by `readers`, lets `fill` write it, and syncs
/// it to disk.
///
/// The file is created 0600 and given its group and mode before anything is written, so a key is
/// never readable by more than `readers`. Modes 0640 and 0644 are set on the open file, so the
/// umask does not narrow them. When that step, `fill` or the sync fails (a full disk, say), the
/// file is removed again. It is ours to remove, because `create_new` made it a moment earlier, and
/// leaving the partial file would make the next attempt at the same path fail, since an existing
/// file is never replaced.
fn write_new_file(
    path: &Path,
    readers: Readers,
    fill: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| {
            format!(
                "failed to create {} (an existing file is never replaced)",
                path.display()
            )
        })?;
    let shared = |file: &mut File| match readers {
        Readers::Owner => Ok(()),
        Readers::Group(gid) => {
            std::os::unix::fs::fchown(&*file, None, Some(gid))?;
            file.set_permissions(std::fs::Permissions::from_mode(0o640))
        }
        Readers::Everyone => file.set_permissions(std::fs::Permissions::from_mode(0o644)),
    };
    let Err(error) = shared(&mut file)
        .and_then(|()| fill(&mut file))
        .and_then(|()| file.sync_all())
    else {
        return Ok(());
    };
    drop(file);
    let removed = std::fs::remove_file(path);
    Err(error).with_context(|| match removed {
        Ok(()) => format!(
            "failed to write {}, and removed what was written",
            path.display()
        ),
        Err(cause) => format!(
            "failed to write {}, and failed to remove the partial file: {cause}",
            path.display()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory for one test, named by process and a counter. The test removes it.
    /// `awslc`'s tests use it too.
    pub(super) fn scratch() -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("volto-tls-test-{}-{serial}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the directory");
        dir
    }

    /// A write that fails half way leaves no file, so the next attempt at the same path is not
    /// refused as an existing file.
    #[test]
    fn a_failed_write_leaves_no_partial_file_behind() {
        let dir = scratch();
        let path = dir.join("ech.pem");
        let error = write_new_file(&path, Readers::Owner, |file| {
            file.write_all(b"-----BEGIN PRIVATE KEY-----\n")?;
            Err(std::io::Error::other("no space left on the test device"))
        })
        .expect_err("the fill failed");
        let message = format!("{error:#}");
        assert!(
            message.contains("no space left on the test device"),
            "{message}"
        );
        assert!(message.contains("removed what was written"), "{message}");
        assert!(!path.exists(), "a partial file was left behind");

        let key = EchKey::generate("public.example", 7, 0).expect("a key");
        write_new_key_file(&path, &key).expect("the next attempt writes the file");
        assert!(EchKey::load(&path).is_ok());
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    /// Root writing into a directory closed to other users gives the key the directory's group;
    /// every other case leaves it to its owner.
    #[test]
    fn only_root_in_a_closed_directory_shares_the_key_with_its_group() {
        const VOLTO: u32 = 998;
        assert_eq!(
            shared_group(true, 0o40750, VOLTO),
            Some(VOLTO),
            "/etc/volto"
        );
        assert_eq!(shared_group(true, 0o40770, VOLTO), Some(VOLTO));
        assert_eq!(shared_group(true, 0o40710, VOLTO), Some(VOLTO));
        for (root, mode) in [
            (false, 0o40750),
            (true, 0o40755),
            (true, 0o41777),
            (true, 0o40751),
            (true, 0o40700),
            (true, 0o40740),
        ] {
            assert_eq!(shared_group(root, mode, VOLTO), None, "{root} {mode:o}");
        }
    }

    /// A shared key file is 0640 and carries the group from its first byte on. Any user can give a
    /// file it owns to its own group, so this runs without root.
    #[test]
    fn a_shared_key_file_is_0640_with_the_group_given() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = scratch();
        let path = dir.join("ech.pem");
        let gid = rustix::process::getegid().as_raw();
        let key = EchKey::generate("public.example", 7, 0).expect("a key");
        write_new_file(&path, Readers::Group(gid), |file| {
            let metadata = file.metadata()?;
            assert_eq!(metadata.permissions().mode() & 0o777, 0o640);
            assert_eq!(metadata.gid(), gid);
            file.write_all(key.to_pem().as_bytes())
        })
        .expect("the file is written");

        let metadata = std::fs::metadata(&path).expect("metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o640);
        assert_eq!(metadata.gid(), gid);
        assert!(EchKey::load(&path).is_ok());
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    /// When the certificate cannot be written, the key file written before it is removed, and the
    /// error says so.
    #[test]
    fn an_ml_dsa_key_is_not_left_without_its_certificate() {
        let dir = scratch();
        let key = dir.join("ml-dsa-key.pem");
        let cert = dir.join("absent").join("ml-dsa-cert.pem");
        let identity = MlDsaIdentity::generate("volto.internal", 1).expect("a certificate");
        let error = write_new_ml_dsa_files(&cert, &key, &identity).expect_err("no directory");
        let message = format!("{error:#}");
        assert!(
            message.contains("removed") && message.contains("ml-dsa-key.pem"),
            "{message}"
        );
        assert!(!key.exists(), "the key was left behind");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}
