//! Offline key-management subcommands for `volto` (`ech-keygen`, `ech-config`, and
//! `ml-dsa-keygen`), which read or write key files without starting the server.

use std::path::PathBuf;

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
            ensure!(cert != key, "--cert and --key name the same file");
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
