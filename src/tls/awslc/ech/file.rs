//! The key file's format: reading and writing its two PEM blocks, and the checks that the ECHConfig
//! it holds is one this server made.

use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_sys as sys;
use rustls_pki_types::pem::{PemObject, SectionKind};
use zeroize::Zeroizing;

use super::super::ffi::{self, HpkeKey};
use super::{
    ECH_VERSION, EchKey, INFO_LABEL, KEM_X25519_HKDF_SHA256, X25519_KEY_LEN, X25519_PKCS8_PREFIX,
    hpke_key,
};
use crate::hello::Reader;

impl EchKey {
    /// Reads and checks a key file.
    ///
    /// Errors name the file, prefixed `server.ech_key = <path>`, because that is where an operator
    /// has to look.
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_as("server.ech_key", path)
    }

    /// [`EchKey::load`], with errors prefixed by `setting`: the configuration key or the
    /// command-line flag that names the file.
    ///
    /// A file that was read and refused gives an error marked as a refusal of what it holds
    /// (`config::refused`); one that could not be read does not.
    pub fn load_as(setting: &str, path: &Path) -> Result<Self> {
        let what = || format!("{setting} = {}", path.display());
        let text = Zeroizing::new(
            std::fs::read(path).with_context(|| format!("failed to read {}", what()))?,
        );
        Self::from_pem(&text)
            .map_err(crate::config::refused)
            .with_context(what)
    }

    /// Parses the two PEM blocks and checks that they belong together.
    ///
    /// Every decoded block is cleared on drop, on the refusal paths too. The PEM parser's own
    /// base64 buffer, which held each block as text, is dropped uncleared by rustls-pki-types and
    /// cannot be reached from here.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        ffi::clear_errors();
        let mut key_der: Option<Zeroizing<Vec<u8>>> = None;
        let mut list: Option<Vec<u8>> = None;
        for item in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
            let (kind, der) = item.context("not a well-formed PEM file")?;
            // Cleared on every path, the refusals below included: a block of any kind may hold a
            // private key.
            let der = Zeroizing::new(der);
            match kind {
                SectionKind::PrivateKey => {
                    ensure!(
                        key_der.is_none(),
                        "it holds more than one PRIVATE KEY block"
                    );
                    key_der = Some(der);
                }
                SectionKind::EchConfigList => {
                    ensure!(list.is_none(), "it holds more than one ECHCONFIG block");
                    list = Some(der.to_vec());
                }
                other => bail!(
                    "it holds a {other:?} block, and an ECH key file holds only a PRIVATE KEY and an ECHCONFIG"
                ),
            }
        }
        let key_der = key_der.context("it holds no PRIVATE KEY block")?;
        let list = list.context("it holds no ECHCONFIG block")?;

        let config = single_config(&list)?;
        let fields = ConfigFields::parse(config)?;
        check_public_name(&fields.public_name)?;

        let private = x25519_from_pkcs8(&key_der)?;
        let hpke = hpke_key(&private)?;
        // `assemble` runs AWS-LC's check of the pair here, so that `--check-config` and a reload
        // refuse what startup would refuse.
        Self::assemble(hpke, private, config, fields)
            .context("the PRIVATE KEY and the ECHCONFIG do not form a usable ECH key")
    }

    /// The key of `hpke`, whose raw private key is `private`, with the serialized ECHConfig
    /// `config`, whose fields are `fields`, once AWS-LC has checked the two belong together: the
    /// version, the KEM, every HPKE suite, every extension, and that the ECHConfig's public key is
    /// the public half of the private key (`ECHServerConfig::Init`, which [`EchKey::keys`] runs).
    pub(super) fn assemble(
        hpke: HpkeKey,
        private: Zeroizing<[u8; X25519_KEY_LEN]>,
        config: &[u8],
        fields: ConfigFields,
    ) -> Result<Self> {
        let key = Self {
            hpke,
            private,
            info: [INFO_LABEL.as_slice(), config].concat(),
            config_id: fields.config_id,
            public_name: fields.public_name,
            max_name_length: fields.max_name_length,
            suites: fields.suites,
        };
        key.keys()?;
        Ok(key)
    }

    /// The key file's text: the private key and the ECHConfigList.
    pub fn to_pem(&self) -> Zeroizing<String> {
        let mut der = Zeroizing::new(Vec::with_capacity(
            X25519_PKCS8_PREFIX.len() + X25519_KEY_LEN,
        ));
        der.extend_from_slice(&X25519_PKCS8_PREFIX);
        der.extend_from_slice(&self.private[..]);
        let list = self.config_list();
        // Sized for both blocks before the first byte is written, so the string is never moved to a
        // larger buffer, which would leave a copy of the private key's base64 behind in freed
        // memory.
        let mut out = Zeroizing::new(String::with_capacity(
            pem_block_len("PRIVATE KEY", der.len()) + pem_block_len("ECHCONFIG", list.len()),
        ));
        pem_block(&mut out, "PRIVATE KEY", &der);
        pem_block(&mut out, "ECHCONFIG", &list);
        out
    }
}

/// The raw private key of a PKCS#8 X25519 key.
pub(super) fn x25519_from_pkcs8(der: &[u8]) -> Result<Zeroizing<[u8; X25519_KEY_LEN]>> {
    let pkey =
        ffi::private_key_from_der(der).context("the PRIVATE KEY block is not a PKCS#8 key")?;
    // SAFETY: `pkey` is a parsed key owned here; EVP_PKEY_id only reads it.
    let id = unsafe { sys::EVP_PKEY_id(pkey.as_ptr()) };
    ensure!(
        id == sys::EVP_PKEY_X25519,
        "the PRIVATE KEY block is not an X25519 key, which is the only ECH key AWS-LC serves"
    );
    let mut private = Zeroizing::new([0u8; X25519_KEY_LEN]);
    let mut len = X25519_KEY_LEN;
    // SAFETY: `pkey` is an X25519 key; `private` is writable for `len` bytes, which is passed in
    // and receives the length written.
    let rc =
        unsafe { sys::EVP_PKEY_get_raw_private_key(pkey.as_ptr(), private.as_mut_ptr(), &mut len) };
    ffi::check(rc, "EVP_PKEY_get_raw_private_key")?;
    ensure!(len == X25519_KEY_LEN, "an X25519 key of {len} bytes");
    Ok(private)
}

/// The one ECHConfig inside an ECHConfigList.
pub(super) fn single_config(list: &[u8]) -> Result<&[u8]> {
    let (len, rest) = list
        .split_first_chunk::<2>()
        .context("the ECHCONFIG block is too short to be an ECHConfigList")?;
    ensure!(
        usize::from(u16::from_be_bytes(*len)) == rest.len(),
        "the ECHCONFIG block's length field does not match its contents"
    );
    let (header, _) = rest
        .split_first_chunk::<4>()
        .context("the ECHConfigList holds no ECHConfig")?;
    let config_len = 4 + usize::from(u16::from_be_bytes([header[2], header[3]]));
    ensure!(
        config_len <= rest.len(),
        "the ECHConfig is longer than the ECHConfigList that holds it"
    );
    ensure!(
        config_len == rest.len(),
        "the ECHConfigList holds more than one ECHConfig, and this server serves one"
    );
    Ok(rest)
}

/// The fields of one ECHConfig this server reports.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ConfigFields {
    config_id: u8,
    public_name: String,
    max_name_length: u8,
    /// `HpkeSymmetricCipherSuite cipher_suites<4..2^16-4>`, as (KDF, AEAD).
    suites: Vec<(u16, u16)>,
}

/// The parsed fields of one RFC 9849 §4 `ECHConfigContents`.
struct ParsedContents {
    config_id: u8,
    kem: u16,
    suites: Vec<(u16, u16)>,
    max_name_length: u8,
    public_name: String,
}

/// Parses one RFC 9849 §4 `ECHConfigContents` slice.
fn parse_contents(contents: &[u8]) -> Result<ParsedContents> {
    let mut r = Reader::new(contents);
    let config_id = r.u8().context(ENDS_EARLY)?;
    let kem = r.u16().context(ENDS_EARLY)?;
    r.vec16().context(ENDS_EARLY)?; // public_key
    let mut list = Reader::new(r.vec16().context(ENDS_EARLY)?);
    let mut suites = Vec::new();
    while !list.is_empty() {
        let kdf = list.u16().context(ENDS_EARLY)?;
        let aead = list.u16().context(ENDS_EARLY)?;
        suites.push((kdf, aead));
    }
    let max_name_length = r.u8().context(ENDS_EARLY)?;
    let name = r.vec8().context(ENDS_EARLY)?;
    r.vec16().context(ENDS_EARLY)?; // extensions
    ensure!(r.is_empty(), "bytes follow the ECHConfig's extensions");
    let public_name =
        String::from_utf8(name.to_vec()).context("the ECHConfig's public name is not text")?;
    Ok(ParsedContents {
        config_id,
        kem,
        suites,
        max_name_length,
        public_name,
    })
}

impl ConfigFields {
    /// Reads the ECHConfig of RFC 9849 §4 for the fields this server reports, and refuses with a
    /// reason a version or a KEM it does not serve and bytes after the contents or after the
    /// extensions. AWS-LC checks the rest when the key is added (`EchKey::keys`).
    pub(super) fn parse(config: &[u8]) -> Result<Self> {
        let mut r = Reader::new(config);
        let version = r.u16().context(ENDS_EARLY)?;
        ensure!(
            version == ECH_VERSION,
            "the ECHConfig has version {version:#06x}, and this server reads {ECH_VERSION:#06x}"
        );
        let contents = r.vec16().context(ENDS_EARLY)?;
        ensure!(r.is_empty(), "bytes follow the ECHConfig");
        let parsed = parse_contents(contents)?;
        ensure!(
            parsed.kem == KEM_X25519_HKDF_SHA256,
            "the ECHConfig names KEM {:#06x}, and this server serves only {KEM_X25519_HKDF_SHA256:#06x}",
            parsed.kem
        );
        Ok(Self {
            config_id: parsed.config_id,
            public_name: parsed.public_name,
            max_name_length: parsed.max_name_length,
            suites: parsed.suites,
        })
    }
}

/// One entry read from an `ECHConfigList` for diagnostic output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchConfigEntry {
    /// An RFC 9849 `0xfe0d` `ECHConfig`.
    Supported {
        /// The configuration's 8-bit identifier.
        config_id: u8,
        /// The HPKE KEM identifier (`0x0020` for DHKEM(X25519, HKDF-SHA256)).
        kem: u16,
        /// The outer public name.
        public_name: String,
        /// The maximum name length used for padding.
        max_name_length: u8,
    },
    /// An entry with another version, which AWS-LC ignores when a supported entry is present.
    Unknown {
        /// The wire version code point.
        version: u16,
    },
}

/// Parses an `ECHConfigList` wire encoding into its entries for diagnostic display.
pub fn summarize_ech_config_list(list: &[u8]) -> Result<Vec<EchConfigEntry>> {
    let mut outer = Reader::new(list);
    let body = outer.vec16().context("the ECHConfigList ends early")?;
    ensure!(outer.is_empty(), "bytes follow the ECHConfigList");
    let mut entries = Vec::new();
    let mut r = Reader::new(body);
    while !r.is_empty() {
        let version = r.u16().context(ENDS_EARLY)?;
        let contents = r.vec16().context(ENDS_EARLY)?;
        if version != ECH_VERSION {
            entries.push(EchConfigEntry::Unknown { version });
            continue;
        }
        let parsed = parse_contents(contents)?;
        entries.push(EchConfigEntry::Supported {
            config_id: parsed.config_id,
            kem: parsed.kem,
            public_name: parsed.public_name,
            max_name_length: parsed.max_name_length,
        });
    }
    Ok(entries)
}

/// Fuzz entry point for RFC 9849 `ECHConfigList` and `ECHConfig` wire parsing, exercising
/// [`summarize_ech_config_list`], [`single_config`], [`ConfigFields::parse`], and
/// [`check_public_name`] and asserting consistency between the single-config and list parsers.
#[doc(hidden)]
pub fn fuzz_parse_ech_config_list(bytes: &[u8]) {
    let summary = summarize_ech_config_list(bytes);
    if let Ok(config) = single_config(bytes)
        && let Ok(fields) = ConfigFields::parse(config)
    {
        let _ = check_public_name(&fields.public_name);
        let entries = summary
            .as_ref()
            .expect("valid single ECHConfigList must also pass summarize_ech_config_list");
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            EchConfigEntry::Supported {
                config_id: fields.config_id,
                kem: KEM_X25519_HKDF_SHA256,
                public_name: fields.public_name,
                max_name_length: fields.max_name_length,
            }
        );
    }
    if let Ok(fields) = ConfigFields::parse(bytes) {
        let _ = check_public_name(&fields.public_name);
    }
    if let Ok(name) = std::str::from_utf8(bytes) {
        let _ = check_public_name(name);
    }
}

/// What a read off the end of an ECHConfig is reported as.
const ENDS_EARLY: &str = "the ECHConfig ends early";

/// Refuses a public name a client would ignore the ECHConfig for.
///
/// RFC 9849 §4 has `opaque public_name<1..255>`, and §6.1.7: "Clients SHOULD ignore any ECHConfig
/// structure with a public_name that is not a valid host name in preferred name syntax (see Section
/// 2 of \[DNS-TERMS\]). That is, to be valid, the public_name needs to be a dot-separated sequence
/// of LDH labels, as defined in Section 2.3.1 of \[RFC5890\], where: * the sequence does not begin
/// or end with an ASCII dot, and * all labels are at most 63 octets. Clients additionally SHOULD
/// ignore the structure if the final LDH label either consists of all ASCII digits (i.e., '0'
/// through '9') or is "0x" or "0X" followed by some, possibly empty, sequence of ASCII hexadecimal
/// digits (i.e., '0' through '9', 'a' through 'f', and 'A' through 'F')."
///
/// An LDH label is ASCII letters, digits and the hyphen, with no hyphen first or last. AWS-LC's
/// `ssl_is_valid_ech_public_name` applies the same rules, and `SSL_marshal_ech_config` refuses a
/// name that fails them; this check comes first so that the error says which rule.
pub(super) fn check_public_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "the ECH public name is empty");
    ensure!(
        name.len() <= 255,
        "the ECH public name is {} bytes, and an ECHConfig holds at most 255",
        name.len()
    );
    ensure!(
        !name.starts_with('.') && !name.ends_with('.'),
        "the ECH public name {name:?} begins or ends with a dot"
    );
    let mut last = "";
    for label in name.split('.') {
        ensure!(
            !label.is_empty(),
            "the ECH public name {name:?} has an empty label"
        );
        ensure!(
            label.len() <= 63,
            "the ECH public name {name:?} has a label longer than 63 bytes"
        );
        ensure!(
            label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "the ECH public name {name:?} has a character outside ASCII letters, digits and '-'"
        );
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "the ECH public name {name:?} has a label that begins or ends with '-'"
        );
        last = label;
    }
    let all_digits = last.bytes().all(|b| b.is_ascii_digit());
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_hexdigit()));
    ensure!(
        !all_digits && !hex,
        "the ECH public name {name:?} ends in a numeric label, which a client reads as an IPv4 address"
    );
    Ok(())
}

/// How many bytes [`pem_block`] writes for `der_len` bytes under `label`: the two boundary lines,
/// and the base64 text in lines of 64 characters, each with its newline.
pub(in super::super) fn pem_block_len(label: &str, der_len: usize) -> usize {
    let text = der_len.div_ceil(3) * 4;
    let boundaries = "-----BEGIN -----\n".len() + "-----END -----\n".len() + 2 * label.len();
    boundaries + text + text.div_ceil(64)
}

/// Appends one PEM block, 64 base64 characters to a line.
pub(in super::super) fn pem_block(out: &mut String, label: &str, der: &[u8]) {
    let text = Zeroizing::new(crate::base64::encode(der));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in text.as_bytes().chunks(64) {
        // base64 output is ASCII, so every chunk is valid UTF-8.
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
}
