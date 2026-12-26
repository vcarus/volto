//! `ech-keygen` and `ech-config`, and the checks `--check-config` makes of the ECH key files and
//! the certificate.

use super::*;

/// The text of a key file `ech-keygen` wrote, generated once per run for the tests that need a good
/// key and no particular one. Each writes it into a directory of its own.
fn ech_key_text() -> &'static str {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| {
        let dir = scratch_tree("cli", "ech-key", &[]);
        let key = dir.join("ech.pem");
        let written = keygen(&key);
        assert_eq!(written.status.code(), Some(0), "{}", stderr_of(&written));
        fs::read_to_string(&key).expect("the key ech-keygen wrote")
    })
}

/// Adds `server.ech_key = key` to the configuration file at `config`, which [`write_config`] wrote.
fn add_ech_key(config: &Path, key: &Path) {
    let text = fs::read_to_string(config).expect("the config");
    let text = text.replacen(
        "\n\n[auth]",
        &format!("\nech_key = \"{}\"\n\n[auth]", key.display()),
        1,
    );
    assert_ne!(
        fs::read_to_string(config).expect("the config"),
        text,
        "the config has an [auth] table to put the key ahead of"
    );
    fs::write(config, text).expect("rewrite the config");
}

/// Standard padded base64 (RFC 4648 §4), decoded by hand rather than by volto's decoder, so the two
/// cannot agree by sharing a defect.
fn base64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::new();
    let (mut bits, mut held) = (0u32, 0u32);
    for character in text.bytes().filter(|character| *character != b'=') {
        let value = ALPHABET
            .iter()
            .position(|letter| *letter == character)
            .expect("a base64 character");
        bits = (bits << 6) | u32::try_from(value).expect("six bits");
        held += 6;
        if held >= 8 {
            held -= 8;
            bytes.push(u8::try_from(bits >> held).expect("one byte"));
            bits &= (1 << held) - 1;
        }
    }
    bytes
}

/// Asserts that `list` is an ECHConfigList holding one ECHConfig of version 0xfe0d with `config_id`
/// and `public_name`, read field by field from the structures of RFC 9849 §4:
/// `ECHConfig ECHConfigList<4..2^16-1>`, then `uint16 version; uint16 length;` and the contents,
/// whose `HpkeKeyConfig` is
/// `uint8 config_id; HpkeKemId kem_id; HpkePublicKey public_key; HpkeSymmetricCipherSuite cipher_suites<4..2^16-4>;`,
/// followed by `uint8 maximum_name_length; opaque public_name<1..255>;`. Returns the
/// `maximum_name_length`.
#[track_caller]
fn assert_echconfig_list(list: &[u8], config_id: u8, public_name: &str) -> u8 {
    let u16_at = |at: usize| usize::from(u16::from_be_bytes([list[at], list[at + 1]]));
    assert_eq!(u16_at(0), list.len() - 2, "the list's length: {list:02x?}");
    assert_eq!(list[2..4], [0xfe, 0x0d], "the version: {list:02x?}");
    assert_eq!(u16_at(4), list.len() - 6, "one ECHConfig: {list:02x?}");
    assert_eq!(list[6], config_id, "the config_id: {list:02x?}");
    // config_id (1), kem_id (2), then the public key's own length.
    let suites = 9 + 2 + u16_at(9);
    let name = suites + 2 + u16_at(suites) + 1;
    let length = usize::from(list[name]);
    assert_eq!(
        &list[name + 1..name + 1 + length],
        public_name.as_bytes(),
        "the public name: {list:02x?}"
    );
    list[name - 1]
}

/// `ech-keygen` writes a key file and prints its ECHConfigList, `ech-config` prints the same list
/// from the file, and an existing file is not replaced.
#[test]
fn the_ech_subcommands_write_a_key_and_print_its_list_again() {
    let dir = config_dir("ech-keygen");
    let key = dir.join("ech.pem");
    let key_arg = key.to_str().unwrap();

    let written = run(&[
        "ech-keygen",
        "--public-name",
        "public.example",
        "--config-id",
        "5",
        "--out",
        key_arg,
    ]);
    assert_eq!(written.status.code(), Some(0), "{}", stderr_of(&written));
    let list = stdout_of(&written);
    let list = list.trim();
    assert!(
        list.len() > 60
            && list
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)),
        "stdout is one base64 ECHConfigList: {list:?}"
    );
    assert_echconfig_list(&base64_decode(list), 5, "public.example");
    let text = fs::read_to_string(&key).expect("the key file was written");
    assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{text}");
    assert!(text.contains("-----BEGIN ECHCONFIG-----\n"));
    assert!(!stderr_of(&written).contains(text.lines().nth(1).unwrap()));
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(&key).expect("metadata").permissions().mode();
    assert_eq!(
        mode & 0o777,
        0o600,
        "the key file is readable by its owner only"
    );

    let printed = run(&["ech-config", key_arg]);
    assert_eq!(printed.status.code(), Some(0), "{}", stderr_of(&printed));
    assert_eq!(stdout_of(&printed), format!("{list}\n"));
    assert!(
        stderr_of(&printed).is_empty(),
        "plain ech-config writes nothing to stderr: {:?}",
        stderr_of(&printed)
    );

    let detailed = run(&["ech-config", "--details", key_arg]);
    assert_eq!(detailed.status.code(), Some(0), "{}", stderr_of(&detailed));
    assert_eq!(
        stdout_of(&detailed),
        stdout_of(&printed),
        "--details must keep stdout pure base64"
    );
    let details_err = stderr_of(&detailed);
    for expected in [
        "ech_config:",
        "config_id=5",
        "kem=0x0020",
        "public_name=public.example",
        "max_name_length=0",
    ] {
        assert!(
            details_err.contains(expected),
            "missing {expected} in stderr: {details_err:?}"
        );
    }

    let again = keygen(&key);
    assert_eq!(again.status.code(), Some(1));
    assert!(
        stderr_of(&again).contains("never replaced"),
        "{}",
        stderr_of(&again)
    );
    assert_eq!(fs::read_to_string(&key).expect("the key file"), text);

    let refused = run(&[
        "ech-keygen",
        "--public-name",
        "192.0.2.1",
        "--out",
        dir.join("other.pem").to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr_of(&refused).contains("numeric label"),
        "{}",
        stderr_of(&refused)
    );
    assert!(
        !dir.join("other.pem").exists(),
        "nothing is written for a refused name"
    );
}

/// Adds `server.ech_previous_key = key` to a configuration file that [`add_ech_key`] already gave
/// an `ech_key`.
fn add_ech_previous_key(config: &Path, key: &Path) {
    let text = fs::read_to_string(config).expect("the config");
    let with = text.replacen(
        "\nech_key = ",
        &format!("\nech_previous_key = \"{}\"\nech_key = ", key.display()),
        1,
    );
    assert_ne!(
        text, with,
        "the config has an ech_key to put the key beside"
    );
    fs::write(config, with).expect("rewrite the config");
}

/// `ech-keygen --replaces` gives the new key a config_id other than the replaced key's and, without
/// `--public-name` and `--max-name-length`, that key's public name and `maximum_name_length`. An
/// explicit `--config-id` equal to the replaced key's is refused and writes nothing.
///
/// A random config_id equals the replaced key's once in 256 runs without the rule, so the inherited
/// case below cannot be relied on to fail when the rule is removed. The explicit `--config-id` case
/// fails every time.
#[test]
fn a_replacing_ech_key_takes_another_config_id_and_the_same_public_name() {
    let dir = config_dir("ech-replaces");
    let current = dir.join("ech.pem");
    let written = run(&[
        "ech-keygen",
        "--public-name",
        "front.example",
        "--config-id",
        "200",
        "--max-name-length",
        "64",
        "--out",
        current.to_str().unwrap(),
    ]);
    assert_eq!(written.status.code(), Some(0), "{}", stderr_of(&written));
    let before = fs::read_to_string(&current).expect("the current key");

    let inherited = dir.join("inherited.pem");
    let made = run(&[
        "ech-keygen",
        "--replaces",
        current.to_str().unwrap(),
        "--out",
        inherited.to_str().unwrap(),
    ]);
    assert_eq!(made.status.code(), Some(0), "{}", stderr_of(&made));
    let list = base64_decode(stdout_of(&made).trim());
    assert_ne!(list[6], 200, "the replaced key's config_id");
    assert_eq!(
        assert_echconfig_list(&list, list[6], "front.example"),
        64,
        "the replaced key's maximum_name_length"
    );

    let named = dir.join("named.pem");
    let made = run(&[
        "ech-keygen",
        "--replaces",
        current.to_str().unwrap(),
        "--public-name",
        "other.example",
        "--config-id",
        "201",
        "--max-name-length",
        "7",
        "--out",
        named.to_str().unwrap(),
    ]);
    assert_eq!(made.status.code(), Some(0), "{}", stderr_of(&made));
    let list = base64_decode(stdout_of(&made).trim());
    assert_eq!(
        assert_echconfig_list(&list, 201, "other.example"),
        7,
        "the value the flag gave"
    );

    let same = dir.join("same.pem");
    let refused = run(&[
        "ech-keygen",
        "--replaces",
        current.to_str().unwrap(),
        "--config-id",
        "200",
        "--out",
        same.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr_of(&refused).contains("--config-id 200 is the config_id of the key --replaces"),
        "{}",
        stderr_of(&refused)
    );
    assert!(!same.exists(), "nothing is written for a refused config_id");

    let missing = run(&[
        "ech-keygen",
        "--replaces",
        dir.join("absent.pem").to_str().unwrap(),
        "--out",
        same.to_str().unwrap(),
    ]);
    assert_eq!(missing.status.code(), Some(1));
    let stderr = stderr_of(&missing);
    assert!(
        stderr.contains("failed to read --replaces = ") && !stderr.contains("server.ech_key"),
        "the file is named by the flag that named it: {stderr}"
    );
    assert!(
        !same.exists(),
        "nothing is written when the replaced key does not read"
    );

    let neither = run(&["ech-keygen", "--out", same.to_str().unwrap()]);
    assert_eq!(neither.status.code(), Some(2), "{}", stderr_of(&neither));
    assert!(
        stderr_of(&neither).contains("--public-name"),
        "{}",
        stderr_of(&neither)
    );
    assert_eq!(
        fs::read_to_string(&current).expect("the current key"),
        before,
        "the replaced key is only read"
    );
}

/// `--check-config` reads `server.ech_previous_key` and holds it to the rules startup holds it to:
/// a second key with another config_id passes, one with the current key's config_id is refused by
/// both keys' names, a file that is not there is refused by its path, and so is the key without
/// `ech_key`.
#[test]
fn the_check_holds_the_previous_ech_key_to_the_rules_of_startup() {
    let dir = config_dir("ech-previous-check");
    let current = dir.join("ech.pem");
    let written = keygen(&current);
    assert_eq!(written.status.code(), Some(0), "{}", stderr_of(&written));
    // The config_id, read from the list `ech-keygen` printed.
    let id = base64_decode(stdout_of(&written).trim())[6];
    let check = |path: &Path| run(&["--check-config", "--config", path.to_str().unwrap()]);

    let previous = dir.join("ech-old.pem");
    let made = run(&[
        "ech-keygen",
        "--replaces",
        current.to_str().unwrap(),
        "--out",
        previous.to_str().unwrap(),
    ]);
    assert_eq!(made.status.code(), Some(0), "{}", stderr_of(&made));
    let path = write_config(&dir, "127.0.0.1:4433", "");
    add_ech_key(&path, &current);
    add_ech_previous_key(&path, &previous);
    let checked = check(&path);
    assert_eq!(checked.status.code(), Some(0), "{}", stderr_of(&checked));

    let twin = dir.join("ech-twin.pem");
    let made = run(&[
        "ech-keygen",
        "--public-name",
        "public.example",
        "--config-id",
        &id.to_string(),
        "--out",
        twin.to_str().unwrap(),
    ]);
    assert_eq!(made.status.code(), Some(0), "{}", stderr_of(&made));
    let path = write_config(&dir, "127.0.0.1:4433", "");
    add_ech_key(&path, &current);
    add_ech_previous_key(&path, &twin);
    let refused = check(&path);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = stderr_of(&refused);
    assert!(
        stderr.contains(&format!(
            "server.ech_key and server.ech_previous_key both have config_id {id}"
        )),
        "{stderr}"
    );

    let path = write_config(&dir, "127.0.0.1:4433", "");
    add_ech_key(&path, &current);
    add_ech_previous_key(&path, &dir.join("absent.pem"));
    let refused = check(&path);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = stderr_of(&refused);
    assert!(
        stderr.contains("ech_previous_key") && stderr.contains("absent.pem"),
        "{stderr}"
    );

    let path = write_config(&dir, "127.0.0.1:4433", "");
    let text = fs::read_to_string(&path).expect("the config");
    let with = text.replacen(
        "\n\n[auth]",
        &format!("\nech_previous_key = \"{}\"\n\n[auth]", previous.display()),
        1,
    );
    assert_ne!(text, with);
    fs::write(&path, with).expect("rewrite the config");
    let refused = check(&path);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = stderr_of(&refused);
    assert!(
        stderr.contains("ech_previous_key") && stderr.contains("ech_key"),
        "{stderr}"
    );
}

/// `--check-config` reads the ECH key file whole, and refuses one the server would refuse at
/// startup, by the key's name.
#[test]
fn the_check_refuses_a_bad_ech_key_file_by_the_name_of_its_key() {
    let dir = config_dir("ech-check");
    let key = dir.join("ech.pem");
    write_private(&key, ech_key_text());

    let path = write_config(&dir, "127.0.0.1:4433", "");
    add_ech_key(&path, &key);
    let checked = run(&["--check-config", "--config", path.to_str().unwrap()]);
    assert_eq!(checked.status.code(), Some(0), "{}", stderr_of(&checked));

    // The private key of one file with the ECHConfig of another.
    let other = dir.join("other.pem");
    let generated = keygen(&other);
    assert_eq!(generated.status.code(), Some(0));
    let mine = fs::read_to_string(&key).expect("key");
    let theirs = fs::read_to_string(&other).expect("other");
    let private: String = mine
        .split_inclusive('\n')
        .take_while(|l| !l.starts_with("-----BEGIN ECHCONFIG"))
        .collect();
    let config: String = theirs
        .split_inclusive('\n')
        .skip_while(|l| !l.starts_with("-----BEGIN ECHCONFIG"))
        .collect();
    let mixed = dir.join("mixed.pem");
    fs::write(&mixed, format!("{private}{config}")).expect("write the mixed file");

    let path = write_config(&dir, "127.0.0.1:4433", "");
    add_ech_key(&path, &mixed);
    let refused = run(&["--check-config", "--config", path.to_str().unwrap()]);
    assert_eq!(refused.status.code(), Some(1), "{}", stdout_of(&refused));
    let stderr = stderr_of(&refused);
    assert!(
        stderr.contains("server.ech_key"),
        "the refusal names the key: {stderr}"
    );
    assert!(stderr.contains("do not form a usable ECH key"), "{stderr}");
}

/// An X.509 version 1 certificate for `localhost` and its key, the same pair as `V1_CERT` and
/// `V1_KEY` in `src/tls/awslc/tests.rs`, where the comment says how it was made. webpki refuses a
/// version 1 certificate.
const V1_CERT: &str = "\
-----BEGIN CERTIFICATE-----
MIIBGjCBwAIJALKFNYcyBwe7MAoGCCqGSM49BAMCMBQxEjAQBgNVBAMMCWxvY2Fs
aG9zdDAgFw0yNjExMjAwODM5NDJaGA8yMTI2MTAyNzA4Mzk0MlowFDESMBAGA1UE
AwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEd7BPf1SU7GG7
dAQRZRjFZsj/C///uZeAv/6dllF2WSOg0jx3a541t309Kry8QDHHGyjrPD5rYAMI
z29KVavRaDAKBggqhkjOPQQDAgNJADBGAiEApJ4xsVnqSsULDQU0wPoviHYfBitq
6gQhlG7+L/OETTICIQDgqTmvSvGJzQnKePJ8SYZzY3x0uWrIqAE2NcuIKjbeeQ==
-----END CERTIFICATE-----
";
const V1_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7FpxDT+FSsvFUCih
yShn4Z4G7F1ocW9wTR/1r9ZRugOhRANCAAR3sE9/VJTsYbt0BBFlGMVmyP8L//+5
l4C//p2WUXZZI6DSPHdrnjW3fT0qvLxAMccbKOs8PmtgAwjPb0pVq9Fo
-----END PRIVATE KEY-----
";

/// `--check-config` refuses a leaf certificate webpki cannot parse, in the words the server refuses
/// it with at startup, because the server's TLS would bind it and the `expected_sni` coverage
/// warning cannot read it.
#[test]
fn the_check_refuses_a_leaf_webpki_cannot_parse() {
    let dir = config_dir("v1-leaf");
    fs::write(dir.join("cert.pem"), V1_CERT).expect("write the certificate");
    fs::write(dir.join("key.pem"), V1_KEY).expect("write the key");
    let path = write_config(&dir, "127.0.0.1:4433", "");
    let refused = run(&["--check-config", "--config", path.to_str().unwrap()]);
    assert_eq!(refused.status.code(), Some(1), "{}", stdout_of(&refused));
    let stderr = stderr_of(&refused);
    assert!(
        stderr.contains("server.cert and server.key do not form a usable certificate/key pair"),
        "{stderr}"
    );
}

/// `--check-config` refuses `security.require_ech` without `server.ech_key`, naming both keys,
/// because no client could reach such a server; with a key it accepts it.
#[test]
fn the_check_refuses_require_ech_without_an_ech_key() {
    let dir = config_dir("require-ech-check");
    let path = write_config(&dir, "127.0.0.1:4433", "\n[security]\nrequire_ech = true\n");
    let refused = run(&["--check-config", "--config", path.to_str().unwrap()]);
    assert_eq!(refused.status.code(), Some(1), "{}", stdout_of(&refused));
    let stderr = stderr_of(&refused);
    assert!(
        stderr.contains("security.require_ech") && stderr.contains("server.ech_key"),
        "the refusal names both keys: {stderr}"
    );

    let key = dir.join("ech.pem");
    write_private(&key, ech_key_text());
    add_ech_key(&path, &key);
    let checked = run(&["--check-config", "--config", path.to_str().unwrap()]);
    assert_eq!(checked.status.code(), Some(0), "{}", stderr_of(&checked));
}
