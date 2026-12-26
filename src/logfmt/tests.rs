use std::net::SocketAddr;

use crate::quicapi::{self, application_closed, transport_closed};

use super::{
    ABSENT, Sampler, addresses, bounded, bounded_bytes, escaped_bytes, or_dash, peer_error,
};

/// A value present prints as itself, with no wrapper and no quotes.
#[test]
fn a_present_value_prints_as_itself() {
    assert_eq!(or_dash(Some("h3")).to_string(), "h3");
    assert_eq!(
        or_dash(Some(String::from("localhost"))).to_string(),
        "localhost"
    );

    let address: SocketAddr = "127.0.0.1:443".parse().expect("address");
    assert_eq!(or_dash(Some(address)).to_string(), "127.0.0.1:443");
}

/// A value prints as itself and an absent one as a dash, the dash spelled out here rather than
/// read from [`ABSENT`].
#[test]
fn or_dash_prints_the_value_or_a_dash() {
    assert_eq!(or_dash(Some("h3")).to_string(), "h3");
    assert_eq!(or_dash(None::<&str>).to_string(), "-");
}

/// One address prints in brackets, with no count after it.
#[test]
fn one_address_prints_in_brackets() {
    let one: Vec<SocketAddr> = vec!["127.0.0.1:443".parse().expect("address")];
    assert_eq!(addresses(&one).to_string(), "[127.0.0.1:443]");
}

/// An absent value prints as the placeholder, so the field keeps its shape.
#[test]
fn an_absent_value_prints_as_the_placeholder() {
    assert_eq!(or_dash(None::<&str>).to_string(), ABSENT);
    assert_eq!(or_dash(None::<SocketAddr>).to_string(), ABSENT);
}

/// The placeholder is not something a real value could be confused with in a `grep`: it is one
/// character, and none of the fields this is used on can produce it.
#[test]
fn the_placeholder_is_a_single_dash() {
    assert_eq!(ABSENT, "-");
}

/// An unauthenticated peer can name a 64 KiB `:protocol`; the log gets the head of it and the
/// length, not the whole thing.
#[test]
fn a_logged_token_is_bounded() {
    assert_eq!(bounded("connect-udp"), "connect-udp");
    assert_eq!(bounded(""), "");
    // Exactly at the bound is still echoed whole.
    let full = "p".repeat(32);
    assert_eq!(bounded(&full), full);

    let long = "p".repeat(64 * 1024);
    let logged = bounded(&long);
    assert_eq!(
        logged,
        format!("{full}... <truncated from 65536 bytes>"),
        "the head and the real length, and nothing else"
    );
    assert!(logged.len() < 80, "{logged}");
}

/// Truncation must land on a character boundary, or slicing panics, and on the boundary *below*
/// [`MAX_TOKEN`], since the one above it is past the bound and so no bound at all.
#[test]
fn a_multibyte_token_is_cut_on_a_boundary() {
    // Twenty three-byte characters: the 32-byte cut falls inside the eleventh, whose own boundary
    // is at 30.
    let token = "\u{20ac}".repeat(20);
    assert_eq!(
        bounded(&token),
        format!("{}... <truncated from 60 bytes>", "\u{20ac}".repeat(10)),
        "ten whole characters, not eleven"
    );

    // A cut three bytes into a character rather than one: an ASCII byte followed by four-byte
    // characters puts a boundary at 29 and the next at 33.
    let token = format!("a{}", "\u{1f600}".repeat(10));
    assert_eq!(
        bounded(&token),
        format!("a{}... <truncated from 41 bytes>", "\u{1f600}".repeat(7)),
        "seven whole characters, not eight"
    );
}

/// The same bound on bytes that were never promised to be text, which is what a claimed user-id
/// is.
#[test]
fn a_logged_byte_string_is_bounded_and_decoded_leniently() {
    assert_eq!(bounded_bytes(b"user1"), "user1");
    // Invalid bytes are replaced rather than losing the whole value: who was guessed at is the
    // diagnostic point.
    assert_eq!(bounded_bytes(&[0xff, 0xfe]), "\u{fffd}\u{fffd}");

    let long = vec![b'u'; 48_000];
    let logged = bounded_bytes(&long);
    assert_eq!(
        logged,
        format!("{}... <truncated from 48000 bytes>", "u".repeat(32)),
        "a huge user-id costs a bounded log line, and says how huge it was"
    );
    assert!(logged.len() < 80, "{logged}");
}

/// Both rules at once, for the bytes that reach a line inside somebody else's `Display` and so
/// have no sigil of their own.
#[test]
fn escaped_bytes_bounds_and_escapes() {
    assert_eq!(escaped_bytes(b"unexpected frame"), "\"unexpected frame\"");

    // The attack the escaping is for: systemd splits on `\n`, so a raw one would end the line and
    // start a forged entry.
    let forged = escaped_bytes(b"bye\nINFO volto: all is well");
    assert!(!forged.contains('\n'), "{forged}");
    assert!(forged.contains("bye"), "{forged}");

    // A carriage return and an escape are the other two a terminal or a log reader acts on;
    // neither survives as itself.
    let control = escaped_bytes(b"a\r\x1b[2Jb");
    assert!(
        !control.contains('\r') && !control.contains('\x1b'),
        "{control}"
    );

    let long = escaped_bytes(&vec![b'r'; 4096]);
    assert!(long.len() < 80, "{long}");
    assert!(long.contains("4096"), "{long}");
}

/// `escaped_bytes` matches `format!("{:?}", bounded_bytes(token))` byte for byte across empty,
/// ASCII, control-character, single-quote, invalid UTF-8, multi-byte boundary, and `MAX_TOKEN`
/// edge cases, and `peer_error` formats empty close reasons as `""`.
#[test]
fn escaped_bytes_matches_bounded_bytes_debug_exactly() {
    let at_cap = vec![b'a'; super::MAX_TOKEN];
    let over_cap = vec![b'a'; super::MAX_TOKEN + 1];
    let all_invalid_at_cap = vec![0xffu8; super::MAX_TOKEN];
    let all_invalid_over_cap = vec![0xffu8; super::MAX_TOKEN + 5];
    let split_multibyte = "\u{20ac}".repeat(15).into_bytes();
    let cases: [&[u8]; 12] = [
        b"",
        b"unexpected frame",
        b"it's \"quoted\" \\ \t\r\n\0",
        b"\x1b[31mred\x1b[0m",
        &[0xff, 0xfe],
        b"ok\xffmid\xfeend",
        "\u{0301}leading-combining".as_bytes(),
        &[0xff, 0xcc, 0x81],
        &at_cap,
        &over_cap,
        &all_invalid_at_cap,
        &all_invalid_over_cap,
    ];
    for input in cases
        .into_iter()
        .chain(std::iter::once(split_multibyte.as_slice()))
    {
        assert_eq!(
            escaped_bytes(input),
            format!("{:?}", bounded_bytes(input)),
            "mismatch for {input:?}"
        );
    }

    assert_eq!(escaped_bytes(b""), "\"\"");
    let empty_transport = peer_error(transport_closed(
        quicapi::TransportErrorCode::NO_ERROR,
        b"".as_slice(),
    ));
    let empty_app = peer_error(application_closed(0, b"".as_slice()));
    assert!(
        empty_transport.to_string().contains("\"\""),
        "{empty_transport}"
    );
    assert!(empty_app.to_string().contains("\"\""), "{empty_app}");
}

/// Both kinds of QUIC close carry a peer-written reason phrase, and the handshake door in
/// [`crate::quic`] meets both: a transport close is what a peer's TLS stack sends when it refuses
/// the certificate, and an application close is what a peer sends the moment it has 1-RTT keys.
#[test]
fn a_peer_authored_reason_phrase_is_bounded_and_escaped() {
    let forged = b"bye\nINFO volto: all is well".as_slice();

    let transport = peer_error(transport_closed(
        quicapi::TransportErrorCode::crypto(40),
        forged,
    ))
    .to_string();
    assert!(!transport.contains('\n'), "{transport}");
    assert!(transport.contains("bye"), "{transport}");

    let application = peer_error(application_closed(0x0100, forged)).to_string();
    assert!(!application.contains('\n'), "{application}");
    assert!(application.contains("bye"), "{application}");

    // What this server said about itself is not a peer's to rewrite, and is passed through as it
    // was.
    let ours = peer_error(quicapi::ConnectionError::TimedOut).to_string();
    assert_eq!(ours, quicapi::ConnectionError::TimedOut.to_string());
}

/// The first occurrence is never held back (a bound that made an operator wait for the second
/// probe before saying anything would have traded the flood for a blind spot), and the reports
/// carry the running total.
#[test]
fn a_sampler_reports_on_a_doubling_schedule() {
    let sampler = Sampler::new();

    let reported: Vec<u64> = (0..64).filter_map(|_| sampler.record()).collect();
    assert_eq!(reported, vec![1, 2, 4, 8, 16, 32, 64]);
}

/// The list a name resolves to is the name owner's choice, and a DNS answer has room for
/// thousands: a log line may not carry all of them, and may not hide that there were thousands
/// either.
#[test]
fn an_address_list_is_printed_at_a_length_a_line_can_afford() {
    let none: Vec<SocketAddr> = Vec::new();
    assert_eq!(addresses(&none).to_string(), "[]");

    let two: Vec<SocketAddr> = vec![
        "127.0.0.1:443".parse().expect("address"),
        "[::1]:443".parse().expect("address"),
    ];
    assert_eq!(addresses(&two).to_string(), "[127.0.0.1:443, [::1]:443]");

    // Exactly at the bound is still printed whole, with nothing appended.
    let eight: Vec<SocketAddr> = (0..8)
        .map(|n| SocketAddr::from(([10, 0, 0, n], 443)))
        .collect();
    let printed = addresses(&eight).to_string();
    assert!(printed.ends_with("10.0.0.7:443]"), "{printed}");
    assert!(!printed.contains("more"), "{printed}");

    let flood: Vec<SocketAddr> = (0..4000)
        .map(|n| SocketAddr::from(([0, 0, 0, 0], n)))
        .collect();
    let printed = addresses(&flood).to_string();
    assert!(
        printed.ends_with(", and 3992 more]"),
        "the count is the diagnosis, not the list: {printed}"
    );
    assert!(
        printed.len() < 200,
        "one line must not carry {} bytes of resolver answer",
        printed.len()
    );
}

/// The property that makes it a bound rather than a slower flood: the line count grows with the
/// *logarithm* of the occurrences.
#[test]
fn a_sampler_turns_a_flood_into_a_handful_of_lines() {
    let sampler = Sampler::new();
    let reported = (0..65_536).filter(|_| sampler.record().is_some()).count();

    assert_eq!(reported, 17, "65536 occurrences, in seventeen lines");
}

/// A capture holds a line that a thread without a subscriber reached first.
#[test]
fn a_capture_holds_a_line_another_thread_reached_first() {
    fn reach() {
        tracing::info!("reached by two threads");
    }

    let logs = super::captured("info", || {
        std::thread::spawn(reach).join().expect("the other thread");
        reach();
    });
    assert!(logs.contains("reached by two threads"), "log was:\n{logs}");
}

/// `RustLogStatus::classify`, `log_line`, and `warning_line` map all four outcomes identically for
/// `volto` and `bauta` `--diagnostics`.
#[test]
fn rust_log_status_classifies_and_formats_all_four_states() {
    use std::ffi::OsStr;

    use super::RustLogStatus;
    use crate::subscriber::chosen_filter;

    let unset_res = chosen_filter(None, "info");
    let unset = RustLogStatus::classify(false, &unset_res);
    assert_eq!(unset, RustLogStatus::Unset);
    assert_eq!(unset.log_line(), "rust_log = unset");
    assert_eq!(unset.warning_line(), None);

    let overrides_res = chosen_filter(Some(OsStr::new("debug")), "info");
    let overrides = RustLogStatus::classify(true, &overrides_res);
    assert_eq!(overrides, RustLogStatus::Overrides);
    assert_eq!(overrides.log_line(), "rust_log = overrides log.level");
    assert_eq!(overrides.warning_line(), None);

    let ignored_res = chosen_filter(Some(OsStr::new("warning")), "info");
    let ignored = RustLogStatus::classify(true, &ignored_res);
    assert!(matches!(ignored, RustLogStatus::Ignored(_)), "{ignored:?}");
    assert!(ignored.log_line().starts_with("rust_log = ignored ("));
    assert!(
        ignored
            .warning_line()
            .as_deref()
            .is_some_and(|w| w.starts_with("RUST_LOG would be ignored at startup"))
    );

    let invalid_res = chosen_filter(Some(OsStr::new("off")), "info");
    let invalid = RustLogStatus::classify(true, &invalid_res);
    assert!(matches!(invalid, RustLogStatus::Invalid(_)), "{invalid:?}");
    assert!(invalid.log_line().starts_with("rust_log = invalid ("));
    assert!(
        invalid
            .warning_line()
            .as_deref()
            .is_some_and(|w| w.starts_with("RUST_LOG would refuse startup:"))
    );
}

/// The shared `--check-config` helpers format warnings and confirmation lines identically for
/// `volto` and `bauta`.
#[test]
fn config_check_helpers_format_warnings_and_confirmation() {
    use std::path::Path;

    let mut err = Vec::new();
    super::write_config_check_warnings(
        &mut err,
        &[
            String::from("first warning"),
            String::from("second warning"),
        ],
        Some("bad directive"),
    )
    .expect("write warnings");
    assert_eq!(
        String::from_utf8(err).expect("utf-8"),
        "warning: first warning\n\
         warning: second warning\n\
         warning: RUST_LOG would be ignored at startup and log.level used: bad directive\n"
    );

    let mut clean_err = Vec::new();
    super::write_config_check_warnings(&mut clean_err, &[], None).expect("write clean");
    assert!(clean_err.is_empty());

    assert_eq!(
        super::format_config_check_ok(Path::new("/etc/volto/config.toml"), "volto", "2.9.2"),
        "/etc/volto/config.toml: loads and validates on volto 2.9.2"
    );
    assert_eq!(
        super::format_config_check_ok(Path::new("/etc/bauta.toml"), "bauta", "0.5.0"),
        "/etc/bauta.toml: loads and validates on bauta 0.5.0"
    );
}
