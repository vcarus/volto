//! How many log lines one peer can make this server write, and what may ride in them.
//!
//! The log is an attack surface of its own. `journalctl` rate limiting counts *lines*, not bytes,
//! and it is per unit: a peer that can drive one line per request at a level that survives to
//! production does not merely fill a disk, it knocks this service's genuine lines out of the
//! journal for the rest of the window. So the interesting question about a peer-reachable log
//! statement is not whether it is useful but how many of it one connection can buy, and with how
//! few bytes.
//!
//! The shipped default is `info` (`script/config.example.toml`, `docs/configuration.md`), which
//! passes INFO and above from every crate. The scenarios of the first test run at `volto=info`, so
//! they see this server's own lines at the shipped level and nothing of another crate's: DEBUG is
//! invisible in production, so a line only counts if it reaches this filter. The last three tests
//! install the server's own subscriber (`volto::subscriber::level_subscriber`) at `info`, so they
//! see every crate's lines as the journal does. Two ask what one peer can make a dependency write,
//! and one which of this server's lines the budget before authentication withholds.
//!
//! One target is raised past it. Volume is a level question and escaping is not: the rule that peer
//! bytes are bounded and escaped where they enter a value holds at every level, and the operator
//! who turned DEBUG on is the one moment a flood of forged entries costs the most. The only such
//! line a peer can reach before it has done anything at all is `volto::quic`'s handshake failure,
//! so that module alone is watched at DEBUG here.
//!
//! The scenarios of this server's own lines are one `#[tokio::test]`, for the reason
//! `SharedBuffer::shared` gives; each scenario reads after its own mark. The other three tests each
//! install a subscriber of their own for their own thread, on a current-thread runtime, so the
//! server they start writes to it.

mod common;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use common::{
    ALLOW_PRIVATE, H3Client, Leg, Relayed, STOP_TIMEOUT, SharedBuffer, TIMEOUT, TestServer,
    auth_section, authorize, authorized_connect, basic_credentials, client_endpoint,
    close_and_drain, closed_udp_address, connect_request, connect_udp_request, endpoint_from,
    field_text, maybe_field, nameless_crypto, numeric_field, open_tcp_tunnel, respond_to,
    spawn_echo_target, udp_relay,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use volto::h3api::Status;
use volto::quicapi::{self, ConnectionId};

/// Loopback, which the default policy refuses: what an SSRF probe looks like from here, and the
/// cheapest production-level line a peer can buy.
const PROHIBITED: &str = "127.0.0.1:443";

/// Requests per storm.
///
/// Small enough to stay a second of test time and large enough that a 1:1 line rate is unmistakable
/// next to any bound: nothing that samples could produce this many lines by accident. A power of
/// two so that the last request of a storm is one the doubling sampler reports, which is what lets
/// the running total be asserted rather than inferred.
const STORM: usize = 64;

/// The credentials the authenticating servers below are configured with.
const USER: &str = "user1";
const PASSWORD: &str = "s3cret-pa55word";

#[tokio::test]
async fn one_peer_cannot_buy_an_unbounded_number_of_production_log_lines() {
    let buffer = SharedBuffer::shared("volto=info,volto::quic=debug");

    a_policy_refusal_storm_is_sampled(&buffer).await;
    a_tunnel_limit_storm_is_sampled(&buffer).await;
    an_authentication_storm_is_bounded_by_the_failure_budget(&buffer).await;
    a_concurrent_authentication_storm_is_bounded_by_the_failure_budget(&buffer).await;
    a_peer_close_reason_never_reaches_the_journal(&buffer).await;
    a_handshake_close_reason_never_forges_a_line(&buffer).await;
    a_udp_session_costs_exactly_one_line(&buffer).await;
}

/// The policy refusal must stay visible without being one line per request.
///
/// `admit_target`'s refusal is the cheapest production-level line in the server: an IP literal
/// takes no resolver slot and holds no socket, so the whole cost to a peer is one HEADERS frame,
/// under a hundred bytes for a line that reaches the journal. A port scan through the proxy is
/// 65535 of them.
///
/// The line is INFO (D111). It is still the evidence an operator is left with when somebody probes
/// the private side of the host, and the shipped `volto=info` filter keeps it. What is bounded here
/// is the volume: the first refusal is reported at once, and later ones are reported again as the
/// running count doubles, so a scan still shows up and says how large it was.
async fn a_policy_refusal_storm_is_sampled(buffer: &SharedBuffer) {
    let server = TestServer::start_with("").await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    for _ in 0..STORM {
        let response = respond_to(&mut client, connect_request(PROHIBITED)).await;
        assert_eq!(response.status, Status::FORBIDDEN);
    }

    let reports = buffer.lines_since(
        mark,
        &[
            " INFO ",
            "every address of the target is prohibited by policy",
        ],
    );
    assert!(
        !reports.is_empty(),
        "the SSRF-shaped refusal must still reach the journal at INFO"
    );
    // One report at each power of two up to `STORM`: 1, 2, 4 and so on to 64.
    let schedule = usize::try_from(STORM.ilog2()).expect("a small count") + 1;
    assert_eq!(
        reports.len(),
        schedule,
        "{STORM} refusals bought {} production lines, where the doubling schedule \
         allows {schedule}; one per request means a peer decides how much of this \
         journal is left for anybody else:\n{}",
        reports.len(),
        reports.join("\n")
    );
    assert!(
        reports
            .last()
            .expect("a report")
            .contains(&format!("refusals={STORM}")),
        "the last report must carry the running total, or bounding the volume \
         throws away the size of the scan:\n{}",
        reports.join("\n")
    );

    // The line names the target by its own fields, not only through the resolved `addresses` list.
    assert_eq!(
        (
            field_text(&reports[0], "host"),
            numeric_field(&reports[0], "port")
        ),
        ("\"127.0.0.1\"", 443),
        "the line must name the authority it is about: {}",
        reports[0]
    );

    // At `info` the sampled reports are the only lines with this message, and nothing about the
    // target reaches WARN.
    let refused = buffer.lines_since(mark, &["every address of the target is prohibited"]);
    assert_eq!(
        refused.len(),
        reports.len(),
        "at `info` only the sampled lines may appear at all"
    );
    let warnings = buffer.lines_since(mark, &[" WARN ", PROHIBITED]);
    assert!(
        warnings.is_empty(),
        "a policy refusal must produce no warning at all, got:\n{}",
        warnings.join("\n")
    );
}

/// The same treatment for the other refusal a peer can repeat at will.
///
/// Reaching the tunnel limit costs a peer `max_targets_per_conn` live tunnels, which is real
/// resource commitment — but once it is there, *every* further request is a warning, for ever, at
/// one HEADERS frame apiece. The limit is set to one here so the storm is the point rather than the
/// setup.
async fn a_tunnel_limit_storm_is_sampled(buffer: &SharedBuffer) {
    let target = spawn_echo_target().await;
    let server = TestServer::start_with(&format!(
        "[limits]\nmax_targets_per_conn = 1\n{ALLOW_PRIVATE}"
    ))
    .await;
    let mut client = H3Client::connect(&server).await;

    // Held for the rest of this scenario: it is the one tunnel the quota allows, so every request
    // below is refused.
    let _held = open_tcp_tunnel(&mut client, &target.to_string()).await;
    let mark = buffer.mark();

    for _ in 0..STORM {
        let response = respond_to(&mut client, connect_request(&target.to_string())).await;
        assert_eq!(response.status, Status::SERVICE_UNAVAILABLE);
    }

    let warnings = buffer.lines_since(mark, &[" WARN ", "connection is at its tunnel limit"]);
    // The same doubling schedule as the policy refusal: 1, 2, 4 and so on to 64.
    let schedule = usize::try_from(STORM.ilog2()).expect("a small count") + 1;
    assert_eq!(
        warnings.len(),
        schedule,
        "{STORM} refused requests bought {} production warnings, where the doubling \
         schedule allows {schedule}:\n{}",
        warnings.len(),
        warnings.join("\n")
    );
    assert!(
        warnings
            .last()
            .expect("a report")
            .contains(&format!("refusals={STORM}")),
        "the last report must carry the running total:\n{}",
        warnings.join("\n")
    );
}

/// The 407 path already has a bound, and this is what proves it is the *log* that is bounded and
/// not just the connection.
///
/// `security.max_auth_failures` exists to make guessing cost a handshake, and the warning per
/// failure is deliberate — it is what a fail2ban rule reads. The property that keeps it from being
/// a flood is that the budget is charged per connection and the connection is closed when it runs
/// out, so the line count per handshake is bounded by a configured number rather than by how many
/// streams the peer feels like opening.
async fn an_authentication_storm_is_bounded_by_the_failure_budget(buffer: &SharedBuffer) {
    const BUDGET: usize = 3;

    let server = TestServer::start_with(&format!(
        "{}\n[security]\nmax_auth_failures = {BUDGET}\n",
        auth_section(&[(USER, PASSWORD)])
    ))
    .await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    // Every one of these is a wrong guess, sent once the one before it has been answered, so no two
    // are in flight. The guess that spends the budget is answered by closing the connection instead
    // of a 407.
    let mut answered = 0;
    for _ in 0..STORM {
        let request = authorized_connect(PROHIBITED, USER, "wrong-password");
        let Ok(mut stream) = client.send.send_request(request).await else {
            break;
        };
        let Ok(Ok(response)) = tokio::time::timeout(TIMEOUT, stream.recv_response()).await else {
            break;
        };
        assert_eq!(response.status, Status::PROXY_AUTHENTICATION_REQUIRED);
        answered += 1;
    }
    assert_eq!(
        answered,
        BUDGET - 1,
        "every guess before the one that spends the budget is answered with a 407"
    );

    let failures = buffer.lines_since(mark, &[" WARN ", "authentication failed"]);
    assert_eq!(
        failures.len(),
        BUDGET,
        "the failure budget is {BUDGET}, so a connection writes {BUDGET} warnings \
         about it; got {}:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Concurrent wrong-credentials CONNECT requests on a single connection cannot bypass the failure
/// budget or emit multiple connection-close warnings (`Q1-B1`).
async fn a_concurrent_authentication_storm_is_bounded_by_the_failure_budget(buffer: &SharedBuffer) {
    const BUDGET: usize = 5;
    const CONCURRENT: usize = 16;

    let server = TestServer::start_with(&format!(
        "{}\n[security]\nmax_auth_failures = {BUDGET}\n",
        auth_section(&[(USER, PASSWORD)])
    ))
    .await;
    let mut client = H3Client::connect(&server).await;
    let remote = format!("remote={}", client.local_addr());
    let mark = buffer.mark();

    let mut streams = Vec::with_capacity(CONCURRENT);
    for _ in 0..CONCURRENT {
        let request = authorized_connect(PROHIBITED, USER, "wrong-password");
        match client.send.send_request(request).await {
            Ok(stream) => streams.push(stream),
            Err(_) => break,
        }
    }
    for mut stream in streams {
        let _ = tokio::time::timeout(TIMEOUT, stream.recv_response()).await;
    }

    let _ = buffer
        .wait_for_own_line(mark, client.local_addr(), &["log_id=\"4fmkbtxl\""])
        .await;
    let _ = tokio::time::timeout(TIMEOUT, client.quic.closed()).await;

    let failures = buffer.lines_since(mark, &["log_id=\"3gmzhaq7\"", &remote]);
    assert!(
        failures.len() <= BUDGET,
        "concurrent storm of {CONCURRENT} bad requests bought {} `3gmzhaq7` warnings, \
         exceeding budget {BUDGET}:\n{}",
        failures.len(),
        failures.join("\n")
    );
    let closes = buffer.lines_since(mark, &["log_id=\"4fmkbtxl\"", &remote]);
    assert!(
        closes.len() <= 1,
        "concurrent storm bought {} `4fmkbtxl` close warnings (expected <= 1):\n{}",
        closes.len(),
        closes.join("\n")
    );
}

/// The closing line records its error with `Display`, which escapes nothing — so nothing
/// peer-chosen may be inside it.
///
/// A peer closing a QUIC connection chooses both the error code and a reason phrase, and the reason
/// phrase is arbitrary bytes of its choosing. `%error` on a `WARN` would put them in the journal
/// unescaped: `systemd` splits a service's stdout on `\n`, so a newline in there is a forged
/// journal entry, attributed to this server, from an unauthenticated peer that has done nothing but
/// complete a handshake.
///
/// What keeps that out is `ConnectionError`'s conversion, which keeps the code and drops the peer's
/// prose.
///
/// This drives the *application* close, which is the one a peer can send through quinn's public API
/// and so the one a test can reach. The transport close — frame type 0x1c, whose reason phrase is
/// kept rather than dropped, bounded and escaped instead — needs a hostile QUIC stack to send, so
/// it is pinned in `volto::h3::error`'s own tests against the same conversion.
async fn a_peer_close_reason_never_reaches_the_journal(buffer: &SharedBuffer) {
    /// The bytes a peer would like the journal to carry. The newline is the attack; the rest is
    /// what it would forge.
    const FORGED: &str = "goodbye\nINFO volto: authentication succeeded for admin";

    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    // A code that is not a clean goodbye, so the connection is graded as an error and the line is a
    // WARN rather than the INFO a benign close gets.
    client
        .quic
        .close(quicapi::VarInt::from_u32(0x1234), FORGED.as_bytes());

    // Matched by this connection's remote: the storm before this scenario ends with the server
    // closing its connection with an error, and that connection writes the same line, possibly
    // after this scenario's mark.
    let line = buffer
        .wait_for_own_line(
            mark,
            client.local_addr(),
            &[" WARN ", "connection closed with error"],
        )
        .await;
    assert!(
        !line.contains("goodbye"),
        "the peer's reason phrase reached the journal: {line}"
    );

    let contents = buffer.since(mark);
    assert!(
        !contents.contains("authentication succeeded"),
        "a peer forged a log line through a close reason:\n{contents}"
    );
}

/// The same rule at the other door: a close that lands *during* the handshake.
///
/// The conversion the scenario above pins is reached only by a connection this server already has.
/// A peer that closes before the handshake completes never gets there: `quinn`'s error goes
/// straight onto `volto::quic`'s failure line, and its `Display` prints the reason phrase the peer
/// wrote, unbounded and unescaped.
///
/// A TLS alert is how a test reaches that door without a hostile QUIC stack: the client below
/// refuses the server's certificate with an error of its own choosing, `rustls` sends the alert
/// while the server is still handshaking, and the alert's description travels in the
/// CONNECTION_CLOSE reason phrase. So the bytes asserted on here are the client's, sent before it
/// has proved anything at all -- which is exactly the peer this bound exists for.
///
/// Unlike the application close above, the phrase is *kept* rather than dropped: what a peer's QUIC
/// stack says about a failed handshake is worth reading. What it may not do is arrive whole, or
/// with a newline still in it.
async fn a_handshake_close_reason_never_forges_a_line(buffer: &SharedBuffer) {
    /// The bytes a peer would like the journal to carry. The newline is the attack; `for admin` is
    /// the tail past the 32-byte bound.
    const FORGED: &str = "goodbye\nINFO volto: authentication succeeded for admin";

    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let mark = buffer.mark();

    let endpoint = endpoint_refusing_the_certificate(FORGED);
    common::finish_connect(&endpoint, server.addr)
        .await
        .expect_err("a client that refuses the certificate cannot complete the handshake");

    let line = buffer
        .wait_for_line(mark, &[" DEBUG ", "QUIC handshake failed"])
        .await;
    // The 32-byte head is `unexpected error: goodbye\nINFO v` (rustls puts the 18-byte prefix in
    // front), so the newline and the start of the forged line survive the cut. They must arrive
    // escaped: a backslash and an `n`.
    assert!(
        line.contains(r"goodbye\nINFO v"),
        "the head of the peer's phrase must survive, with its newline escaped: {line}"
    );
    // An unescaped newline would start a line of the peer's own, which is the forged entry. Every
    // line the subscriber writes starts with its timestamp.
    let contents = buffer.since(mark);
    for written in contents.lines() {
        assert!(
            written
                .as_bytes()
                .get(..4)
                .is_some_and(|year| year.iter().all(u8::is_ascii_digit))
                && written.as_bytes().get(10) == Some(&b'T'),
            "a peer forged a journal entry through a handshake close reason: \
             {written:?} in\n{contents}"
        );
    }
    assert!(
        !contents.contains("for admin"),
        "the whole of the peer's prose reached the journal; only a bounded head \
         of it may:\n{contents}"
    );
}

/// A client endpoint that refuses every certificate, with `detail` as its reason.
///
/// The reason is what makes this a probe rather than a connectivity test: `rustls` puts its error
/// text into the alert it sends, `quinn` puts the alert description into the CONNECTION_CLOSE
/// reason phrase, and the server reads `detail` off the wire without having accepted anything.
fn endpoint_refusing_the_certificate(detail: &'static str) -> quicapi::Endpoint {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = RefuseWith {
        detail,
        schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
    };

    let mut crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];

    endpoint_from(crypto, None)
}

/// The verifier behind [`endpoint_refusing_the_certificate`].
///
/// The signature schemes are the provider's own: an empty list would be refused by the *server*
/// while choosing one, which is a different failure than the one under test.
#[derive(Debug)]
struct RefuseWith {
    detail: &'static str,
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for RefuseWith {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Err(rustls::Error::General(self.detail.to_owned()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // TLS 1.3 only, and the certificate is refused before any signature is reached either way.
        Err(rustls::Error::General(self.detail.to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(self.detail.to_owned()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// The baseline every bound above is measured against: a tunnel is worth one line, and a peer that
/// opens tunnels is *meant* to be able to write one line each.
///
/// A CONNECT-UDP session is the cheapest of them — the target is never contacted, only bound and
/// connected — so this is the floor on what an authorised client costs the journal. It is
/// deliberately not bounded: an access log that drops records is not an access log. Pinned so that
/// the number is a decision somebody made rather than an accident, and so a second line per session
/// cannot be added without this saying so.
async fn a_udp_session_costs_exactly_one_line(buffer: &SharedBuffer) {
    const SESSIONS: usize = 8;

    let mut server = TestServer::start_with(&format!(
        "{}\n{ALLOW_PRIVATE}",
        auth_section(&[(USER, PASSWORD)])
    ))
    .await;
    let closed = closed_udp_address().await;
    let mut client = H3Client::connect(&server).await;
    let mark = buffer.mark();

    for _ in 0..SESSIONS {
        let mut request = connect_udp_request(server.addr, &closed.ip().to_string(), closed.port());
        authorize(&mut request, &basic_credentials(USER, PASSWORD));
        let (response, mut stream) = common::send_and_respond(&mut client, request).await;
        assert_eq!(response.status, Status::OK);
        close_and_drain(&mut stream).await;
    }

    // Every session has ended on the wire, but its task may still be writing its last lines. A
    // shutdown closes this connection only once no request task is left on it, so its closing line
    // is the fence after which every line a session writes, at its start or at its end, is in the
    // buffer.
    server.shutdown();
    buffer
        .wait_for_line(mark, &[" INFO ", "connection closed", "reason=\"drained\""])
        .await;
    // The line says the server has closed, not that this client has read what the server sent
    // before the close, so the client waits for the close rather than being dropped here.
    client.closed_by_server().await;
    server.wait_until_stopped(STOP_TIMEOUT).await;

    // Every INFO line in the window, less the ones the connection and the server write for
    // themselves, named by their permanent `log_id`s: the connection's opening and closing lines,
    // the shutdown's three, and the drain's own line, written when a session task was still running
    // at the signal. What is left is what the sessions cost.
    const NOT_A_SESSION: [&str; 6] = [
        "log_id=\"7l4svyo3\"",
        "log_id=\"8ro19wv6\"",
        "log_id=\"7x7xt92f\"",
        "log_id=\"2rquy1sk\"",
        "log_id=\"85kda9tt\"",
        "log_id=\"2l3q6ors\"",
    ];
    let session_lines: Vec<String> = buffer
        .lines_since(mark, &[" INFO "])
        .into_iter()
        .filter(|line| !NOT_A_SESSION.iter().any(|id| line.contains(id)))
        .collect();
    assert_eq!(
        session_lines.len(),
        SESSIONS,
        "one line per session is the access log; more than one is amplification:\n{}",
        session_lines.join("\n")
    );
    assert!(
        session_lines
            .iter()
            .all(|line| line.contains("udp session established")),
        "the one line a session costs is its access-log line:\n{}",
        session_lines.join("\n")
    );
}

/// What quinn-proto 0.11.19 writes at WARN, once for each decrypted Initial of a connection still
/// in its handshake whose token differs from the token of the connection's first Initial
/// (`connection/mod.rs`, the server side of `handle_packet`). The packet is then dropped.
const INVALID_TOKEN: &str = "discarding Initial with invalid retry token";

/// Initials with a wrong token per probe. A power of two, so the last one is one the doubling
/// schedule writes and its count can be asserted.
const BAD_INITIALS: usize = 256;

/// Initials in one datagram: one datagram of the probe carries this many WARNs before the fix.
const INITIALS_PER_DATAGRAM: usize = 16;

/// At the shipped `info`, a dependency's WARN that a peer buys with one small Initial is written
/// at its 1st, 2nd, 4th ... occurrence, and each line written says how many there were.
///
/// The peer is the audit's (F1): it sends one first flight, never a Handshake packet, so the
/// server's connection stays in its handshake, and then Initials of 49 bytes under the first
/// flight's keys, to the server's connection ID, with a token. Before the sampling each of them
/// was one WARN line, so the journal's allowance of a service was a few hundred kilobytes of a
/// peer's traffic.
#[tokio::test]
async fn a_dependency_line_a_peer_buys_per_packet_is_sampled() {
    let lines = invalid_token_lines("info", |lines| {
        lines
            .iter()
            .any(|line| maybe_field(line, "occurrences") == Some("256"))
    })
    .await;

    let schedule = usize::try_from(BAD_INITIALS.ilog2()).expect("a small count") + 1;
    let counts: Vec<u64> = lines
        .iter()
        .map(|line| numeric_field(line, "occurrences"))
        .collect();
    let expected: Vec<u64> = (0..schedule).map(|power| 1 << power).collect();
    assert_eq!(
        counts,
        expected,
        "{BAD_INITIALS} Initials with a wrong token bought {} WARN lines, where the doubling \
         schedule allows {schedule}, each with its count:\n{}",
        lines.len(),
        lines.join("\n")
    );
}

/// The control of the probe above, and the rule for an operator diagnosing the dependency: with
/// its target named at DEBUG, every one of its WARNs is written, without a count.
///
/// This is what the probe above measured before the sampling: one line for each Initial. A probe
/// that wrote no line at all would pass the test above by writing nothing; this one shows each
/// packet reaches the line.
#[tokio::test]
async fn a_dependency_named_at_debug_writes_every_line() {
    let lines = invalid_token_lines("info,quinn_proto=debug", |lines| {
        lines.len() >= BAD_INITIALS
    })
    .await;

    assert_eq!(
        lines.len(),
        BAD_INITIALS,
        "an operator who asked for the dependency's DEBUG lines gets each of its WARNs:\n{}",
        lines.join("\n")
    );
    assert!(
        lines
            .iter()
            .all(|line| maybe_field(line, "occurrences").is_none()),
        "a line written whole carries no count:\n{}",
        lines.join("\n")
    );
}

/// The lines a connection writes before it has authenticated draw on one budget for the process,
/// and the lines of a connection that has authenticated never do (audit 33 F2).
///
/// The budget is spent for an hour before the first connection, so each such line is withheld
/// whatever time the test takes. One failure is allowed, and four connections are made:
/// - `stranger` never authenticates and spends its failure: its handshake line, the failure, the
///   close for it and its closing line are withheld;
/// - `silent` never authenticates and closes: its handshake line and closing line are withheld;
/// - `failing` authenticates and then spends its failure: its handshake line is withheld, and the
///   failure, the close for it and its closing line are written;
/// - `member` authenticates and closes: its handshake line is withheld, and its closing line is
///   written.
///
/// The server is stopped before the summary, so every closing line has been written by then. One
/// summary counts the eight lines withheld, each under its id.
#[tokio::test]
async fn lines_before_authentication_are_withheld_past_the_budget() {
    keep_two_dispatchers();
    let buffer = SharedBuffer::default();
    let (subscriber, filter) =
        volto::subscriber::level_subscriber("info", buffer.clone()).expect("the level is valid");
    // This thread's default for the rest of the test. The runtime is current-thread, so the
    // server's tasks run here too.
    let _default = tracing::subscriber::set_default(subscriber);
    let withheld = filter.withheld();
    withheld.spend_for(std::time::Duration::from_secs(3600));

    let mut server = TestServer::start_with(&format!(
        "{}\n[security]\nmax_auth_failures = 1\n",
        auth_section(&[(USER, PASSWORD)])
    ))
    .await;
    let wrong = || authorized_connect(PROHIBITED, USER, "wrong-password");
    let right = || authorized_connect(PROHIBITED, USER, PASSWORD);
    let goodbye = |client: &H3Client| client.quic.close(quicapi::VarInt::from_u32(0x100), b"");

    let mut stranger = H3Client::connect(&server).await;
    assert_eq!(answer(&mut stranger, wrong()).await, None);

    let silent = H3Client::connect(&server).await;
    goodbye(&silent);

    let mut failing = H3Client::connect(&server).await;
    assert_eq!(answer(&mut failing, right()).await, Some(Status::FORBIDDEN));
    assert_eq!(answer(&mut failing, wrong()).await, None);

    let mut member = H3Client::connect(&server).await;
    assert_eq!(answer(&mut member, right()).await, Some(Status::FORBIDDEN));
    goodbye(&member);

    let deadline = Instant::now() + TIMEOUT;
    while server.open_connections() > 0 {
        assert!(Instant::now() < deadline, "the connections did not end");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    server.shutdown();
    server.wait_until_stopped(STOP_TIMEOUT).await;
    withheld.summarise_now();

    let lines = buffer.lines_since(0, &[]);
    let of = |id: &str| -> Vec<&String> {
        let id = format!("log_id=\"{id}\"");
        lines.iter().filter(|line| line.contains(&id)).collect()
    };
    let failing_remote = failing.local_addr().to_string();
    let member_remote = member.local_addr().to_string();
    let from = |line: &str, remote: &str| maybe_field(line, "remote") == Some(remote);
    assert!(of("7l4svyo3").is_empty(), "{lines:#?}");
    for id in ["3gmzhaq7", "4fmkbtxl", "9pds6tk6"] {
        let written = of(id);
        assert!(
            written.len() == 1 && from(written[0], &failing_remote),
            "{id} is written for the authenticated connection alone: {lines:#?}"
        );
    }
    let closed = of("8ro19wv6");
    assert!(
        closed.len() == 1 && from(closed[0], &member_remote),
        "8ro19wv6 is written for the authenticated connection alone: {lines:#?}"
    );
    assert!(
        maybe_field(closed[0], "auth_count").is_some(),
        "{}",
        closed[0]
    );

    let summaries = of("q2piagmb");
    assert_eq!(summaries.len(), 1, "{lines:#?}");
    let summary = summaries[0];
    for (field, count) in [
        ("withheld", 8),
        ("withheld_7l4svyo3", 4),
        ("withheld_3gmzhaq7", 1),
        ("withheld_4fmkbtxl", 1),
        ("withheld_8ro19wv6", 1),
        ("withheld_9pds6tk6", 1),
    ] {
        assert_eq!(numeric_field(summary, field), count, "{field}: {summary}");
    }
}

/// The status `client` gets for `request`, or `None` when the stream or the connection ends first.
async fn answer(client: &mut H3Client, request: volto::h3api::Request) -> Option<Status> {
    let mut stream = client.send.send_request(request).await.ok()?;
    let response = tokio::time::timeout(TIMEOUT, stream.recv_response())
        .await
        .ok()?
        .ok()?;
    Some(response.status)
}

/// Runs the F1 peer against a server whose lines go to the subscriber the server installs at
/// `level`, and returns the [`INVALID_TOKEN`] lines once `done` holds for them, or after
/// [`TIMEOUT`].
///
/// The client is a real one behind a relay that carries its datagrams to the server and drops
/// every datagram back, so the server receives a complete first flight and the client never
/// learns enough to send a Handshake packet. The first datagram each way gives the client's first
/// Destination Connection ID, which keys every client Initial (RFC 9001 §5.2), and the server's
/// connection ID. The Initials with a token are then sent from the relay's socket, the address the
/// server has for the client.
async fn invalid_token_lines(level: &str, done: impl Fn(&[String]) -> bool) -> Vec<String> {
    keep_two_dispatchers();
    let buffer = SharedBuffer::default();
    let (subscriber, _filter) =
        volto::subscriber::level_subscriber(level, buffer.clone()).expect("the level is valid");
    // This thread's default for the rest of the test. The runtime is current-thread, so the
    // server's tasks, quinn's endpoint and connection drivers among them, run here too.
    let _default = tracing::subscriber::set_default(subscriber);

    let server = TestServer::start_with(ALLOW_PRIVATE).await;
    let firsts: Arc<Mutex<[Option<Vec<u8>>; 2]>> = Arc::default();
    let relay = udp_relay(server.addr, {
        let firsts = firsts.clone();
        move |leg, datagram| {
            let mut firsts = firsts.lock().expect("lock");
            let (slot, fate) = match leg {
                Leg::FromClient => (0, Relayed::Forward),
                Leg::FromServer => (1, Relayed::Drop),
            };
            firsts[slot].get_or_insert_with(|| datagram.to_vec());
            fate
        }
    })
    .await;

    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let _connecting = endpoint
        .connect(relay.addr, "localhost")
        .expect("the client starts its handshake");
    let deadline = Instant::now() + TIMEOUT;
    let [client_first, server_first] = loop {
        if let [Some(client), Some(server)] = &*firsts.lock().expect("lock") {
            break [client.clone(), server.clone()];
        }
        assert!(
            Instant::now() < deadline,
            "the server did not answer the first flight"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    relay.task.abort();

    let (original, client_cid) = long_header_ids(&client_first);
    let (_, server_cid) = long_header_ids(&server_first);
    let crypto = nameless_crypto();
    let keys = crypto
        .initial_keys(QUIC_V1, &ConnectionId::new(original))
        .expect("Initial keys for QUIC v1");

    let numbers: Vec<u16> = (0..BAD_INITIALS)
        .map(|index| 1000 + u16::try_from(index).expect("a few hundred packets"))
        .collect();
    for chunk in numbers.chunks(INITIALS_PER_DATAGRAM) {
        let datagram: Vec<u8> = chunk
            .iter()
            .flat_map(|&number| tokened_initial(&keys, server_cid, client_cid, number))
            .collect();
        relay
            .socket
            .send_to(&datagram, server.addr)
            .await
            .expect("send the Initials");
    }

    let deadline = Instant::now() + TIMEOUT;
    loop {
        let lines = buffer.lines_since(0, &[" WARN ", INVALID_TOKEN]);
        if done(&lines) {
            // Long enough for a line the server writes after the one awaited to land, which a
            // count asserted on would miss.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            return buffer.lines_since(0, &[" WARN ", INVALID_TOKEN]);
        }
        if Instant::now() >= deadline {
            return lines;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// The QUIC version this server speaks.
const QUIC_V1: u32 = 0x0000_0001;

/// The Destination and Source Connection IDs of the long-header packet `datagram` starts with
/// (RFC 9000 §17.2), which header protection leaves in the clear.
fn long_header_ids(datagram: &[u8]) -> (&[u8], &[u8]) {
    let dcid_len = usize::from(datagram[5]);
    let dcid = &datagram[6..6 + dcid_len];
    let scid_len = usize::from(datagram[6 + dcid_len]);
    let scid = &datagram[7 + dcid_len..7 + dcid_len + scid_len];
    (dcid, scid)
}

/// A client Initial to `dcid` from `scid` with a one-byte token, packet number `number` in two
/// bytes, and a PING frame padded to the four bytes header protection needs, sealed with `keys`:
/// 49 bytes with eight-byte connection IDs.
fn tokened_initial(keys: &quicapi::crypto::Keys, dcid: &[u8], scid: &[u8], number: u16) -> Vec<u8> {
    /// Packet number length 2, encoded as 1 in the two low bits of the first byte.
    const FIRST_BYTE: u8 = 0xc1;
    const PAYLOAD: usize = 4;
    let tag = keys.packet.remote.tag_len();

    let mut packet = vec![FIRST_BYTE];
    packet.extend_from_slice(&QUIC_V1.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).expect("a legal connection id"));
    packet.extend_from_slice(dcid);
    packet.push(u8::try_from(scid.len()).expect("a legal connection id"));
    packet.extend_from_slice(scid);
    packet.extend_from_slice(&[1, 0x5a]); // a one-byte token
    let length = u16::try_from(2 + PAYLOAD + tag).expect("a short packet");
    packet.extend_from_slice(&(0x4000 | length).to_be_bytes());
    let number_offset = packet.len();
    packet.extend_from_slice(&number.to_be_bytes());
    let header_len = packet.len();
    packet.push(0x01); // PING
    packet.resize(header_len + PAYLOAD + tag, 0); // PADDING, then room for the tag

    keys.packet
        .remote
        .encrypt(u64::from(number), &mut packet, header_len);
    keys.header.remote.encrypt(number_offset, &mut packet);
    packet
}

/// Keeps two dispatchers registered for the life of the process, so that a line another thread
/// reaches first is not lost to a thread's own subscriber.
///
/// tracing caches, per line, whether any subscriber wants it. While at most one dispatcher is
/// registered, tracing-core 0.1.36 takes that answer from the default of the thread that reaches
/// the line first (`Rebuilder::JustOne` in its `callsite.rs`), without a lock. With two or more
/// registered, it asks every registered dispatcher, under the lock a new one registers with.
fn keep_two_dispatchers() {
    static KEPT: OnceLock<[tracing::Dispatch; 2]> = OnceLock::new();
    KEPT.get_or_init(|| {
        [(); 2].map(|()| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()))
    });
}
