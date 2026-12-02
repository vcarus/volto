//! Every inbound request must be logged at DEBUG, with credentials redacted.
//!
//! This is how Surge's actual wire behaviour will be established on first
//! contact — which header it carries credentials in, which URI template it uses
//! for CONNECT-UDP — so the logging is a deliverable in its own right, not a
//! debugging aid. Without a subscriber installed the logging code short-circuits
//! and never runs, hence this dedicated test binary with a capturing subscriber.
//!
//! The tension this test pins down: the header *name* and the auth scheme must
//! survive, because that is the evidence decision D3 is waiting for, while the
//! credential itself must not reach the log at all.
//!
//! The second half of the test is about the other DEBUG line a request can
//! produce -- the one naming an unimplemented `:protocol`. That token is the
//! peer's bytes, and it must be an RFC 9110 §5.6.2 token, so a
//! newline in one is refused before anything is logged. Both halves of that are
//! asserted: the refusal, and the line the token that *is* a token still draws.

mod common;

use common::rawstream::H3_MESSAGE_ERROR;
use common::{
    H3Client, SharedBuffer, TIMEOUT, TestServer, assert_peer_reset, closed_address,
    connect_request, respond_to,
};

#[tokio::test]
async fn inbound_requests_are_logged_with_every_header() {
    let buffer = SharedBuffer::shared("volto=debug");

    let server = TestServer::start().await;
    // Nothing needs to be listening: the request is logged before we dial out.
    let target = closed_address().await;
    let mut client = H3Client::connect(&server).await;

    let mut request = connect_request(&target.to_string());
    request.fields.append(
        "authorization",
        common::field_value("Basic dXNlcjE6c2VjcmV0"),
    );
    request
        .fields
        .append("x-volto-probe", common::field_value("surge-behaviour"));

    // Once the response is in, the request has certainly been logged. The
    // closed target makes the answer a 200 and a reset, or the reset alone
    // when it overtakes the 200 (D135), so either ending is the response.
    let mut stream = client
        .send
        .send_request(request)
        .await
        .expect("send the request");
    let answer = tokio::time::timeout(TIMEOUT, stream.recv_response())
        .await
        .expect("the request is answered");
    if let Err(error) = answer {
        assert_eq!(
            volto::h3api::peer_reset_code(&error),
            Some(volto::h3api::Code::H3_CONNECT_ERROR.value()),
            "a reset in place of the response is the failed connect: {error:?}"
        );
    }

    let logged = buffer.contents();

    // Every field is asserted on the request's own line. The target is a closed
    // address, so the failed dial logs the same authority on lines of its own,
    // and a check against the whole log would pass on those.
    let line = logged
        .lines()
        .find(|line| line.contains("inbound request") && line.contains("method=CONNECT"))
        .unwrap_or_else(|| panic!("no inbound request line for the CONNECT; log was:\n{logged}"));
    assert!(
        line.contains(&format!("authority=Some(\"{target}\")")),
        "the authority must be logged; line was:\n{line}"
    );
    // `:protocol` is absent on a classic CONNECT, and that must be visible
    // rather than omitted: it is what distinguishes a TCP tunnel request.
    assert!(line.contains("protocol=None"), "line was:\n{line}");

    // The credential header still has to appear (D3 is open), but its value
    // must not.
    assert!(
        line.contains("authorization: Basic <redacted 16 bytes>"),
        "the credential header must be logged with its scheme and a redacted \
         value; line was:\n{line}"
    );
    assert!(
        !logged.contains("dXNlcjE6c2VjcmV0"),
        "the credential must not appear anywhere in the log; log was:\n{logged}"
    );
    // Non-credential headers are unaffected: they are the other half of what this
    // log exists for.
    assert!(
        line.contains("x-volto-probe: surge-behaviour"),
        "arbitrary headers must be logged; line was:\n{line}"
    );

    // A token carrying a newline is not an RFC 9110 §5.6.2 token, so the
    // request is malformed and reset before anything is logged.
    let mut forgery = connect_request(&target.to_string());
    forgery.scheme = Some("https".into());
    forgery.path = Some("/".into());
    forgery.protocol = Some("x\nWARN volto - forged".into());

    let mut stream = client
        .send
        .send_request(forgery)
        .await
        .expect("send a :protocol that is not a token");
    let error = tokio::time::timeout(TIMEOUT, stream.recv_response())
        .await
        .expect("the server must answer promptly")
        .expect_err("a :protocol that is not a token must be refused as malformed");
    assert_peer_reset(&error, H3_MESSAGE_ERROR);

    let logged = buffer.contents();
    assert!(
        !logged.contains("forged"),
        "a refused :protocol reaches no log line at all; log was:\n{logged}"
    );

    // The DEBUG line an unimplemented `:protocol` draws is still reachable, by a
    // value that is a token: it is the other half of what this log exists for,
    // and a malformed verdict must not have swallowed it.
    let mut unimplemented = connect_request(&target.to_string());
    unimplemented.scheme = Some("https".into());
    unimplemented.path = Some("/".into());
    unimplemented.protocol = Some("connect-ip".into());
    let _ = respond_to(&mut client, unimplemented).await;

    // The request's own `inbound request` line names the token too, so the
    // check is made on the refusal's line.
    let logged = buffer.contents();
    let line = logged
        .lines()
        .find(|line| line.contains("unsupported :protocol"))
        .unwrap_or_else(|| {
            panic!("an unimplemented :protocol must draw its own line; log was:\n{logged}")
        });
    assert!(
        line.contains("protocol=\"connect-ip\""),
        "and that line must name the token; line was:\n{line}"
    );
}
