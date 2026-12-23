//! A panic in each of the nine callbacks, on real loopback connections between this crate's server
//! and this crate's client: the handshake fails on the side that panicked, with [`panic_error`],
//! the peer is told `internal_error`, the test process goes on, and the next handshake between the
//! same two endpoints, on the same configurations, completes.
//!
//! The panic is made by [`trip`], which the boundary calls in test builds only. Both endpoints run
//! on the test's own thread (`tokio::test` is single-threaded), so the trigger is a thread-local
//! and no other test sees it.

use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_sys as sys;

use super::super::client::{ClientSettings, client_config};
use super::super::server::{Builder, Chain, KeyLog};
use super::super::session::{lock, shared};
use super::super::{ProbeSession, probe_server_config};
use super::{Callback, ended_on_panic, panic_error};
use crate::names::Names;
use crate::quicapi;
use crate::quicapi::crypto;
use crate::tls::Pair;

/// The ceiling on any one handshake here. Loopback handshakes take milliseconds; this only fails a
/// test that hangs.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The side of a handshake a callback runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Server,
    Client,
}

thread_local! {
    /// The callback, and the side, whose next call on this thread panics. Taken when it fires.
    static TRIP: Cell<Option<(Callback, Side)>> = const { Cell::new(None) };
}

/// Panics if `callback` on `ssl` is the one [`TRIP`] names, while holding the lock of the session's
/// `Shared`, so that the panic also poisons that mutex.
///
/// # Safety
///
/// `ssl` must be a valid SSL.
pub(super) unsafe fn trip(ssl: *const sys::SSL, callback: Callback) {
    // SAFETY: per the function contract; the getter only reads.
    let side = if unsafe { sys::SSL_is_server(ssl) } == 1 {
        Side::Server
    } else {
        Side::Client
    };
    if TRIP.get() != Some((callback, side)) {
        return;
    }
    TRIP.set(None);
    // SAFETY: per the function contract.
    let _held = unsafe { shared(ssl) }.map(lock);
    panic!("the test's panic in {callback:?} on the {side:?} side");
}

/// A certificate for `localhost` and its key, as DER.
struct Identity {
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn identity() -> Identity {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate a certificate");
    Identity {
        cert: issued.cert.der().to_vec(),
        key: issued.signing_key.serialize_der(),
    }
}

/// This crate's server on `id`, whose second SNI gate admits `localhost` alone and whose keylog
/// writes to `/dev/null`, so that all three server callbacks run.
fn server(id: &Identity) -> quicapi::Endpoint {
    let null = std::fs::OpenOptions::new()
        .append(true)
        .open("/dev/null")
        .expect("open /dev/null");
    let config = Builder {
        names: Names::new(&["localhost".to_owned()]),
        keylog: Some(KeyLog::to_file(null)),
        ..Builder::new(
            vec![Chain::from_der(Pair::Classical, &[&id.cert], &id.key)],
            None,
        )
    }
    .build()
    .expect("build the server");
    let config = quicapi::ServerConfig::with_crypto(Arc::new(config));
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("bind address");
    quicapi::Endpoint::server(config, bind).expect("server endpoint")
}

/// A client endpoint whose configuration is this crate's client, pinned to `id`'s certificate.
fn client(id: &Identity) -> quicapi::Endpoint {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &id.cert);
    let pin = digest.as_ref().try_into().expect("32 bytes");
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("bind address");
    let mut endpoint = quicapi::Endpoint::client(bind).expect("client endpoint");
    endpoint.set_default_client_config(
        client_config(ClientSettings::new(pin)).expect("a client configuration"),
    );
    endpoint
}

/// What one handshake gave each end.
struct Ends {
    client: Result<quicapi::Connection, quicapi::ConnectionError>,
    server: Result<quicapi::Connection, quicapi::ConnectionError>,
}

/// Runs one handshake from `client` to `server` that sends `name` as SNI, with [`TRIP`] armed for
/// `trip` once the client's ClientHello is written.
async fn handshake(
    server: &quicapi::Endpoint,
    client: &quicapi::Endpoint,
    name: &str,
    trip: Option<(Callback, Side)>,
) -> Ends {
    let accepting = {
        let server = server.clone();
        tokio::spawn(async move {
            let incoming = server.accept().await.expect("the endpoint accepts");
            incoming.await
        })
    };
    let addr = server.local_addr().expect("server address");
    let connecting = client.connect(addr, name).expect("start connecting");
    TRIP.set(trip);
    let client = tokio::time::timeout(TIMEOUT, connecting)
        .await
        .expect("the client's handshake ended in time");
    let server = tokio::time::timeout(TIMEOUT, accepting)
        .await
        .expect("the server's handshake ended in time")
        .expect("the accept task");
    assert_eq!(TRIP.get(), None, "the armed callback ran and panicked");
    Ends { client, server }
}

/// Checks that the handshake of `ends` completed on both sides.
fn both_complete(ends: Ends) {
    ends.client.expect("the handshake completes on the client");
    ends.server.expect("the handshake completes on the server");
}

/// Whether `error` is the peer's close with `internal_error`, which is what a peer reads of a
/// handshake a panic ended.
fn closed_with_internal_error(error: &quicapi::ConnectionError) -> bool {
    matches!(
        error,
        quicapi::ConnectionError::ConnectionClosed(close) if close.error_code == panic_error().code
    )
}

/// Makes `callback` panic on `side` in one handshake, which fails, and then runs a second handshake
/// between the same endpoints, which completes.
///
/// `first_name` is the SNI of the first handshake. A name off the server's list makes the server
/// send an alert, which `on_send_alert` needs to run at all.
async fn panic_then_complete(callback: Callback, side: Side, first_name: &str) {
    let id = identity();
    let (server, client) = (server(&id), client(&id));

    let ends = handshake(&server, &client, first_name, Some((callback, side))).await;
    let (ours, theirs) = match side {
        Side::Server => (ends.server.err(), ends.client.err()),
        Side::Client => (ends.client.err(), ends.server.err()),
    };
    let ours = ours.expect("the side that panicked fails its handshake");
    assert!(
        ended_on_panic(&ours),
        "{callback:?} on the {side:?} side: {ours}"
    );
    assert!(ours.to_string().contains(super::PANIC_REASON), "{ours}");
    let theirs = theirs.expect("the peer fails its handshake");
    assert!(
        closed_with_internal_error(&theirs),
        "{callback:?} on the {side:?} side, the peer: {theirs}"
    );

    let ends = handshake(&server, &client, "localhost", None).await;
    both_complete(ends);
}

#[tokio::test]
async fn a_panic_in_select_alpn_ends_one_handshake() {
    panic_then_complete(Callback::SelectAlpn, Side::Server, "localhost").await;
}

#[tokio::test]
async fn a_panic_in_judge_client_hello_ends_one_handshake() {
    panic_then_complete(Callback::JudgeClientHello, Side::Server, "localhost").await;
}

/// libssl reads nothing back from the keylog callback and goes on; the session's mark alone fails
/// the handshake.
#[tokio::test]
async fn a_panic_in_on_keylog_ends_one_handshake() {
    panic_then_complete(Callback::Keylog, Side::Server, "localhost").await;
}

#[tokio::test]
async fn a_panic_in_check_pin_ends_one_handshake() {
    panic_then_complete(Callback::CheckPin, Side::Client, "localhost").await;
}

#[tokio::test]
async fn a_panic_in_on_read_secret_ends_one_handshake_on_either_side() {
    panic_then_complete(Callback::ReadSecret, Side::Server, "localhost").await;
    panic_then_complete(Callback::ReadSecret, Side::Client, "localhost").await;
}

#[tokio::test]
async fn a_panic_in_on_write_secret_ends_one_handshake_on_either_side() {
    panic_then_complete(Callback::WriteSecret, Side::Server, "localhost").await;
    panic_then_complete(Callback::WriteSecret, Side::Client, "localhost").await;
}

/// On the client the panic falls on its Finished, since the trigger is armed after the ClientHello.
#[tokio::test]
async fn a_panic_in_on_handshake_data_ends_one_handshake_on_either_side() {
    panic_then_complete(Callback::HandshakeData, Side::Server, "localhost").await;
    panic_then_complete(Callback::HandshakeData, Side::Client, "localhost").await;
}

#[tokio::test]
async fn a_panic_in_on_flush_flight_ends_one_handshake_on_either_side() {
    panic_then_complete(Callback::FlushFlight, Side::Server, "localhost").await;
    panic_then_complete(Callback::FlushFlight, Side::Client, "localhost").await;
}

/// The server sends an alert for a name off its list, and the peer is told `internal_error` rather
/// than `unrecognized_name`, since the session ends the connection with [`panic_error`].
#[tokio::test]
async fn a_panic_in_on_send_alert_ends_one_handshake() {
    panic_then_complete(Callback::SendAlert, Side::Server, "other.example").await;
}

/// A client sends an alert for a certificate that is not the pinned one. Its first handshake goes
/// to a server on another certificate, and its second, on the same client configuration, to one
/// on the pinned certificate.
#[tokio::test]
async fn a_panic_in_on_send_alert_ends_one_handshake_on_the_client() {
    let id = identity();
    let client = client(&id);
    let other = server(&identity());

    let ends = handshake(
        &other,
        &client,
        "localhost",
        Some((Callback::SendAlert, Side::Client)),
    )
    .await;
    let error = ends.client.expect_err("the client fails its handshake");
    assert!(ended_on_panic(&error), "{error}");
    let error = ends.server.expect_err("the server fails its handshake");
    assert!(closed_with_internal_error(&error), "{error}");

    let ends = handshake(&server(&id), &client, "localhost", None).await;
    both_complete(ends);
}

/// A panic while the client writes its ClientHello, inside `start_session`, fails the connection
/// attempt before anything is sent, with the reason. The next attempt completes.
#[tokio::test]
async fn a_panic_while_the_client_hello_is_written_fails_the_attempt() {
    let id = identity();
    let (server, client) = (server(&id), client(&id));
    let addr = server.local_addr().expect("server address");

    TRIP.set(Some((Callback::HandshakeData, Side::Client)));
    let refused = client.connect(addr, "localhost").err();
    assert_eq!(TRIP.get(), None, "the armed callback ran and panicked");
    assert!(
        matches!(refused, Some(quicapi::ConnectError::EndpointStopping)),
        "{refused:?}"
    );

    let ends = handshake(&server, &client, "localhost", None).await;
    both_complete(ends);
}

/// The server's line for a panic is written for [`panic_error`] raised here, and not for the same
/// code and text in a close from the peer.
#[test]
fn only_this_endpoints_panic_error_counts_as_a_panic() {
    let ours = quicapi::ConnectionError::TransportError(panic_error());
    assert!(ended_on_panic(&ours));
    let theirs = quicapi::transport_closed(panic_error().code, super::PANIC_REASON);
    assert!(!ended_on_panic(&theirs));
}

/// Placeholder transport parameters for the sessions driven by hand: max_idle_timeout = 0.
const PARAMS: [u8; 3] = [0x01, 0x01, 0x00];

/// After a panic the session is failed for good, with the state the panic left behind it: the
/// server's flight was queued when `on_flush_flight` panicked, inside the lock of `Shared`, which
/// the panic poisoned. No later call hands the flight over or reports success, and each is answered
/// without a panic of its own.
#[test]
fn a_session_a_callback_panicked_on_fails_every_later_call() {
    let id = identity();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &id.cert);
    let pin = digest.as_ref().try_into().expect("32 bytes");
    let mut client = ProbeSession::client(ClientSettings::new(pin), "localhost", &PARAMS)
        .expect("a client session");
    let hello = client.write().remove(0).1;
    let config = probe_server_config(&id.cert, &id.key, None, None).expect("a server");
    let mut server = ProbeSession::new(config.clone(), &PARAMS).expect("a server session");

    TRIP.set(Some((Callback::FlushFlight, Side::Server)));
    assert!(!server.read(&hello), "the read that panicked fails");
    assert_eq!(TRIP.get(), None, "the armed callback ran and panicked");
    assert!(server.0.shared.is_poisoned(), "the panic held the lock");
    assert!(server.held_bytes() > 0, "the flight is queued");

    assert!(server.write().is_empty(), "no bytes and no keys");
    assert_eq!(
        crypto::Session::read_handshake(&mut server.0, &hello).err(),
        Some(panic_error())
    );
    assert!(crypto::Session::transport_parameters(&server.0).is_err());
    let mut exported = [0; 32];
    assert!(crypto::Session::export_keying_material(&server.0, &mut exported, b"l", b"c").is_err());

    // A new session on the same configuration reads the same ClientHello and answers it.
    let mut next = ProbeSession::new(config, &PARAMS).expect("a server session");
    assert!(next.read(&hello));
    assert!(!next.write().is_empty());
}

/// A panic on the final flight (`on_read_secret` for the 1-RTT read secret) fails the handshake:
/// `handshaking` stays true, `panicked` is set, the error queue is cleared, and no
/// `TLS handshake complete` debug line is emitted.
#[test]
fn a_panic_on_the_final_flight_does_not_complete_the_handshake() {
    let id = identity();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &id.cert);
    let pin = digest.as_ref().try_into().expect("32 bytes");
    let mut client = ProbeSession::client(ClientSettings::new(pin), "localhost", &PARAMS)
        .expect("a client session");
    let hello = client.write().remove(0).1;

    let config = probe_server_config(&id.cert, &id.key, None, None).expect("a server");
    let mut server = ProbeSession::new(config, &PARAMS).expect("a server session");

    assert!(server.read(&hello));
    let mut client_out = Vec::new();
    for (_, bytes) in server.write() {
        assert!(client.read(&bytes));
        client_out.extend(client.write());
    }
    let finished = client_out.remove(0).1;

    let logged = crate::logfmt::captured("volto=debug", || {
        TRIP.set(Some((Callback::ReadSecret, Side::Server)));
        assert!(
            !server.read(&finished),
            "the final read that panicked fails"
        );
    });
    assert_eq!(TRIP.get(), None, "the armed callback ran and panicked");
    assert!(server.panicked());
    assert!(server.is_handshaking(), "handshake must not complete");
    assert!(
        !logged.contains("TLS handshake complete"),
        "must not log completion after panic: {logged}"
    );
    assert_eq!(
        super::super::ffi::error_stack(),
        "no error on the AWS-LC error queue"
    );
}

/// A callback panic during `Session::client`'s initial `SSL_do_handshake` leaves AWS-LC's
/// thread-local error queue empty.
#[test]
fn a_panic_in_client_start_leaves_no_stale_error() {
    let id = identity();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &id.cert);
    let pin = digest.as_ref().try_into().expect("32 bytes");
    let config = super::super::probe::probe_client_config(ClientSettings::new(pin))
        .expect("a client config");
    TRIP.set(Some((Callback::HandshakeData, Side::Client)));
    let err = ProbeSession::client_with_config(config, "localhost", &PARAMS)
        .err()
        .expect("client start fails on callback panic");
    assert_eq!(TRIP.get(), None, "the armed callback ran and panicked");
    assert!(format!("{err:#}").contains(super::PANIC_REASON), "{err:#}");
    assert_eq!(
        super::super::ffi::error_stack(),
        "no error on the AWS-LC error queue"
    );
}
