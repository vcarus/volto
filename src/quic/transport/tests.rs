use super::*;

use std::time::Duration;

use proptest::prelude::*;

use crate::quic::tests::loopback_pair;

/// Renders the built transport parameters for inspection.
///
/// `TransportConfig` has no getters, but its `Debug` prints every field, and asserting on that is
/// enough to pin the values that matter.
fn transport_debug(limits: &crate::config::Limits) -> String {
    format!("{:?}", transport_config(limits).expect("valid limits"))
}

/// The bound that stops one unauthenticated connection from exhausting the host's memory, and the
/// value it is raised to.
///
/// quinn's default is `receive_window: VarInt::MAX`, no aggregate limit;
/// [`INITIAL_CONNECTION_RECEIVE_WINDOW`] has the arithmetic this replaces. The handshake advertises
/// 1 MiB, and an authenticated connection is raised to 16 MiB, which
/// `the_connection_window_is_raised_once_a_request_authenticates` measures on a live connection.
#[test]
fn the_connection_receive_window_is_bounded() {
    let rendered = transport_debug(&crate::config::Limits::default());

    // Anchored on the separator: `stream_receive_window` ends in the same characters, so the bare
    // substring could pass on the wrong field should the two ever hold the same value.
    assert!(
        rendered.contains(", receive_window: 1048576"),
        "the handshake must advertise a 1 MiB aggregate receive window: {rendered}"
    );
    assert_eq!(
        CONNECTION_RECEIVE_WINDOW.into_inner(),
        16 * 1024 * 1024,
        "an authenticated connection must be raised to a 16 MiB window"
    );
    assert!(
        !rendered.contains(&format!("receive_window: {}", u64::from(VarInt::MAX))),
        "the unbounded quinn default must not survive: {rendered}"
    );
}

/// Both windows really reach the transport parameters, so an edit here cannot silently drop them.
#[test]
fn the_stream_and_send_windows_are_set() {
    let rendered = transport_debug(&crate::config::Limits::default());

    assert!(
        rendered.contains("stream_receive_window: 2097152"),
        "the per-stream receive window must stay at 2 MiB, the value the BDP and \
             fairness arithmetic in this module is quoted against: {rendered}"
    );
    assert!(
        rendered.contains("send_window: 10000000"),
        "the outbound send window must stay at 10 MB, the only bound on what we \
             buffer for a client that stops reading: {rendered}"
    );
}

/// The two buffers that used to be inherited really reach the wire.
///
/// Both are held by a peer that has authenticated nothing, so what they are set to is part of what
/// an unauthenticated connection costs; see [`DATAGRAM_RECEIVE_BUFFER`] and [`CRYPTO_BUFFER_SIZE`].
#[test]
fn the_datagram_and_crypto_buffers_are_stated_rather_than_inherited() {
    let rendered = transport_debug(&crate::config::Limits::default());

    assert!(
        rendered.contains(&format!(
            "datagram_receive_buffer_size: Some({DATAGRAM_RECEIVE_BUFFER})"
        )),
        "the inbound datagram buffer must be the pinned 1.25 MB: {rendered}"
    );
    assert!(
        rendered.contains(&format!("crypto_buffer_size: {CRYPTO_BUFFER_SIZE}")),
        "the out-of-order CRYPTO buffer must be the pinned 16 KiB: {rendered}"
    );
}

/// A packet is declared lost by its age and never by how many packets were acknowledged after it;
/// [`LOSS_PACKET_THRESHOLD`] has the measurement.
#[test]
fn a_loss_is_declared_by_age_alone() {
    let rendered = transport_debug(&crate::config::Limits::default());

    assert!(
        rendered.contains(&format!("packet_threshold: {}", u32::MAX)),
        "the packet threshold is not at its maximum: {rendered}"
    );
    assert!(
        rendered.contains("time_threshold: 1.25"),
        "the time threshold is not 5/4: {rendered}"
    );
}

/// A client's transport differs from the server's in the values its doc names, and keeps the
/// server's loss thresholds and send window.
#[test]
fn a_client_takes_the_server_transport_with_its_own_windows_and_timers() {
    let rendered = format!(
        "{:?}",
        client_transport_config(Duration::from_millis(150), false).expect("the client transport")
    );

    for expected in [
        "initial_rtt: 150ms,",
        "max_concurrent_bidi_streams: 0,",
        &format!("max_concurrent_uni_streams: {MAX_PEER_UNI_STREAMS},"),
        ", receive_window: 67108864,",
        "stream_receive_window: 16777216,",
        "max_idle_timeout: Some(30000)",
        "keep_alive_interval: Some(10s)",
        &format!("send_window: {SEND_WINDOW},"),
        &format!("packet_threshold: {},", u32::MAX),
        "time_threshold: 1.25,",
    ] {
        assert!(rendered.contains(expected), "{expected} in {rendered}");
    }
}

/// A client that hears nothing sends its first flight again after three times its initial RTT.
///
/// RFC 9002 §6.2.1 has "PTO = smoothed_rtt + max(4*rttvar, kGranularity) + max_ack_delay", and
/// before a sample the two are the initial RTT and half of it. At 50 ms that is 150 ms. At the
/// default it is a second (§6.2.2: "This results in handshakes starting with a PTO of 1 second"),
/// which the upper bound here excludes.
#[tokio::test]
async fn a_client_that_hears_nothing_sends_again_after_three_initial_rtts() {
    use std::time::Instant;

    use crate::quic::{Datapath, client_endpoint};

    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a socket that answers nothing");
    let address = silent.local_addr().expect("its address");
    let (_, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let client = client_endpoint(
        Some(address),
        client_config,
        Datapath::Socket,
        None,
        false,
        Duration::from_millis(50),
    )
    .expect("a client");
    let _attempt = client.connect(address, "localhost").expect("an attempt");

    let mut datagram = [0; 2048];
    let mut receive = async || {
        tokio::time::timeout(Duration::from_secs(5), silent.recv_from(&mut datagram))
            .await
            .expect("a datagram in time")
            .expect("a datagram");
    };
    receive().await;
    let first = Instant::now();
    // The rest of the first flight arrives with its first datagram, so a datagram a tenth of a
    // second later is a resend.
    let resent = loop {
        receive().await;
        if first.elapsed() >= Duration::from_millis(100) {
            break first.elapsed();
        }
    };
    assert!(
        resent < Duration::from_millis(900),
        "the resend came after {resent:?}, which is the default's wait and not three times 50 ms"
    );
}

/// quinn's own defaults still agree with what this module says about them.
///
/// Both values reaching the wire are set explicitly, so this guards comments, not behaviour.
/// [`SEND_WINDOW`] is pinned at quinn's default, so a moved default would invalidate the pin's own
/// justification. [`STREAM_RECEIVE_WINDOW`] is a deliberate raise, so what is asserted is
/// [`QUINN_DEFAULT_STREAM_RECEIVE_WINDOW`], the number its BDP arithmetic compares 2 MiB to.
#[test]
fn quinn_has_not_moved_the_defaults_we_quote() {
    let rendered = format!("{:?}", quicapi::TransportConfig::default());

    assert!(
        rendered.contains("packet_threshold: 3,") && rendered.contains("time_threshold: 1.125"),
        "a quinn bump changed a loss-detection default: our two constants hold, \
             but their comments call 3 and 9/8 quinn's defaults: {rendered}"
    );
    assert!(
        rendered.contains(&format!("send_window: {SEND_WINDOW}")),
        "a quinn bump changed the default send window: our pin is unaffected, but \
             the comments in this module that call it quinn's default need \
             re-checking: {rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "stream_receive_window: {QUINN_DEFAULT_STREAM_RECEIVE_WINDOW}"
        )),
        "a quinn bump changed the default per-stream receive window: we no longer \
             use it, but STREAM_RECEIVE_WINDOW is justified as a raise above it, so \
             that arithmetic needs re-checking: {rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "datagram_receive_buffer_size: Some({DATAGRAM_RECEIVE_BUFFER})"
        )),
        "a quinn bump changed the default inbound datagram buffer: our pin is \
             unaffected, but it was chosen as a pin at that default, so the choice \
             needs re-making rather than inheriting silently: {rendered}"
    );
    assert!(
        rendered.contains(&format!("crypto_buffer_size: {CRYPTO_BUFFER_SIZE}")),
        "a quinn bump changed the default CRYPTO reassembly buffer: as above, \
             our pin holds and the reason for the number needs re-checking: {rendered}"
    );
}

/// How long one fill may take in all.
const FILL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How often a fill reads the client's frame counters while a write waits.
const POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// Writes on `streams`, opening more of them, until the peer's connection credit is spent, and
/// returns the bytes the peer accepted.
///
/// The receiving side reads nothing, so every byte counted here is held unread by its quinn, which
/// is what a connection receive window bounds.
///
/// The client's own frame counters say when to stop, so a slow machine makes the fill slower and
/// does not end it early. quinn queues DATA_BLOCKED when a write finds the data sent equal to the
/// peer's MAX_DATA, once per limit value, and never for its own send window; one more of them than
/// at the start means the connection credit is spent. One more STREAM_DATA_BLOCKED than when a
/// stream began means that stream's own window is spent, and the fill moves to the next stream. A
/// write that does not resolve wrote nothing, so the poll that interrupts it loses no byte.
async fn fill_unread(client: &quicapi::Connection, streams: &mut Vec<quicapi::SendStream>) -> u64 {
    let chunk = vec![0u8; 64 * 1024];
    let spent = client.stats().frame_tx.data_blocked;
    let fill = async {
        let mut accepted = 0;
        let mut index = 0;
        loop {
            if index == streams.len() {
                let (send, _recv) = client.open_bi().await.expect("open a stream");
                streams.push(send);
            }
            let stream_spent = client.stats().frame_tx.stream_data_blocked;
            loop {
                tokio::select! {
                    written = streams[index].write(&chunk) => {
                        let written = written.expect("the peer must not refuse the stream");
                        accepted += u64::try_from(written).expect("a write length fits in u64");
                    }
                    () = tokio::time::sleep(POLL) => {
                        let frames = client.stats().frame_tx;
                        if frames.data_blocked > spent {
                            return accepted;
                        }
                        if frames.stream_data_blocked > stream_spent {
                            break;
                        }
                    }
                }
            }
            index += 1;
        }
    };
    tokio::time::timeout(FILL_TIMEOUT, fill)
        .await
        .expect("the connection credit must be spent within the fill's time")
}

/// An unauthenticated connection is held to 1 MiB of unread stream data, and the first
/// authentication raises it to 16 MiB.
///
/// The receiving side never reads, which is what a peer achieves on a live server by withholding
/// the first byte of a stream: everything past the gap is held and cannot be read. The numbers are
/// spelled out rather than taken from the constants, so the test pins what reaches the wire.
#[tokio::test]
async fn the_connection_window_is_raised_once_a_request_authenticates() {
    let limits = crate::config::Limits::default();
    let (client, server) = loopback_pair(transport_config(&limits).expect("valid limits")).await;
    let mut streams = Vec::new();

    let before = fill_unread(&client, &mut streams).await;
    assert_eq!(
        before,
        1024 * 1024,
        "a connection that has not authenticated must be held to 1 MiB of unread \
             stream data across all of its streams"
    );

    admit_configured_streams(&server, limits.max_streams_bidi);
    let after = before + fill_unread(&client, &mut streams).await;
    assert_eq!(
        after,
        16 * 1024 * 1024,
        "the first authenticated request must raise the connection window to 16 MiB"
    );
}

/// The gate's three outcomes, and the order they can happen in.
///
/// A fresh gate answers `First` to the request that wins the transition and `Already` to every
/// later one, which is what makes the stream allowance a property of the connection rather than of
/// a request.
#[test]
fn the_first_pass_is_named_once_and_later_ones_are_already() {
    let gate = AuthGate::closed();

    assert_eq!(gate.mark(), MarkOutcome::First);
    assert_eq!(gate.mark(), MarkOutcome::Already);
    assert!(gate.is_open());
}

/// An eviction is terminal: the request that was racing it must not proceed.
///
/// The eviction and the authentication are one compare-and-swap each on the same cell, so whichever
/// wins is the only transition. Here the eviction won, and `mark` has to report that rather than
/// opening the gate.
#[test]
fn an_evicted_gate_cannot_authenticate() {
    let gate = AuthGate::closed();

    assert!(gate.evict(), "the first eviction of a fresh gate wins");
    assert_eq!(
        gate.mark(),
        MarkOutcome::Evicted,
        "a request that arrives after the eviction must be refused"
    );
    assert!(!gate.is_open(), "an evicted gate is not open");
    assert!(!gate.evict(), "and a second eviction cannot win");
}

/// An authenticated gate cannot be evicted.
///
/// The other side of the same swap: once a request has opened the gate, the accept loop must not be
/// able to take the connection's slot back, because the connection is no longer a candidate for
/// eviction.
#[test]
fn an_authenticated_gate_cannot_be_evicted() {
    let gate = AuthGate::closed();
    assert_eq!(gate.mark(), MarkOutcome::First);

    assert!(
        !gate.evict(),
        "an eviction must lose the compare-and-swap against a mark that won"
    );
    assert!(gate.is_open(), "an authenticated gate stays open");
    assert_eq!(gate.mark(), MarkOutcome::Already);
}

/// What the total holds now.
fn sum(total: &UnauthenticatedTotal) -> u64 {
    total.0.load(Ordering::SeqCst)
}

/// A connection's share leaves the total when its gate opens, and later reads add nothing.
#[test]
fn a_share_leaves_the_total_when_a_request_authenticates() {
    let total = UnauthenticatedTotal::default();
    let first = AuthGate::counted_in(&total);
    let second = AuthGate::counted_in(&total);

    assert_eq!(first.count(100), Some(100));
    assert_eq!(second.count(50), Some(150));
    assert_eq!(
        first.count(10),
        Some(160),
        "a later read adds what arrived since"
    );

    assert_eq!(first.mark(), MarkOutcome::First);
    assert_eq!(sum(&total), 50, "the opened gate's 110 bytes are gone");
    assert_eq!(
        first.count(1000),
        None,
        "an authenticated connection is not counted"
    );
    assert_eq!(sum(&total), 50);
}

/// A connection's share leaves the total when the gate's last clone is dropped, however the
/// connection ended, and an evicted gate is counted until then.
#[test]
fn a_share_leaves_the_total_when_its_last_gate_is_dropped() {
    let total = UnauthenticatedTotal::default();
    let gate = AuthGate::counted_in(&total);
    let clone = gate.clone();
    assert!(gate.evict());
    assert_eq!(
        gate.count(70),
        Some(70),
        "an evicted connection is still counted"
    );

    drop(gate);
    assert_eq!(sum(&total), 70, "a clone still holds the share");
    drop(clone);
    assert_eq!(sum(&total), 0);
}

/// Many gates counting, opening and dropping at once leave the total at zero.
#[test]
fn concurrent_counts_and_releases_return_the_total_to_zero() {
    let total = UnauthenticatedTotal::default();
    std::thread::scope(|scope| {
        for n in 0..8u64 {
            let total = &total;
            scope.spawn(move || {
                for round in 0..1000u64 {
                    let gate = AuthGate::counted_in(total);
                    let reader = gate.clone();
                    let counting = std::thread::spawn(move || {
                        for _ in 0..4 {
                            let _ = reader.count(n + round + 1);
                        }
                    });
                    if round % 2 == 0 {
                        let _ = gate.mark();
                    }
                    counting.join().expect("the counting thread");
                    drop(gate);
                }
            });
        }
    });
    assert_eq!(sum(&total), 0);
}

/// What the handshake advertises is the clamp, not `max_streams_bidi`.
///
/// The shipped default is 1024, and finding it here would mean every peer that can complete a
/// handshake is handed a thousand request streams before it has proved anything; see
/// [`INITIAL_BIDI_STREAMS`]. Asserted on the default limits rather than on a contrived pair,
/// because the default is the configuration that ships.
#[test]
fn the_handshake_advertises_the_initial_stream_allowance() {
    let limits = crate::config::Limits::default();
    assert!(
        limits.max_streams_bidi > INITIAL_BIDI_STREAMS,
        "the default must be above the clamp for this to be measuring anything: {}",
        limits.max_streams_bidi
    );

    let rendered = transport_debug(&limits);
    assert!(
        rendered.contains(&format!(
            "max_concurrent_bidi_streams: {INITIAL_BIDI_STREAMS}"
        )),
        "an unauthenticated peer must be advertised the clamp: {rendered}"
    );
}

/// The clamp only ever lowers: an operator who wants fewer gets fewer.
///
/// `min` rather than a flat constant, so a configuration below the clamp is honoured from the
/// handshake onwards rather than being quietly raised to sixteen for as long as the connection went
/// unauthenticated.
#[test]
fn a_configured_allowance_below_the_clamp_is_not_raised_to_it() {
    for configured in [1, 7, INITIAL_BIDI_STREAMS] {
        let limits = crate::config::Limits {
            max_streams_bidi: configured,
            ..Default::default()
        };
        assert_eq!(
            initial_bidi_streams(&limits),
            configured,
            "a configured allowance of {configured} must reach the wire as itself"
        );
    }

    assert_eq!(
        initial_bidi_streams(&crate::config::Limits {
            max_streams_bidi: INITIAL_BIDI_STREAMS + 1,
            ..Default::default()
        }),
        INITIAL_BIDI_STREAMS,
        "and one above it must not"
    );
}

/// The configured limits really reach the transport parameters.
///
/// `max_streams_bidi` is the one that does not reach them as itself: 7 is below
/// [`INITIAL_BIDI_STREAMS`], so it is what an unauthenticated peer is advertised, and the clamp's
/// own two tests are above.
#[test]
fn configured_limits_reach_the_transport_config() {
    let limits = crate::config::Limits {
        max_streams_bidi: 7,
        initial_mtu: 1350,
        mtu_upper_bound: Some(1464),
        initial_rtt_ms: 150,
        ..Default::default()
    };

    let rendered = transport_debug(&limits);
    assert!(
        rendered.contains("max_concurrent_bidi_streams: 7"),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "max_concurrent_uni_streams: {MAX_PEER_UNI_STREAMS}"
        )),
        "the peer's unidirectional stream limit is ours to state, not quinn's \
             to default: {rendered}"
    );
    assert!(
        rendered.contains("1350"),
        "the initial MTU must apply: {rendered}"
    );
    assert!(
        rendered.contains("upper_bound: 1464"),
        "the discovery ceiling must apply: {rendered}"
    );
    assert!(
        rendered.contains(&format!("black_hole_cooldown: {BLACK_HOLE_COOLDOWN:?}")),
        "the search after a black-hole detection must start after our cooldown, not \
             quinn's: {rendered}"
    );
    assert!(
        rendered.contains("initial_rtt: 150ms"),
        "the initial RTT must apply: {rendered}"
    );
}

proptest::proptest! {
    /// Property 2: whatever validation accepts, this can be built from (D86).
    ///
    /// The other half of the invariant `crate::config`'s properties state: a value that passes
    /// validation must not be able to fail, or panic, on its way into a `quinn::TransportConfig`,
    /// which is where every `[limits]` key that reaches the transport ends up. The generator clamps
    /// into the accepted space rather than filtering, so it stacks cases on the boundaries; that
    /// its output really is accepted is asserted here rather than assumed, so the two statements of
    /// the ranges cannot drift apart silently. Run in a debug build, where arithmetic overflow is a
    /// panic rather than a wrap.
    #[test]
    fn every_accepted_limits_builds_a_transport_config(
        limits in crate::config::tests::valid_limits()
    ) {
        let config = crate::config::tests::config_with(limits.clone());
        prop_assert!(
            crate::config::tests::valid_apart_from_certs(&config),
            "the generator produced limits validation rejects: {:?}",
            config.validate().err()
        );

        prop_assert!(transport_config(&limits).is_ok());
    }
}

/// The controller a connection accepted with `transport_config(limits)` runs, named by its concrete
/// type with the `congestion_control` value that selects it.
///
/// `TransportConfig` keeps the factory in a private field that its `Debug` does not print, so
/// [`transport_debug`], which pins every other transport parameter, cannot see it. The controller
/// is read back from the server side of a real connection instead, through
/// `Connection::congestion_state`, and `Controller::into_any` exists for this downcast.
async fn controller_type_of(limits: &crate::config::Limits) -> &'static str {
    let transport = transport_config(limits).expect("the limits build a transport config");
    let (_client, server) = loopback_pair(transport).await;
    let any = server.congestion_state().into_any();

    if any.is::<crate::congestion::Bbr>() {
        "bbr"
    } else if any.is::<quicapi::congestion::Cubic>() {
        "cubic"
    } else if any.is::<quicapi::congestion::NewReno>() {
        "newreno"
    } else {
        "unknown"
    }
}

/// Every `congestion_control` value selects the controller it names, on a connection accepted with
/// the transport parameters `transport_config` builds.
#[tokio::test]
async fn each_congestion_control_value_selects_its_controller() {
    use crate::config::CongestionControl;

    for (value, expected) in [
        (CongestionControl::Bbr, "bbr"),
        (CongestionControl::Cubic, "cubic"),
        (CongestionControl::NewReno, "newreno"),
    ] {
        let limits = crate::config::Limits {
            congestion_control: value,
            ..crate::config::Limits::default()
        };
        assert_eq!(controller_type_of(&limits).await, expected, "{value:?}");
    }
}

/// The default really is BBR, all the way to the controller a connection runs: the capped
/// controller (D108), the type [`controller_type_of`] names `bbr`.
///
/// The one assertion in this module with a production incident behind it. quinn defaults to CUBIC,
/// so losing this mapping (a mis-edited match arm, a default that stops being BBR, or
/// `transport_config` no longer installing the factory) lands on a loss-based controller, and a
/// loss-based controller collapses the download direction of the production path to near-zero while
/// leaving upload, CPU and every log line looking normal. Nothing else in the suite can tell the
/// two apart.
#[tokio::test]
async fn the_default_congestion_controller_is_bbr() {
    let limits = crate::config::Limits::default();

    assert_eq!(
        limits.congestion_control,
        crate::config::CongestionControl::Bbr,
        "the default must stay BBR"
    );
    assert_eq!(
        controller_type_of(&limits).await,
        "bbr",
        "the default limits must build the capped BBR controller, not quinn's CUBIC"
    );
}
