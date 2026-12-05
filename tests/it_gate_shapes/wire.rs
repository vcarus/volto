//! Shapes sent at a running server over loopback: the nameless refusals of
//! section (d), the hold on the wire, and the probe socket's own port.

use super::*;

// ---------------------------------------------------------------------------
// (d) Shapes with no name in them at all, sent at a running server
// ---------------------------------------------------------------------------

/// Sends a first Initial addressed to `dcid` and carrying `frames` at a server
/// with the gate off, then at one with it on, and asserts the second one says
/// nothing.
///
/// The control is part of the probe rather than a separate test that could rot
/// away from it: a probe nobody answers proves nothing, so the gate-off server
/// has to answer. Its first reply is enough for that; the gate-on server gets
/// the whole of [`PATIENCE`], because proving silence takes the full wait.
async fn draws_no_reply(what: &str, dcid: &[u8], frames: &[u8]) {
    let crypto = nameless_crypto();
    let shape = initial(&*crypto, dcid, frames);

    let off = TestServer::start_with(ALLOW_PRIVATE).await;
    assert!(
        udp_answer(off.addr, &shape, PATIENCE).await.is_some(),
        "{what}: with the gate off this shape must draw a reply, or it tests nothing"
    );

    let on = TestServer::start_with(GATE_LOCALHOST).await;
    let heard = udp_answers(on.addr, std::slice::from_ref(&shape), PATIENCE).await;
    assert!(
        heard.is_empty(),
        "{what}: with the gate on, a datagram carrying no name must draw no reply, and drew {} \
         datagrams, the first of {} bytes",
        heard.len(),
        heard.first().map_or(0, Vec::len)
    );
}

/// An Initial with nothing in it but PADDING, and a connection ID too short.
///
/// There is no name in this datagram anywhere, and it is still refused: the
/// packet opens, which says its keys came from the connection ID written in it
/// and therefore that it is a client's first Initial, and a first Initial's
/// Destination Connection ID is at least eight bytes (RFC 9000 §7.2). quinn
/// answers a shorter one with a CONNECTION_CLOSE before it looks at a single
/// frame (`early_validate_first_packet`), which is what
/// the gate-off half of this probe records.
#[tokio::test]
async fn a_padding_only_initial_with_a_short_connection_id_is_silent() {
    draws_no_reply("a PADDING-only Initial, DCID 4 bytes", &[0x11; 4], &[]).await;
}

/// The three nameless shapes the stateless gate passes, each under a
/// connection ID of its own: a PING alone, a ClientHello cut inside its
/// fixed fields, before the extensions the name lives in, and a CRYPTO frame
/// that starts past offset 0.
fn nameless_residue(crypto: &dyn quicapi::crypto::ServerConfig) -> Vec<(&'static str, Vec<u8>)> {
    let named = named_hello("localhost");
    vec![
        (
            "a PING and nothing else",
            initial(crypto, &[0x55; 8], &[0x01]),
        ),
        (
            "half a ClientHello",
            initial(
                crypto,
                &[0x33; 8],
                &crypto_frame_at(0, &named[..named.len() / 2]),
            ),
        ),
        (
            "a CRYPTO frame at offset 64",
            initial(crypto, &[0x44; 8], &crypto_frame_at(64, &named)),
        ),
    ]
}

/// Without an ECH key, the shapes of [`nameless_residue`] are answered with
/// the gate on. This is the residue D106 accepts.
///
/// The stateless gate cannot tell them from what a client sends: a PING alone
/// or a CRYPTO frame past offset 0 is what a later packet of an admitted flight
/// looks like, and a ClientHello cut short is what the first packet of a large
/// one looks like. So each is passed, and quinn acknowledges it because it is
/// ack-eliciting. Each costs its sender the public Initial AEAD. With an ECH
/// key the hold keeps them, and `a_flight_that_never_completes_draws_nothing`
/// shows them silent. This test turns red when the stateless gate starts to
/// drop one of them, and D106 and the gate's module documentation then change
/// with it.
#[tokio::test]
async fn the_stateless_gate_still_answers_three_nameless_shapes() {
    let crypto = nameless_crypto();
    let on = TestServer::start_with(GATE_LOCALHOST).await;
    for (what, datagram) in nameless_residue(&*crypto) {
        assert!(
            udp_answer(on.addr, &datagram, PATIENCE).await.is_some(),
            "{what}: the stateless gate passes it and quinn acknowledges it"
        );
    }
}

/// An Initial carrying a STREAM frame, a type no Initial packet may carry.
///
/// quinn closes such a connection with a CONNECTION_CLOSE, which the gate-off
/// half of this probe records. No client sends this shape, so the gate
/// refuses it, as the hold does.
#[tokio::test]
async fn an_initial_carrying_a_frame_no_initial_may_carry_is_silent() {
    draws_no_reply(
        "a STREAM frame in an Initial, DCID 8 bytes",
        &[0x56; 8],
        &[0x08, 0x00, 0x00],
    )
    .await;
}

/// Without a key, a first Initial whose frames do not parse, or carry a type
/// no Initial packet may carry, is refused whatever else it holds: alone, and
/// beside a ClientHello naming a listed host. The hold drops the same shapes
/// as `Dropped::Frames`.
#[test]
fn a_first_initial_whose_frames_no_initial_may_carry_is_refused() {
    let crypto = nameless_crypto();
    let names = Names::new(&[LISTED.to_owned()]);
    let named = crypto_frame_at(0, &named_hello(LISTED));
    assert_eq!(
        judgement(&initial(&*crypto, &CLIENT_CID, &named), &names),
        Verdict::Pass,
        "the ClientHello alone passes"
    );

    let mut beside = named.clone();
    // STREAM with its LEN bit (0x0a): stream 0, one byte of data.
    beside.extend_from_slice(&[0x0a, 0x00, 0x01, 0x5a]);
    // A CRYPTO frame whose length runs past the payload.
    let mut overrun = named.clone();
    overrun.extend_from_slice(&[0x06, 0x00, 0x80, 0x01, 0x00, 0x00]);
    for (what, frames) in [
        ("a STREAM frame alone", vec![0x08, 0x00, 0x00]),
        ("a STREAM frame beside a listed name", beside),
        ("a CRYPTO frame that runs past the payload", overrun),
    ] {
        assert_eq!(
            judgement(&initial(&*crypto, &CLIENT_CID, &frames), &names),
            Verdict::Refuse(Refusal::Frames),
            "{what}"
        );
    }
}

/// Without a key, a first Initial's CRYPTO frames are joined by the
/// reassembly the hold uses, so the two paths read one packet alike: two
/// frames that carry different bytes at one offset are refused, whichever
/// comes first and whichever name each carries, and so is a frame that ends
/// past the 16 KiB libssl reads at the Initial level. A duplicate that agrees
/// is joined.
#[test]
fn a_first_initial_is_reassembled_as_the_hold_reassembles_it() {
    let crypto = nameless_crypto();
    let names = Names::new(&[LISTED.to_owned()]);
    let listed = named_hello(LISTED);
    let mut unlisted = named_hello(LISTED);
    let at = unlisted.len() - 1;
    unlisted[at] ^= 0x01;

    let mut agreeing = crypto_frame_at(0, &listed);
    agreeing.extend_from_slice(&crypto_frame_at(0, &listed));
    assert_eq!(
        judgement(&initial(&*crypto, &CLIENT_CID, &agreeing), &names),
        Verdict::Pass,
        "a duplicate that agrees"
    );
    for (first, second) in [(&listed, &unlisted), (&unlisted, &listed)] {
        let mut frames = crypto_frame_at(0, first);
        frames.extend_from_slice(&crypto_frame_at(0, second));
        assert_eq!(
            judgement(&initial(&*crypto, &CLIENT_CID, &frames), &names),
            Verdict::Refuse(Refusal::Conflict),
        );
    }

    let mut past = crypto_frame_at(0, &listed);
    past.extend_from_slice(&crypto_frame_at(HOLD_HELLO_BYTES, b"x"));
    assert_eq!(
        judgement(&initial(&*crypto, &CLIENT_CID, &past), &names),
        Verdict::Refuse(Refusal::TooLong),
        "a frame past the limit"
    );
    let mut up_to = crypto_frame_at(0, &listed);
    up_to.extend_from_slice(&crypto_frame_at(HOLD_HELLO_BYTES - 1, b"x"));
    assert_eq!(
        judgement(&initial(&*crypto, &CLIENT_CID, &up_to), &names),
        Verdict::Pass,
        "a frame that ends at the limit"
    );
}

/// Sends every flight of `shapes` from a socket of its own, all at once, and
/// asserts that none of them draws a single datagram.
#[track_caller]
fn all_silent<'a>(
    addr: SocketAddr,
    shapes: Vec<(&'static str, Vec<Vec<u8>>)>,
) -> impl Future<Output = ()> + 'a {
    let caller = std::panic::Location::caller();
    async move {
        let mut probes = tokio::task::JoinSet::new();
        for (what, datagrams) in shapes {
            probes.spawn(async move { (what, udp_answers(addr, &datagrams, PATIENCE).await) });
        }
        while let Some(done) = probes.join_next().await {
            let (what, heard) = done.expect("a probe task");
            assert!(
                heard.is_empty(),
                "{what} (at {caller}) must draw nothing, and drew {} datagrams",
                heard.len()
            );
        }
    }
}

/// An ECH flight the key opens is answered, and its ClientHello copied into a
/// new flight from another address draws nothing. With `require_ech` on,
/// which changes nothing for a flight whose ECH opens.
///
/// The copy is wrapped under a connection ID of its own, which is what a
/// replay does: Initial keys come from the connection ID the sender picks
/// (RFC 9001 §5.2), so anybody who saw a first flight can re-send its
/// ClientHello as a new one. Sent under the original connection ID instead,
/// quinn would route it to the connection the original opened and answer
/// nothing, whether or not the gate dropped it, so the test would prove
/// nothing about the gate.
#[tokio::test]
async fn an_ech_flight_is_answered_and_its_copy_from_elsewhere_draws_nothing() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let (server, _keys) = ech_server(&key, true, &["localhost"]).await;
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let flight = hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2);
    let rewrapped = hold_flight(&*crypto, &[0x5c; 8], &[], &hello, 2);

    assert!(
        udp_first_answer(server.addr, &flight, PATIENCE)
            .await
            .is_some(),
        "a flight whose ECH opens is answered"
    );

    let copy = udp_answers(server.addr, &rewrapped, PATIENCE).await;
    assert!(
        copy.is_empty(),
        "its copy from another port drew {} datagrams",
        copy.len()
    );
}

/// Every flight the rule table drops draws nothing on the wire, with
/// `require_ech` off and on, while the same server answers an ECH flight its
/// key opens.
#[tokio::test]
async fn every_flight_the_rule_table_drops_draws_nothing_either_way() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let groups = surge_groups();
    let ours = rustls_hello(&Offer::Ech(key.config_list()), &groups, "localhost");
    // Each flight under a connection ID of its own, so that quinn would open a
    // new connection for any of them the gate let through, and answer it.
    let next = std::cell::Cell::new(0x40u8);
    let flight = |hello: &[u8]| {
        next.set(next.get() + 1);
        hold_flight(&*crypto, &[next.get(); 8], &[], hello, 2)
    };

    for require_ech in [false, true] {
        let (server, _keys) = ech_server(&key, require_ech, &["localhost"]).await;
        assert!(
            udp_first_answer(server.addr, &flight(&ours), PATIENCE)
                .await
                .is_some(),
            "require_ech = {require_ech}: the control flight is answered"
        );
        let mut shapes = vec![
            (
                "GREASE ECH",
                flight(&rustls_hello(&Offer::Grease, &groups, "localhost")),
            ),
            (
                "ECH under another key with our config_id",
                flight(&rustls_hello(
                    &Offer::Ech(ech_key(7).config_list()),
                    &groups,
                    "localhost",
                )),
            ),
            (
                "ECH under another key",
                flight(&rustls_hello(
                    &Offer::Ech(ech_key(9).config_list()),
                    &groups,
                    "localhost",
                )),
            ),
            ("ECH with a damaged payload", flight(&damaged_ech(&ours))),
            (
                "no ECH, a name off the list",
                flight(&rustls_hello(&Offer::Plain, &groups, UNLISTED)),
            ),
        ];
        if require_ech {
            shapes.push((
                "no ECH, a name on the list",
                flight(&rustls_hello(&Offer::Plain, &groups, "localhost")),
            ));
        }
        all_silent(server.addr, shapes).await;
    }
}

/// Without `require_ech`, a flight with no ECH extension naming a host on the
/// list is answered: a client that has no list is not dropped for it.
#[tokio::test]
async fn without_require_ech_a_flight_without_ech_is_judged_by_its_name() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let (server, _keys) = ech_server(&key, false, &["localhost"]).await;
    let hello = rustls_hello(&Offer::Plain, &surge_groups(), "localhost");
    let heard = udp_first_answer(
        server.addr,
        &hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2),
        PATIENCE,
    )
    .await;
    assert!(
        heard.is_some(),
        "a plain flight naming a listed host is answered"
    );
}

/// A flight that never completes draws nothing: the first packet of two, and
/// the three shapes that draw an acknowledgement from the stateless gate,
/// which with a key are held and dropped like any other incomplete flight.
/// The controls send the same three to a server without the gate, which
/// acknowledges them, and the whole flight to the server with the key, which
/// answers it.
#[tokio::test]
async fn a_flight_that_never_completes_draws_nothing() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let residue = || {
        nameless_residue(&*crypto)
            .into_iter()
            .map(|(what, datagram)| (what, vec![datagram]))
            .collect::<Vec<_>>()
    };

    let off = TestServer::start_with(ALLOW_PRIVATE).await;
    for (what, datagram) in nameless_residue(&*crypto) {
        assert!(
            udp_answer(off.addr, &datagram, PATIENCE).await.is_some(),
            "{what}: without the gate this draws a reply, or it tests nothing"
        );
    }

    let (server, _keys) = ech_server(&key, false, &[]).await;
    assert!(
        udp_first_answer(
            server.addr,
            &hold_flight(&*crypto, &[0x77; 8], &[], &hello, 2),
            PATIENCE
        )
        .await
        .is_some(),
        "the same server answers the whole flight"
    );
    let mut shapes = residue();
    shapes.push((
        "the first packet of two",
        hold_flight(&*crypto, &CLIENT_CID, &[], &hello, 2)[..1].to_vec(),
    ));
    all_silent(server.addr, shapes).await;
}

/// A first flight of three datagrams whose third is lost completes through
/// the hold.
///
/// The client is quinn, with an ECH ClientHello padded by a long ALPN list
/// until it takes three Initial datagrams. A relay drops the client's third
/// datagram and carries everything else. The hold sends nothing back, so the
/// client learns of no loss and sends two datagrams at each probe timeout
/// (RFC 9002 §6.2.4: "An endpoint MAY send up to two full-sized datagrams
/// containing ack-eliciting packets to avoid an expensive consecutive PTO
/// expiration due to a single lost datagram."). quinn fills them from its
/// oldest packets that still carry data, so the first probe repeats the
/// first two datagrams and the lost bytes come only with the second probe,
/// about three seconds after the flight began. The flight has to be held
/// that long.
#[tokio::test]
async fn a_three_datagram_first_flight_that_loses_its_third_completes_through_the_hold() {
    let key = ech_key(44);
    let (server, _keys) = ech_server(&key, false, &[]).await;
    let begun = std::time::Instant::now();
    let sent = Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
    let relay = udp_relay(server.addr, {
        let sent = sent.clone();
        move |leg, _| {
            if leg != Leg::FromClient {
                return Relayed::Forward;
            }
            let mut sent = sent.lock().expect("the send times");
            sent.push(begun.elapsed());
            if sent.len() == 3 {
                Relayed::Drop
            } else {
                Relayed::Forward
            }
        }
    })
    .await;

    let mut alpn = vec!["h3".to_owned()];
    alpn.extend((0..4).map(|i| format!("{i}{}", "padding-".repeat(31))));
    let alpn: Vec<&str> = alpn.iter().map(String::as_str).collect();
    let crypto = rustls_client(
        &Offer::Ech(key.config_list()),
        Some(&surge_groups()),
        roots_of(&server.ca),
        &alpn,
    );
    let mut transport = quicapi::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(10)
            .try_into()
            .expect("a legal idle timeout"),
    ));
    let endpoint = endpoint_from(crypto, Some(transport));
    let connecting = endpoint
        .connect(relay.addr, "localhost")
        .expect("start connecting");
    let outcome = tokio::time::timeout(Duration::from_secs(12), connecting)
        .await
        .expect("a handshake ends one way or the other");

    let sent = sent.lock().expect("the send times").clone();
    let first = sent
        .iter()
        .take_while(|at| **at < Duration::from_millis(500))
        .count();
    assert_eq!(first, 3, "the first flight takes three datagrams: {sent:?}");
    let connection = outcome.unwrap_or_else(|error| {
        panic!("the handshake failed with {error:?}; client datagrams at {sent:?}")
    });
    drop(connection);
    relay.task.abort();
}

/// What one quinn handshake with `offer` came to.
async fn handshake_with(
    server: &TestServer,
    offer: &Offer,
    groups: &[&'static dyn SupportedKxGroup],
) -> Result<quicapi::Connection, quicapi::ConnectionError> {
    let endpoint = impatient_rustls(&server.ca, offer, groups);
    let connecting = endpoint
        .connect(server.addr, "localhost")
        .expect("start connecting");
    tokio::time::timeout(CLIENT_IDLE * 3, connecting)
        .await
        .expect("a handshake ends one way or the other")
}

/// Asserts that one quinn handshake with `offer` hears nothing at all, so
/// that its client gives up with `TimedOut`.
///
/// Written as a synchronous function returning a future so that
/// `#[track_caller]` survives to the poll that panics (D66).
#[track_caller]
fn hears_nothing<'a>(
    server: &'a TestServer,
    offer: &'a Offer,
    groups: &'a [&'static dyn SupportedKxGroup],
    what: &'a str,
) -> impl Future<Output = ()> + 'a {
    let caller = std::panic::Location::caller();
    async move {
        let error = handshake_with(server, offer, groups)
            .await
            .expect_err("no handshake for a client the gate drops");
        assert_matches!(
            error,
            quicapi::ConnectionError::TimedOut,
            "{what} (at {caller}) must hear nothing: {error:?}"
        );
    }
}

/// With `require_ech` on, a real client holding the list connects, and one
/// without it, or with another key's list, hears nothing. With it off, the
/// client without a list connects too.
#[tokio::test]
async fn require_ech_admits_a_client_with_the_list_and_nothing_else() {
    let key = ech_key(7);
    let groups = surge_groups();
    let (server, _keys) = ech_server(&key, true, &["localhost"]).await;

    handshake_with(&server, &Offer::Ech(key.config_list()), &groups)
        .await
        .expect("a client with the list connects");
    // Each costs the client's whole idle timeout, so they wait together.
    let another = Offer::Ech(ech_key(9).config_list());
    tokio::join!(
        hears_nothing(&server, &Offer::Plain, &groups, "a client with no list"),
        hears_nothing(
            &server,
            &another,
            &groups,
            "a client with another key's list"
        ),
        hears_nothing(&server, &Offer::Grease, &groups, "a client with GREASE"),
    );

    let (open, _keys) = ech_server(&key, false, &["localhost"]).await;
    handshake_with(&open, &Offer::Plain, &groups)
        .await
        .expect("without require_ech a client with no list connects");
}

/// One unauthenticated datagram whose CRYPTO frames disagree with each other
/// draws nothing, and the server goes on answering: a client with the list
/// connects after it.
///
/// An underflow of the hold's byte count on this datagram would panic inside
/// `poll_recv`, under quinn's endpoint driver, and end the endpoint.
#[tokio::test]
async fn a_datagram_that_disagrees_with_itself_leaves_the_server_answering() {
    let crypto = nameless_crypto();
    let key = ech_key(7);
    let (server, _keys) = ech_server(&key, true, &["localhost"]).await;
    let mut frames = crypto_frame_at(0, b"abcd");
    frames.extend_from_slice(&crypto_frame_at(0, b"Xbcd"));
    let heard = udp_answers(
        server.addr,
        &[initial(&*crypto, &[0x71; 8], &frames)],
        PATIENCE,
    )
    .await;
    assert!(heard.is_empty(), "drew {} datagrams", heard.len());
    handshake_with(&server, &Offer::Ech(key.config_list()), &surge_groups())
        .await
        .expect("a client with the list still connects");
}

/// A HelloRetryRequest under ECH: the client offers ML-KEM-768 alone first
/// and sends only that share, which this server does not accept, so libssl
/// asks for an X25519MLKEM768 share with a HelloRetryRequest. The second ClientHello
/// travels in Initial packets addressed to the server's connection ID, which
/// the gate cannot open and passes, and ECH is kept across both (the
/// provider's `a_hello_retry_request_keeps_ech`). Under `require_ech`.
///
/// The server's "TLS handshake complete" line says the retry happened: the
/// group it names is X25519MLKEM768, which the client sent no share of in its
/// first ClientHello. The key's config_id, 43, is used by no other test here, which
/// is how the line is told apart from the lines of the tests beside it.
#[tokio::test]
async fn a_hello_retry_request_under_ech_completes_through_the_hold() {
    let log = SharedBuffer::shared(LOG_FILTER);
    let key = ech_key(43);
    let (server, _keys) = ech_server(&key, true, &["localhost"]).await;
    let groups = [kx_group::MLKEM768, kx_group::X25519MLKEM768];
    let mark = log.mark();
    handshake_with(&server, &Offer::Ech(key.config_list()), &groups)
        .await
        .expect("a handshake with a HelloRetryRequest completes under the hold");
    let line = log
        .wait_for_line(mark, &["TLS handshake complete", "ech_config_id=43 "])
        .await;
    assert!(line.contains("group=X25519MLKEM768 "), "{line}");
    assert!(line.contains("ech_accepted=true"), "{line}");
}

/// `require_ech` is reloadable, like `expected_sni`: turning it on drops a
/// client without the list from the next handshake on, and a reload that
/// would set it without a key is refused and changes nothing.
#[tokio::test]
async fn require_ech_is_reloadable_and_refused_without_a_key() {
    let key = ech_key(7);
    let groups = surge_groups();
    let (server, keys) = ech_server(&key, false, &[]).await;
    handshake_with(&server, &Offer::Plain, &groups)
        .await
        .expect("require_ech off: a client without the list connects");

    let path = keys.path().join("ech.pem");
    server.rewrite_config(&format!(
        "ech_key = \"{}\"\n[security]\nallow_private_networks = true\nrequire_ech = true\n",
        path.display()
    ));
    server.reload().expect("the reload applies");
    hears_nothing(
        &server,
        &Offer::Plain,
        &groups,
        "require_ech on: a client without the list",
    )
    .await;
    handshake_with(&server, &Offer::Ech(key.config_list()), &groups)
        .await
        .expect("a client with the list still connects");

    server.rewrite_config("[security]\nallow_private_networks = true\nrequire_ech = true\n");
    let refused = server
        .reload()
        .expect_err("require_ech without a key is refused");
    assert!(
        format!("{refused:#}").contains("security.require_ech"),
        "{refused:#}"
    );
    hears_nothing(
        &server,
        &Offer::Plain,
        &groups,
        "after the refused reload, which left require_ech on, a client without the list",
    )
    .await;
}

/// The hold's drop line names why a flight was dropped: a flight with another
/// Source Connection ID on its second packet is logged, by the probe's own
/// address, as one with a packet quinn would not read as the gate reads it.
#[tokio::test]
async fn a_flight_with_a_packet_quinn_reads_otherwise_is_logged_as_unmatched() {
    let log = SharedBuffer::shared(LOG_FILTER);
    let crypto = nameless_crypto();
    let key = ech_key(46);
    let (server, _keys) = ech_server(&key, true, &["localhost"]).await;
    let hello = rustls_hello(&Offer::Ech(key.config_list()), &surge_groups(), "localhost");
    let mut shapes = three_shapes();
    shapes[1].scid = vec![0xdd; 8];
    let flight = three_piece_flight(&*crypto, &hello, &shapes, LAYOUTS[0]);

    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind a probe");
    let remote = format!(
        "remote={}",
        probe.local_addr().expect("the probe's address")
    );
    let mark = log.mark();
    for datagram in &flight {
        probe
            .send_to(datagram, server.addr)
            .await
            .expect("send the probe");
    }
    log.wait_for_line(
        mark,
        &[
            &remote,
            "dropping a first flight: one of its packets is one quinn would not read as the \
             gate reads it",
        ],
    )
    .await;
}

/// The port a probe sent from stays taken after the probe has returned.
///
/// A server that answered a probe sends its flight again to that port for
/// seconds after the probe stopped listening. If the next probe's socket were
/// given the same port, it would hear those datagrams and a test of silence
/// would count them as an answer ([`common::udp_answers`] says how it keeps
/// the port).
#[tokio::test]
async fn the_port_of_a_finished_probe_is_not_free_for_the_next_one() {
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind a target");
    let addr = target.local_addr().expect("the target's address");
    let brief = Duration::from_millis(50);
    let mut probe = vec![0u8; 16];

    assert!(udp_answers(addr, &[vec![1u8; 8]], brief).await.is_empty());
    let (_, many) = tokio::time::timeout(TIMEOUT, target.recv_from(&mut probe))
        .await
        .expect("udp_answers sends its probe")
        .expect("the probe");
    assert!(udp_answer(addr, &[2u8; 8], brief).await.is_none());
    let (_, one) = tokio::time::timeout(TIMEOUT, target.recv_from(&mut probe))
        .await
        .expect("udp_answer sends its probe")
        .expect("the probe");
    assert!(
        udp_first_answer(addr, &[vec![3u8; 8]], brief)
            .await
            .is_none()
    );
    let (_, first) = tokio::time::timeout(TIMEOUT, target.recv_from(&mut probe))
        .await
        .expect("udp_first_answer sends its probe")
        .expect("the probe");

    for (helper, from) in [
        ("udp_answers", many),
        ("udp_answer", one),
        ("udp_first_answer", first),
    ] {
        let again = tokio::net::UdpSocket::bind(from).await;
        assert_eq!(
            again.as_ref().err().map(std::io::Error::kind),
            Some(std::io::ErrorKind::AddrInUse),
            "{helper} sent from {from}, and that port must still be taken"
        );
    }
}
