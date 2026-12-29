use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::watch;

use super::flights::{ATTEMPT_CLOCK_CHECK, ATTEMPT_SLEEP};
use super::*;
use crate::quic::Datapath;
use crate::quic::clocks::Clocks;
use crate::quic::clocks::tests::TestClocks;
use crate::quicapi;

/// A link on the socket datapath to the server at `server` on loopback, whose certificate `tls`
/// trusts, with no credentials and no forward error correction.
pub(in crate::client) fn loopback_link(server: SocketAddr, tls: quicapi::ClientConfig) -> Link {
    loopback_link_reading(server, tls, crate::quic::clocks::SystemClocks::shared())
}

/// [`loopback_link`] on an endpoint that reads `clocks`.
fn loopback_link_reading(
    server: SocketAddr,
    tls: quicapi::ClientConfig,
    clocks: Arc<dyn Clocks>,
) -> Link {
    let endpoint = crate::quic::client_endpoint_reading(
        Some(server),
        tls,
        Datapath::Socket,
        None,
        false,
        crate::config::Limits::default().initial_rtt(),
        clocks,
    )
    .expect("the client's endpoint");
    Link::new(
        endpoint,
        Address::Ip(server),
        "localhost".to_owned(),
        Fields::new(),
        None,
    )
}

/// A link to a server on loopback that refuses every connection, the number of attempts the
/// server has refused, and the endpoint's count of path events. With `event_during`, the server
/// advances that count before each refusal, so while the attempt is in flight.
fn refused_link(event_during: bool) -> (Link, Arc<AtomicUsize>, watch::Sender<u64>) {
    refused_link_reading(event_during, TestClocks::new())
}

/// [`refused_link`] on an endpoint that reads `clocks`.
fn refused_link_reading(
    event_during: bool,
    clocks: Arc<dyn Clocks>,
) -> (Link, Arc<AtomicUsize>, watch::Sender<u64>) {
    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .expect("the server's endpoint");
    let link = loopback_link_reading(
        server.local_addr().expect("the server's address"),
        client_config,
        clocks,
    );
    let path_events = link.endpoint.path_event_counter();
    let attempts = Arc::new(AtomicUsize::new(0));
    refuse(
        server,
        attempts.clone(),
        event_during.then(|| path_events.clone()),
    );
    (link, attempts, path_events)
}

/// Refuses every connection `server` receives, and counts each attempt in `attempts`. With
/// `path_events`, advances that count before each refusal.
fn refuse(
    server: quicapi::Endpoint,
    attempts: Arc<AtomicUsize>,
    path_events: Option<watch::Sender<u64>>,
) {
    tokio::spawn(async move {
        let mut seen = HashSet::new();
        while let Some(incoming) = server.accept().await {
            // An attempt's first flight may take two datagrams, each its own `Incoming`.
            if seen.insert(incoming.orig_dst_cid()) {
                if let Some(path_events) = &path_events {
                    path_events.send_modify(|count| *count += 1);
                }
                attempts.fetch_add(1, Ordering::Relaxed);
            }
            incoming.refuse();
        }
    });
}

/// A request inside the wait after a failed attempt starts no attempt. After a path event the
/// next request starts one at once, and its failure starts the waits again from the first.
#[tokio::test]
async fn a_path_event_after_a_failed_attempt_voids_the_wait() {
    let (link, attempts, path_events) = refused_link(false);
    let attempts = || attempts.load(Ordering::Relaxed);
    assert!(link.connection().await.is_none());
    assert_eq!(attempts(), 1);
    assert!(link.connection().await.is_none());
    assert_eq!(attempts(), 1, "no attempt inside the wait");

    path_events.send_modify(|count| *count += 1);
    assert!(link.connection().await.is_none());
    assert_eq!(attempts(), 2, "an attempt at once after the path event");
    assert!(link.connection().await.is_none());
    assert_eq!(attempts(), 2, "the new wait holds");

    tokio::time::sleep(FIRST_RETRY_DELAY).await;
    assert!(link.connection().await.is_none());
    assert_eq!(attempts(), 3, "the new wait is the first one");
}

/// A sleep after a failed attempt voids the wait after it, as a path event does: the path after a
/// wake may not be the one the attempt failed on.
#[tokio::test]
async fn a_sleep_after_a_failed_attempt_voids_the_wait() {
    let clocks = TestClocks::new();
    let (link, attempts, _) = refused_link_reading(false, clocks.clone());
    let attempts = || attempts.load(Ordering::Relaxed);
    assert!(link.connection().await.is_none());
    assert!(link.connection().await.is_none());
    assert_eq!(attempts(), 1, "no attempt inside the wait");
    clocks.sleep(MEASURABLE_SLEEP);
    assert!(link.connection().await.is_none());
    assert_eq!(attempts(), 2, "an attempt at once after the sleep");
    assert!(link.connection().await.is_none());
    assert_eq!(attempts(), 2, "the new wait holds");
}

/// A path event while the attempt is in flight voids the wait after its failure: the event says
/// the attempt ran on a path that is no longer the present one.
#[tokio::test]
async fn a_path_event_during_a_failed_attempt_voids_its_wait() {
    let (link, attempts, _) = refused_link(true);
    assert!(link.connection().await.is_none());
    assert!(link.connection().await.is_none());
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
}

/// Requests that wait behind a failing attempt take its failure, even when a path event came
/// during it: they start no attempts of their own, one after another.
#[tokio::test]
async fn requests_waiting_through_a_failed_attempt_take_its_failure() {
    let (link, attempts, _) = refused_link(true);
    let results = tokio::join!(
        link.connection(),
        link.connection(),
        link.connection(),
        link.connection(),
    );
    assert!(results.0.is_none() && results.1.is_none());
    assert!(results.2.is_none() && results.3.is_none());
    assert_eq!(
        attempts.load(Ordering::Relaxed),
        1,
        "one attempt for four requests that arrived together"
    );
}

/// On Network.framework, when Surge answers each attempt with another address, a request inside
/// the wait after a failed attempt starts no attempt. Each attempt's retarget opens a flow that
/// is ready during the attempt, and that ready state is no path event: neither the endpoint's
/// first flow, which the first attempt opens, nor the flow of the second attempt, to the other
/// address, voids the wait after its attempt.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_flow_an_attempt_opens_to_a_new_address_keeps_the_wait() {
    use std::net::Ipv6Addr;
    use std::os::unix::fs::PermissionsExt as _;

    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let v4 = quicapi::Endpoint::server(server_config.clone(), "127.0.0.1:0".parse().unwrap())
        .expect("the server's IPv4 endpoint");
    let port = v4.local_addr().expect("the server's address").port();
    let v6 = quicapi::Endpoint::server(server_config, (Ipv6Addr::LOCALHOST, port).into())
        .expect("the server's IPv6 endpoint, on the same port");
    let attempts = Arc::new(AtomicUsize::new(0));
    refuse(v4, attempts.clone(), None);
    refuse(v6, attempts.clone(), None);

    // Odd attempts get 127.0.0.1 and even ones ::1, by the lines the script has written.
    let dir = std::env::temp_dir().join(format!("bauta-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory for the script");
    std::fs::write(dir.join("asked"), "").expect("an empty record");
    let cli = dir.join("surge-cli");
    let script = r#"#!/bin/sh
asked="$(dirname "$0")/asked"
echo "$*" >> "$asked"
case "$*" in
  "dns lookup example.test")
    if [ $(( $(wc -l < "$asked") / 2 % 2 )) -eq 0 ]; then
      printf 'Domain: example.test\nA: 127.0.0.1\nAAAA: (none)\n'
    else
      printf 'Domain: example.test\nA: (none)\nAAAA: ::1\n'
    fi ;;
  "dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n'
    printf '  Primary IPv6 interface: lo0\n' ;;
  *) exit 1 ;;
esac
"#;
    std::fs::write(&cli, script).expect("write the script");
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755))
        .expect("make the script executable");

    let endpoint = crate::quic::client_endpoint(
        None,
        client_config,
        Datapath::NetworkFramework,
        None,
        false,
        crate::config::Limits::default().initial_rtt(),
        0,
    )
    .expect("the client's endpoint");
    let link = Link::new(
        endpoint,
        Address::Name {
            name: "example.test".to_owned(),
            port,
            cli,
        },
        "localhost".to_owned(),
        Fields::new(),
        None,
    );
    for (request, expected) in [(1, 1), (2, 1), (3, 2), (4, 2)] {
        if request == 3 {
            tokio::time::sleep(FIRST_RETRY_DELAY).await;
        }
        assert!(link.connection().await.is_none());
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            expected,
            "attempts after request {request}"
        );
    }
}

/// How long any one step of the tests below may take before the test fails rather than waits.
const TIMEOUT: Duration = Duration::from_secs(10);

/// What a [`Served`] server does with a first flight that it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Release {
    /// Answers it and completes the handshakes.
    Accept,
    /// Refuses it.
    Refuse,
}

/// A server on loopback that completes the QUIC and HTTP/3 handshakes of every connection, behind a
/// relay that can lose every datagram both ways.
struct Served {
    /// Whether the relay loses every datagram.
    cut: Arc<std::sync::atomic::AtomicBool>,
    /// The datagrams that start with an Initial packet the relay has read from the client, carried
    /// or lost: each first flight, and its acknowledgements of the server's Initials.
    initials: Arc<AtomicUsize>,
    /// The server halves, in the order their handshakes ended.
    halves: tokio::sync::mpsc::UnboundedReceiver<crate::h3api::Connection>,
    /// Each first flight, as the server receives it, before it answers. Its answer waits until the
    /// test sends on the flight's sender, and comes when the test drops it.
    held: tokio::sync::mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<Release>>,
    /// The halves taken from `halves`, kept so that the server does not close their connections.
    kept: Vec<crate::h3api::Connection>,
    /// The relay's hold of the server's datagrams.
    hold: Arc<Hold>,
}

/// What the relay of a [`Served`] server holds back of the server's datagrams, as the system holds
/// the datagrams that arrive while the machine sleeps.
struct Hold {
    /// How many more of the server's datagrams the relay carries before it holds the rest.
    pass: AtomicUsize,
    /// The server's datagrams held, in their order.
    held: std::sync::Mutex<Vec<Vec<u8>>>,
    /// Has the relay carry what it holds, and hold nothing more.
    release: tokio::sync::Notify,
}

impl Hold {
    /// Has the relay carry `pass` more of the server's datagrams and hold the rest.
    fn after(&self, pass: usize) {
        self.pass.store(pass, Ordering::Relaxed);
    }

    /// The datagrams held.
    fn held(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// A link with `clocks` to a [`Served`] server. With `hold`, the server answers each first flight
/// only when the test lets it go, and otherwise at once.
fn served_link(clocks: Arc<dyn Clocks>, hold: bool) -> (Link, Served) {
    served_link_named(clocks, hold, vec!["localhost".to_owned()])
}

/// [`served_link`] with a server whose certificate names `names`, and `localhost` first.
fn served_link_named(clocks: Arc<dyn Clocks>, hold: bool, names: Vec<String>) -> (Link, Served) {
    let (server_config, client_config) =
        crate::quic::tests::loopback_configs_named(quicapi::TransportConfig::default(), names);
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .expect("the server's endpoint");
    let address = server.local_addr().expect("the server's address");
    let (halves_sender, halves) = tokio::sync::mpsc::unbounded_channel();
    let (held_sender, held) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut seen = HashSet::new();
        while let Some(incoming) = server.accept().await {
            // A first flight may take two datagrams, each its own `Incoming`.
            if !seen.insert(incoming.orig_dst_cid()) {
                incoming.ignore();
                continue;
            }
            let halves = halves_sender.clone();
            let release = hold.then(|| {
                let (release, released) = tokio::sync::oneshot::channel();
                let _ = held_sender.send(release);
                released
            });
            tokio::spawn(async move {
                if let Some(released) = release
                    && released.await == Ok(Release::Refuse)
                {
                    incoming.refuse();
                    return;
                }
                let Ok(quic) = incoming.await else {
                    return;
                };
                let half = crate::h3api::Connection::handshake(
                    quic,
                    TIMEOUT,
                    crate::quic::SEND_WINDOW,
                    Arc::default(),
                    false,
                )
                .await;
                if let Ok(half) = half {
                    let _ = halves.send(half);
                }
            });
        }
    });
    let cut = Arc::default();
    let initials = Arc::default();
    let hold = Arc::new(Hold {
        pass: AtomicUsize::new(usize::MAX),
        held: std::sync::Mutex::default(),
        release: tokio::sync::Notify::new(),
    });
    let relay = relay(
        address,
        Arc::clone(&cut),
        Arc::clone(&initials),
        Arc::clone(&hold),
    );
    let link = loopback_link_reading(relay, client_config, clocks);
    (
        link,
        Served {
            cut,
            initials,
            halves,
            held,
            kept: Vec::new(),
            hold,
        },
    )
}

/// A relay on loopback to `server` for one client, the first address that sends to it, which loses
/// every datagram while `cut` is set, counts the client's Initials in `initials`, and holds the
/// server's datagrams as `hold` says. Its address.
fn relay(
    server: SocketAddr,
    cut: Arc<std::sync::atomic::AtomicBool>,
    initials: Arc<AtomicUsize>,
    hold: Arc<Hold>,
) -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("the relay's socket");
    socket
        .set_nonblocking(true)
        .expect("a socket that does not block");
    let address = socket.local_addr().expect("the relay's address");
    let socket = tokio::net::UdpSocket::from_std(socket).expect("the relay's socket on tokio");
    tokio::spawn(async move {
        let mut client = None;
        let mut datagram = vec![0; 65536];
        loop {
            let (length, from) = tokio::select! {
                received = socket.recv_from(&mut datagram) => match received {
                    Ok(received) => received,
                    Err(_) => return,
                },
                () = hold.release.notified() => {
                    hold.after(usize::MAX);
                    let held = std::mem::take(
                        &mut *hold.held.lock().unwrap_or_else(PoisonError::into_inner),
                    );
                    if let Some(client) = client {
                        for datagram in held {
                            let _ = socket.send_to(&datagram, client).await;
                        }
                    }
                    continue;
                }
            };
            // RFC 9000 §17.2: the long header form in the first bit, and the packet type in the
            // two bits under the fixed bit, 0 for an Initial (§17.2.2).
            if from != server && datagram.first().is_some_and(|first| first & 0xb0 == 0x80) {
                initials.fetch_add(1, Ordering::Relaxed);
            }
            if cut.load(Ordering::Relaxed) {
                continue;
            }
            let to = if from == server {
                let pass = hold.pass.load(Ordering::Relaxed);
                if pass == 0 {
                    hold.held
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(datagram[..length].to_vec());
                    continue;
                }
                if pass != usize::MAX {
                    hold.after(pass - 1);
                }
                match client {
                    Some(client) => client,
                    None => continue,
                }
            } else {
                client = Some(from);
                server
            };
            let _ = socket.send_to(&datagram[..length], to).await;
        }
    });
    address
}

impl Served {
    /// Waits up to `within` for the next server half, and keeps it.
    async fn half_within(&mut self, within: Duration) {
        let half = tokio::time::timeout(within, self.halves.recv())
            .await
            .expect("the server completes a handshake")
            .expect("the server's accept loop runs");
        self.kept.push(half);
    }

    /// Waits for the next server half, and keeps it.
    async fn half(&mut self) {
        self.half_within(TIMEOUT).await;
    }

    /// The release of the next first flight the server holds.
    async fn flight(&mut self) -> tokio::sync::oneshot::Sender<Release> {
        tokio::time::timeout(TIMEOUT, self.held.recv())
            .await
            .expect("a first flight reaches the server")
            .expect("the server's accept loop runs")
    }
}

/// A sleep that leaves the last receive short of the idle timeout changes nothing: the request
/// gets the connection it would have got. The sleep is 6 s short of it, so a loaded machine that
/// stalls the test for a few seconds does not reach it.
#[tokio::test]
async fn a_sleep_shorter_than_the_idle_timeout_keeps_the_connection() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), false);
    let first = link.connection().await.expect("a connection");
    served.half().await;
    clocks.sleep(crate::quic::CLIENT_IDLE_TIMEOUT - Duration::from_secs(6));
    let again = link.connection().await.expect("the connection");
    assert!(Arc::ptr_eq(&first, &again));
    assert!(first.takes_requests());
}

/// After a sleep of the idle timeout, or longer, the request right after the wake closes the
/// connection and gets a new one, opened for it.
#[tokio::test]
async fn a_sleep_of_the_idle_timeout_or_longer_ends_the_connection() {
    for slept in [
        crate::quic::CLIENT_IDLE_TIMEOUT,
        crate::quic::CLIENT_IDLE_TIMEOUT + Duration::from_secs(3600),
    ] {
        let clocks = TestClocks::new();
        let (link, mut served) = served_link(clocks.clone(), false);
        let first = link.connection().await.expect("a connection");
        served.half().await;
        clocks.sleep(slept);
        let second = link.connection().await.expect("a new connection");
        assert!(!Arc::ptr_eq(&first, &second), "after {slept:?}");
        assert!(
            matches!(
                first.quic().close_reason(),
                Some(quicapi::ConnectionError::LocallyClosed)
            ),
            "the link closed the first connection after {slept:?}"
        );
        assert!(second.takes_requests(), "after {slept:?}");
        served.half().await;
        let rule = current_rule(&link).await;
        assert_eq!(
            rule.closed(),
            None,
            "the new connection's rule has not fired"
        );
    }
}

/// A sleep of [`ATTEMPT_SLEEP`] or longer during an attempt fails it within
/// [`ATTEMPT_CLOCK_CHECK`] of awake time after the wake, with its own reason, and the requests
/// waiting behind it are refused. The next request starts an attempt at once, since the machine
/// slept after the failed attempt began. A second sleep, after the failure, sends nothing: no
/// attempt runs without a request.
#[tokio::test]
async fn a_sleep_during_an_attempt_fails_it() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), true);
    let link = Arc::new(link);
    let request = || {
        let link = link.clone();
        tokio::spawn(async move { link.connection().await })
    };
    let first = request();
    let held = served.flight().await;
    let waiting = [request(), request()];
    // A moment for the two to queue behind the attempt.
    tokio::time::sleep(Duration::from_millis(100)).await;
    clocks.sleep(ATTEMPT_SLEEP);
    let woke = Instant::now();
    for (index, request) in std::iter::once(first).chain(waiting).enumerate() {
        let result = tokio::time::timeout(ATTEMPT_CLOCK_CHECK * 3, request)
            .await
            .unwrap_or_else(|_| panic!("request {index} is answered after the wake"))
            .expect("the request's task");
        assert!(result.is_none(), "request {index} is refused");
    }
    assert!(
        woke.elapsed() < ATTEMPT_CLOCK_CHECK * 3,
        "the attempt failed {:?} after the wake",
        woke.elapsed()
    );
    {
        let state = link.state.lock().await;
        assert_eq!(state.logged(), Some("the machine slept during the attempt"));
        let outage = state.outage().expect("a run of failures");
        assert_eq!((outage.attempts, outage.refused), (1, 3));
    }
    drop(held);
    while served.held.try_recv().is_ok() {}

    // The next request: a first flight at once.
    let next = request();
    let flight = tokio::time::timeout(Duration::from_secs(1), served.held.recv())
        .await
        .expect("a first flight at once")
        .expect("the server's accept loop runs");
    flight.send(Release::Refuse).expect("the server waits");
    assert!(next.await.expect("the request's task").is_none());

    // A second sleep, with no request.
    clocks.sleep(ATTEMPT_SLEEP);
    tokio::time::sleep(ATTEMPT_CLOCK_CHECK * 2).await;
    assert!(
        served.held.try_recv().is_err(),
        "no first flight without a request"
    );
    let outage = link.state.lock().await.outage().expect("a run of failures");
    assert_eq!((outage.attempts, outage.refused), (2, 4));
    let last = request();
    served
        .flight()
        .await
        .send(Release::Accept)
        .expect("the server waits");
    last.await
        .expect("the request's task")
        .expect("a connection, the sleep having voided the wait");
}

/// A flight whose answer was read before a sleep of [`ATTEMPT_SLEEP`] or more, and whose handshake
/// completes on the server's datagrams the system held through the sleep and delivers at the wake,
/// does not end the attempt with its connection: the attempt fails, and the requests behind it are
/// refused.
///
/// The relay carries the server's first two datagrams, which hold its TLS ServerHello and the
/// extensions after it, and holds the rest of its flight, the end of the handshake among it, until
/// the wake. Without the extensions before the sleep the attempt would fail at the top of its loop,
/// and the test would not reach the completed handshake; that order was checked with a print at
/// each of the two events.
#[tokio::test]
async fn a_handshake_that_completes_at_the_wake_fails_the_attempt() {
    let clocks = TestClocks::new();
    // About 5 KB of names, so that the server's certificate spans several datagrams after the one
    // that carries its ServerHello and the extensions after it, and the last carries its Finished.
    let names = std::iter::once("localhost".to_owned())
        .chain((0..200).map(|name| format!("name-{name}.localhost")))
        .collect();
    let (link, mut served) = served_link_named(clocks.clone(), true, names);
    let link = Arc::new(link);
    let request = || {
        let link = link.clone();
        tokio::spawn(async move { link.connection().await })
    };
    let first = request();
    let flight = served.flight().await;
    let waiting = request();
    // The first datagram carries the ServerHello, the second the extensions after it, which the
    // flight's answer needs, and the start of the certificate.
    served.hold.after(2);
    flight.send(Release::Accept).expect("the server waits");
    tokio::time::timeout(TIMEOUT, async {
        while served.hold.held() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the relay holds the end of the server's flight");
    // A moment for the client to read what the relay carried.
    tokio::time::sleep(Duration::from_millis(100)).await;
    clocks.sleep(ATTEMPT_SLEEP + Duration::from_secs(10));
    served.hold.release.notify_one();
    for (index, request) in [first, waiting].into_iter().enumerate() {
        let result = tokio::time::timeout(TIMEOUT, request)
            .await
            .unwrap_or_else(|_| panic!("request {index} is answered after the wake"))
            .expect("the request's task");
        assert!(result.is_none(), "request {index} is refused");
    }
    let state = link.state.lock().await;
    assert!(state.current().is_none(), "no connection is kept");
    assert_eq!(state.logged(), Some("the machine slept during the attempt"));
}

/// When a connection has ended and reopening fails, `State` transitions to `Failing` and drops the
/// dead `Current` instead of keeping it alive across the outage.
#[tokio::test]
async fn failed_reopen_drops_dead_current_connection() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), true);
    let link = Arc::new(link);
    let open = tokio::spawn({
        let link = link.clone();
        async move { link.connection().await }
    });
    served
        .flight()
        .await
        .send(Release::Accept)
        .expect("accept first");
    let first = open
        .await
        .expect("first open task")
        .expect("first connection");
    served.half().await;

    // Close the first connection, then refuse the reopen attempt.
    first
        .quic()
        .close(h3api::varint(Code::H3_NO_ERROR), b"dead");
    let reopen = tokio::spawn({
        let link = link.clone();
        async move { link.connection().await }
    });
    served
        .flight()
        .await
        .send(Release::Refuse)
        .expect("refuse reopen");
    assert!(reopen.await.expect("reopen task").is_none());

    let state = link.state.lock().await;
    assert!(
        state.current().is_none(),
        "dead Current must be dropped on failed reopen"
    );
    assert!(state.outage().is_some(), "outage must be recorded");
}

/// Even when the endpoint has not yet received any short-header datagram before a long sleep, a
/// held first 1-RTT packet delivered at wake still records a gap and closes the connection.
#[tokio::test]
async fn a_held_first_short_header_at_the_wake_does_not_keep_the_connection() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), false);
    // Hold the server's packets after its 2 handshake datagrams so the first 1-RTT packet sits
    // buffered until after sleep.
    served.hold.after(2);
    let first = link.connection().await.expect("a connection");
    served.half().await;
    tokio::time::timeout(TIMEOUT, async {
        while served.hold.held() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("relay holds first 1-RTT datagram");
    let before = first.quic().stats().udp_rx.datagrams;
    clocks.sleep(Duration::from_secs(3600));
    served.hold.release.notify_one();
    tokio::time::timeout(TIMEOUT, async {
        while first.quic().stats().udp_rx.datagrams == before {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("held 1-RTT datagram arrives at wake");
    let second = link.connection().await.expect("a new connection");
    assert!(!Arc::ptr_eq(&first, &second));
    assert!(matches!(
        first.quic().close_reason(),
        Some(quicapi::ConnectionError::LocallyClosed)
    ));
    served.half().await;
}

/// Datagrams that the system held through a long sleep, and that quinn reads at the wake, do not
/// keep the connection: the receive layer recorded the silence before them, and the request after
/// the wake gets a new connection.
#[tokio::test]
async fn datagrams_read_at_the_wake_do_not_keep_the_connection() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), false);
    let first = link.connection().await.expect("a connection");
    served.half().await;
    answered(&first).await;
    clocks.sleep(Duration::from_secs(3600));
    // The server's acknowledgement stands for what the system held: quinn reads it after the wake,
    // and the connection counts it.
    answered(&first).await;
    let second = link.connection().await.expect("a new connection");
    assert!(!Arc::ptr_eq(&first, &second));
    assert!(matches!(
        first.quic().close_reason(),
        Some(quicapi::ConnectionError::LocallyClosed)
    ));
    served.half().await;
}

/// An awake silence of 30 to 40 s closes nothing by the rule: quinn's idle timer, which waits
/// until 30 s after the first send after the last receive, decides. The clocks move forward
/// together, and the relay loses everything meanwhile, as a path that has died does.
#[tokio::test]
async fn an_awake_silence_closes_nothing_by_the_rule() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), false);
    let first = link.connection().await.expect("a connection");
    served.half().await;
    served.cut.store(true, Ordering::Relaxed);
    let rule = current_rule(&link).await;
    clocks.pass(crate::quic::CLIENT_IDLE_TIMEOUT - Duration::from_millis(2500));
    // 30 s of silence and more from here, up to 40 s.
    for _ in 0..5 {
        clocks.pass(Duration::from_millis(2500));
        assert!(!rule.check(), "the rule closes nothing");
        let again = link.connection().await.expect("the connection");
        assert!(Arc::ptr_eq(&first, &again));
    }
    assert!(first.takes_requests());
    assert_eq!(rule.closed(), None);
}

/// A sleep of 2 s, then up to 40 s awake on a dead path: the sleep rule closes nothing, the stall
/// rule detaches the unanswered connection so a request at 29 s attempts a replacement instead of
/// taking the dead connection, and quinn's idle timer ends `first` 30 to 40 s of awake time after
/// the last receive, which the end line writes as `reason=idle`.
///
/// Tokio's clock is paused once the connection is open, so the 40 s pass at once: quinn's timers,
/// the check timer of the task that writes the end, and the awake part of the test clocks all run
/// on it.
#[tokio::test]
async fn a_short_sleep_in_a_dead_silence_is_left_to_the_idle_timer() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), false);
    let first = link.connection().await.expect("a connection");
    served.half().await;
    let rule = current_rule(&link).await;
    served.cut.store(true, Ordering::Relaxed);
    clocks.sleep(Duration::from_secs(2));
    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert!(!rule.check(), "the sleep rule closed nothing");
    assert!(first.takes_requests(), "the sleep rule left first open");
    assert!(
        link.connection().await.is_none(),
        "the stall rule detaches the unanswered connection and the replacement fails on the dead \
         path"
    );
    let ended = tokio::time::timeout(Duration::from_secs(30), first.quic().closed())
        .await
        .expect("quinn's idle timer ends the connection");
    assert!(
        matches!(ended, quicapi::ConnectionError::TimedOut),
        "{ended:?}"
    );
    assert_eq!(rule.closed(), None);
}

/// A live connection keeps receiving on both sides of each short sleep, and stays: the sleeps do
/// not add up across the receives between them.
#[tokio::test]
async fn short_sleeps_between_receives_keep_the_connection() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), false);
    let first = link.connection().await.expect("a connection");
    served.half().await;
    for _ in 0..4 {
        answered(&first).await;
        clocks.sleep(crate::quic::CLIENT_IDLE_TIMEOUT - Duration::from_secs(6));
        answered(&first).await;
        let again = link.connection().await.expect("the connection");
        assert!(Arc::ptr_eq(&first, &again));
    }
    let rule = current_rule(&link).await;
    assert_eq!(rule.closed(), None);
}

/// The sleep rule of the connection `link` holds.
async fn current_rule(link: &Link) -> Arc<SleepRule> {
    link.state
        .lock()
        .await
        .current()
        .expect("the rule")
        .rule
        .clone()
}

/// Has the server answer `connection`: sends it an HTTP datagram for a stream that does not exist,
/// which the server drops and acknowledges, and waits until the connection has counted a datagram
/// more.
async fn answered(connection: &ClientConnection) {
    let quic = connection.quic();
    let before = quic.stats().udp_rx.datagrams;
    quic.send_datagram(bytes::Bytes::from_static(&[0, 0]))
        .expect("send a datagram");
    tokio::time::timeout(TIMEOUT, async {
        while quic.stats().udp_rx.datagrams == before {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the server answers");
}

/// With no request, a wake that finds the connection silent for the idle timeout closes it within
/// [`crate::quic::CLIENT_KEEP_ALIVE_MAX`] of awake time and opens nothing. The first request after
/// it opens a connection and is served by it.
///
/// The path is dead from the wake until that request, as it is to a server that has ended the
/// connection: the keep-alive the client sends after the wake gets no answer.
#[tokio::test]
async fn with_no_request_a_wake_closes_the_connection_and_opens_none() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), false);
    let link = Arc::new(link);
    let opening = tokio::spawn({
        let link = link.clone();
        async move { link.open_at_start().await }
    });
    served.half().await;
    let first = link
        .state
        .lock()
        .await
        .current()
        .expect("the first connection")
        .connection
        .clone();
    clocks.sleep(crate::quic::CLIENT_IDLE_TIMEOUT);
    served.cut.store(true, Ordering::Relaxed);
    let initials = served.initials.load(Ordering::Relaxed);
    tokio::time::pause();
    tokio::time::timeout(
        crate::quic::CLIENT_KEEP_ALIVE_MAX + TIMEOUT,
        first.quic().closed(),
    )
    .await
    .expect("the link closes the connection");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        served.initials.load(Ordering::Relaxed),
        initials,
        "no first flight is sent without a request"
    );
    tokio::time::resume();
    served.cut.store(false, Ordering::Relaxed);
    let second = link.connection().await.expect("a new connection");
    assert!(!Arc::ptr_eq(&first, &second));
    assert!(second.takes_requests());
    served.half().await;
    opening.abort();
}

/// The child's half of [`a_panic_in_the_controller_ends_the_connection_and_the_next_opens_one`].
///
/// The link's connection is answered once. Then the next reading of a controller's window is armed
/// to panic, and the client sends a datagram, which quinn reads the window for. The server here
/// runs quinn's own controller, so the client's is the one that panics. The child writes on stdout
/// how the first connection ended at each end, and whether a new connection serves the next
/// request, each on a line of its own, and the client's log lines at `volto=info`.
async fn controller_panic_child() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    tracing_subscriber::registry()
        .with(crate::config::parse_targets("volto=info").expect("volto=info filter"))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(std::io::stdout),
        )
        .init();
    let (link, mut served) = served_link(TestClocks::new(), false);
    let first = link.connection().await.expect("a connection");
    served.half().await;
    answered(&first).await;

    crate::congestion::fault::arm_next(crate::congestion::fault::Fault::Window);
    first
        .quic()
        .send_datagram(bytes::Bytes::from_static(&[0, 0]))
        .expect("send a datagram");
    let closed = tokio::time::timeout(TIMEOUT, first.quic().closed()).await;
    println!("CLIENT-PANIC first connection: {closed:?}");
    let at_server = tokio::time::timeout(TIMEOUT, served.kept[0].accept()).await;
    match at_server {
        Ok(Err(h3api::ConnectionError::ApplicationClose { code })) => {
            println!("CLIENT-PANIC the server read {:#x}", code.value());
        }
        Ok(Err(other)) => println!("CLIENT-PANIC the server read {other:?}"),
        Ok(Ok(_)) => println!("CLIENT-PANIC the server read a request"),
        Err(elapsed) => println!("CLIENT-PANIC the server read nothing: {elapsed}"),
    }

    let second = link.connection().await.expect("a connection");
    println!(
        "CLIENT-PANIC the next request got a new connection: {}",
        !Arc::ptr_eq(&first, &second)
    );
    served.half().await;
    answered(&second).await;
    println!("CLIENT-PANIC the new connection served it");
}

/// A panic in the client's congestion controller ends that connection with H3_INTERNAL_ERROR and
/// one error line, and the next request opens a new connection, which serves it. Without the
/// link's watch the connection would go on for good under the failed controller's window of two
/// packets, and every request would get it.
///
/// In a child process, because it arms the switch of `congestion::fault` for the whole process.
#[test]
fn a_panic_in_the_controller_ends_the_connection_and_the_next_opens_one() {
    if crate::congestion::fault::in_child() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the child's runtime")
            .block_on(controller_panic_child());
        return;
    }
    let output = crate::congestion::fault::run_alone(
        "client::link::tests::a_panic_in_the_controller_ends_the_connection_and_the_next_opens_one",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report = format!("--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}");
    assert!(output.status.success(), "{:?}\n{report}", output.status);
    assert!(
        stderr.contains("panicked at src/congestion/fault.rs"),
        "the client's controller panicked: {report}"
    );
    assert!(
        stdout.contains("CLIENT-PANIC first connection: Ok(LocallyClosed)"),
        "the client closed the first connection: {report}"
    );
    assert!(
        stdout.contains("CLIENT-PANIC the server read 0x102"),
        "the server read H3_INTERNAL_ERROR: {report}"
    );
    assert_eq!(
        stdout.matches("log_id=\"selaej2v\"").count(),
        1,
        "the link wrote its error line once: {report}"
    );
    assert!(
        stdout.contains("CLIENT-PANIC the next request got a new connection: true"),
        "{report}"
    );
    assert!(
        stdout.contains("CLIENT-PANIC the new connection served it"),
        "{report}"
    );
}

/// A path event during an attempt sends one more first flight at once, and the first flight that
/// completes is the connection.
#[tokio::test]
async fn a_path_event_during_an_attempt_sends_a_flight_at_once() {
    let (link, mut served) = served_link(TestClocks::new(), true);
    let link = Arc::new(link);
    let path_events = link.endpoint.path_event_counter();
    let request = tokio::spawn({
        let link = link.clone();
        async move { link.connection().await }
    });
    let first = served.flight().await;
    let sent = Instant::now();
    path_events.send_modify(|count| *count += 1);
    let second = served.flight().await;
    // The spacing after the first flight has passed, so the flight goes at once: well under the
    // first silent offset of 1.8 s, with room for a loaded machine.
    assert!(
        sent.elapsed() < Duration::from_secs(1),
        "the flight came {:?} after the event",
        sent.elapsed()
    );
    second.send(Release::Accept).expect("the server waits");
    request
        .await
        .expect("the request's task")
        .expect("a connection from the second flight");
    drop(first);
}

/// A flight that fails while another is in progress ends nothing: the attempt goes on and the
/// other flight is the connection.
#[tokio::test]
async fn a_failed_flight_ends_nothing_while_another_is_in_progress() {
    let (link, mut served) = served_link(TestClocks::new(), true);
    let link = Arc::new(link);
    let path_events = link.endpoint.path_event_counter();
    let request = tokio::spawn({
        let link = link.clone();
        async move { link.connection().await }
    });
    let first = served.flight().await;
    path_events.send_modify(|count| *count += 1);
    let second = served.flight().await;
    first.send(Release::Refuse).expect("the server waits");
    // A moment for the refusal to reach the client and fail its flight.
    tokio::time::sleep(Duration::from_millis(300)).await;
    second.send(Release::Accept).expect("the server waits");
    request
        .await
        .expect("the request's task")
        .expect("a connection from the second flight");
}

/// The connected line gives the flights of its attempt, and the end of a connection the rule
/// closed after a sleep gives `reason=slept` and the seconds slept; a failed attempt's line gives
/// its flights.
#[test]
fn the_lines_give_the_flights_and_the_sleep() {
    let logged = crate::logfmt::captured("volto=info", || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let clocks = TestClocks::new();
                let (link, mut served) = served_link(clocks.clone(), false);
                let first = link.connection().await.expect("a connection");
                served.half().await;
                clocks.sleep(crate::quic::CLIENT_IDLE_TIMEOUT + Duration::from_secs(5));
                let _second = link.connection().await.expect("a new connection");
                served.half().await;
                first.quic().closed().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let (refused, _, _) = refused_link(false);
                assert!(refused.connection().await.is_none());
            });
    });
    let line = |needle: &str| {
        logged
            .lines()
            .find(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("a line with {needle:?} in:\n{logged}"))
            .to_owned()
    };
    let has = |line: &str, field: &str| {
        line.split_whitespace()
            .any(|word| word.replace('"', "") == field)
    };
    let connected = line("connected to the server");
    assert!(has(&connected, "flights=1"), "{connected}");
    let ended = line("the connection to the server ended");
    assert!(has(&ended, "reason=slept"), "{ended}");
    assert!(has(&ended, "slept_s=35"), "{ended}");
    let failed = line("cannot connect to the server");
    assert!(has(&failed, "flights=1"), "{failed}");
}

/// The line `cannot connect to the server` of the first attempt of the link `make` builds, on a
/// runtime of its own, which also runs the server `make` starts.
fn failure_line(make: impl FnOnce() -> Link) -> String {
    let logged = crate::logfmt::captured("volto=info", || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let link = make();
                assert!(link.connection().await.is_none(), "the attempt fails");
            });
    });
    logged
        .lines()
        .find(|line| line.contains("cannot connect to the server"))
        .unwrap_or_else(|| panic!("a failure line in:\n{logged}"))
        .to_owned()
}

/// Whether `line` has the field `field`, quotes aside.
fn has_field(line: &str, field: &str) -> bool {
    line.split_whitespace()
        .any(|word| word.replace('"', "") == field)
}

/// A server that refuses the connection before its ServerHello leaves the attempt in the step
/// `answer`, with a reason that names the refusal: nothing of the server's answer was read.
#[test]
fn a_refusal_before_the_answer_stops_in_the_answer_step() {
    let line = failure_line(|| refused_link(false).0);
    assert!(has_field(&line, "step=answer"), "{line}");
    assert!(line.contains("refused"), "{line}");
}

/// A server whose answer was read and whose certificate the client then refuses leaves the attempt
/// in the step `handshake`, with a reason that names the certificate. The default certificate comes
/// in one read with the ServerHello, so the client's TLS session fails before it has any handshake
/// data. A certificate that names 200 more hosts comes in datagrams after the answer.
#[test]
fn a_refused_certificate_stops_in_the_handshake_step() {
    for more in [0, 200] {
        let line = failure_line(|| {
            let names = std::iter::once("localhost".to_owned())
                .chain((0..more).map(|name| format!("name-{name}.localhost")))
                .collect();
            let (server_config, _) = crate::quic::tests::loopback_configs_named(
                quicapi::TransportConfig::default(),
                names,
            );
            // A client that trusts another certificate.
            let (_, client_config) =
                crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
            let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
                .expect("the server's endpoint");
            let address = server.local_addr().expect("the server's address");
            tokio::spawn(async move {
                while let Some(incoming) = server.accept().await {
                    tokio::spawn(async move {
                        let _ = incoming.await;
                    });
                }
            });
            loopback_link(address, client_config)
        });
        assert!(
            has_field(&line, "step=handshake"),
            "{more} more names: {line}"
        );
        assert!(line.contains("certificate"), "{more} more names: {line}");
    }
}

/// `Retry::after` draws the first wait across `300..=500 ms` (`60%..=100%` of
/// [`FIRST_RETRY_DELAY`]) while escalating `delay` cleanly along the doubling ladder up to
/// [`LAST_RETRY_DELAY`].
#[test]
fn retry_after_jitters_wait_and_escalates_delay_cleanly() {
    let clocks = TestClocks::new();
    let reading = clocks.read();
    let lo = FIRST_RETRY_DELAY * 3 / 5;
    let mut seen = HashSet::new();
    for _ in 0..64 {
        let before = Instant::now();
        let retry = Retry::after(None, 0, reading);
        let after = Instant::now();
        assert_eq!(retry.delay, FIRST_RETRY_DELAY);
        assert!(
            retry.at >= before + lo,
            "wait {:?} below {lo:?}",
            retry.at.saturating_duration_since(before)
        );
        assert!(
            retry.at <= after + FIRST_RETRY_DELAY,
            "wait {:?} above {FIRST_RETRY_DELAY:?}",
            retry.at.saturating_duration_since(after)
        );
        // Bucket by 5 ms so scheduler jitter cannot mask real spread.
        seen.insert(retry.at.saturating_duration_since(before).as_millis() / 5);
    }
    assert!(
        seen.len() > 1,
        "expected varying retry waits in {lo:?}..={FIRST_RETRY_DELAY:?}"
    );

    let mut current = Retry::after(None, 0, reading);
    for expected in [
        Duration::from_millis(500),
        Duration::from_secs(1),
        Duration::from_secs(2),
        Duration::from_secs(4),
        Duration::from_secs(8),
        LAST_RETRY_DELAY,
        LAST_RETRY_DELAY,
    ] {
        assert_eq!(current.delay, expected);
        current = Retry::after(Some(current), 0, reading);
    }
}

/// An idle connection stays open past 60 s (`5 * CLIENT_KEEP_ALIVE_MAX`, twice the 30 s idle
/// timeout) against a server with `keep_alive_interval = None` via `Link::log_end`'s jittered
/// `8..=12 s` control-stream keep-alives, and sends zero keep-alive frames during intervals where
/// outbound datagram work was transmitted before each timer tick.
#[tokio::test]
async fn idle_connection_stays_alive_with_jittered_keep_alives_and_skips_when_active() {
    let clocks = TestClocks::new();
    let (link, mut served) = served_link(clocks.clone(), false);
    let conn = link.connection().await.expect("a connection");
    served.half().await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    std::thread::sleep(Duration::from_millis(5));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    let streams_before = conn.quic().stats().frame_tx.stream;
    tokio::time::pause();

    // Even if tick 1 (`<= 12 s`) absorbs initial HTTP/3 SETTINGS transmit work and ticks 2..=4 all
    // draw the `12 s` jitter ceiling (`4 * 12 s = 48 s < 60 s`), advancing 60 s guarantees at least
    // three idle keep-alive frames across every RNG draw.
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        std::thread::sleep(Duration::from_millis(2));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    assert!(
        conn.quic().close_reason().is_none(),
        "connection closed despite jittered keep-alives: {:?}",
        conn.quic().close_reason()
    );
    let streams_after_idle = conn.quic().stats().frame_tx.stream;
    assert!(
        streams_after_idle >= streams_before + 3,
        "expected at least 3 idle keep-alive frames over 60 s, got {}",
        streams_after_idle - streams_before
    );

    // During an active interval (sending and flushing a datagram every 2 s before advancing virtual
    // time for 25 s), `log_end` sees outbound work on every `8..=12 s` tick and emits zero
    // control-stream keep-alive frames.
    let streams_before_active = conn.quic().stats().frame_tx.stream;
    for step in 0..25 {
        if step % 2 == 0 {
            conn.quic()
                .send_datagram(bytes::Bytes::from_static(&[0, 0]))
                .expect("send datagram");
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            std::thread::sleep(Duration::from_millis(2));
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        std::thread::sleep(Duration::from_millis(2));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    assert!(
        conn.quic().close_reason().is_none(),
        "active connection closed: {:?}",
        conn.quic().close_reason()
    );
    assert_eq!(
        conn.quic().stats().frame_tx.stream,
        streams_before_active,
        "active interval should emit zero keep-alive stream frames"
    );
}

/// Closing a `bauta` connection emits `volto::congestion::record`'s `controller record at close`
/// debug line right before `i5hynbmv` (`the connection to the server ended`).
#[test]
fn close_logs_controller_record_before_connection_ended() {
    let logged = crate::logfmt::captured("volto=info,volto::congestion::record=debug", || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let (link, mut served) = served_link(TestClocks::new(), false);
                let first = link.connection().await.expect("a connection");
                served.half().await;
                answered(&first).await;
                first
                    .quic()
                    .close(h3api::varint(Code::H3_NO_ERROR), b"done");
                first.quic().closed().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            });
    });
    let record_at = logged
        .find("controller record at close")
        .unwrap_or_else(|| panic!("missing controller record line in:\n{logged}"));
    let ended_at = logged
        .find("i5hynbmv")
        .unwrap_or_else(|| panic!("missing i5hynbmv close line in:\n{logged}"));
    assert!(
        record_at < ended_at,
        "controller record must be logged before i5hynbmv:\n{logged}"
    );
}

/// `Link::log_end` runs `watch_controller` with silence tickets enabled and wakes quinn's driver
/// via `Closer::wake_driver` when a full-window uplink silence elapses (D158).
#[test]
fn silence_sends_fires_on_full_window_outage_and_wakes_driver() {
    let logged = crate::logfmt::captured("volto=info,volto::congestion::record=debug", || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let (link, mut served) = served_link(TestClocks::new(), false);
                let first = link.connection().await.expect("a connection");
                served.half().await;

                // Cut the relay before filling the uplink congestion window so no ACKs arrive.
                served.cut.store(true, Ordering::Relaxed);
                let (mut send, _recv) = first.quic().open_bi().await.expect("open bidi stream");
                let payload = vec![0xab; 512 * 1024];
                send.write_all(&payload)
                    .await
                    .expect("queue uplink stream data");

                // Advance virtual time past `SILENCE` (1 s) plus `watch_controller`'s `1.0..1.5` s
                // look interval so a silence ticket is issued and `Closer::wake_driver` fires.
                tokio::time::pause();
                for _ in 0..8 {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    for _ in 0..4 {
                        tokio::task::yield_now().await;
                    }
                }
                tokio::time::resume();

                first
                    .quic()
                    .close(h3api::varint(Code::H3_NO_ERROR), b"done");
                first.quic().closed().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            });
    });
    let record_line = logged
        .lines()
        .find(|line| line.contains("controller record at close"))
        .unwrap_or_else(|| panic!("missing controller record line in:\n{logged}"));
    let silence_sends: u64 = record_line
        .split_whitespace()
        .find_map(|word| word.strip_prefix("silence_sends="))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("missing silence_sends field in: {record_line}"));
    assert!(
        silence_sends >= 1,
        "expected silence_sends >= 1 after full-window uplink outage, got {silence_sends} \
         in: {record_line}"
    );
}

/// Once a connection has received `GOAWAY`, `Link::log_end` stops polling `StallRule` so draining
/// connections do not wake every 500 ms or mark themselves stalled (B-P1).
#[tokio::test]
async fn goaway_stops_stall_polling_on_draining_connection() {
    let (link, mut served) = served_link(TestClocks::new(), false);
    let first = link.connection().await.expect("a connection");
    served.half().await;
    let stall = link
        .state
        .lock()
        .await
        .current()
        .expect("current connection")
        .stall
        .clone();

    // Server sends GOAWAY; wait until the client receives it.
    let mut goaway = first.goaway();
    served
        .kept
        .last_mut()
        .expect("server half")
        .shutdown()
        .await
        .expect("send GOAWAY");
    tokio::time::timeout(TIMEOUT, goaway.wait_for(Option::is_some))
        .await
        .expect("GOAWAY arrives")
        .expect("watch open");

    // Cut the path, send an ack-eliciting frame, and advance past `STALL_AFTER`.
    served.cut.store(true, Ordering::Relaxed);
    assert!(first.send_keep_alive(), "queues ack-eliciting frame");
    tokio::time::pause();
    for _ in 0..14 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
    }
    assert!(
        !stall.is_stalled(),
        "stall_tick must stop polling once GOAWAY has arrived"
    );
}

/// End-to-end Track 2 stall recovery: an existing tunnel stays open on `old`, the path cuts until
/// `old` stalls, the path returns, a new request detaches `old` and opens a replacement connection
/// (waking `old` with `old.send_keep_alive()`), and the surviving tunnel on `old` finishes.
#[tokio::test]
async fn stalled_connection_surviving_tunnel_recovers_after_replacement_wakes_it() {
    use bytes::BytesMut;

    let (link, mut served) = served_link(TestClocks::new(), false);
    let old = link.connection().await.expect("initial connection");
    served.half().await;
    let stall = link
        .state
        .lock()
        .await
        .current()
        .expect("current connection")
        .stall
        .clone();

    // Open a CONNECT tunnel on `old` and complete its 200 handshake.
    let (mut writer, pending) = old
        .connect("example.com:443", &Fields::new())
        .await
        .expect("send CONNECT");
    let server_old = served.kept.last_mut().expect("server half");
    let resolver = tokio::time::timeout(TIMEOUT, server_old.accept())
        .await
        .expect("server accepts request")
        .expect("request arrives");
    let (_, mut server_stream) = tokio::time::timeout(TIMEOUT, resolver.resolve())
        .await
        .expect("resolve headers")
        .expect("valid request");
    server_stream
        .respond_within(h3api::Status::OK, Fields::new())
        .await
        .expect("respond 200");
    let response = tokio::time::timeout(TIMEOUT, pending.response())
        .await
        .expect("response arrives")
        .expect("200 response");
    assert_eq!(response.status, h3api::Status::OK);
    let mut client_reader = response.tunnel.expect("200 opens tunnel");

    // Cut the path, send tunnel bytes on `old`, and advance virtual time until `old` stalls.
    served.cut.store(true, Ordering::Relaxed);
    let mut chunk = BytesMut::with_capacity(h3api::DATA_HEADER_ROOM + 4);
    chunk.resize(h3api::DATA_HEADER_ROOM, 0);
    chunk.extend_from_slice(b"ping");
    writer
        .send_data_in_place(chunk)
        .await
        .expect("queue tunnel payload");

    tokio::time::pause();
    for _ in 0..12 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        if stall.is_stalled() {
            break;
        }
    }
    assert!(stall.is_stalled(), "old connection must be marked stalled");
    tokio::time::resume();

    // Restore the path; a new request detaches `old`, opens `replacement`, and wakes `old`.
    served.cut.store(false, Ordering::Relaxed);
    let replacement = link.connection().await.expect("replacement connection");
    served.half().await;
    assert!(
        !Arc::ptr_eq(&old, &replacement),
        "new request must open a replacement connection"
    );

    // The surviving tunnel on `old` finishes cleanly once `old` is woken.
    writer.finish().expect("finish client upload");
    let (mut server_writer, mut server_reader) = server_stream.split();
    let received = tokio::time::timeout(TIMEOUT, server_reader.recv_data())
        .await
        .expect("server reads tunnel payload")
        .expect("no stream error")
        .expect("payload bytes");
    assert_eq!(&received[..], b"ping");

    let mut reply = BytesMut::with_capacity(h3api::DATA_HEADER_ROOM + 4);
    reply.resize(h3api::DATA_HEADER_ROOM, 0);
    reply.extend_from_slice(b"pong");
    server_writer
        .send_data_in_place(reply)
        .await
        .expect("server sends reply");
    server_writer.finish().expect("finish server reply");

    let client_got = tokio::time::timeout(TIMEOUT, client_reader.recv_data())
        .await
        .expect("client reads reply on surviving tunnel")
        .expect("no stream error")
        .expect("reply bytes");
    assert_eq!(&client_got[..], b"pong");
}

/// When an attempt uses a cached Surge route and fails during the handshake, `Link` clears its
/// `RouteCache` immediately so the next attempt fails at `step=lookup` instead of retrying the
/// failed cached IP forever (D139).
#[cfg(target_os = "macos")]
#[tokio::test]
async fn failed_attempt_using_cached_surge_route_clears_route_cache() {
    use std::os::unix::fs::PermissionsExt as _;

    let (server_config, client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let server = quicapi::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
        .expect("the server's endpoint");
    let port = server.local_addr().expect("server address").port();
    let attempts = Arc::new(AtomicUsize::new(0));
    refuse(server, attempts.clone(), None);

    let dir = std::env::temp_dir().join(format!("bauta-link-route-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let mode = dir.join("mode");
    std::fs::write(&mode, "ok").expect("write initial mode");
    let cli = dir.join("surge-cli");
    let script = r#"#!/bin/sh
mode="$(cat "$(dirname "$0")/mode")"
case "$mode:$*" in
  "ok:dns lookup example.test")
    printf 'Domain: example.test\nA: 127.0.0.1\nAAAA: (none)\n' ;;
  "ok:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  "fail:dns lookup example.test")
    echo "Error: [Network is not ready]" >&2; exit 1 ;;
  "fail:dump summary")
    echo "Error: summary failed" >&2; exit 1 ;;
  *) exit 1 ;;
esac
"#;
    std::fs::write(&cli, script).expect("write script");
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).expect("chmod script");

    let endpoint = crate::quic::client_endpoint(
        None,
        client_config,
        Datapath::Socket,
        None,
        false,
        crate::config::Limits::default().initial_rtt(),
        0,
    )
    .expect("client endpoint");
    let path_events = endpoint.path_event_counter();
    let link = Link::new(
        endpoint,
        Address::Name {
            name: "example.test".to_owned(),
            port,
            cli,
        },
        "localhost".to_owned(),
        Fields::new(),
        None,
    );

    // Attempt 1: fresh Surge lookup succeeds and caches (127.0.0.1, lo0); server refuses QUIC.
    assert!(link.connection().await.is_none());
    assert_eq!(attempts.load(Ordering::Relaxed), 1);

    // Attempt 2: surge-cli fails, Link reuses cached (127.0.0.1, lo0), server refuses again, and
    // Link clears the cache immediately on failure.
    std::fs::write(&mode, "fail").expect("switch to failing surge-cli");
    path_events.send_modify(|c| *c += 1);
    assert!(link.connection().await.is_none());
    assert_eq!(attempts.load(Ordering::Relaxed), 2);

    // Attempt 3: cache is now empty, so surge-cli failure fails at lookup with 0 QUIC flights.
    path_events.send_modify(|c| *c += 1);
    assert!(link.connection().await.is_none());
    assert_eq!(
        attempts.load(Ordering::Relaxed),
        2,
        "cleared cache must not send another QUIC flight while surge-cli fails"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
