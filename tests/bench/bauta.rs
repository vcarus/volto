//! The client `bauta` in the path: each scenario here is the counterpart of one in `it_bench.rs`,
//! with the same knobs, sizes, targets and unit, so the two lines read side by side.
//!
//! The traffic goes from the test's SOCKS5 client to `bauta`, from `bauta` to the proxy over QUIC,
//! and from the proxy to the target. `bauta` runs on a runtime of its own, [`bauta_runtime`], and
//! its CPU is reported apart from the proxy's and the whole process's, as the `bauta` fields at the
//! end of each line. The test's runtime keeps the SOCKS5 client and the targets.
//!
//! The `bauta` here is configured as the one in daily use:
//!
//! * Its datagrams to the proxy are masked: both ends hold `obfuscation_key`. `VOLTO_BENCH_MASK=0`
//!   runs without the key.
//! * Its datapath is the one `VOLTO_TEST_DATAPATH` names, and otherwise the system's default, which
//!   on macOS is Network.framework. That datapath's work runs on dispatch queue threads, which
//!   [`BAUTA_THREAD`] does not name, so the `bauta` figures count all of `bauta`'s work only on the
//!   socket datapath.
//! * Its configuration names no log level, so it has the binary's default, `info`. The level takes
//!   effect only in `src/bin/bauta/main.rs`, which installs the subscriber, and this test binary
//!   installs none, so neither `bauta` nor the proxy writes a line here. At `info` the binary
//!   writes lines for a connection to the server and none for a tunnel or a datagram.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::Sleep;

use crate::common::bauta::{
    Bauta, DATAPATH_VARIABLE, DATAPATHS, OBFUSCATION_KEY, Socks5UdpRelay, UDP_HEADER, associate,
    at_default_log_level, client_socket, config_text_on, obfuscation, start_bauta_in, tcp_connect,
    udp_datagram, with_obfuscation,
};
use crate::common::{ALLOW_PRIVATE, TIMEOUT, TempDir, TestServer, spawn_udp_echo_target};
use crate::measure::{
    BAUTA_THREAD, Kind, Rep, Window, bauta_runtime, proxy_runtime, report, start_proxy,
};
use crate::{
    Bench, EXCHANGE_REQUEST, EXCHANGE_RESPONSE, EchoRun, FLOW_ACK, FLOW_BURST, IN_FLIGHT,
    SOURCE_SIGNAL, UNMETERED, UPLINK_IN_FLIGHT, begin, cycles, echo_rep, env_u64, megabytes,
    paced_uplink, packets, reps, seconds, sessions, spawn_tcp_responder, spawn_tcp_sink,
    spawn_tcp_source, spawn_udp_burst_target, spawn_udp_sink, udp_direction,
};

/// Whether the datagrams between `bauta` and the proxy are masked: on unless `VOLTO_BENCH_MASK`
/// is 0.
fn masked() -> bool {
    env_u64("VOLTO_BENCH_MASK", 1) != 0
}

/// The datapath `bauta` runs on: the one `VOLTO_TEST_DATAPATH` names, or else the system's default.
fn datapath() -> String {
    std::env::var(DATAPATH_VARIABLE).unwrap_or_else(|_| DATAPATHS[0].to_owned())
}

/// Starts the benchmark `name`, as [`begin`] does, and prints how its `bauta` runs.
fn begin_bauta(name: &'static str) -> Bench {
    let bench = begin(name);
    let datapath = datapath();
    let unnamed = if datapath == "network-framework" {
        ", without the Network.framework dispatch threads that carry this datapath's work"
    } else {
        ""
    };
    println!(
        "bench header {name}: bauta on datapath {datapath}, mask {}, proxy_workers={}, \
         bauta_workers={}, threads named {BAUTA_THREAD}; bauta cpu and the bauta-cpu figures are \
         those threads' user plus system time, read as the proxy's are{unnamed}.",
        if masked() { "on" } else { "off" },
        proxy_runtime().metrics().num_workers(),
        bauta_runtime().metrics().num_workers(),
    );
    bench
}

/// A proxy with `extra` in its configuration, and a `bauta` in front of it on [`bauta_runtime`],
/// the two masked unless the run says otherwise.
async fn start(extra: &str) -> (TestServer, Bauta) {
    start_custom(extra, false, None).await
}

/// Starts a proxy and `bauta` with optional bidirectional `fec` (requiring masking) and an
/// optional upstream `socks5_proxy` address (forcing `datapath = "socket"`).
async fn start_custom(
    extra: &str,
    fec: bool,
    socks5_proxy: Option<SocketAddr>,
) -> (TestServer, Bauta) {
    let use_mask = fec || masked();
    let mask = if use_mask {
        obfuscation(OBFUSCATION_KEY)
    } else {
        String::new()
    };
    let fec_server = if fec { "fec = true\n" } else { "" };
    let server = start_proxy(&format!("{mask}{fec_server}{extra}"));
    let chosen_datapath = if socks5_proxy.is_some() {
        "socket".to_owned()
    } else {
        datapath()
    };
    let text = at_default_log_level(&config_text_on(
        server.addr,
        &server.ca,
        "secret",
        "127.0.0.1:0",
        Some(&chosen_datapath),
    ));
    let mut text = if use_mask {
        with_obfuscation(&text, OBFUSCATION_KEY)
    } else {
        text
    };
    if fec {
        text = text.replacen("[server]\n", "[server]\nfec = true\n", 1);
    }
    if let Some(proxy_addr) = socks5_proxy {
        text = text.replacen(
            "[server]\n",
            &format!("[server]\nsocks5_proxy = \"{proxy_addr}\"\n"),
            1,
        );
    }
    let bauta = start_bauta_in(bauta_runtime(), TempDir::new("bench-bauta"), &text).await;
    (server, bauta)
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

async fn tcp_download(total: usize) -> Rep {
    tcp_download_with(total, false, false, false).await
}

async fn tcp_download_with(
    total: usize,
    fec: bool,
    via_socks5_proxy: bool,
    session_auth: bool,
) -> Rep {
    let extra = if session_auth {
        format!(
            "session_auth = true\n\
             [auth]\nusers = [{{ username = \"user1\", password = \"secret\" }}]\n\
             {ALLOW_PRIVATE}"
        )
    } else {
        ALLOW_PRIVATE.to_owned()
    };
    let (_server, bauta, _upstream_proxy) = if via_socks5_proxy {
        let mask = if fec || masked() {
            obfuscation(OBFUSCATION_KEY)
        } else {
            String::new()
        };
        let fec_server = if fec { "fec = true\n" } else { "" };
        let server = start_proxy(&format!("{mask}{fec_server}{extra}"));
        let relay = Socks5UdpRelay::start(server.addr, false).await;
        let mut text = at_default_log_level(&config_text_on(
            server.addr,
            &server.ca,
            "secret",
            "127.0.0.1:0",
            Some("socket"),
        ));
        if fec || masked() {
            text = with_obfuscation(&text, OBFUSCATION_KEY);
        }
        if fec {
            text = text.replacen("[server]\n", "[server]\nfec = true\n", 1);
        }
        text = text.replacen(
            "[server]\n",
            &format!("[server]\nsocks5_proxy = \"{}\"\n", relay.addr),
            1,
        );
        let bauta = start_bauta_in(bauta_runtime(), TempDir::new("bench-bauta"), &text).await;
        (server, bauta, Some(relay))
    } else {
        let (server, bauta) = start_custom(&extra, fec, None).await;
        (server, bauta, None)
    };
    let target = spawn_tcp_source(total).await;
    let mut socket = tcp_connect(&bauta, target).await;
    let mut buf = vec![0u8; 256 * 1024];
    // `bauta` answers SOCKS5 before it sends the CONNECT, so the tunnel is up only once the
    // target's signal is here.
    let mut signal = [0u8; 1];
    tokio::time::timeout(TIMEOUT, socket.read_exact(&mut signal))
        .await
        .expect("the target is connected")
        .expect("read the target's signal");
    assert_eq!(signal, SOURCE_SIGNAL, "the target is connected");

    let window = Window::open_with_bauta();
    socket
        .write_all(&SOURCE_SIGNAL)
        .await
        .expect("start the download");
    let received = tokio::time::timeout(Duration::from_secs(300), async {
        let mut received = 0usize;
        loop {
            match socket.read(&mut buf).await.expect("read the tunnel") {
                0 => break received,
                n => received += n,
            }
        }
    })
    .await
    .expect("the download finished inside the budget");
    let totals = window.close();

    assert_eq!(received, total, "the download was truncated");
    Rep::new(totals, total as f64, total as f64, 0.0, 0.0)
}

/// Completes one tiny TCP exchange through `bauta` so its QUIC/TLS handshake is finished before a
/// benchmark opens its measured window.
async fn warm_link(bauta: &Bauta) {
    let target = spawn_tcp_responder(1, 1).await;
    let mut socket = tcp_connect(bauta, target).await;
    socket.write_all(&[0x5a]).await.expect("write warm byte");
    let mut reply = [0u8; 1];
    socket
        .read_exact(&mut reply)
        .await
        .expect("read warm reply");
    let _ = socket.shutdown().await;
}

async fn tcp_upload(total: usize) -> Rep {
    let (_server, bauta) = start(ALLOW_PRIVATE).await;
    warm_link(&bauta).await;
    let (target, mut done) = spawn_tcp_sink().await;
    let mut socket = tcp_connect(&bauta, target).await;
    let source = vec![0x5au8; 64 * 1024];

    let window = Window::open_with_bauta();
    let mut left = total;
    while left > 0 {
        let take = left.min(source.len());
        socket
            .write_all(&source[..take])
            .await
            .expect("write into the tunnel");
        left -= take;
    }
    socket.shutdown().await.expect("end the upload");

    let sunk = tokio::time::timeout(Duration::from_secs(300), done.recv())
        .await
        .expect("the upload finished inside the budget")
        .expect("the sink reported");
    let totals = window.close();

    assert_eq!(sunk, total, "the upload was truncated");
    Rep::new(totals, total as f64, total as f64, 0.0, 0.0)
}

/// `count` SOCKS5 `CONNECT`s, one after the other, that each carry one request to the target and
/// one response back, then close.
async fn tcp_exchange(count: u64) -> Rep {
    tcp_exchange_with_server(
        count,
        &format!("[limits]\nmax_targets_per_conn = 64\n{ALLOW_PRIVATE}"),
    )
    .await
}

async fn tcp_exchange_with_server(count: u64, extra: &str) -> Rep {
    let (_server, bauta) = start(extra).await;
    warm_link(&bauta).await;
    let target = spawn_tcp_responder(EXCHANGE_REQUEST, EXCHANGE_RESPONSE).await;
    let request = [0x5au8; EXCHANGE_REQUEST];
    let mut response = vec![0u8; EXCHANGE_RESPONSE];

    let window = Window::open_with_bauta();
    for _ in 0..count {
        let mut socket = tcp_connect(&bauta, target).await;
        socket.write_all(&request).await.expect("write the request");
        socket
            .read_exact(&mut response)
            .await
            .expect("read the response");
        // The FIN reaches the target, whose close comes back as the end of the response, so the
        // whole path was built and torn down.
        socket.shutdown().await.expect("end the request");
        let after = socket.read(&mut response).await.expect("read the end");
        assert_eq!(after, 0, "the response was not the one asked for");
    }
    let totals = window.close();

    let carried = count as usize * (EXCHANGE_REQUEST + EXCHANGE_RESPONSE);
    Rep::new(totals, count as f64, carried as f64, 0.0, 0.0)
}

// ---------------------------------------------------------------------------
// UDP
// ---------------------------------------------------------------------------

/// The length of the next datagram on `socket` from `relay`, read into `datagram`, or `None` once
/// `idle` has fired or the socket has failed.
///
/// A datagram from any other sender is skipped: the socket's ephemeral port may have been another
/// repetition's a moment ago.
async fn next_from(
    socket: &UdpSocket,
    relay: SocketAddr,
    datagram: &mut [u8],
    idle: &mut Pin<&mut Sleep>,
) -> Option<usize> {
    loop {
        tokio::select! {
            biased;
            received = socket.recv_from(datagram) => match received {
                Ok((length, from)) if from == relay => return Some(length),
                Ok(_) => {}
                Err(_) => return None,
            },
            () = idle.as_mut() => return None,
        }
    }
}

/// Sends `request` through the association at `relay` and waits for `answers` datagrams back.
///
/// That opens the flow, and with it the session on the proxy, before a window does, as the
/// counterparts open their sessions before theirs. A burst into a session the proxy has not set up
/// yet is cut to the few datagrams it holds for it.
async fn open_flow(socket: &UdpSocket, relay: SocketAddr, request: &[u8], answers: usize) {
    socket
        .send_to(request, relay)
        .await
        .expect("send the first datagram");
    let idle = tokio::time::sleep(TIMEOUT);
    tokio::pin!(idle);
    let mut datagram = vec![0u8; 65536];
    for _ in 0..answers {
        next_from(socket, relay, &mut datagram, &mut idle)
            .await
            .expect("the flow must open");
    }
}

/// `count` datagrams of `size` bytes from the target to the SOCKS5 client, [`FLOW_BURST`] of them
/// for each datagram of [`FLOW_ACK`] the client sends, through one association with one target: the
/// counterpart of the flow scenario.
async fn udp_flow(size: usize, count: u64, budget: Option<Duration>) -> Rep {
    udp_flow_with(size, count, budget, false, false).await
}

async fn udp_flow_with(
    size: usize,
    count: u64,
    budget: Option<Duration>,
    fec: bool,
    via_socks5_proxy: bool,
) -> Rep {
    let (_server, bauta, _upstream_proxy) = if via_socks5_proxy {
        let mask = if fec || masked() {
            obfuscation(OBFUSCATION_KEY)
        } else {
            String::new()
        };
        let fec_server = if fec { "fec = true\n" } else { "" };
        let server = start_proxy(&format!("{mask}{fec_server}{ALLOW_PRIVATE}"));
        let relay = Socks5UdpRelay::start(server.addr, false).await;
        let mut text = at_default_log_level(&config_text_on(
            server.addr,
            &server.ca,
            "secret",
            "127.0.0.1:0",
            Some("socket"),
        ));
        if fec || masked() {
            text = with_obfuscation(&text, OBFUSCATION_KEY);
        }
        if fec {
            text = text.replacen("[server]\n", "[server]\nfec = true\n", 1);
        }
        text = text.replacen(
            "[server]\n",
            &format!("[server]\nsocks5_proxy = \"{}\"\n", relay.addr),
            1,
        );
        let bauta = start_bauta_in(bauta_runtime(), TempDir::new("bench-bauta"), &text).await;
        (server, bauta, Some(relay))
    } else {
        let (server, bauta) = start_custom(ALLOW_PRIVATE, fec, None).await;
        (server, bauta, None)
    };
    let (target, target_sent) = spawn_udp_burst_target(size, FLOW_BURST).await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    // Encoded once, as the counterpart encodes its request once.
    let request = udp_datagram(target, &FLOW_ACK);
    open_flow(&socket, relay, &request, FLOW_BURST).await;
    let opening = target_sent.load(Ordering::Relaxed);

    let burst = FLOW_BURST as u64;
    let requests = count.div_ceil(burst);
    let mut requested = 0u64;
    let mut received = 0u64;
    let mut payload_bytes = 0u64;
    let mut datagram = vec![0u8; 65536];

    // A single timer for the whole loop, reset in batches, as in the counterpart.
    let idle = tokio::time::sleep(Duration::from_millis(400));
    tokio::pin!(idle);

    let window = Window::open_with_bauta();
    let started = window.wall;
    let mut last_seen = started;

    let end = loop {
        while requested < requests
            && requested * burst <= received + IN_FLIGHT as u64
            && socket.send_to(&request, relay).await.is_ok()
        {
            requested += 1;
        }
        if requested == requests && received >= requests * burst {
            break Instant::now();
        }
        let Some(length) = next_from(&socket, relay, &mut datagram, &mut idle).await else {
            break last_seen;
        };
        if received == 0 {
            assert_eq!(
                datagram[..UDP_HEADER],
                request[..UDP_HEADER],
                "the reply names the target"
            );
        }
        received += 1;
        payload_bytes += (length - UDP_HEADER) as u64;
        last_seen = Instant::now();

        if received.is_multiple_of(64) {
            idle.as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_millis(400));
            if budget.is_some_and(|budget| started.elapsed() >= budget) {
                break last_seen;
            }
        }
    };
    let totals = window.close_at(end);

    // What the target put on the wire inside the window, as in the counterpart.
    let offered = (target_sent.load(Ordering::Relaxed) - opening).max(received);
    Rep::new(
        totals,
        received as f64,
        payload_bytes as f64,
        offered as f64,
        received as f64,
    )
}

/// The datagrams the uplink scenario sends before its window opens.
///
/// quinn starts the path MTU at 1200 bytes and raises it with probes after the handshake, to 1436
/// by the server's default. Until then a payload of 1200 bytes does not fit in a QUIC datagram, and
/// `bauta` sends it as a DATAGRAM capsule on the request stream. The opening is long enough for the
/// probes to finish, so the window measures the datagram path. The number is ours.
const UPLINK_OPENING: u64 = 1000;

/// Sends `request` through the association at `relay` until the target has seen
/// [`UPLINK_OPENING`] of them: the first alone, as [`open_flow`] does, and the rest paced as the
/// window paces them.
async fn open_uplink(
    socket: &UdpSocket,
    relay: SocketAddr,
    request: &[u8],
    permits: &Semaphore,
    delivered: &AtomicU64,
) {
    let seen = |count: u64| async move {
        while delivered.load(Ordering::Relaxed) < count {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let opening = async {
        for sent in 1..=UPLINK_OPENING {
            // The target gives a permit back for each datagram it sees, these included.
            permits
                .acquire()
                .await
                .expect("the window stays open")
                .forget();
            socket
                .send_to(request, relay)
                .await
                .expect("send an opening datagram");
            if sent == 1 {
                seen(1).await;
            }
        }
        seen(UPLINK_OPENING).await;
    };
    tokio::time::timeout(TIMEOUT, opening)
        .await
        .expect("the flow must open");
}

/// `count` datagrams of `size` bytes from the SOCKS5 client to a target that counts them and
/// answers nothing, through one association with one target: the counterpart of the uplink
/// scenario.
///
/// [`UPLINK_IN_FLIGHT`] also keeps the datagrams in flight below `bauta`'s queue into each flow,
/// which holds 64 and drops when it is full.
async fn udp_uplink(size: usize, count: u64, budget: Option<Duration>) -> Rep {
    let (_server, bauta) = start(UNMETERED).await;
    let permits = Arc::new(Semaphore::new(UPLINK_IN_FLIGHT));
    let (target, delivered) = spawn_udp_sink(permits.clone()).await;
    let (_control, relay) = associate(&bauta).await;
    let socket = client_socket().await;
    // Encoded once, as the counterpart encodes its datagram once.
    let request = udp_datagram(target, &vec![0x5au8; size]);
    open_uplink(&socket, relay, &request, &permits, &delivered).await;

    let (socket, request) = (&socket, request.as_slice());
    let window = Window::open_with_bauta();
    paced_uplink(
        window,
        size,
        count,
        budget,
        &permits,
        &delivered,
        move || async move { socket.send_to(request, relay).await.is_ok() },
    )
    .await
}

/// One session of the echo scenario: a UDP association with one target.
struct EchoSession {
    /// Kept for the run: the association ends with its TCP connection.
    _control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
    /// The session's datagram, encoded once and sent for each echo.
    request: Vec<u8>,
    datagram: Vec<u8>,
}

impl EchoSession {
    async fn open(bauta: &Bauta, target: SocketAddr, size: usize) -> Self {
        let (control, relay) = associate(bauta).await;
        let socket = client_socket().await;
        let request = udp_datagram(target, &vec![0x5au8; size]);
        open_flow(&socket, relay, &request, 1).await;
        Self {
            _control: control,
            socket,
            relay,
            request,
            datagram: vec![0u8; 65536],
        }
    }

    /// Keeps one datagram in flight until `count` were sent or `budget` has passed, and returns
    /// once the last echo has arrived.
    async fn run(mut self, count: u64, budget: Option<Duration>) -> EchoRun {
        let mut sent = 0u64;
        let mut received = 0u64;
        let mut payload_bytes = 0u64;

        // As in the counterpart: it ends a repetition in which the session has lost its datagram.
        let idle = tokio::time::sleep(Duration::from_millis(400));
        tokio::pin!(idle);

        let started = Instant::now();
        let mut last_seen = started;
        let mut last_reset = started;
        let end = loop {
            if sent >= count {
                break Instant::now();
            }
            if self
                .socket
                .send_to(&self.request, self.relay)
                .await
                .is_err()
            {
                break last_seen;
            }
            sent += 1;
            let Some(length) =
                next_from(&self.socket, self.relay, &mut self.datagram, &mut idle).await
            else {
                break last_seen;
            };
            received += 1;
            payload_bytes += (length - UDP_HEADER) as u64;
            last_seen = Instant::now();

            let reset_due =
                last_seen.saturating_duration_since(last_reset) >= Duration::from_millis(100);
            if reset_due {
                idle.as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_millis(400));
                last_reset = last_seen;
            }
            if (reset_due || received.is_multiple_of(64))
                && budget.is_some_and(|budget| started.elapsed() >= budget)
            {
                break last_seen;
            }
        };

        EchoRun {
            sent,
            received,
            payload_bytes,
            end,
        }
    }
}

/// `sessions` sessions to one echo target, each with one datagram in flight: the counterpart of the
/// echo scenario.
///
/// A session here is one SOCKS5 UDP association with one target. `bauta` carries each target of
/// each association as a CONNECT-UDP request of its own, so each association is one session on
/// `bauta`'s one connection to the proxy. One association per target is the shape a SOCKS5 client
/// gives an application that has a UDP socket for each of its targets. `bauta` keeps at most
/// [`volto::client::MAX_UDP_FLOWS`] flows open at once.
async fn udp_echo(sessions: usize, size: usize, count: u64, budget: Option<Duration>) -> Rep {
    assert!(
        sessions <= volto::client::MAX_UDP_FLOWS,
        "bauta keeps at most {} UDP flows open at once",
        volto::client::MAX_UDP_FLOWS
    );
    let (_server, bauta) = start(&format!(
        "[limits]\nmax_targets_per_conn = {}\n{ALLOW_PRIVATE}",
        sessions + 8
    ))
    .await;
    let target = spawn_udp_echo_target().await;
    let mut open = Vec::with_capacity(sessions);
    for _ in 0..sessions {
        open.push(EchoSession::open(&bauta, target, size).await);
    }

    let window = Window::open_with_bauta();
    let each = count.div_ceil(sessions as u64);
    let runs = open
        .into_iter()
        .map(|session| tokio::spawn(session.run(each, budget)))
        .collect();
    echo_rep(window, runs).await
}

// ---------------------------------------------------------------------------
// The benchmarks
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_tcp_download() {
    let _bench = begin_bauta("bauta_tcp_download");
    let total = megabytes();
    tcp_download(total / 8).await;

    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(tcp_download(total).await);
    }
    report("bauta_tcp_download", Kind::Bytes, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_tcp_upload() {
    let _bench = begin_bauta("bauta_tcp_upload");
    let total = megabytes();
    tcp_upload(total / 8).await;

    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(tcp_upload(total).await);
    }
    report("bauta_tcp_upload", Kind::Bytes, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_tcp_exchange() {
    let _bench = begin_bauta("bauta_tcp_exchange");
    let count = cycles();

    tcp_exchange(count / 8).await;
    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(tcp_exchange(count).await);
    }
    report("bauta_tcp_exchange", Kind::Cycles, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_udp_flow() {
    let _bench = begin_bauta("bauta_udp_flow");

    udp_direction(
        "bauta_udp_1200_down_40_up",
        1200,
        packets(),
        seconds(),
        udp_flow,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_udp_uplink() {
    let _bench = begin_bauta("bauta_udp_uplink");

    udp_direction(
        "bauta_udp_1200_client_to_target",
        1200,
        packets(),
        seconds(),
        udp_uplink,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_udp_echo() {
    let _bench = begin_bauta("bauta_udp_echo");
    let sessions = sessions();

    udp_direction(
        "bauta_udp_100_echo",
        100,
        packets(),
        seconds(),
        |size, count, budget| udp_echo(sessions, size, count, budget),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_fec_tcp_download() {
    let _bench = begin_bauta("bauta_fec_tcp_download");
    let total = megabytes();
    tcp_download_with(total / 8, true, false, false).await;

    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(tcp_download_with(total, true, false, false).await);
    }
    report("bauta_fec_tcp_download", Kind::Bytes, &results);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_fec_udp_flow() {
    let _bench = begin_bauta("bauta_fec_udp_flow");

    udp_direction(
        "bauta_fec_udp_1200_down_40_up",
        1200,
        packets(),
        seconds(),
        |size, count, budget| udp_flow_with(size, count, budget, true, false),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_tcp_exchange_session_auth() {
    let _bench = begin_bauta("bauta_tcp_exchange_session_auth");
    let count = cycles();
    let per_stream_cfg = format!(
        "session_auth = false\n\
         [auth]\nusers = [{{ username = \"user1\", password = \"secret\" }}]\n\
         [limits]\nmax_targets_per_conn = 64\n{ALLOW_PRIVATE}"
    );
    let session_cfg = format!(
        "session_auth = true\n\
         [auth]\nusers = [{{ username = \"user1\", password = \"secret\" }}]\n\
         [limits]\nmax_targets_per_conn = 64\n{ALLOW_PRIVATE}"
    );

    tcp_exchange_with_server(count / 8, &per_stream_cfg).await;
    let mut per_stream = Vec::new();
    for _ in 0..reps() {
        per_stream.push(tcp_exchange_with_server(count, &per_stream_cfg).await);
    }
    report(
        "bauta_tcp_exchange_per_stream_auth",
        Kind::Cycles,
        &per_stream,
    );

    tcp_exchange_with_server(count / 8, &session_cfg).await;
    let mut session = Vec::new();
    for _ in 0..reps() {
        session.push(tcp_exchange_with_server(count, &session_cfg).await);
    }
    report("bauta_tcp_exchange_session_auth", Kind::Cycles, &session);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_socks5_proxy_udp_flow() {
    let _bench = begin_bauta("bauta_socks5_proxy_udp_flow");

    udp_direction(
        "bauta_socks5_proxy_udp_1200_down_40_up",
        1200,
        packets(),
        seconds(),
        |size, count, budget| udp_flow_with(size, count, budget, false, true),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: run it deliberately, with --release --nocapture"]
async fn bench_bauta_socks5_proxy_tcp_download() {
    let _bench = begin_bauta("bauta_socks5_proxy_tcp_download");
    let total = megabytes();
    tcp_download_with(total / 8, true, true, true).await;

    let mut results = Vec::new();
    for _ in 0..reps() {
        results.push(tcp_download_with(total, true, true, true).await);
    }
    report("bauta_socks5_proxy_tcp_download", Kind::Bytes, &results);
}

/// Regression test (`X3-B1`): `EchoSession::run` keeps its 400 ms idle deadline alive across 64
/// sequential round trips paced at 10 ms apiece (~640 ms total, < 160 pkt/s).
#[tokio::test]
async fn echo_session_idle_timer_survives_ten_ms_round_trips() {
    let responder = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind paced responder");
    let relay = responder.local_addr().expect("responder addr");
    let responder_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((len, from)) = responder.recv_from(&mut buf).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if responder.send_to(&buf[..len], from).await.is_err() {
                break;
            }
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind dummy control");
    let ctrl_addr = listener.local_addr().expect("dummy control addr");
    let (_accept_hold, control) = tokio::join!(listener.accept(), TcpStream::connect(ctrl_addr));
    let session = EchoSession {
        _control: control.expect("connect dummy control"),
        socket: client_socket().await,
        relay,
        request: udp_datagram("127.0.0.1:9".parse().expect("target"), &[0x5a; 32]),
        datagram: vec![0u8; 512],
    };

    let run = session.run(64, None).await;
    responder_task.abort();
    assert_eq!(run.sent, 64);
    assert_eq!(run.received, 64);
}
