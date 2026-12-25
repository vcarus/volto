//! The stand-in resolver and dialler that the tests of name resolution, the walk, the table of
//! addresses that did not answer, the judgement of a target and CONNECT-UDP share.
//!
//! A stand-in takes the place of `getaddrinfo` behind the real lookup budget, and answers each
//! family after a delay on tokio's paused clock, so a test can assert which lookups ran, when, and
//! which addresses were dialled when (D123). [`Lab::tcp`] composes what [`super::tcp`] does:
//! [`judge`], then [`SlowAddresses::walk`] with [`later_addresses`] over the lab's table. It allows
//! every address of both families, so the tests of the destination policy on the other family's
//! addresses go through the tunnels' own setup instead.

use std::cell::{Cell, RefCell};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use crate::config::IpFamilyPreference;
use crate::net::{ConnectionResolver, Family, ResolverBudget, StandIn};

use super::admit::{Judged, Usable, judge};
use super::walk::Walk;
use super::{Admitted, Later, SlowAddresses, later_addresses};

/// The value `future` has *without waiting*, or `None` if it would wait.
///
/// The negative half of a deadline, for [`super::resolve`] and for the tests of the walk, the relay
/// and the other modules that use it: a timer that has not fired is a future that is still pending,
/// and one poll is the whole question. Polled through a bare waker rather than awaited, so a `None`
/// is the future's own answer and not a race with the runtime: `tokio::time` advances only where a
/// test says so, and nothing there wakes anything but a timer.
pub(crate) fn poll_once<F: std::future::Future>(
    mut future: std::pin::Pin<&mut F>,
) -> Option<F::Output> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(value) => Some(value),
        std::task::Poll::Pending => None,
    }
}

/// What the stand-in answers for one family, and after how long.
#[derive(Clone, Debug)]
pub(crate) enum Answer {
    Addresses(Duration, Vec<&'static str>),
    /// The name exists and has no address of this family.
    NoData(Duration),
    /// A failure that is not "no data", such as NXDOMAIN.
    Fails(Duration, &'static str),
    Never,
}

/// What a dialled address does.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Dial {
    Connects(Duration),
    Refuses(Duration),
    Silent,
}

pub(crate) fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

pub(crate) fn at(address: &str) -> SocketAddr {
    SocketAddr::new(address.parse().expect("address"), 443)
}

type Asked = Arc<Mutex<Vec<(Option<Family>, Duration)>>>;

/// A source of the slots an attempt beside another holds, standing in for the connection's `Quota`:
/// it grants a slot while fewer than its cap are held, and counts them.
#[derive(Clone)]
pub(crate) struct Spares {
    held: Rc<Cell<usize>>,
    most: Rc<Cell<usize>>,
    cap: Rc<Cell<usize>>,
}

/// One slot [`Spares`] granted, given back when dropped.
pub(crate) struct Spare(Rc<Cell<usize>>);

impl Drop for Spare {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

impl Spares {
    /// A source that grants at most `cap` slots at once.
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            held: Rc::default(),
            most: Rc::default(),
            cap: Rc::new(Cell::new(cap)),
        }
    }

    /// A slot, or `None` when `cap` are held.
    pub(crate) fn take(&self) -> Option<Spare> {
        if self.held.get() >= self.cap.get() {
            return None;
        }
        self.held.set(self.held.get() + 1);
        self.most.set(self.most.get().max(self.held.get()));
        Some(Spare(self.held.clone()))
    }

    /// The slots held now.
    pub(crate) fn held(&self) -> usize {
        self.held.get()
    }

    /// The most slots held at once so far.
    pub(crate) fn most(&self) -> usize {
        self.most.get()
    }

    pub(crate) fn set_cap(&self, cap: usize) {
        self.cap.set(cap);
    }
}

/// One connection's resolver with a stand-in behind it.
pub(crate) struct Lab {
    pub(crate) budget: ResolverBudget,
    pub(crate) resolver: ConnectionResolver,
    /// The spare slots the walks of [`Lab::tcp`] and [`Lab::walk`] draw on. Unbounded unless a test
    /// sets a cap.
    pub(crate) spares: Spares,
    /// The addresses that did not answer, which the walks of [`Lab::tcp`] and [`Lab::walk`] order
    /// by and learn into, as a TCP tunnel's walk does with the process's table. Empty at first.
    pub(crate) slow: SlowAddresses,
    asked: Asked,
    start: Instant,
    dialled: Rc<RefCell<Vec<(SocketAddr, Duration)>>>,
    ended: Rc<RefCell<Vec<(SocketAddr, Duration)>>>,
}

/// Records in `ended` when the dial it is moved into is dropped, whether it had completed or not.
struct Ends {
    address: SocketAddr,
    start: Instant,
    ended: Rc<RefCell<Vec<(SocketAddr, Duration)>>>,
}

impl Drop for Ends {
    fn drop(&mut self) {
        self.ended
            .borrow_mut()
            .push((self.address, self.start.elapsed()));
    }
}

impl Lab {
    /// A stand-in answering A with `v4`, AAAA with `v6` and an unhinted lookup with `both`.
    pub(crate) fn new(v4: Answer, v6: Answer, both: Answer) -> Self {
        let budget = ResolverBudget::new(crate::config::DEFAULT_MAX_CONNECTIONS);
        let asked = Asked::default();
        let start = Instant::now();
        let record = asked.clone();
        let stand_in: StandIn = Arc::new(move |_host, family| {
            record.lock().unwrap().push((family, start.elapsed()));
            let answer = match family {
                Some(Family::Ipv4) => v4.clone(),
                Some(Family::Ipv6) => v6.clone(),
                None => both.clone(),
            };
            Box::pin(async move {
                match answer {
                    Answer::Addresses(after, addresses) => {
                        tokio::time::sleep(after).await;
                        Ok(addresses
                            .iter()
                            .map(|address| address.parse::<IpAddr>().unwrap())
                            .collect())
                    }
                    // An answer with no address is what the lookup turns into "no data".
                    Answer::NoData(after) => {
                        tokio::time::sleep(after).await;
                        Ok(Vec::new())
                    }
                    Answer::Fails(after, text) => {
                        tokio::time::sleep(after).await;
                        Err(std::io::Error::other(text))
                    }
                    Answer::Never => std::future::pending().await,
                }
            })
        });
        Self {
            resolver: budget.per_connection_with(stand_in),
            budget,
            spares: Spares::new(usize::MAX),
            slow: SlowAddresses::new(),
            asked,
            start,
            dialled: Rc::default(),
            ended: Rc::default(),
        }
    }

    /// The lookups the stand-in was asked for, with when.
    pub(crate) fn asked(&self) -> Vec<(Option<Family>, Duration)> {
        self.asked.lock().unwrap().clone()
    }

    /// The addresses dialled, with when.
    pub(crate) fn dialled(&self) -> Vec<(SocketAddr, Duration)> {
        self.dialled.borrow().clone()
    }

    /// The dials that were dropped, with when, in the order they were dropped. A dial that
    /// completed is dropped when the walk takes its answer.
    pub(crate) fn ended(&self) -> Vec<(SocketAddr, Duration)> {
        self.ended.borrow().clone()
    }

    pub(crate) fn now(&self) -> Duration {
        self.start.elapsed()
    }

    /// A dial step that records each address and then does what `plan` says for it. It yields the
    /// address it reached.
    pub(crate) fn dialler(
        &self,
        plan: impl Fn(SocketAddr) -> Dial,
    ) -> impl Fn(SocketAddr) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<SocketAddr>>>>
    {
        let dialled = self.dialled.clone();
        let ended = self.ended.clone();
        let start = self.start;
        move |address| {
            dialled.borrow_mut().push((address, start.elapsed()));
            let dial = plan(address);
            let ends = Ends {
                address,
                start,
                ended: ended.clone(),
            };
            Box::pin(async move {
                let _ends = ends;
                match dial {
                    Dial::Connects(after) => {
                        tokio::time::sleep(after).await;
                        Ok(address)
                    }
                    Dial::Refuses(after) => {
                        tokio::time::sleep(after).await;
                        Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
                    }
                    Dial::Silent => std::future::pending().await,
                }
            })
        }
    }

    /// [`judge`] for `example.test:443`, with a policy that allows every address `allowed` says it
    /// does.
    pub(crate) async fn judge(
        &self,
        preference: IpFamilyPreference,
        budget: Option<Duration>,
        allowed: fn(&SocketAddr) -> bool,
    ) -> Judged {
        judge(
            "example.test",
            443,
            &self.resolver,
            budget,
            preference,
            |addresses| Usable {
                addresses: addresses.iter().copied().filter(allowed).collect(),
                ..Usable::default()
            },
        )
        .await
    }

    /// A TCP tunnel's setup: [`judge`] with every address allowed, then the walk with the other
    /// family behind it.
    pub(crate) async fn tcp(
        &self,
        preference: IpFamilyPreference,
        budget: Option<Duration>,
        plan: impl Fn(SocketAddr) -> Dial,
    ) -> (Walk<SocketAddr>, Duration) {
        let judged = self.judge(preference, budget, |_| true).await;
        let Judged::Admitted(Admitted {
            addresses,
            later,
            resolve,
            ..
        }) = judged
        else {
            panic!("the target was not admitted: {judged:?}");
        };
        let later =
            later.map(|other| later_addresses(other, &self.resolver, None, <[SocketAddr]>::to_vec));
        let walk = self
            .slow
            .walk(
                addresses,
                later,
                budget,
                self.dialler(&plan),
                || self.spares.take(),
                "test",
            )
            .await;
        (walk, resolve)
    }

    /// The walk over `addresses` with no other family behind them, on this lab's dialler, spare
    /// slots and table of addresses that did not answer.
    pub(crate) async fn walk(
        &self,
        addresses: &[&str],
        budget: Option<Duration>,
        plan: impl Fn(SocketAddr) -> Dial,
    ) -> Walk<SocketAddr> {
        self.slow
            .walk(
                addresses.iter().map(|address| at(address)).collect(),
                None::<Later<std::future::Ready<Vec<SocketAddr>>>>,
                budget,
                self.dialler(&plan),
                || self.spares.take(),
                "test",
            )
            .await
    }
}

pub(crate) fn new_lab() -> Lab {
    Lab::new(Answer::Never, Answer::Never, Answer::Never)
}

/// The address a walk reached, or a panic naming its failure.
pub(crate) fn reached(walk: &Walk<SocketAddr>) -> SocketAddr {
    match &walk.result {
        Ok(address) => *address,
        Err(failure) => panic!("nothing was reached: {}", failure.error),
    }
}

/// A loopback QUIC pair whose client side advertises `window` bytes of stream receive window per
/// stream, returned as `(client, server)`.
pub(crate) async fn loopback_pair_with_client_window(
    window: u32,
) -> (crate::quicapi::Connection, crate::quicapi::Connection) {
    use crate::quicapi;

    let (server_config, mut client_config) =
        crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
    let mut transport = quicapi::TransportConfig::default();
    transport.stream_receive_window(quicapi::VarInt::from_u32(window));
    client_config.transport_config(Arc::new(transport));

    let bind = "127.0.0.1:0".parse().expect("bind address");
    let server = quicapi::Endpoint::server(server_config, bind).expect("server endpoint");
    let addr = server.local_addr().expect("local address");
    let mut client = quicapi::Endpoint::client(bind).expect("client endpoint");
    client.set_default_client_config(client_config);
    let (connection, accepted) = tokio::join!(
        client.connect(addr, "localhost").expect("start connecting"),
        async {
            server
                .accept()
                .await
                .expect("an incoming connection")
                .await
                .expect("the server side of the handshake")
        }
    );
    (
        connection.expect("the client side of the handshake"),
        accepted,
    )
}

/// Minimal test [`crate::config::Config`] with `extra_toml` appended after the `[server]` table.
pub(crate) fn test_config(extra_toml: &str) -> crate::config::Config {
    toml::from_str(&format!(
        "[server]\nlisten = \"127.0.0.1:0\"\ncert = \"unused.pem\"\nkey = \"unused.pem\"\n\
         {extra_toml}"
    ))
    .expect("the test configuration must parse")
}

/// A [`super::Context`] over `server` with `h3_datagram` peer settings and `shares`.
pub(crate) fn test_context_with_shares(
    server: crate::quicapi::Connection,
    h3_datagram: bool,
    shares: super::Shares,
) -> super::Context {
    super::Context::new(
        server,
        crate::h3api::PeerSettings::for_tests(h3_datagram),
        shares,
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        Arc::new(super::FailedSetups::default()),
    )
}

/// A [`super::Context`] over `server` with `h3_datagram` peer settings and [`test_config`].
pub(crate) fn test_context(
    server: crate::quicapi::Connection,
    h3_datagram: bool,
    extra_toml: &str,
) -> super::Context {
    let shares = super::Shares::for_tests(Arc::new(super::Generation::new(Arc::new(test_config(
        extra_toml,
    )))));
    test_context_with_shares(server, h3_datagram, shares)
}

/// Polls until `client` has received at least one `STREAM_DATA_BLOCKED` frame from the server,
/// guaranteeing the server's stream write is parked on the client's narrow receive window.
pub(crate) async fn wait_for_stream_data_blocked(client: &crate::quicapi::Connection) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.stats().frame_rx.stream_data_blocked == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("server must hit stream flow control within timeout");
}
