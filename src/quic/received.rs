//! The outermost layer over each socket of the client's endpoint: it records what quinn receives,
//! catches panics in every client socket layer before they can unwind into quinn's locks (D161),
//! and notifies the client when a panic or fatal receive error stops the endpoint.
//!
//! It counts the datagrams in QUIC's long header form, keeps a reading of the clocks from the last
//! receive call that brought a datagram in the short header form, and records the last silence of
//! the whole endpoint that had a sleep in it.
//!
//! RFC 9000 §17.2: "Long headers are used for packets that are sent prior to the establishment of
//! 1-RTT keys." So a datagram in that form comes from a connection's handshake, and an attempt
//! whose count has not moved since it began has received nothing from the server on any of its
//! first flights. The link reads the count to decide whether an attempt sends another first flight
//! (`client::link`).
//!
//! A datagram in the short header form belongs to a connection whose handshake has completed, and
//! the reading says when the endpoint last received one. The sleep rule (`client::sleep`) reads it
//! as the time its connection last heard from the server, when that connection's own count of
//! received datagrams has moved. The handshake datagrams of an attempt's flights do not move the
//! reading, so they say nothing about the connection open before it. A datagram that arrives from
//! elsewhere and reads as a short header moves the reading, and the rule takes it only for a
//! connection that received something itself since the rule last looked.
//!
//! Before the reading moves, the layer compares the new reading with the one it replaces. When no
//! short header came for [`CLIENT_IDLE_TIMEOUT`] or longer, sleep included, and the machine slept
//! for [`SLEEP_IN_A_SILENCE`] or more of that time, it records the silence as a [`Gap`], kept until
//! a later one replaces it. The datagrams that end such a gap may be ones the system held through
//! the sleep and quinn reads at the wake: they move the reading, and the gap keeps what came
//! before.
//!
//! The reading costs, for each datagram on the plain socket that is in the short header form, one
//! reading of the two clocks, which is two calls of `clock_gettime`, and the lock of an
//! uncontended mutex. quinn reads one datagram per receive call there on macOS. A call that brings
//! only long headers, or none, reads no clock.
//!
//! The layer sits over `unbatch`, `fec::Protected`, `obfuscation::Obfuscated`, `client::proxy`,
//! and `nw`, so it reads each datagram as quinn does and isolates panics from all of them
//! identically to [`crate::gate::Gate`] on the server (D161). Every socket the client endpoint
//! opens or rebinds shares one [`Received`], so panic counts and endpoint failure apply across
//! rebinds.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use tokio::sync::watch;
use tracing::error;

use super::CLIENT_IDLE_TIMEOUT;
use super::clocks::{ClockPoint, Clocks, Reading, SLEEP_IN_A_SILENCE};
use crate::logfmt::Sampler;
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// What the doubling schedule of the client send path's panic line counts (D97, D161).
static CLIENT_SEND_PANICS: Sampler = Sampler::new();

/// How many panics in the client send path the endpoint survives before failing as it does on a
/// panic while receiving, mirroring `crate::gate::SEND_PANIC_LIMIT` (D161).
const SEND_PANIC_LIMIT: u64 = 16;

/// Which path of [`Recorded`] a panic stopped the client endpoint in, for its error line.
#[derive(Debug, Clone, Copy)]
enum Side {
    Send,
    Receive,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::Receive => "receive",
        }
    }
}

/// What every socket's layer records, shared by all of them across rebinds.
#[derive(Clone)]
pub(crate) struct Received(Arc<Shared>);

struct Shared {
    /// The datagrams in the long header form.
    long: AtomicU64,
    stamps: Mutex<Stamps>,
    clocks: Arc<dyn Clocks>,
    /// Set by a panic in the receive path, or by the send panic past [`SEND_PANIC_LIMIT`], after
    /// which every receive on every socket sharing this record fails.
    failed: AtomicBool,
    /// The panics [`Recorded::try_send`] has caught across all sockets of the endpoint.
    send_panics: AtomicU64,
    /// Set to `true` once a socket panic or fatal non-`ConnectionReset` receive error stops the
    /// endpoint, waking [`Received::stopped`].
    stopped: watch::Sender<bool>,
}

/// A silence of the whole endpoint, with a sleep in it, from one receive call that brought a short
/// header to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Gap<R = Reading> {
    /// The reading of the receive before the silence.
    pub(crate) began: R,
    /// The reading of the receive that ended it.
    pub(crate) ended: R,
}

/// The readings of the receives of short headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Stamps<R = Reading> {
    /// The reading of the last one.
    last: Option<R>,
    /// The last silence of [`CLIENT_IDLE_TIMEOUT`] or more between two of them with
    /// [`SLEEP_IN_A_SILENCE`] or more slept.
    gap: Option<Gap<R>>,
}

impl<R> Default for Stamps<R> {
    fn default() -> Self {
        Self {
            last: None,
            gap: None,
        }
    }
}

impl<R: ClockPoint> Stamps<R> {
    /// A receive call brought a short header at `now`.
    pub(crate) fn stamp(&mut self, now: R) {
        if let Some(last) = self.last
            && last.passed_until(now) >= CLIENT_IDLE_TIMEOUT
            && last.slept_until(now) >= SLEEP_IN_A_SILENCE
        {
            self.gap = Some(Gap {
                began: last,
                ended: now,
            });
        }
        self.last = Some(now);
    }

    /// Seeds `last` with `opened` if no short header has arrived yet, mirroring
    /// [`Received::anchor`].
    #[cfg(test)]
    pub(crate) fn anchor(&mut self, opened: R) {
        self.last.get_or_insert(opened);
    }

    /// The reading of the last receive call that brought a short header.
    #[cfg(test)]
    pub(crate) fn last(self) -> Option<R> {
        self.last
    }

    /// The last recorded silence gap, if any.
    #[cfg(test)]
    pub(crate) fn gap(self) -> Option<Gap<R>> {
        self.gap
    }
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Received").finish_non_exhaustive()
    }
}

impl Received {
    /// A record whose readings come from `clocks`.
    pub(super) fn new(clocks: Arc<dyn Clocks>) -> Self {
        Self(Arc::new(Shared {
            long: AtomicU64::new(0),
            stamps: Mutex::default(),
            clocks,
            failed: AtomicBool::new(false),
            send_panics: AtomicU64::new(0),
            stopped: watch::Sender::new(false),
        }))
    }

    /// The datagrams in the long header form received so far.
    pub(crate) fn long_headers(&self) -> u64 {
        self.0.long.load(Ordering::Relaxed)
    }

    /// The reading of the last receive call that brought a datagram in the short header form, if
    /// one has, and the last [`Gap`], if one was recorded.
    pub(crate) fn stamps(&self) -> (Option<Reading>, Option<Gap>) {
        let stamps = *self.0.stamps.lock().unwrap_or_else(PoisonError::into_inner);
        (stamps.last, stamps.gap)
    }

    /// Seeds the last-received reading with `opened` when no short-header datagram has arrived on
    /// this endpoint yet, so a sleep before the first held 1-RTT packet still records a [`Gap`].
    pub(crate) fn anchor(&self, opened: Reading) {
        self.0
            .stamps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last
            .get_or_insert(opened);
    }

    /// Reads the clocks the layer reads.
    pub(crate) fn now(&self) -> Reading {
        self.0.clocks.read()
    }

    /// Completes once a client socket panic or fatal non-`ConnectionReset` receive error has
    /// stopped the endpoint. Cancel safe.
    pub(crate) async fn stopped(&self) {
        let mut rx = self.0.stopped.subscribe();
        let _ = rx.wait_for(|&stopped| stopped).await;
    }

    /// Fails every receive on every socket sharing this record, writes the one error line naming
    /// `side`, and signals [`Received::stopped`].
    fn fail_endpoint(&self, side: Side) {
        if !self.0.failed.swap(true, Ordering::Relaxed) {
            error!(
                log_id = "t4r9w2m7",
                side = side.name(),
                "a client socket layer stopped on a panic; the endpoint stops"
            );
            self.0.stopped.send_replace(true);
        }
    }

    /// Triggers receive-side endpoint failure for tests outside this module.
    #[cfg(test)]
    pub(crate) fn fail_receive_for_test(&self) {
        self.fail_endpoint(Side::Receive);
    }
}

/// `inner` under the layer that records into `received` and isolates socket panics.
pub(super) fn recorded(
    inner: Arc<dyn AsyncUdpSocket>,
    received: Received,
) -> Arc<dyn AsyncUdpSocket> {
    Arc::new(Recorded { inner, received })
}

/// A socket whose received datagrams are recorded and whose send and receive paths catch panics
/// before they can unwind into quinn's driver locks (D161).
struct Recorded {
    inner: Arc<dyn AsyncUdpSocket>,
    received: Received,
}

impl fmt::Debug for Recorded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recorded").finish_non_exhaustive()
    }
}

/// How many of the datagrams in `meta`'s entry of `buf` are in the long header form, and how many
/// in the short header form. An entry holds one datagram per `stride` bytes.
pub(crate) fn forms(buf: &[u8], meta: &RecvMeta) -> (u64, u64) {
    let entry = buf.get(..meta.len).unwrap_or(buf);
    let stride = if meta.stride == 0 {
        entry.len().max(1)
    } else {
        meta.stride
    };
    let (mut long, mut short) = (0u64, 0u64);
    for datagram in entry.chunks(stride) {
        match datagram.first() {
            Some(byte) if byte & crate::gate::LONG_HEADER_FORM != 0 => {
                long = long.saturating_add(1);
            }
            Some(_) => short = short.saturating_add(1),
            None => {}
        }
    }
    (long, short)
}

/// Adds `delta` to `counter`, saturating at `u64::MAX` so long-lived daemons never wrap telemetry
/// or panic counters back to zero. Short-circuits without a CAS write once already saturated, and
/// returns the updated value.
fn saturating_add_atomic(counter: &AtomicU64, delta: u64) -> u64 {
    match counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        (delta > 0 && current < u64::MAX).then(|| current.saturating_add(delta))
    }) {
        Ok(previous) => previous.saturating_add(delta),
        Err(current) => current,
    }
}

/// Accumulates `(long, short)` datagram form counts across a receive batch without overflowing
/// under `overflow-checks = true`.
fn fold_forms((long, short): (u64, u64), (l, s): (u64, u64)) -> (u64, u64) {
    (long.saturating_add(l), short.saturating_add(s))
}

/// The error every receive returns once a panic has failed the client endpoint.
fn receive_failed() -> io::Error {
    io::Error::other("a client socket layer stopped on a panic")
}

impl Recorded {
    /// Sends through `self.inner`, catching panics and sampling error reports through `sampler`.
    fn try_send_with(&self, transmit: &Transmit, sampler: &Sampler) -> io::Result<()> {
        catch_unwind(AssertUnwindSafe(|| self.inner.try_send(transmit))).unwrap_or_else(|_| {
            let caught = saturating_add_atomic(&self.received.0.send_panics, 1);
            if caught > SEND_PANIC_LIMIT {
                self.received.fail_endpoint(Side::Send);
            }
            if let Some(panics) = sampler.record() {
                error!(
                    log_id = "v8k3n6p2",
                    destination = %transmit.destination,
                    panics,
                    "a client socket layer stopped on a panic while sending; the datagram is \
                     dropped, further ones are logged as the count doubles"
                );
            }
            Ok(())
        })
    }

    /// The receive path of [`AsyncUdpSocket::poll_recv`], inside its panic boundary.
    fn receive(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let entries = match std::task::ready!(self.inner.poll_recv(cx, bufs, metas)) {
            Ok(entries) => entries,
            Err(err) => {
                // quinn's `EndpointDriver` ignores `ConnectionReset` and terminates on any other
                // receive error (`State::drive_recv`), so wake `Client::run` instead of leaving a
                // zombie SOCKS5 listener behind.
                if err.kind() != io::ErrorKind::ConnectionReset {
                    self.received.0.stopped.send_replace(true);
                }
                return Poll::Ready(Err(err));
            }
        };
        let (long, short) = bufs
            .iter()
            .zip(metas.iter())
            .take(entries)
            .map(|(buf, meta)| forms(buf, meta))
            .fold((0u64, 0u64), fold_forms);
        if long > 0 {
            saturating_add_atomic(&self.received.0.long, long);
        }
        if short > 0 {
            let now = self.received.now();
            self.received
                .0
                .stamps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .stamp(now);
        }
        Poll::Ready(Ok(entries))
    }
}

impl AsyncUdpSocket for Recorded {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    /// Sends through the client socket layers, dropping the datagram on a panic up to
    /// [`SEND_PANIC_LIMIT`] times and failing the endpoint on the seventeenth (D161).
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.try_send_with(transmit, &CLIENT_SEND_PANICS)
    }

    /// Receives through the client socket layers; a panic fails every receive across all sockets
    /// sharing this [`Received`] and wakes `Client::run` to exit with status 1 (D161).
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.received.0.failed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(receive_failed()));
        }
        catch_unwind(AssertUnwindSafe(|| self.receive(cx, bufs, metas))).unwrap_or_else(|_| {
            self.received.fail_endpoint(Side::Receive);
            Poll::Ready(Err(receive_failed()))
        })
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests;
